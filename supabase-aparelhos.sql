-- =====================================================================
-- Nós · aparelhos confiáveis ("lembrar este aparelho")
-- O código do e-mail é pedido só no primeiro acesso de cada aparelho.
-- Depois disso, o aparelho guarda um token aleatório (o banco guarda só o
-- hash) e, nas próximas entradas, basta a senha.
-- =====================================================================
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.casal_devices (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  token_hash text not null unique,
  label text,
  created_at timestamptz not null default now(),
  last_seen timestamptz not null default now()
);

create table if not exists public.casal_trusted_sessions (
  session_id uuid primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  device_id uuid not null references public.casal_devices(id) on delete cascade,
  created_at timestamptz not null default now()
);

-- só as funções abaixo mexem nessas tabelas
alter table public.casal_devices enable row level security;
alter table public.casal_trusted_sessions enable row level security;
revoke all on public.casal_devices, public.casal_trusted_sessions from anon, authenticated;

-- a sessão veio do código/link do e-mail?
create or replace function public.casal_email_amr() returns boolean
language sql stable set search_path = public as $$
  select exists (select 1 from jsonb_array_elements(coalesce(auth.jwt()->'amr','[]'::jsonb)) e
                 where e->>'method' in ('otp','magiclink'))
$$;

-- segunda etapa cumprida: código do e-mail OU sessão aberta num aparelho já confirmado
create or replace function public.casal_email_ok() returns boolean
language sql stable security definer set search_path = public as $$
  select public.casal_email_amr()
      or exists (select 1 from public.casal_trusted_sessions t
                 where t.user_id = auth.uid()
                   and t.session_id = nullif(auth.jwt()->>'session_id','')::uuid)
$$;

-- grava o aparelho (só logo depois da confirmação pelo e-mail)
create or replace function public.casal_device_register(p_token text, p_label text default null) returns boolean
language plpgsql security definer set search_path = public, extensions as $$
declare h text;
begin
  if auth.uid() is null then raise exception 'Faça login primeiro'; end if;
  if not public.casal_email_amr() then raise exception 'Confirme pelo e-mail primeiro'; end if;
  if length(coalesce(p_token,'')) < 32 then raise exception 'Token inválido'; end if;
  h := encode(extensions.digest(p_token, 'sha256'), 'hex');
  insert into public.casal_devices(user_id, token_hash, label)
  values (auth.uid(), h, left(coalesce(p_label,''), 120))
  on conflict (token_hash) do update set last_seen = now(), label = excluded.label
    where public.casal_devices.user_id = auth.uid();
  return true;
end $$;

-- entrada com senha num aparelho conhecido: libera a sessão atual sem novo e-mail
create or replace function public.casal_device_trust(p_token text) returns boolean
language plpgsql security definer set search_path = public, extensions as $$
declare d uuid; sid uuid;
begin
  if auth.uid() is null then return false; end if;
  sid := nullif(auth.jwt()->>'session_id','')::uuid;
  if sid is null or length(coalesce(p_token,'')) < 32 then return false; end if;
  select id into d from public.casal_devices
   where user_id = auth.uid() and token_hash = encode(extensions.digest(p_token, 'sha256'), 'hex');
  if d is null then return false; end if;
  update public.casal_devices set last_seen = now() where id = d;
  insert into public.casal_trusted_sessions(session_id, user_id, device_id)
  values (sid, auth.uid(), d) on conflict (session_id) do nothing;
  -- limpeza: sessões que já não existem
  delete from public.casal_trusted_sessions t
   where t.user_id = auth.uid() and not exists (select 1 from auth.sessions s where s.id = t.session_id);
  return true;
end $$;

-- "esquecer este aparelho": volta a pedir o e-mail na próxima entrada
create or replace function public.casal_device_forget(p_token text) returns boolean
language plpgsql security definer set search_path = public, extensions as $$
begin
  if auth.uid() is null then return false; end if;
  delete from public.casal_devices
   where user_id = auth.uid() and token_hash = encode(extensions.digest(coalesce(p_token,''), 'sha256'), 'hex');
  return true;
end $$;

revoke all on function public.casal_email_amr() from public, anon;
revoke all on function public.casal_email_ok() from public, anon;
revoke all on function public.casal_device_register(text,text) from public, anon;
revoke all on function public.casal_device_trust(text) from public, anon;
revoke all on function public.casal_device_forget(text) from public, anon;
grant execute on function public.casal_email_amr() to authenticated;
grant execute on function public.casal_email_ok() to authenticated;
grant execute on function public.casal_device_register(text,text) to authenticated;
grant execute on function public.casal_device_trust(text) to authenticated;
grant execute on function public.casal_device_forget(text) to authenticated;
