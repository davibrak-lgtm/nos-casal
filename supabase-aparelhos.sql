-- =====================================================================
-- Nós · código de 4 números + aparelhos confiáveis
-- Entrada: e-mail + senha. No primeiro acesso de cada aparelho chega o e-mail
-- da Supabase; o link abre uma página que mostra um código de 4 números, que
-- a pessoa digita no app (serve para o app do iPhone, que o link não abre).
-- Confirmado o código, o aparelho guarda um token aleatório (o banco guarda
-- só o hash) e, nas próximas entradas, basta a senha.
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
  device_id uuid references public.casal_devices(id) on delete cascade,
  created_at timestamptz not null default now()
);

create table if not exists public.casal_codes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  session_id uuid not null,
  code_hash text not null,
  attempts int not null default 0,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '10 minutes'
);
create index if not exists casal_codes_user on public.casal_codes(user_id, created_at desc);

-- só as funções abaixo mexem nessas tabelas
alter table public.casal_devices enable row level security;
alter table public.casal_trusted_sessions enable row level security;
alter table public.casal_codes enable row level security;
revoke all on public.casal_devices, public.casal_trusted_sessions, public.casal_codes from anon, authenticated;

-- a sessão veio do código/link do e-mail da Supabase? (caminho antigo, continua aceito)
create or replace function public.casal_email_amr() returns boolean
language sql stable set search_path = public as $$
  select exists (select 1 from jsonb_array_elements(coalesce(auth.jwt()->'amr','[]'::jsonb)) e
                 where e->>'method' in ('otp','magiclink'))
$$;

-- segunda etapa cumprida: sessão confirmada pelo código de 4 dígitos ou aberta num aparelho já confirmado
create or replace function public.casal_email_ok() returns boolean
language sql stable security definer set search_path = public as $$
  select public.casal_email_amr()
      or exists (select 1 from public.casal_trusted_sessions t
                 where t.user_id = auth.uid()
                   and t.session_id = nullif(auth.jwt()->>'session_id','')::uuid)
$$;

-- gera o código de 4 números na página aberta pelo link do e-mail (prova de que a pessoa tem o e-mail)
drop function if exists public.casal_code_issue(uuid,uuid);
create or replace function public.casal_pair_issue() returns text
language plpgsql security definer set search_path = public, extensions as $$
declare c text; sid uuid;
begin
  if auth.uid() is null then raise exception 'Faça login primeiro'; end if;
  if not public.casal_email_amr() then raise exception 'Abra esta página pelo link do e-mail.'; end if;
  sid := coalesce(nullif(auth.jwt()->>'session_id','')::uuid, gen_random_uuid());
  c := lpad((((('x' || encode(gen_random_bytes(4), 'hex'))::bit(32)::bigint) % 10000))::text, 4, '0');
  delete from public.casal_codes where user_id = auth.uid();
  insert into public.casal_codes(user_id, session_id, code_hash)
  values (auth.uid(), sid, encode(digest(c || ':' || auth.uid()::text, 'sha256'), 'hex'));
  return c;
end $$;

-- confere o código digitado no app; se certo, libera a sessão e lembra o aparelho
create or replace function public.casal_code_verify(p_code text, p_token text, p_label text default null) returns boolean
language plpgsql security definer set search_path = public, extensions as $$
declare sid uuid; r public.casal_codes; d uuid;
begin
  if auth.uid() is null then raise exception 'Faça login primeiro'; end if;
  sid := nullif(auth.jwt()->>'session_id','')::uuid;
  if sid is null then raise exception 'Faça login de novo'; end if;
  if length(coalesce(p_token,'')) < 32 then raise exception 'Token inválido'; end if;
  select * into r from public.casal_codes where user_id = auth.uid() order by created_at desc limit 1;
  if r.id is null then raise exception 'Abra o link do e-mail para ver o código.'; end if;
  if r.expires_at < now() then raise exception 'O código venceu. Mande outro e-mail.'; end if;
  if r.attempts >= 5 then raise exception 'Muitas tentativas. Mande outro e-mail.'; end if;
  if r.code_hash <> encode(digest(trim(coalesce(p_code,'')) || ':' || auth.uid()::text, 'sha256'), 'hex') then
    update public.casal_codes set attempts = attempts + 1 where id = r.id;
    return false;
  end if;
  delete from public.casal_codes where id = r.id;
  insert into public.casal_devices(user_id, token_hash, label)
  values (auth.uid(), encode(digest(p_token, 'sha256'), 'hex'), left(coalesce(p_label,''), 120))
  on conflict (token_hash) do update set last_seen = now() where public.casal_devices.user_id = auth.uid()
  returning id into d;
  insert into public.casal_trusted_sessions(session_id, user_id, device_id)
  values (sid, auth.uid(), d) on conflict (session_id) do nothing;
  return true;
end $$;

-- "continuar neste navegador": lembra o navegador que abriu o link do e-mail
create or replace function public.casal_device_register(p_token text, p_label text default null) returns boolean
language plpgsql security definer set search_path = public, extensions as $$
begin
  if auth.uid() is null then raise exception 'Faça login primeiro'; end if;
  if not public.casal_email_amr() then raise exception 'Confirme pelo e-mail primeiro'; end if;
  if length(coalesce(p_token,'')) < 32 then raise exception 'Token inválido'; end if;
  insert into public.casal_devices(user_id, token_hash, label)
  values (auth.uid(), encode(digest(p_token, 'sha256'), 'hex'), left(coalesce(p_label,''), 120))
  on conflict (token_hash) do update set last_seen = now() where public.casal_devices.user_id = auth.uid();
  return true;
end $$;

-- entrada com senha num aparelho conhecido: libera a sessão atual sem código
create or replace function public.casal_device_trust(p_token text) returns boolean
language plpgsql security definer set search_path = public, extensions as $$
declare d uuid; sid uuid;
begin
  if auth.uid() is null then return false; end if;
  sid := nullif(auth.jwt()->>'session_id','')::uuid;
  if sid is null or length(coalesce(p_token,'')) < 32 then return false; end if;
  select id into d from public.casal_devices
   where user_id = auth.uid() and token_hash = encode(digest(p_token, 'sha256'), 'hex');
  if d is null then return false; end if;
  update public.casal_devices set last_seen = now() where id = d;
  insert into public.casal_trusted_sessions(session_id, user_id, device_id)
  values (sid, auth.uid(), d) on conflict (session_id) do nothing;
  delete from public.casal_trusted_sessions t
   where t.user_id = auth.uid() and not exists (select 1 from auth.sessions s where s.id = t.session_id);
  return true;
end $$;

-- "esquecer este aparelho": volta a pedir o código na próxima entrada
create or replace function public.casal_device_forget(p_token text) returns boolean
language plpgsql security definer set search_path = public, extensions as $$
begin
  if auth.uid() is null then return false; end if;
  delete from public.casal_devices
   where user_id = auth.uid() and token_hash = encode(digest(coalesce(p_token,''), 'sha256'), 'hex');
  return true;
end $$;

revoke all on function public.casal_email_amr() from public, anon;
revoke all on function public.casal_email_ok() from public, anon;
revoke all on function public.casal_pair_issue() from public, anon;
revoke all on function public.casal_device_register(text,text) from public, anon;
revoke all on function public.casal_code_verify(text,text,text) from public, anon;
revoke all on function public.casal_device_trust(text) from public, anon;
revoke all on function public.casal_device_forget(text) from public, anon;
grant execute on function public.casal_email_amr() to authenticated;
grant execute on function public.casal_email_ok() to authenticated;
grant execute on function public.casal_pair_issue() to authenticated;
grant execute on function public.casal_device_register(text,text) to authenticated;
grant execute on function public.casal_code_verify(text,text,text) to authenticated;
grant execute on function public.casal_device_trust(text) to authenticated;
grant execute on function public.casal_device_forget(text) to authenticated;
