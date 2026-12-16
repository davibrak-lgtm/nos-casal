-- =====================================================================
-- Nós · caderno do casal — banco de dados (Supabase)
-- Rodar uma vez no SQL Editor. Cada casal só enxerga os próprios dados.
-- O caderno inteiro (agenda, rolês, caixa, metas, datas, álbum) fica num
-- documento por casal (casal_state), sincronizado em tempo real entre os dois.
-- As fotos ficam no bucket privado casal-fotos, numa pasta por casal.
-- =====================================================================

create table if not exists casal_couples (
  id uuid primary key default gen_random_uuid(),
  name text not null default 'Nós',
  invite_code text unique not null default upper(substr(md5(random()::text), 1, 6)),
  created_at timestamptz default now()
);

create table if not exists casal_members (
  user_id uuid primary key references auth.users(id) on delete cascade,
  couple_id uuid not null references casal_couples(id) on delete cascade,
  display_name text not null,
  slot text not null check (slot in ('a','b')),
  created_at timestamptz default now(),
  unique (couple_id, slot)
);

create table if not exists casal_state (
  couple_id uuid primary key references casal_couples(id) on delete cascade,
  data jsonb not null default '{}'::jsonb,
  updated_by uuid,
  updated_at timestamptz default now()
);

-- segunda etapa: a sessão precisa ter vindo do código/link enviado ao e-mail
create or replace function casal_email_ok() returns boolean
language sql stable set search_path = public as $$
  select exists (select 1 from jsonb_array_elements(coalesce(auth.jwt()->'amr','[]'::jsonb)) e where e->>'method' in ('otp','magiclink'))
$$;

create or replace function casal_my_couple() returns uuid
language sql stable security definer set search_path = public as $$
  select couple_id from casal_members where user_id = auth.uid() and casal_email_ok()
$$;

alter table casal_couples enable row level security;
alter table casal_members enable row level security;
alter table casal_state   enable row level security;

drop policy if exists couple_read on casal_couples;
create policy couple_read on casal_couples for select to authenticated using (id = casal_my_couple());

drop policy if exists members_read on casal_members;
create policy members_read on casal_members for select to authenticated using (couple_id = casal_my_couple());

drop policy if exists state_rw on casal_state;
create policy state_rw on casal_state for all to authenticated
  using (couple_id = casal_my_couple()) with check (couple_id = casal_my_couple());

-- acesso pela API (o projeto não concede sozinho)
grant usage on schema public to authenticated;
grant select on casal_couples, casal_members to authenticated;
grant select, insert, update, delete on casal_state to authenticated;
revoke all on casal_couples, casal_members, casal_state from anon;

-- criar o caderno (primeira pessoa) e entrar com código (segunda pessoa)
create or replace function casal_create(p_name text, p_display text) returns casal_couples
language plpgsql security definer set search_path = public as $$
declare c casal_couples;
begin
  if auth.uid() is null then raise exception 'Faça login primeiro'; end if;
  if not casal_email_ok() then raise exception 'Confirme o código enviado ao e-mail'; end if;
  if exists (select 1 from casal_members where user_id = auth.uid()) then raise exception 'Você já está num caderno'; end if;
  insert into casal_couples(name) values (coalesce(nullif(trim(p_name),''),'Nós')) returning * into c;
  insert into casal_members(user_id, couple_id, display_name, slot) values (auth.uid(), c.id, coalesce(nullif(trim(p_display),''),'Davi'), 'a');
  return c;
end $$;

create or replace function casal_join(p_code text, p_display text) returns casal_couples
language plpgsql security definer set search_path = public as $$
declare c casal_couples;
begin
  if auth.uid() is null then raise exception 'Faça login primeiro'; end if;
  if not casal_email_ok() then raise exception 'Confirme o código enviado ao e-mail'; end if;
  if exists (select 1 from casal_members where user_id = auth.uid()) then raise exception 'Você já está num caderno'; end if;
  select * into c from casal_couples where invite_code = upper(trim(p_code));
  if c.id is null then raise exception 'Código não encontrado'; end if;
  if (select count(*) from casal_members where couple_id = c.id) >= 2 then raise exception 'Este caderno já tem duas pessoas'; end if;
  insert into casal_members(user_id, couple_id, display_name, slot) values (auth.uid(), c.id, coalesce(nullif(trim(p_display),''),'Bárbara'), 'b');
  return c;
end $$;

revoke all on function casal_create(text,text) from public, anon;
revoke all on function casal_join(text,text) from public, anon;
revoke all on function casal_my_couple() from public, anon;
revoke all on function casal_email_ok() from public, anon;
grant execute on function casal_email_ok() to authenticated;
grant execute on function casal_create(text,text) to authenticated;
grant execute on function casal_join(text,text) to authenticated;
grant execute on function casal_my_couple() to authenticated;

-- fotos: bucket privado, uma pasta por casal
insert into storage.buckets (id, name, public) values ('casal-fotos','casal-fotos', false) on conflict (id) do nothing;
drop policy if exists casal_fotos_rw on storage.objects;
create policy casal_fotos_rw on storage.objects for all to authenticated
  using (bucket_id = 'casal-fotos' and (storage.foldername(name))[1] = casal_my_couple()::text)
  with check (bucket_id = 'casal-fotos' and (storage.foldername(name))[1] = casal_my_couple()::text);

-- tempo real: um vê na hora o que o outro marcou
do $$ begin
  alter publication supabase_realtime add table casal_state;
exception when duplicate_object then null; end $$;
