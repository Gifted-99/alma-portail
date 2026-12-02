-- ALMA Creative Club : portail client. A coller dans Supabase > SQL Editor > Run.

create table if not exists team_members (
  user_id uuid primary key references auth.users on delete cascade
);

create table if not exists portal_clients (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  username text not null unique,
  invite_code text unique default replace(gen_random_uuid()::text, '-', ''),
  user_id uuid unique references auth.users on delete set null,
  created_at timestamptz not null default now()
);

create table if not exists portal_projects (
  id uuid primary key default gen_random_uuid(),
  client_id uuid not null references portal_clients on delete cascade,
  name text not null,
  status text not null default 'En cours' check (status in ('En cours','Terminé','Annulé')),
  progress int not null default 0 check (progress between 0 and 100),
  total numeric not null default 0 check (total >= 0),
  paid numeric not null default 0 check (paid >= 0),
  created_at timestamptz not null default now()
);

create table if not exists portal_messages (
  id uuid primary key default gen_random_uuid(),
  client_id uuid not null references portal_clients on delete cascade,
  from_team boolean not null,
  body text not null check (length(body) between 1 and 2000),
  read_by_team boolean not null default false,
  created_at timestamptz not null default now()
);

create or replace function is_team() returns boolean
  language sql security definer stable set search_path = public as
  $$ select exists (select 1 from team_members where user_id = auth.uid()) $$;

create or replace function my_client_id() returns uuid
  language sql security definer stable set search_path = public as
  $$ select id from portal_clients where user_id = auth.uid() $$;

alter table team_members    enable row level security;
alter table portal_clients  enable row level security;
alter table portal_projects enable row level security;
alter table portal_messages enable row level security;

drop policy if exists tm_self on team_members;
create policy tm_self on team_members for select to authenticated using (user_id = auth.uid());

drop policy if exists pc_team on portal_clients;
create policy pc_team on portal_clients for all to authenticated using (is_team()) with check (is_team());
drop policy if exists pc_own on portal_clients;
create policy pc_own on portal_clients for select to authenticated using (user_id = auth.uid());

drop policy if exists pp_team on portal_projects;
create policy pp_team on portal_projects for all to authenticated using (is_team()) with check (is_team());
drop policy if exists pp_own on portal_projects;
create policy pp_own on portal_projects for select to authenticated using (client_id = my_client_id());

drop policy if exists pm_team on portal_messages;
create policy pm_team on portal_messages for all to authenticated using (is_team()) with check (is_team());
drop policy if exists pm_own_read on portal_messages;
create policy pm_own_read on portal_messages for select to authenticated using (client_id = my_client_id());
drop policy if exists pm_own_write on portal_messages;
create policy pm_own_write on portal_messages for insert to authenticated
  with check (client_id = my_client_id() and from_team = false and read_by_team = false);

-- Lien d'invitation : montre seulement le nom et l'identifiant, et seulement si le lien n'est pas encore utilise.
create or replace function invite_info(code text) returns table(name text, username text)
  language sql security definer set search_path = public as
  $$ select name, username from portal_clients where invite_code = code and user_id is null $$;

create or replace function claim_invite(code text) returns boolean
  language plpgsql security definer set search_path = public as
  $$ begin
       update portal_clients set user_id = auth.uid()
        where invite_code = code and user_id is null and auth.uid() is not null;
       return found;
     end $$;

revoke all on function invite_info(text) from public;
revoke all on function claim_invite(text) from public;
grant execute on function invite_info(text) to anon, authenticated;
grant execute on function claim_invite(text) to authenticated;

-- ETAPE FINALE (apres avoir cree votre compte dans Authentication > Users) :
-- remplacez l'e-mail puis executez cette ligne pour vous donner l'acces equipe.
-- insert into team_members select id from auth.users where email = 'votre@email.com';

-- ===== Fusion CRM + portail =====
alter table portal_projects add column if not exists crm_id text;
do $$ begin
  alter table portal_projects add constraint pp_client_crm unique (client_id, crm_id);
exception when duplicate_object then null; end $$;
create table if not exists crm_clients (id text primary key, data jsonb not null, updated_at timestamptz default now());
create table if not exists crm_catalogue (id text primary key, data jsonb not null);
alter table crm_clients enable row level security;
alter table crm_catalogue enable row level security;
drop policy if exists crm_c_team on crm_clients;
create policy crm_c_team on crm_clients for all to authenticated using (is_team()) with check (is_team());
drop policy if exists crm_k_team on crm_catalogue;
create policy crm_k_team on crm_catalogue for all to authenticated using (is_team()) with check (is_team());

-- ===== Durcissement (audit du 29/11) =====
-- 1. Fonctions : retirer l'acces anonyme
revoke execute on function public.claim_invite(text) from public, anon;
revoke execute on function public.is_team() from public, anon;
revoke execute on function public.my_client_id() from public, anon;
grant execute on function public.claim_invite(text), public.is_team(), public.my_client_id() to authenticated;
revoke execute on function public.rls_auto_enable() from public, anon, authenticated;

-- 2. Reinitialiser l'acces d'un client (mot de passe oublie) : supprime son compte, genere un nouveau lien
create or replace function public.reset_client(pid uuid) returns text
  language plpgsql security definer set search_path = public as $$
declare uid uuid; code text;
begin
  if not is_team() then raise exception 'non autorise'; end if;
  select user_id into uid from portal_clients where id = pid;
  code := replace(gen_random_uuid()::text, '-', '');
  update portal_clients set user_id = null, invite_code = code where id = pid;
  if uid is not null then delete from auth.users where id = uid; end if;
  return code;
end $$;

-- 3. Supprimer un client ET son compte de connexion (evite les comptes orphelins)
create or replace function public.purge_client(pid uuid) returns void
  language plpgsql security definer set search_path = public as $$
declare uid uuid;
begin
  if not is_team() then raise exception 'non autorise'; end if;
  select user_id into uid from portal_clients where id = pid;
  delete from portal_clients where id = pid;
  if uid is not null then delete from auth.users where id = uid; end if;
end $$;
revoke execute on function public.reset_client(uuid), public.purge_client(uuid) from public, anon;
grant execute on function public.reset_client(uuid), public.purge_client(uuid) to authenticated;

-- 4. Un compte client ne peut etre cree qu'avec le code d'invitation du bon client
create or replace function public.guard_client_signup() returns trigger
  language plpgsql security definer set search_path = public as $$
begin
  if new.email ilike '%@alma-client.app' then
    if not exists (
      select 1 from portal_clients pc
       where pc.user_id is null
         and pc.invite_code = (new.raw_user_meta_data ->> 'invite')
         and lower(pc.username) || '@alma-client.app' = lower(new.email)
    ) then
      raise exception 'invitation invalide';
    end if;
  end if;
  return new;
end $$;
drop trigger if exists guard_client_signup on auth.users;
create trigger guard_client_signup before insert on auth.users
  for each row execute function public.guard_client_signup();

-- 5. Anti-spam : 30 messages clients par heure et par client
create or replace function public.limit_client_messages() returns trigger
  language plpgsql security definer set search_path = public as $$
begin
  if new.from_team = false and (
    select count(*) from portal_messages
     where client_id = new.client_id and from_team = false and created_at > now() - interval '1 hour') >= 30 then
    raise exception 'trop de messages';
  end if;
  return new;
end $$;
drop trigger if exists limit_client_messages on portal_messages;
create trigger limit_client_messages before insert on portal_messages
  for each row execute function public.limit_client_messages();

-- 6. Index (rapidite quand il y aura beaucoup de messages)
create index if not exists pm_client_idx on portal_messages (client_id, created_at);

-- Prochaine étape affichée au client (ajouté avec le portail v2)
alter table public.portal_projects add column if not exists next_step text not null default '';

-- Prénom affiché dans le CRM pour chaque membre de l'équipe
alter table public.team_members add column if not exists name text;
-- ===== Durcissement 2 (audit du 02/12) =====
-- 1. Inscriptions : seules les adresses @alma-client.app (avec invitation) ou la liste equipe sont acceptees
create table if not exists public.team_allowed_emails (email text primary key);
alter table public.team_allowed_emails enable row level security;
insert into public.team_allowed_emails(email) values
  ('medraouial@gmail.com'),('aniqselma@gmail.com'),('almaoriginalsmorocco@gmail.com')
  on conflict do nothing;

create or replace function public.guard_client_signup() returns trigger
  language plpgsql security definer set search_path = public as $$
begin
  if new.email ilike '%@alma-client.app' then
    if not exists (
      select 1 from portal_clients pc
       where pc.user_id is null
         and pc.invite_code = (new.raw_user_meta_data ->> 'invite')
         and lower(pc.username) || '@alma-client.app' = lower(new.email)
    ) then
      raise exception 'invitation invalide';
    end if;
  elsif not exists (select 1 from team_allowed_emails t where lower(t.email) = lower(new.email)) then
    raise exception 'inscription non autorisee';
  end if;
  return new;
end $$;

-- 2. Compte lecture seule (sauvegarde)
alter table public.team_members add column if not exists readonly boolean not null default false;
update public.team_members set readonly = true
  where user_id in (select id from auth.users where lower(email) = 'almaoriginalsmorocco@gmail.com');

create or replace function public.is_team_writer() returns boolean
  language sql security definer stable set search_path = public as
  $$ select exists (select 1 from team_members where user_id = auth.uid() and not readonly) $$;
revoke execute on function public.is_team_writer() from public, anon;
grant execute on function public.is_team_writer() to authenticated;

drop policy if exists pc_team on portal_clients;
create policy pc_team_r on portal_clients for select to authenticated using (is_team());
create policy pc_team_i on portal_clients for insert to authenticated with check (is_team_writer());
create policy pc_team_u on portal_clients for update to authenticated using (is_team_writer()) with check (is_team_writer());
create policy pc_team_d on portal_clients for delete to authenticated using (is_team_writer());

drop policy if exists pp_team on portal_projects;
create policy pp_team_r on portal_projects for select to authenticated using (is_team());
create policy pp_team_i on portal_projects for insert to authenticated with check (is_team_writer());
create policy pp_team_u on portal_projects for update to authenticated using (is_team_writer()) with check (is_team_writer());
create policy pp_team_d on portal_projects for delete to authenticated using (is_team_writer());

drop policy if exists pm_team on portal_messages;
create policy pm_team_r on portal_messages for select to authenticated using (is_team());
create policy pm_team_i on portal_messages for insert to authenticated with check (is_team_writer());
create policy pm_team_u on portal_messages for update to authenticated using (is_team_writer()) with check (is_team_writer());
create policy pm_team_d on portal_messages for delete to authenticated using (is_team_writer());

drop policy if exists crm_c_team on crm_clients;
create policy crm_c_team_r on crm_clients for select to authenticated using (is_team());
create policy crm_c_team_i on crm_clients for insert to authenticated with check (is_team_writer());
create policy crm_c_team_u on crm_clients for update to authenticated using (is_team_writer()) with check (is_team_writer());
create policy crm_c_team_d on crm_clients for delete to authenticated using (is_team_writer());

drop policy if exists crm_k_team on crm_catalogue;
create policy crm_k_team_r on crm_catalogue for select to authenticated using (is_team());
create policy crm_k_team_i on crm_catalogue for insert to authenticated with check (is_team_writer());
create policy crm_k_team_u on crm_catalogue for update to authenticated using (is_team_writer()) with check (is_team_writer());
create policy crm_k_team_d on crm_catalogue for delete to authenticated using (is_team_writer());

create or replace function public.reset_client(pid uuid) returns text
  language plpgsql security definer set search_path = public as $$
declare uid uuid; code text;
begin
  if not is_team_writer() then raise exception 'non autorise'; end if;
  select user_id into uid from portal_clients where id = pid;
  code := replace(gen_random_uuid()::text, '-', '');
  update portal_clients set user_id = null, invite_code = code where id = pid;
  if uid is not null then delete from auth.users where id = uid; end if;
  return code;
end $$;
create or replace function public.purge_client(pid uuid) returns void
  language plpgsql security definer set search_path = public as $$
declare uid uuid;
begin
  if not is_team_writer() then raise exception 'non autorise'; end if;
  select user_id into uid from portal_clients where id = pid;
  delete from portal_clients where id = pid;
  if uid is not null then delete from auth.users where id = uid; end if;
end $$;

-- 4. Longueurs maximales cote serveur
alter table public.portal_clients drop constraint if exists pc_len;
alter table public.portal_clients add constraint pc_len check (char_length(name) <= 120 and char_length(username) <= 60) not valid;
alter table public.portal_projects drop constraint if exists pp_len;
alter table public.portal_projects add constraint pp_len check (char_length(name) <= 200 and char_length(next_step) <= 500) not valid;
alter table public.crm_clients drop constraint if exists crm_size;
alter table public.crm_clients add constraint crm_size check (pg_column_size(data) < 200000) not valid;
alter table public.crm_catalogue drop constraint if exists crmk_size;
alter table public.crm_catalogue add constraint crmk_size check (pg_column_size(data) < 20000) not valid;
