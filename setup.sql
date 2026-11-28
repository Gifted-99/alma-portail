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
