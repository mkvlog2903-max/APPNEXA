
-- ==========================================
-- APPNEXA DATABASE
-- Owner: Koushik Mali
-- ==========================================

create extension if not exists pgcrypto;

-- CUSTOMER PROFILES
create table if not exists public.profiles (
 id uuid primary key references auth.users(id) on delete cascade,
 full_name text,
 email text,
 role text not null default 'customer'
 check (role in ('customer','admin')),
 created_at timestamptz default now()
);

-- CUSTOMER PROJECTS
create table if not exists public.projects (
 id uuid primary key default gen_random_uuid(),
 customer_id uuid not null references auth.users(id) on delete cascade,
 project_name text not null,
 service text,
 plan text,
 description text,
 status text not null default 'pending'
 check (status in ('pending','approved','in_progress','testing','completed','cancelled')),
 quoted_amount numeric(12,2),
 created_at timestamptz default now(),
 updated_at timestamptz default now()
);

-- QUOTATION REQUESTS
create table if not exists public.leads (
 id uuid primary key default gen_random_uuid(),
 name text not null,
 email text not null,
 phone text not null,
 service text not null,
 message text,
 status text not null default 'new'
 check (status in ('new','contacted','converted','closed')),
 created_at timestamptz default now()
);

-- AUTOMATIC CUSTOMER PROFILE
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
 insert into public.profiles(id,full_name,email)
 values (
  new.id,
  new.raw_user_meta_data ->> 'full_name',
  new.email
 );
 return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;

create trigger on_auth_user_created
after insert on auth.users
for each row execute procedure public.handle_new_user();

-- ENABLE SECURITY
alter table public.profiles enable row level security;
alter table public.projects enable row level security;
alter table public.leads enable row level security;

-- PROFILE POLICIES
create policy "Customers read own profile"
on public.profiles for select
to authenticated
using (auth.uid() = id);

create policy "Admins read all profiles"
on public.profiles for select
to authenticated
using (
 exists (
  select 1 from public.profiles p
  where p.id = auth.uid() and p.role = 'admin'
 )
);

-- PROJECT POLICIES
create policy "Customers read own projects"
on public.projects for select
to authenticated
using (customer_id = auth.uid());

create policy "Admins manage projects"
on public.projects for all
to authenticated
using (
 exists (
  select 1 from public.profiles p
  where p.id = auth.uid() and p.role = 'admin'
 )
)
with check (
 exists (
  select 1 from public.profiles p
  where p.id = auth.uid() and p.role = 'admin'
 )
);

-- QUOTATION FORM
create policy "Anyone can submit quotation"
on public.leads for insert
to anon, authenticated
with check (
 length(trim(name)) between 2 and 100
 and length(trim(email)) between 5 and 254
 and length(trim(phone)) between 7 and 20
 and length(trim(service)) between 2 and 100
);

create policy "Admins read quotations"
on public.leads for select
to authenticated
using (
 exists (
  select 1 from public.profiles p
  where p.id = auth.uid() and p.role = 'admin'
 )
);

create policy "Admins update quotations"
on public.leads for update
to authenticated
using (
 exists (
  select 1 from public.profiles p
  where p.id = auth.uid() and p.role = 'admin'
 )
)
with check (
 exists (
  select 1 from public.profiles p
  where p.id = auth.uid() and p.role = 'admin'
 )
);

-- INDEXES
create index if not exists projects_customer_idx
on public.projects(customer_id);

create index if not exists leads_created_idx
on public.leads(created_at desc);

create index if not exists projects_status_idx
on public.projects(status);

-- SECURITY NOTE:
-- Never expose service_role keys in frontend code.
-- Admin role must only be assigned by a trusted administrator.
-- Do not allow customers to update their own role.

