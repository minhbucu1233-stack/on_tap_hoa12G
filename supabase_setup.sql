-- Run in Supabase SQL Editor. Safe to rerun to apply updates; existing data is preserved.
create extension if not exists pgcrypto;

create table if not exists app_accounts (
  username text primary key,
  password_hash text not null,
  is_admin boolean not null default false,
  created_at timestamptz not null default now()
);

alter table app_accounts add column if not exists access_key_hash text;
create unique index if not exists app_accounts_access_key_hash_idx
  on app_accounts(access_key_hash) where access_key_hash is not null;

create table if not exists app_devices (
  username text not null references app_accounts(username) on delete cascade,
  device_id text not null,
  status text not null default 'pending' check (status in ('pending', 'approved', 'rejected')),
  created_at timestamptz not null default now(),
  approved_at timestamptz,
  primary key (username, device_id)
);

create table if not exists app_answer_overrides (
  subject text not null,
  question_id text not null,
  answer text not null,
  explanation text,
  updated_at timestamptz not null default now(),
  primary key (subject, question_id)
);

create or replace function setup_initial_admin(p_username text, p_password text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if exists (select 1 from app_accounts) then
    return jsonb_build_object('status', 'already_setup');
  end if;
  insert into app_accounts(username, password_hash, is_admin)
  values (btrim(lower(p_username)), crypt(p_password, gen_salt('bf')), true);
  return jsonb_build_object('status', 'ok');
end;
$$;

create or replace function login_account(p_username text, p_password text, p_device_id text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  account app_accounts%rowtype;
  device app_devices%rowtype;
begin
  select * into account
  from app_accounts
  where username = btrim(lower(p_username));

  if account.username is null or account.password_hash <> crypt(p_password, account.password_hash) then
    return jsonb_build_object('status', 'invalid');
  end if;

  select * into device
  from app_devices
  where username = account.username and device_id = p_device_id;

  if device.username is null then
    insert into app_devices(username, device_id, status)
    values (account.username, p_device_id, case when account.is_admin then 'approved' else 'pending' end);
    if account.is_admin then
      return jsonb_build_object('status', 'ok', 'is_admin', true);
    end if;
    return jsonb_build_object('status', 'pending', 'is_admin', false);
  end if;

  if device.status = 'approved' then
    return jsonb_build_object('status', 'ok', 'is_admin', account.is_admin);
  end if;
  if device.status = 'pending' and account.is_admin then
    update app_devices
    set status = 'approved', approved_at = now()
    where username = account.username and device_id = p_device_id;
    return jsonb_build_object('status', 'ok', 'is_admin', true);
  end if;
  if device.status = 'rejected' then
    return jsonb_build_object('status', 'rejected');
  end if;
  return jsonb_build_object('status', 'pending', 'is_admin', account.is_admin);
end;
$$;

create or replace function login_with_access_key(p_access_key text, p_device_id text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  account app_accounts%rowtype;
  device app_devices%rowtype;
  has_devices boolean;
begin
  if coalesce(btrim(p_access_key), '') = '' or coalesce(btrim(p_device_id), '') = '' then
    return jsonb_build_object('status', 'invalid');
  end if;

  select * into account
  from app_accounts
  where access_key_hash = encode(digest(btrim(p_access_key), 'sha256'), 'hex')
  for update;

  if account.username is null then
    return jsonb_build_object('status', 'invalid');
  end if;

  select * into device
  from app_devices
  where username = account.username and device_id = p_device_id;

  if device.username is null then
    select exists (
      select 1 from app_devices where username = account.username
    ) into has_devices;

    insert into app_devices(username, device_id, status, approved_at)
    values (
      account.username,
      p_device_id,
      case when has_devices then 'pending' else 'approved' end,
      case when has_devices then null else now() end
    );

    if has_devices then
      return jsonb_build_object('status', 'pending', 'is_admin', account.is_admin, 'key_used_before', true);
    end if;
    return jsonb_build_object('status', 'ok', 'is_admin', account.is_admin, 'key_used_before', false);
  end if;

  if device.status = 'approved' then
    return jsonb_build_object('status', 'ok', 'is_admin', account.is_admin, 'key_used_before', true);
  end if;
  if device.status = 'pending' then
    return jsonb_build_object('status', 'pending', 'is_admin', account.is_admin, 'key_used_before', true);
  end if;
  if device.status = 'rejected' then
    return jsonb_build_object('status', 'rejected', 'key_used_before', true);
  end if;

  return jsonb_build_object('status', 'invalid');
end;
$$;

create or replace function admin_create_account(p_admin_username text, p_admin_password text, p_username text, p_password text, p_is_admin boolean default false)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  admin app_accounts%rowtype;
begin
  select * into admin
  from app_accounts
  where username = btrim(lower(p_admin_username));
  if admin.username is null or not admin.is_admin or admin.password_hash <> crypt(p_admin_password, admin.password_hash) then
    return jsonb_build_object('status', 'invalid_admin');
  end if;

  insert into app_accounts(username, password_hash, is_admin)
  values (btrim(lower(p_username)), crypt(p_password, gen_salt('bf')), coalesce(p_is_admin, false))
  on conflict (username) do update
    set password_hash = excluded.password_hash,
        is_admin = excluded.is_admin;

  return jsonb_build_object('status', 'ok');
end;
$$;

drop function if exists admin_create_access_key(text, text, text);

create or replace function admin_create_access_key(p_admin_username text, p_admin_password text, p_username text, p_access_key text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  admin app_accounts%rowtype;
  normalized_username text;
  normalized_access_key text;
  new_key_hash text;
  previous_key_hash text;
begin
  select * into admin
  from app_accounts
  where username = btrim(lower(p_admin_username));
  if admin.username is null or not admin.is_admin or admin.password_hash <> crypt(p_admin_password, admin.password_hash) then
    return jsonb_build_object('status', 'invalid_admin');
  end if;

  normalized_username := btrim(lower(p_username));
  if coalesce(normalized_username, '') = '' then
    return jsonb_build_object('status', 'invalid_username');
  end if;

  normalized_access_key := btrim(lower(p_access_key));
  if coalesce(length(normalized_access_key), 0) < 4 then
    return jsonb_build_object('status', 'invalid_key');
  end if;

  new_key_hash := encode(digest(normalized_access_key, 'sha256'), 'hex');

  if exists (
    select 1 from app_accounts
    where access_key_hash = new_key_hash
      and username <> normalized_username
  ) then
    return jsonb_build_object('status', 'key_in_use');
  end if;

  select access_key_hash into previous_key_hash
  from app_accounts
  where username = normalized_username
  for update;

  insert into app_accounts(username, password_hash, is_admin, access_key_hash)
  values (
    normalized_username,
    crypt(encode(gen_random_bytes(32), 'hex'), gen_salt('bf')),
    false,
    new_key_hash
  )
  on conflict (username) do update
    set access_key_hash = excluded.access_key_hash;

  if previous_key_hash is not null and previous_key_hash <> new_key_hash then
    delete from app_devices where username = normalized_username;
  end if;

  return jsonb_build_object('status', 'ok', 'username', normalized_username, 'access_key', normalized_access_key);
end;
$$;

create or replace function admin_list_pending_devices(p_admin_username text, p_admin_password text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  admin app_accounts%rowtype;
begin
  select * into admin
  from app_accounts
  where username = btrim(lower(p_admin_username));
  if admin.username is null or not admin.is_admin or admin.password_hash <> crypt(p_admin_password, admin.password_hash) then
    return jsonb_build_object('status', 'invalid_admin');
  end if;

  return coalesce(
    (select jsonb_agg(jsonb_build_object('username', username, 'device_id', device_id, 'created_at', created_at))
     from app_devices where status = 'pending'),
    '[]'::jsonb
  );
end;
$$;

create or replace function admin_set_device_status(p_admin_username text, p_admin_password text, p_username text, p_device_id text, p_status text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  admin app_accounts%rowtype;
begin
  select * into admin
  from app_accounts
  where username = btrim(lower(p_admin_username));
  if admin.username is null or not admin.is_admin or admin.password_hash <> crypt(p_admin_password, admin.password_hash) then
    return jsonb_build_object('status', 'invalid_admin');
  end if;
  if p_status not in ('approved', 'rejected') then
    return jsonb_build_object('status', 'invalid_status');
  end if;

  update app_devices
  set status = p_status,
      approved_at = case when p_status = 'approved' then now() else null end
  where username = btrim(lower(p_username)) and device_id = p_device_id;

  return jsonb_build_object('status', 'ok');
end;
$$;

create or replace function admin_set_answer_override(p_admin_username text, p_admin_password text, p_subject text, p_question_id text, p_answer text, p_explanation text default null)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  admin app_accounts%rowtype;
begin
  select * into admin
  from app_accounts
  where username = btrim(lower(p_admin_username));
  if admin.username is null or not admin.is_admin or admin.password_hash <> crypt(p_admin_password, admin.password_hash) then
    return jsonb_build_object('status', 'invalid_admin');
  end if;

  insert into app_answer_overrides(subject, question_id, answer, explanation, updated_at)
  values (btrim(lower(p_subject)), btrim(p_question_id), btrim(p_answer), p_explanation, now())
  on conflict (subject, question_id) do update
    set answer = excluded.answer,
        explanation = excluded.explanation,
        updated_at = now();

  return jsonb_build_object('status', 'ok');
end;
$$;

create or replace function get_answer_overrides(p_username text, p_password text, p_device_id text, p_subject text default null)
returns table(subject text, question_id text, answer text, explanation text)
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  login_result jsonb;
begin
  login_result := login_account(p_username, p_password, p_device_id);
  if login_result->>'status' <> 'ok' then
    return;
  end if;

  return query
  select o.subject, o.question_id, o.answer, o.explanation
  from app_answer_overrides o
  where (p_subject is null or o.subject = btrim(lower(p_subject)));
end;
$$;

create or replace function get_answer_overrides_by_key(p_access_key text, p_device_id text, p_subject text default null)
returns table(subject text, question_id text, answer text, explanation text)
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  login_result jsonb;
begin
  login_result := login_with_access_key(p_access_key, p_device_id);
  if login_result->>'status' <> 'ok' then
    return;
  end if;

  return query
  select o.subject, o.question_id, o.answer, o.explanation
  from app_answer_overrides o
  where (p_subject is null or o.subject = btrim(lower(p_subject)));
end;
$$;

revoke all on function setup_initial_admin(text, text) from public, anon, authenticated;
revoke all on function login_with_access_key(text, text) from public;
revoke all on function admin_create_access_key(text, text, text, text) from public;
revoke all on function get_answer_overrides_by_key(text, text, text) from public;
grant execute on function login_account(text, text, text) to anon, authenticated;
grant execute on function login_with_access_key(text, text) to anon, authenticated;
grant execute on function admin_create_account(text, text, text, text, boolean) to anon, authenticated;
grant execute on function admin_create_access_key(text, text, text, text) to anon, authenticated;
grant execute on function admin_list_pending_devices(text, text) to anon, authenticated;
grant execute on function admin_set_device_status(text, text, text, text, text) to anon, authenticated;
grant execute on function admin_set_answer_override(text, text, text, text, text, text) to anon, authenticated;
grant execute on function get_answer_overrides(text, text, text, text) to anon, authenticated;
grant execute on function get_answer_overrides_by_key(text, text, text) to anon, authenticated;

notify pgrst, 'reload schema';

-- After running this script, create the initial admin from the SQL Editor only.
-- Replace YOUR_NEW_PASSWORD, then run this line separately:
-- select public.setup_initial_admin('lamthao', 'YOUR_NEW_PASSWORD');
