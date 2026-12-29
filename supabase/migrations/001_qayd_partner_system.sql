-- =====================================================================
-- قَيد (Qayd) — Mobile Partner Approval System (Supabase Postgres Schema)
-- Replaces SMTP email accountability on Windows & Android.
--
-- Key invariants enforced at the DB level:
--   1. One active partner per protected device (partial unique index).
--   2. Self-linking is forbidden (owner_user_id <> partner_user_id).
--   3. Approved decisions NEVER expire until consumed once by the device.
--   4. Unanswered pending requests expire after 24h; pending invites after 7d.
--   5. recovery_codes are NEVER directly readable by clients (Edge Function only).
--   6. All mutations flow strictly through Edge Functions using service_role.
-- =====================================================================

create extension if not exists pgcrypto;

-- 1. User profiles (synced from auth.users)
create table if not exists public.profiles (
    user_id uuid primary key references auth.users(id) on delete cascade,
    email text not null unique,
    display_name text not null default '',
    role_hint text not null default 'protected'
        check (role_hint in ('protected', 'partner_only', 'both')),
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
    insert into public.profiles (user_id, email, display_name)
    values (
        new.id,
        lower(trim(coalesce(new.email, ''))),
        coalesce(new.raw_user_meta_data ->> 'display_name', '')
    )
    on conflict (user_id) do update
        set email = excluded.email,
            updated_at = now();
    return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
    after insert on auth.users
    for each row execute function public.handle_new_user();

revoke all on function public.handle_new_user() from public, anon, authenticated;

-- 2. Partner mobile devices (holds FCM push token + ECDSA P-256 public key)
create table if not exists public.partner_devices (
    id uuid primary key default gen_random_uuid(),
    user_id uuid not null references auth.users(id) on delete cascade,
    device_label text not null default 'هاتف أندرويد',
    fcm_token text not null default '',
    sign_pubkey_xy_hex text not null
        check (char_length(sign_pubkey_xy_hex) = 128 and sign_pubkey_xy_hex ~ '^[0-9a-fA-F]+$'),
    platform text not null default 'android' check (platform in ('android', 'ios')),
    is_active boolean not null default true,
    last_seen_at timestamptz not null default now(),
    created_at timestamptz not null default now()
);

create index if not exists idx_partner_devices_user_active
    on public.partner_devices(user_id, is_active);

-- 3. Protected devices (Windows PC or Android phone)
create table if not exists public.devices (
    id uuid primary key default gen_random_uuid(),
    owner_user_id uuid not null references auth.users(id) on delete cascade,
    device_code text not null unique,
    device_name text not null default 'جهاز قَيد',
    platform text not null check (platform in ('windows', 'android')),
    device_token_hash text not null,
    app_version text not null default '',
    last_seen_at timestamptz not null default now(),
    created_at timestamptz not null default now()
);

create index if not exists idx_devices_owner
    on public.devices(owner_user_id);

-- 4. Partner links (strictly at most ONE active partner per protected device)
create table if not exists public.partner_links (
    id uuid primary key default gen_random_uuid(),
    device_id uuid not null references public.devices(id) on delete cascade,
    owner_user_id uuid not null references auth.users(id) on delete cascade,
    owner_email_lower text not null,
    partner_email_lower text not null,
    partner_user_id uuid references auth.users(id) on delete set null,
    partner_name text not null default '',
    partner_sign_pubkey_xy_hex text
        check (partner_sign_pubkey_xy_hex is null or (char_length(partner_sign_pubkey_xy_hex) = 128 and partner_sign_pubkey_xy_hex ~ '^[0-9a-fA-F]+$')),
    partner_key_id uuid references public.partner_devices(id) on delete set null,
    status text not null check (status in ('pending', 'active', 'rejected', 'revoked', 'expired')),
    invite_expires_at timestamptz not null default (now() + interval '7 days'),
    accepted_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz not null default now(),
    constraint chk_no_self_link check (partner_user_id is null or partner_user_id <> owner_user_id),
    constraint chk_no_self_email check (partner_email_lower <> owner_email_lower)
);

create unique index if not exists uq_one_active_partner_per_device
    on public.partner_links(device_id)
    where status = 'active';

create index if not exists idx_partner_links_partner_user
    on public.partner_links(partner_user_id, status);

create index if not exists idx_partner_links_partner_email
    on public.partner_links(partner_email_lower, status);

create index if not exists idx_partner_links_device
    on public.partner_links(device_id, status);

-- 5. Per-action approval requests
-- Once approved, status stays 'approved' indefinitely until the device consumes it ONCE ('consumed').
create table if not exists public.approval_requests (
    id uuid primary key default gen_random_uuid(),
    request_code text not null unique,
    link_id uuid not null references public.partner_links(id) on delete cascade,
    device_id uuid not null references public.devices(id) on delete cascade,
    owner_user_id uuid not null references auth.users(id) on delete cascade,
    partner_user_id uuid not null references auth.users(id) on delete cascade,
    action_type text not null,
    action_label text not null,
    target_sha256 text not null
        check (char_length(target_sha256) = 64 and target_sha256 ~ '^[0-9a-fA-F]+$'),
    status text not null default 'pending'
        check (status in ('pending', 'approved', 'denied', 'expired', 'cancelled', 'consumed')),
    decision_sig_p1363_b64 text,
    decision_key_id uuid,
    decided_at bigint,
    expires_at timestamptz not null default (now() + interval '24 hours'),
    consumed_at timestamptz,
    created_at timestamptz not null default now()
);

create index if not exists idx_approval_requests_partner_status
    on public.approval_requests(partner_user_id, status, created_at desc);

create index if not exists idx_approval_requests_device_status
    on public.approval_requests(device_id, status, created_at desc);

-- 6. Tamper & violation alerts sent to partner
create table if not exists public.partner_alerts (
    id uuid primary key default gen_random_uuid(),
    link_id uuid not null references public.partner_links(id) on delete cascade,
    device_id uuid not null references public.devices(id) on delete cascade,
    partner_user_id uuid not null references auth.users(id) on delete cascade,
    severity text not null default 'warning' check (severity in ('info', 'warning', 'critical')),
    category text not null,
    title text not null,
    body text not null,
    read_at timestamptz,
    created_at timestamptz not null default now()
);

create index if not exists idx_partner_alerts_partner_created
    on public.partner_alerts(partner_user_id, created_at desc);

create index if not exists idx_partner_alerts_device_created
    on public.partner_alerts(device_id, created_at desc);

-- 7. Offline recovery codes (encrypted with RECOVERY_ENC_KEY in Edge Function; NEVER directly readable!)
create table if not exists public.recovery_codes (
    link_id uuid primary key references public.partner_links(id) on delete cascade,
    partner_user_id uuid not null references auth.users(id) on delete cascade,
    code_ciphertext_b64 text not null,
    iv_b64 text not null,
    issued_at timestamptz not null default now(),
    consumed_at timestamptz
);

-- =====================================================================
-- Atomic decision RPC (prevents double-tap / race conditions)
-- =====================================================================
create or replace function public.decide_approval_request(
    p_request_id uuid,
    p_partner_user_id uuid,
    p_decision text,
    p_sig_b64 text,
    p_key_id uuid,
    p_decided_at bigint
)
returns public.approval_requests
language plpgsql
security definer
set search_path = public
as $$
declare
    v_row public.approval_requests;
begin
    if p_decision not in ('approved', 'denied') then
        raise exception 'invalid decision';
    end if;

    update public.approval_requests
       set status = p_decision,
           decision_sig_p1363_b64 = p_sig_b64,
           decision_key_id = p_key_id,
           decided_at = p_decided_at
     where id = p_request_id
       and partner_user_id = p_partner_user_id
       and status = 'pending'
       and expires_at > now()
    returning * into v_row;

    return v_row;
end;
$$;

revoke all on function public.decide_approval_request(uuid, uuid, text, text, uuid, bigint) from public, anon, authenticated;
grant execute on function public.decide_approval_request(uuid, uuid, text, text, uuid, bigint) to service_role;

-- =====================================================================
-- Strict Row-Level Security (RLS)
-- All writes & sensitive reads go exclusively through Edge Functions (service_role).
-- =====================================================================
alter table public.profiles enable row level security;
alter table public.partner_devices enable row level security;
alter table public.devices enable row level security;
alter table public.partner_links enable row level security;
alter table public.approval_requests enable row level security;
alter table public.partner_alerts enable row level security;
alter table public.recovery_codes enable row level security;

-- Drop any accidental default policies
drop policy if exists "profiles_self_select" on public.profiles;
create policy "profiles_self_select" on public.profiles
    for select to authenticated
    using (user_id = auth.uid());

-- Partner can view ONLY own active alerts/links/requests if ever queried directly
drop policy if exists "partner_alerts_partner_select" on public.partner_alerts;
create policy "partner_alerts_partner_select" on public.partner_alerts
    for select to authenticated
    using (partner_user_id = auth.uid());

drop policy if exists "partner_links_member_select" on public.partner_links;
create policy "partner_links_member_select" on public.partner_links
    for select to authenticated
    using (
        owner_user_id = auth.uid()
        or partner_user_id = auth.uid()
        or partner_email_lower = lower(coalesce(auth.jwt() ->> 'email', ''))
    );

drop policy if exists "approval_requests_member_select" on public.approval_requests;
create policy "approval_requests_member_select" on public.approval_requests
    for select to authenticated
    using (owner_user_id = auth.uid() or partner_user_id = auth.uid());

-- Explicitly NO client policies on recovery_codes, devices, or partner_devices.
-- Edge Functions run with service_role and enforce full ownership + crypto checks.
