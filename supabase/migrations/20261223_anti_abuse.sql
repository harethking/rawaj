-- Rawaj, 23 Dec 2026. Run after 20261101_store_staff.sql.
-- 1) One store per phone / email / device, for stores created from now on.
-- 2) A changed store link stays reserved for 30 days.
-- 3) Deleting a store blocks its email, phone and device from opening a new one for 7 days (the admin can lift it).
-- 4) Staff roles are enforced here, not only in the page.
-- 5) Storefront theme and layout.

create table if not exists public.store_identities (
  id bigint generated always as identity primary key,
  kind text not null check (kind in ('email', 'phone', 'device')),
  value text not null,
  store_id uuid,                 -- no foreign key on purpose: the row must outlive the store
  store_name text,
  created_at timestamptz not null default now(),
  blocked_until timestamptz,     -- null while the store is alive
  reason text not null default 'store' check (reason in ('store', 'deleted', 'manual')),
  note text,
  released_at timestamptz
);
create unique index if not exists store_identities_uniq on public.store_identities (kind, value, store_id);
create index if not exists store_identities_store on public.store_identities (store_id);

create table if not exists public.slug_holds (
  slug text primary key,
  store_id uuid,
  store_name text,
  created_at timestamptz not null default now(),
  held_until timestamptz not null
);

create table if not exists public.store_denials (
  id bigint generated always as identity primary key,
  at timestamptz not null default now(),
  identity_id bigint not null references public.store_identities(id) on delete cascade,
  error text not null,
  login text,
  phone text
);
create index if not exists store_denials_at on public.store_denials (identity_id, at);

alter table public.store_identities enable row level security;
alter table public.slug_holds enable row level security;
alter table public.store_denials enable row level security;
revoke all on public.store_identities, public.slug_holds, public.store_denials from anon, authenticated;
revoke insert, update, delete, truncate on public.store_members from anon, authenticated;

-- 07XXXXXXXXX, or null when it is not an Iraqi mobile number.
create or replace function public.rw_phone(p text) returns text
language sql immutable set search_path = '' as $$
  select case when x ~ '^07[0-9]{9}$' then x end
  from (select regexp_replace(regexp_replace(translate(coalesce(p, ''), '٠١٢٣٤٥٦٧٨٩', '0123456789'), '[^0-9]', '', 'g'), '^(00)?9640?', '0') x) t
$$;
-- One form per mailbox: Gmail ignores dots, and +anything goes to the same inbox.
create or replace function public.rw_email(p text) returns text
language sql immutable set search_path = '' as $$
  select case when e !~ '^[^@[:space:]]+@[^@[:space:]]+$' then null
              when split_part(e, '@', 2) in ('gmail.com', 'googlemail.com')
                then replace(split_part(split_part(e, '@', 1), '+', 1), '.', '') || '@gmail.com'
              else split_part(split_part(e, '@', 1), '+', 1) || '@' || split_part(e, '@', 2) end
  from (select lower(btrim(coalesce(p, ''))) e) t
$$;
create or replace function public.rw_device(p text) returns text
language sql immutable set search_path = '' as $$ select case when p ~ '^[a-z0-9]{24,40}$' then p end $$;

-- What a login / phone / device stands for, as (kind, value) rows.
create or replace function public.rw_identities(p_login text, p_phone text, p_device text)
returns table (kind text, value text)
language sql immutable set search_path = '' as $$
  select distinct k, v from (values
    ('phone', public.rw_phone(p_phone)),
    ('phone', case when p_login like '%@phone.rawaj.app' or p_login not like '%@%' then public.rw_phone(split_part(p_login, '@', 1)) end),
    ('email', case when p_login not like '%@phone.rawaj.app' then public.rw_email(p_login) end),
    ('device', public.rw_device(p_device))
  ) t(k, v) where v is not null
$$;

create or replace function public.rw_conflict(p_login text, p_phone text, p_device text, p_store uuid default null)
returns table (id bigint, error text, until timestamptz)
language sql stable security definer set search_path = '' as $$
  select i.id,
         case when i.reason = 'manual' then 'BANNED' when i.blocked_until is not null then 'COOLDOWN' else upper(i.kind) || '_USED' end,
         case when i.blocked_until = 'infinity' then null else i.blocked_until end
    from public.store_identities i
    join public.rw_identities(p_login, p_phone, p_device) x on x.kind = i.kind and x.value = i.value
   where i.released_at is null and (i.blocked_until is null or i.blocked_until > now())
     and i.store_id is distinct from p_store
   order by (i.reason = 'manual') desc, (i.blocked_until is not null) desc, i.blocked_until desc nulls last, i.kind = 'device', i.id
   limit 1
$$;

create or replace function public.rw_remember(p_store uuid, p_name text, p_login text, p_phone text, p_device text) returns void
language sql security definer set search_path = '' as $$
  insert into public.store_identities (kind, value, store_id, store_name)
  select x.kind, x.value, p_store, p_name from public.rw_identities(p_login, p_phone, p_device) x
  on conflict do nothing
$$;

-- Asked by the sign-up page before an account is created, so the visitor gets a clear reason.
create or replace function public.can_create_store(p_login text, p_phone text, p_device text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare c record; lg text := left(p_login, 200);
begin
  if auth.uid() is not null then select u.email into lg from auth.users u where u.id = auth.uid(); end if;
  if public.rw_phone(p_phone) is null then return jsonb_build_object('ok', false, 'error', 'PHONE_REQUIRED'); end if;
  select * into c from public.rw_conflict(lg, p_phone, p_device);
  if not found then return jsonb_build_object('ok', true); end if;
  if not exists (select 1 from public.store_denials d where d.identity_id = c.id and d.phone = public.rw_phone(p_phone) and d.at > now() - interval '1 day')
     and (select count(*) from public.store_denials d where d.identity_id = c.id and d.at > now() - interval '1 day') < 10 then
    insert into public.store_denials (identity_id, error, login, phone) values (c.id, c.error, lg, public.rw_phone(p_phone));
  end if;
  return jsonb_build_object('ok', false, 'error', c.error, 'until', c.until);
end $$;

-- The device an owner works from is linked to their store.
create or replace function public.touch_device(p_device text) returns void
language plpgsql security definer set search_path = '' as $$
declare st record;
begin
  if auth.uid() is null or public.is_admin() or public.rw_device(p_device) is null then return; end if;
  select s.id, s.data->>'name' as name into st from public.stores s where s.owner_id = auth.uid();
  if found then perform public.rw_remember(st.id, st.name, null, null, p_device); end if;
end $$;

create or replace function public.slug_state(p_slug text) returns jsonb
language sql stable security definer set search_path = '' as $$
  select case when exists (select 1 from public.stores where slug = p_slug) then jsonb_build_object('state', 'used')
              else coalesce((select jsonb_build_object('state', 'held', 'until', h.held_until) from public.slug_holds h where h.slug = p_slug and h.held_until > now()),
                            jsonb_build_object('state', 'free')) end
$$;
create or replace function public.slug_available(p_slug text) returns boolean
language sql stable security definer set search_path = '' as $$ select public.slug_state(p_slug)->>'state' = 'free' $$;

create or replace function public.free_short_slug() returns text
language plpgsql security definer set search_path = '' as $$
declare chars text[] := string_to_array('abcdefghjkmnpqrstuvwxyz23456789', null); r text;
begin
  select c into r from unnest(chars) c where c <> 's' and public.slug_available(c) order by random() limit 1;
  if r is not null then return r; end if;
  select a || b into r from unnest(chars) a, unnest(chars) b where public.slug_available(a || b) order by random() limit 1;
  if r is not null then return r; end if;
  select a || b || c into r from unnest(chars) a, unnest(chars) b, unnest(chars) c
   where not exists (select 1 from public.stores x where x.slug = a || b || c)
     and not exists (select 1 from public.slug_holds h where h.slug = a || b || c and h.held_until > now()) order by random() limit 1;
  return r;
end $$;

-- Staff write the whole business document, so anything outside their role is put back to what it was.
create or replace function public.rw_staff_data(p_role text, o jsonb, n jsonb) returns jsonb
language plpgsql immutable set search_path = '' as $$
declare
  locked text[] := array['name','tagline','color','logo','phone','socials','deliveryBaghdad','deliveryOther','theme','layout'];
  prods jsonb;
begin
  if p_role = 'orders' then
    locked := locked || array['expenses','suppliers','purchases','supplierPayments','cashOpening','coupons'];
    -- Order staff only move stock (confirming or cancelling an order); names, prices and costs stay.
    select coalesce(jsonb_agg(case when jsonb_typeof(op->'variants') = 'array' then jsonb_set(op, '{variants}', (
        select coalesce(jsonb_agg(case when jsonb_typeof(nv.v->'stock') = 'number' then ov.v || jsonb_build_object('stock', nv.v->'stock') else ov.v end order by ov.i), '[]'::jsonb)
          from jsonb_array_elements(op->'variants') with ordinality ov(v, i)
          left join lateral (select x.v from jsonb_array_elements(case when jsonb_typeof(n->'products') = 'array' then n->'products' else '[]'::jsonb end) np,
                                          lateral jsonb_array_elements(case when jsonb_typeof(np->'variants') = 'array' then np->'variants' else '[]'::jsonb end) x(v)
                              where np->>'id' = op->>'id' and x.v->>'id' = ov.v->>'id' limit 1) nv on true)) else op end order by pi), '[]'::jsonb)
      into prods from jsonb_array_elements(case when jsonb_typeof(o->'products') = 'array' then o->'products' else '[]'::jsonb end) with ordinality p(op, pi);
    n := jsonb_set(n, '{products}', prods);
  elsif p_role = 'inventory' then
    locked := locked || array['orders','nextNo','notes','expenses','cashOpening','coupons'];
  end if;
  return (n - locked) || coalesce((select jsonb_object_agg(k, v) from jsonb_each(o) e(k, v) where k = any (locked)), '{}'::jsonb);
end $$;

create or replace function public.stores_guard() returns trigger
language plpgsql security definer set search_path = '' as $$
declare
  trusted boolean := coalesce(current_setting('rawaj.trusted', true), '') = '1';
  rules_from constant timestamptz := '2026-12-23 00:00:00+03';   -- stores older than this keep whatever phone they had
  uid uuid := auth.uid(); adm boolean := public.is_admin(); staff text; em text; dev text; c record; ph text;
begin
  if tg_op = 'INSERT' then
    dev := new.data->>'_device'; new.data := new.data - '_device';
    if not adm then
      new.status := 'active'; new.plan := 'trial';
      new.plan_ends := now() + interval '30 days'; new.welcome := true; new.version := 1;
      new.owner_id := uid;
      new.referred_by := null; new.social_url := null; new.ref_status := 'none'; new.ref_rewards := 0;
      ph := public.rw_phone(new.data->>'phone');
      if ph is null then raise exception 'PHONE_REQUIRED'; end if;
      select u.email into em from auth.users u where u.id = uid;
      -- two sign-ups with the same phone at the same moment wait for each other
      perform pg_advisory_xact_lock(hashtextextended('rawaj:' || x.kind || ':' || x.value, 0))
         from (select * from public.rw_identities(em, ph, dev) order by 1, 2) x;
      select * into c from public.rw_conflict(em, ph, dev, new.id);
      if found then raise exception using message = c.error, detail = coalesce(c.until::text, ''); end if;
      if public.slug_state(new.slug)->>'state' = 'held' then raise exception 'SLUG_HELD'; end if;
      new.data := jsonb_set(new.data, '{phone}', to_jsonb(ph));
      perform public.rw_remember(new.id, new.data->>'name', em, ph, dev);
    end if;
    new.ref_code := lower(public.rw_rand(6));
    new.created_at := now(); new.updated_at := now();
    return new;
  end if;

  if not adm and not trusted then
    if old.status = 'suspended' then
      raise exception 'STORE_SUSPENDED' using errcode = '42501';
    end if;
    if new.status is distinct from old.status or new.plan is distinct from old.plan
       or new.plan_ends is distinct from old.plan_ends or new.welcome is distinct from old.welcome
       or new.owner_id is distinct from old.owner_id or new.id is distinct from old.id
       or new.created_at is distinct from old.created_at
       or new.ref_code is distinct from old.ref_code or new.referred_by is distinct from old.referred_by
       or new.social_url is distinct from old.social_url or new.ref_status is distinct from old.ref_status
       or new.ref_rewards is distinct from old.ref_rewards then
      raise exception 'FORBIDDEN_FIELDS' using errcode = '42501';
    end if;
    if uid is not null and uid <> old.owner_id then
      select m.role into staff from public.store_members m where m.user_id = uid and m.store_id = old.id;
      if staff is not null then
        new.slug := old.slug;
        new.data := public.rw_staff_data(staff, old.data, new.data);
      end if;
    end if;
  end if;

  ph := public.rw_phone(new.data->>'phone');
  if ph is not null and ph is distinct from public.rw_phone(old.data->>'phone') then
    if not adm and old.created_at >= rules_from then
      perform pg_advisory_xact_lock(hashtextextended('rawaj:phone:' || ph, 0));
      select * into c from public.rw_conflict(null, ph, null, old.id);
      if found then raise exception using message = 'PHONE_TAKEN'; end if;
    end if;
    perform public.rw_remember(old.id, new.data->>'name', null, ph, null);
  end if;

  if new.slug is distinct from old.slug then
    if public.slug_state(new.slug)->>'state' = 'held' then raise exception 'SLUG_HELD'; end if;
    insert into public.slug_holds (slug, store_id, store_name, held_until)
      values (old.slug, old.id, old.data->>'name', now() + interval '30 days')
      on conflict (slug) do update set store_id = excluded.store_id, store_name = excluded.store_name, created_at = now(), held_until = excluded.held_until;
  end if;
  new.updated_at := now();
  return new;
end $$;

create or replace function public.stores_deleted() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  update public.store_identities
     set blocked_until = now() + interval '7 days', reason = 'deleted', store_name = coalesce(old.data->>'name', store_name)
   where store_id = old.id and released_at is null;
  return null;
end $$;
drop trigger if exists stores_deleted_trg on public.stores;
create trigger stores_deleted_trg after delete on public.stores for each row execute function public.stores_deleted();

-- ---------- admin panel ----------
create or replace function public.admin_blocks() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.is_admin() then raise exception 'FORBIDDEN' using errcode = '42501'; end if;
  return jsonb_build_object(
    'blocks', coalesce((select jsonb_agg(jsonb_build_object('id', i.id, 'kind', i.kind, 'value', case when i.kind = 'device' then right(i.value, 6) else i.value end,
        'store', i.store_name, 'reason', i.reason, 'note', i.note, 'until', case when i.blocked_until = 'infinity' then null else i.blocked_until end) order by i.id desc)
      from public.store_identities i where i.released_at is null and i.blocked_until > now()), '[]'::jsonb),
    'slugs', coalesce((select jsonb_agg(jsonb_build_object('slug', h.slug, 'store', h.store_name, 'until', h.held_until) order by h.created_at desc)
      from public.slug_holds h where h.held_until > now()), '[]'::jsonb),
    'denials', coalesce((select jsonb_agg(d) from (
      select jsonb_build_object('id', d.identity_id, 'at', d.at, 'error', d.error, 'login', d.login, 'phone', d.phone, 'kind', i.kind, 'store', i.store_name, 'open', i.released_at is null) d
        from public.store_denials d join public.store_identities i on i.id = d.identity_id order by d.at desc limit 50) t), '[]'::jsonb));
end $$;

create or replace function public.admin_block(p_value text, p_days integer, p_note text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare k text; v text;
begin
  if not public.is_admin() then raise exception 'FORBIDDEN' using errcode = '42501'; end if;
  if p_value like '%@%' then k := 'email'; v := public.rw_email(p_value); else k := 'phone'; v := public.rw_phone(p_value); end if;
  if v is null or (p_days is not null and p_days not between 1 and 3650) then return jsonb_build_object('ok', false, 'error', 'BAD_VALUE'); end if;
  update public.store_identities set released_at = now() where kind = k and value = v and reason = 'manual' and released_at is null;
  insert into public.store_identities (kind, value, blocked_until, reason, note)
    values (k, v, case when p_days is null then 'infinity'::timestamptz else now() + make_interval(days => p_days) end, 'manual', nullif(left(btrim(coalesce(p_note, '')), 200), ''));
  return jsonb_build_object('ok', true, 'value', v);
end $$;

-- Lifts every block on the same email / phone / device.
create or replace function public.admin_release(p_id bigint) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r public.store_identities%rowtype;
begin
  if not public.is_admin() then raise exception 'FORBIDDEN' using errcode = '42501'; end if;
  select * into r from public.store_identities where id = p_id;
  if not found then return jsonb_build_object('ok', false); end if;
  update public.store_identities set released_at = now() where kind = r.kind and value = r.value and released_at is null;
  return jsonb_build_object('ok', true);
end $$;
create or replace function public.admin_release_slug(p_slug text) returns jsonb
language plpgsql security definer set search_path = '' as $$
begin
  if not public.is_admin() then raise exception 'FORBIDDEN' using errcode = '42501'; end if;
  update public.slug_holds set held_until = now() where slug = p_slug;
  return jsonb_build_object('ok', found);
end $$;

revoke all on function public.rw_identities(text, text, text), public.rw_conflict(text, text, text, uuid), public.rw_remember(uuid, text, text, text, text),
  public.rw_staff_data(text, jsonb, jsonb), public.stores_deleted(), public.stores_guard(),
  public.admin_blocks(), public.admin_block(text, integer, text), public.admin_release(bigint), public.admin_release_slug(text),
  public.touch_device(text), public.can_create_store(text, text, text), public.slug_state(text) from public, anon, authenticated;
grant execute on function public.admin_blocks(), public.admin_block(text, integer, text), public.admin_release(bigint), public.admin_release_slug(text), public.touch_device(text) to authenticated;
grant execute on function public.can_create_store(text, text, text), public.slug_state(text) to anon, authenticated;

-- Current stores are recorded as they are. None of them is blocked or changed; their owners just can't open an extra one.
insert into public.store_identities (kind, value, store_id, store_name)
select x.kind, x.value, s.id, s.data->>'name'
  from public.stores s join auth.users u on u.id = s.owner_id left join public.profiles p on p.id = s.owner_id
  cross join lateral public.rw_identities(u.email, s.data->>'phone', null) x
 where not coalesce(p.is_admin, false)
on conflict do nothing;

create or replace function public.public_store(p_slug text) returns jsonb
language sql stable security definer set search_path to '' as $function$
  select jsonb_build_object(
    'id', s.id, 'slug', s.slug, 'status', s.status,
    'name', s.data->>'name', 'tagline', s.data->>'tagline', 'color', s.data->>'color', 'logo', s.data->>'logo',
    'theme', s.data->>'theme', 'layout', s.data->>'layout',
    'phone', s.data->>'phone',
    'socials', public.rw_socials(s.data->'socials'),
    'hasCoupons', public.rw_is_pro(s.plan, s.plan_ends) and exists (select 1 from jsonb_array_elements(coalesce(s.data->'coupons', '[]'::jsonb)) c where c->>'active' = 'true'),
    'deliveryBaghdad', public.rw_num(s.data->>'deliveryBaghdad', 5000),
    'deliveryOther', public.rw_num(s.data->>'deliveryOther', 6000),
    'products', case when s.status = 'active' then coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', p->>'id', 'name', p->>'name', 'category', p->>'category', 'desc', p->>'desc',
        'color', p->>'color', 'active', true, 'images', coalesce(p->'images', '[]'::jsonb),
        'discount', least(90, greatest(0, public.rw_num(p->>'discount', 0))),
        'variants', (select coalesce(jsonb_agg(jsonb_build_object('id', v->>'id', 'label', v->>'label', 'price', public.rw_num(v->>'price', 0))), '[]'::jsonb)
                     from jsonb_array_elements(p->'variants') v)) order by rn)
      from (select p, row_number() over (order by ord) rn
              from jsonb_array_elements(coalesce(s.data->'products', '[]'::jsonb)) with ordinality t(p, ord)
             where p->>'active' = 'true' and jsonb_typeof(p->'variants') = 'array' and jsonb_array_length(p->'variants') > 0) x
      where public.rw_is_pro(s.plan, s.plan_ends) or rn <= 8
    ), '[]'::jsonb) else '[]'::jsonb end)
  from public.stores s where s.slug = p_slug
$function$;
