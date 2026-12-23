-- Phone notifications for new customer orders (Web Push). Independent of the other migrations.
create table if not exists public.push_subs (
  endpoint text primary key check (length(endpoint) < 1000 and endpoint ~ '^https://([a-z0-9-]+\.)*(googleapis\.com|push\.services\.mozilla\.com|push\.apple\.com|notify\.windows\.com)/'),
  user_id uuid not null references auth.users(id) on delete cascade,
  p256dh text not null check (length(p256dh) between 80 and 100),
  auth text not null check (length(auth) between 16 and 40),
  created_at timestamptz not null default now()
);
create index if not exists push_subs_user on public.push_subs (user_id);
create table if not exists public.rw_private (k text primary key, v text not null);
alter table public.push_subs enable row level security;
alter table public.rw_private enable row level security;
revoke all on public.push_subs, public.rw_private from anon, authenticated;
grant select, insert, update, delete on public.push_subs, public.rw_private to service_role;
insert into public.rw_private (k, v) values ('push_hook', encode(extensions.gen_random_bytes(24), 'hex')) on conflict do nothing;

create or replace function public.push_save(p_endpoint text, p_p256dh text, p_auth text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'NOT_SIGNED_IN' using errcode = '42501'; end if;
  insert into public.push_subs (endpoint, user_id, p256dh, auth) values (p_endpoint, auth.uid(), p_p256dh, p_auth)
    on conflict (endpoint) do update set user_id = excluded.user_id, p256dh = excluded.p256dh, auth = excluded.auth, created_at = now();
  delete from public.push_subs where user_id = auth.uid()
    and endpoint not in (select s.endpoint from public.push_subs s where s.user_id = auth.uid() order by s.created_at desc limit 10);
end $$;
create or replace function public.push_remove(p_endpoint text) returns void
language sql security definer set search_path = '' as $$ delete from public.push_subs where endpoint = p_endpoint and user_id = auth.uid() $$;

-- A new storefront order calls the order-push function. A failure here never stops the order.
create or replace function public.stores_order_push() returns trigger
language plpgsql security definer set search_path = '' as $$
declare o jsonb; secret text;
begin
  begin
    o := new.data->'orders'->-1;
    if o->>'source' = 'storefront' and o->>'status' = 'new'
       and jsonb_array_length(new.data->'orders') > coalesce(jsonb_array_length(old.data->'orders'), 0)
       and (o->>'createdAt')::numeric > extract(epoch from now()) * 1000 - 60000 then
      select v into secret from public.rw_private where k = 'push_hook';
      perform net.http_post(url := 'https://awollmwahlczurrtjweg.supabase.co/functions/v1/order-push',
        body := jsonb_build_object('action', 'order', 'store', new.id, 'order', o->>'id'),
        headers := jsonb_build_object('Content-Type', 'application/json', 'x-hook', secret));
    end if;
  exception when others then null;
  end;
  return null;
end $$;
drop trigger if exists stores_order_push_trg on public.stores;
create trigger stores_order_push_trg after update of data on public.stores for each row execute function public.stores_order_push();

revoke all on function public.push_save(text, text, text), public.push_remove(text), public.stores_order_push() from public, anon, authenticated;
grant execute on function public.push_save(text, text, text), public.push_remove(text) to authenticated;
