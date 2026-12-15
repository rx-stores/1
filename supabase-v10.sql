-- RxStore v10 — paste once in Supabase SQL Editor.
-- IMPORTANT: take a Supabase backup first. This replaces policies on RxStore tables.
-- No secrets are in this file. VAPID private key belongs only in Edge Function secrets.
begin;
create extension if not exists pgcrypto;

-- Core tables (created only if missing; existing data is preserved)
create table if not exists public.items(
  id text primary key,name text not null,page numeric,stock numeric not null default 0,
  unit text default 'زجاجة',min_stock numeric default 50,notes text default '',trade_name text default '',
  created_at timestamptz default now());
create table if not exists public.movements(
  id text primary key,serial bigint,type text,item_id text,item_name text,qty numeric,
  doc_no text,party text,staff_id text,staff_name text,date date,notes text default '',expiry text default '',
  created_at timestamptz default now());
create table if not exists public.staff(id text primary key,name text,role text,phone text,created_at timestamptz default now());
create table if not exists public.app_settings(key text primary key,value text,created_at timestamptz default now());
create table if not exists public.inventory_sessions(id text primary key,data text,created_at timestamptz default now());
create table if not exists public.app_profiles(user_id uuid primary key,role text,place text,perms jsonb default '{}'::jsonb,created_at timestamptz default now());

alter table public.items add column if not exists max_stock numeric;
alter table public.items add column if not exists unit_cost numeric;
alter table public.items add column if not exists supplier text default '';
alter table public.items add column if not exists barcode text default '';
alter table public.items add column if not exists lead_days numeric;
alter table public.items add column if not exists safety_days numeric;
alter table public.movements add column if not exists unit_cost numeric;
alter table public.movements add column if not exists supplier text default '';
alter table public.app_profiles add column if not exists perms jsonb default '{}'::jsonb;
alter table public.app_profiles add column if not exists place text;
alter table public.app_profiles add column if not exists role text;

create table if not exists public.rx_pending_moves(
  id text primary key,payload jsonb not null,status text default 'pending',claim_id text,claim_at timestamptz,
  created_at timestamptz default now(),updated_at timestamptz default now());
create table if not exists public.rx_idempotency(
  key text primary key,result jsonb,created_at timestamptz default now());
create table if not exists public.rx_audit_log(
  id text primary key,ts timestamptz default now(),user_id text,"user" text,type text,detail text,
  before jsonb,after jsonb,created_at timestamptz default now());
create table if not exists public.rx_notifications(
  id text primary key,payload jsonb not null,type text,target_user_id text,created_at timestamptz default now());
create table if not exists public.rx_notification_reads(
  user_id text not null,notification_id text not null,read_at timestamptz default now(),
  primary key(user_id,notification_id));
create table if not exists public.rx_push_subscriptions(
  endpoint text primary key,user_id text not null,subscription jsonb not null,keys jsonb default '{}'::jsonb,
  user_agent text,enabled boolean default true,created_at timestamptz default now(),updated_at timestamptz default now());
create table if not exists public.rx_backups(
  id text primary key,payload jsonb not null,checksum text,size_bytes bigint,created_by text,created_by_id text,
  status text default 'ok',reason text,created_at timestamptz default now());
create table if not exists public.rx_backup_state(
  id text primary key,payload jsonb not null,updated_at timestamptz default now());

create index if not exists rx_movements_item_idx on public.movements(item_id);
create index if not exists rx_movements_serial_idx on public.movements(serial);
create index if not exists rx_movements_date_idx on public.movements(date);
create index if not exists rx_notifications_created_idx on public.rx_notifications(created_at desc);
create index if not exists rx_push_user_idx on public.rx_push_subscriptions(user_id) where enabled;
create index if not exists rx_backups_created_idx on public.rx_backups(created_at desc);

create sequence if not exists public.rx_movement_serial_seq;
select setval('public.rx_movement_serial_seq',greatest(coalesce((select max(serial) from public.movements),0),1),coalesce((select max(serial) from public.movements),0)>0);

-- Permission helpers
create or replace function public.rx_profile()
returns public.app_profiles language sql stable security definer set search_path=public as $$
  select * from public.app_profiles where user_id=auth.uid() limit 1;
$$;
create or replace function public.rx_is_admin()
returns boolean language sql stable security definer set search_path=public as $$
  select coalesce((select role='admin' from public.app_profiles where user_id=auth.uid()),false);
$$;
create or replace function public.rx_has_perm(p text)
returns boolean language sql stable security definer set search_path=public as $$
  select public.rx_is_admin() or coalesce((select coalesce((perms->>p)::boolean,false) from public.app_profiles where user_id=auth.uid()),false);
$$;
create or replace function public.rx_place()
returns text language sql stable security definer set search_path=public as $$
  select coalesce((select place from public.app_profiles where user_id=auth.uid()),'');
$$;
create or replace function public.rx_role()
returns text language sql stable security definer set search_path=public as $$
  select coalesce((select role from public.app_profiles where user_id=auth.uid()),'');
$$;
create or replace function public.rx_own_text_id(v text)
returns boolean language sql stable security definer set search_path=public as $$
  select v=auth.uid()::text or (v='admin' and public.rx_is_admin());
$$;

-- Prevent direct stock edits bypassing RPC/manual authorized paths
create or replace function public.rx_guard_item_stock()
returns trigger language plpgsql security definer set search_path=public as $$
begin
  if tg_op='UPDATE' and new.stock is distinct from old.stock then
    if coalesce(current_setting('rx.bypass_stock_guard',true),'')<>'1' and not (public.rx_is_admin() or public.rx_has_perm('item_edit') or public.rx_has_perm('inventory_adjust') or public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage')) then
      raise exception 'RX_FORBIDDEN: direct stock update is not allowed';
    end if;
  end if;
  return new;
end $$;
drop trigger if exists rx_guard_item_stock_trg on public.items;
create trigger rx_guard_item_stock_trg before update on public.items
for each row execute function public.rx_guard_item_stock();

create or replace function public.next_movement_serial()
returns bigint language plpgsql security definer set search_path=public as $$
begin
  if auth.uid() is null then raise exception 'RX_AUTH_REQUIRED'; end if;
  return nextval('public.rx_movement_serial_seq');
end $$;

-- Batch availability reconciled to physical stock, minus reserved pending
create or replace function public.rx_batch_available(p_item_id text,p_expiry text,p_exclude_pending text default null)
returns numeric language plpgsql stable security definer set search_path=public as $$
declare
  v_stock numeric; v_batches jsonb := '{}'::jsonb; r record; v_sum numeric := 0; v_excess numeric; v_key text; v_cut numeric; v_avail numeric; v_reserved numeric := 0;
begin
  select greatest(coalesce(stock,0),0) into v_stock from public.items where id=p_item_id;
  if v_stock is null then return 0; end if;
  for r in select coalesce(nullif(expiry,''),'__nodate__') k,
                  sum(case when type='وارد' then qty else -qty end) q
           from public.movements where item_id=p_item_id group by 1 loop
    if r.q>0 then v_batches := v_batches || jsonb_build_object(r.k,r.q); v_sum := v_sum+r.q; end if;
  end loop;
  if v_sum>v_stock then
    v_excess := v_sum-v_stock;
    for v_key in select key from jsonb_object_keys(v_batches) key
                 order by case when key='__nodate__' then 0 else 1 end, key desc loop
      exit when v_excess<=0;
      v_cut := least((v_batches->>v_key)::numeric,v_excess);
      if (v_batches->>v_key)::numeric-v_cut<=0 then v_batches := v_batches-v_key;
      else v_batches := jsonb_set(v_batches,array[v_key],to_jsonb((v_batches->>v_key)::numeric-v_cut)); end if;
      v_excess := v_excess-v_cut; v_sum := v_sum-v_cut;
    end loop;
  end if;
  if v_stock>v_sum then
    v_batches := jsonb_set(v_batches,array['__nodate__'],to_jsonb(coalesce((v_batches->>'__nodate__')::numeric,0)+(v_stock-v_sum)));
  end if;
  v_avail := coalesce((v_batches->>coalesce(nullif(p_expiry,''),'__nodate__'))::numeric,0);
  select coalesce(sum((part->>'qty')::numeric),0) into v_reserved
  from public.rx_pending_moves pm,
       lateral jsonb_array_elements(coalesce(pm.payload->'req'->'items','[]'::jsonb)) it,
       lateral jsonb_array_elements(coalesce(it->'parts','[]'::jsonb)) part
  where coalesce((pm.payload->>'reserve')::boolean,false)
    and pm.payload->'req'->>'kind'='صرف'
    and (p_exclude_pending is null or pm.id<>p_exclude_pending)
    and it->>'itemId'=p_item_id
    and coalesce(part->>'expiry','')=coalesce(p_expiry,'');
  return greatest(0,v_avail-v_reserved);
end $$;

create or replace function public.rx_reserved_total(p_item_id text,p_exclude_pending text default null)
returns numeric language sql stable security definer set search_path=public as $$
  select coalesce(sum((part->>'qty')::numeric),0)
  from public.rx_pending_moves pm,
       lateral jsonb_array_elements(coalesce(pm.payload->'req'->'items','[]'::jsonb)) it,
       lateral jsonb_array_elements(coalesce(it->'parts','[]'::jsonb)) part
  where coalesce((pm.payload->>'reserve')::boolean,false)
    and pm.payload->'req'->>'kind'='صرف'
    and (p_exclude_pending is null or pm.id<>p_exclude_pending)
    and it->>'itemId'=p_item_id;
$$;

-- Atomic movement request: all lines or none, idempotent, no negative stock
create or replace function public.rx_execute_movement_request(p_request jsonb,p_idempotency_key text)
returns jsonb language plpgsql security definer set search_path=public as $$
declare
  v_kind text := p_request->>'kind'; v_existing jsonb; v_inserted boolean;
  it jsonb; part jsonb; v_item public.items%rowtype; v_qty numeric; v_expiry text;
  v_blocked jsonb := '[]'::jsonb; v_saved jsonb := '[]'::jsonb; v_movs jsonb := '[]'::jsonb; v_stocks jsonb := '{}'::jsonb;
  v_serial bigint; v_mov public.movements%rowtype; v_item_qty numeric; v_avail numeric; v_total_avail numeric;
  v_cost numeric; v_supplier text; v_old_stock numeric; v_new_stock numeric; v_result jsonb;
  v_exclude text := nullif(p_request->>'_excludePendingId','');
begin
  if auth.uid() is null then raise exception 'RX_AUTH_REQUIRED'; end if;
  if not (public.rx_is_admin() or public.rx_has_perm('mov_add')) then
    raise exception 'RX_FORBIDDEN: mov_add permission required';
  end if;
  perform set_config('rx.bypass_stock_guard','1',true);
  if v_kind not in ('صرف','وارد') then raise exception 'RX_INVALID_KIND'; end if;
  if p_idempotency_key is null or length(p_idempotency_key)<3 then raise exception 'RX_IDEMPOTENCY_REQUIRED'; end if;

  insert into public.rx_idempotency(key) values(p_idempotency_key)
  on conflict(key) do nothing returning true into v_inserted;
  if not coalesce(v_inserted,false) then
    select result into v_existing from public.rx_idempotency where key=p_idempotency_key;
    if v_existing is not null then return v_existing; end if;
    raise exception 'RX_IDEMPOTENCY_IN_PROGRESS: retry the same request';
  end if;

  if jsonb_typeof(p_request->'items')<>'array' or jsonb_array_length(p_request->'items')=0 then
    raise exception 'RX_EMPTY_REQUEST';
  end if;

  -- Lock all items in deterministic order
  perform 1 from public.items i
   where i.id in (select x->>'itemId' from jsonb_array_elements(p_request->'items') x)
   order by i.id for update;

  -- Aggregate duplicate item/batch lines before checking availability
  if v_kind='صرف' then
    for it in
      select jsonb_build_object('itemId',g.item_id,'expiry',g.expiry,'qty',g.qty) from (
        select x->>'itemId' item_id,coalesce(part->>'expiry','') expiry,sum((part->>'qty')::numeric) qty
        from jsonb_array_elements(p_request->'items') x,
             lateral jsonb_array_elements(coalesce(x->'parts','[]'::jsonb)) part
        group by 1,2) g
    loop
      select * into v_item from public.items where id=it->>'itemId';
      if found then
        v_avail := public.rx_batch_available(v_item.id,it->>'expiry',v_exclude);
        if (it->>'qty')::numeric>v_avail then
          v_blocked := v_blocked || jsonb_build_array(jsonb_build_object(
            'itemId',v_item.id,'itemName',v_item.name,'unit',coalesce(v_item.unit,'زجاجة'),
            'expiry',it->>'expiry','qty',(it->>'qty')::numeric,'available',v_avail,'total',greatest(v_item.stock,0),
            'reason','المطلوب '||(it->>'qty')||' — المتاح '||v_avail));
        end if;
      end if;
    end loop;
  end if;

  -- Validate everything before writing anything
  for it in select * from jsonb_array_elements(p_request->'items') loop
    select * into v_item from public.items where id=it->>'itemId';
    if not found then
      v_blocked := v_blocked || jsonb_build_array(jsonb_build_object('itemId',it->>'itemId','itemName',coalesce(it->>'itemName',''),'reason','الصنف مش موجود في المخزن'));
      continue;
    end if;
    v_item_qty := 0;
    for part in select * from jsonb_array_elements(coalesce(it->'parts','[]'::jsonb)) loop
      v_qty := (part->>'qty')::numeric; v_expiry := coalesce(part->>'expiry','');
      if v_qty is null or v_qty<=0 or v_qty<>floor(v_qty) then raise exception 'RX_INVALID_QTY: quantity must be a positive integer'; end if;
      if v_expiry<>'' and v_expiry !~ '^\d{4}-\d{2}-\d{2}$' then raise exception 'RX_INVALID_EXPIRY'; end if;
      if v_kind='وارد' and v_expiry<>'' and v_expiry::date<current_date then raise exception 'RX_EXPIRED_INBOUND'; end if;
      if v_kind='صرف' and v_expiry<>'' and v_expiry::date<current_date then raise exception 'RX_EXPIRED_BATCH'; end if;
      v_item_qty := v_item_qty+v_qty;
    end loop;
    if v_kind='صرف' then
      v_total_avail := greatest(0,greatest(v_item.stock,0)-public.rx_reserved_total(v_item.id,v_exclude));
      if v_item_qty>v_total_avail and not exists(
        select 1 from jsonb_array_elements(v_blocked) b where b->>'itemId'=v_item.id) then
        v_blocked := v_blocked || jsonb_build_array(jsonb_build_object(
          'itemId',v_item.id,'itemName',v_item.name,'unit',coalesce(v_item.unit,'زجاجة'),
          'qty',v_item_qty,'available',v_total_avail,'total',greatest(v_item.stock,0),
          'reason','المطلوب '||v_item_qty||' — المتاح بعد الحجز '||v_total_avail));
      end if;
    end if;
  end loop;

  if jsonb_array_length(v_blocked)>0 then
    -- Remove placeholder so a corrected retry with same key can execute; client normally creates pending.
    delete from public.rx_idempotency where key=p_idempotency_key;
    raise exception 'RX_INSUFFICIENT: insufficient stock' using detail=jsonb_build_object('blocked',v_blocked)::text;
  end if;

  -- Execute
  for it in select * from jsonb_array_elements(p_request->'items') loop
    select * into v_item from public.items where id=it->>'itemId' for update;
    v_old_stock := coalesce(v_item.stock,0); v_item_qty := 0;
    v_serial := nextval('public.rx_movement_serial_seq');
    for part in select * from jsonb_array_elements(coalesce(it->'parts','[]'::jsonb)) loop
      v_qty := (part->>'qty')::numeric; v_expiry := coalesce(part->>'expiry',''); v_item_qty := v_item_qty+v_qty;
      v_cost := nullif(coalesce(part->>'unitCost',p_request->>'unitCost'),'')::numeric;
      v_supplier := coalesce(nullif(part->>'supplier',''),nullif(p_request->>'supplier',''),v_item.supplier,'');
      insert into public.movements(id,serial,type,item_id,item_name,qty,doc_no,party,staff_id,staff_name,date,notes,expiry,unit_cost,supplier)
      values('mov_'||replace(gen_random_uuid()::text,'-',''),v_serial,v_kind,v_item.id,v_item.name,v_qty,
             coalesce(p_request->>'docNo',''),coalesce(p_request->>'party',''),coalesce(p_request->>'staffId',''),
             coalesce(p_request->>'staffName',''),coalesce(nullif(p_request->>'date','')::date,current_date),
             coalesce(p_request->>'notes',''),v_expiry,v_cost,v_supplier)
      returning * into v_mov;
      v_movs := v_movs || jsonb_build_array(to_jsonb(v_mov));
    end loop;
    v_new_stock := v_old_stock + case when v_kind='وارد' then v_item_qty else -v_item_qty end;
    if v_new_stock<0 then raise exception 'RX_INSUFFICIENT: negative stock prevented'; end if;
    if v_kind='وارد' and nullif(p_request->>'unitCost','') is not null then
      update public.items set stock=v_new_stock,
        unit_cost=case when greatest(v_old_stock,0)+v_item_qty>0
          then (greatest(v_old_stock,0)*coalesce(unit_cost,(p_request->>'unitCost')::numeric)+v_item_qty*(p_request->>'unitCost')::numeric)/(greatest(v_old_stock,0)+v_item_qty)
          else (p_request->>'unitCost')::numeric end,
        supplier=coalesce(nullif(p_request->>'supplier',''),supplier)
      where id=v_item.id;
    else
      update public.items set stock=v_new_stock,
        supplier=case when v_kind='وارد' then coalesce(nullif(p_request->>'supplier',''),supplier) else supplier end
      where id=v_item.id;
    end if;
    v_stocks := v_stocks || jsonb_build_object(v_item.id,v_new_stock);
    v_saved := v_saved || jsonb_build_array(jsonb_build_object(
      'itemId',v_item.id,'itemName',v_item.name,'unit',coalesce(v_item.unit,'زجاجة'),
      'qty',v_item_qty,'serial',v_serial,'remaining',v_new_stock));
  end loop;

  v_result := jsonb_build_object('saved',v_saved,'movements',v_movs,'stocks',v_stocks,'failed','[]'::jsonb,'docNo',coalesce(p_request->>'docNo',''));
  update public.rx_idempotency set result=v_result where key=p_idempotency_key;
  return v_result;
exception when others then
  -- Transaction rollback removes placeholder too; re-raise original.
  raise;
end $$;

create or replace function public.rx_delete_movement(p_id text,p_allow_negative boolean default false)
returns jsonb language plpgsql security definer set search_path=public as $$
declare v_mov public.movements%rowtype; v_stock numeric; v_new numeric;
begin
  if auth.uid() is null then raise exception 'RX_AUTH_REQUIRED'; end if;
  if not (public.rx_is_admin() or public.rx_has_perm('mov_delete')) then raise exception 'RX_FORBIDDEN'; end if;
  perform set_config('rx.bypass_stock_guard','1',true);
  select * into v_mov from public.movements where id=p_id for update;
  if not found then raise exception 'RX_NOT_FOUND'; end if;
  select stock into v_stock from public.items where id=v_mov.item_id for update;
  v_new := coalesce(v_stock,0) + case when v_mov.type='صرف' then v_mov.qty else -v_mov.qty end;
  if v_new<0 and not (coalesce(p_allow_negative,false) and (public.rx_is_admin() or public.rx_has_perm('mov_neg'))) then
    raise exception 'RX_INSUFFICIENT: delete would make stock negative';
  end if;
  delete from public.movements where id=p_id;
  update public.items set stock=v_new where id=v_mov.item_id;
  return jsonb_build_object('stocks',jsonb_build_object(v_mov.item_id,v_new));
end $$;

create or replace function public.rx_update_movement(p_id text,p_movement jsonb,p_allow_negative boolean default false)
returns jsonb language plpgsql security definer set search_path=public as $$
declare v_old public.movements%rowtype; v_qty numeric := (p_movement->>'qty')::numeric;
  v_type text := p_movement->>'type'; v_new_item text := p_movement->>'item_id';
  v_old_eff numeric; v_new_eff numeric; v_stock numeric; v_new_stock numeric; v_stocks jsonb:='{}'::jsonb;
begin
  if auth.uid() is null then raise exception 'RX_AUTH_REQUIRED'; end if;
  if not (public.rx_is_admin() or public.rx_has_perm('mov_edit')) then raise exception 'RX_FORBIDDEN'; end if;
  perform set_config('rx.bypass_stock_guard','1',true);
  if v_type not in ('صرف','وارد') or v_qty is null or v_qty<=0 or v_qty<>floor(v_qty) then raise exception 'RX_INVALID_MOVEMENT'; end if;
  if coalesce(p_movement->>'expiry','')<>'' and (p_movement->>'expiry')::date<current_date and v_type='صرف' then raise exception 'RX_EXPIRED_BATCH'; end if;
  select * into v_old from public.movements where id=p_id for update;
  if not found then raise exception 'RX_NOT_FOUND'; end if;
  perform 1 from public.items where id in (v_old.item_id,v_new_item) order by id for update;
  v_old_eff := case when v_old.type='وارد' then v_old.qty else -v_old.qty end;
  v_new_eff := case when v_type='وارد' then v_qty else -v_qty end;
  if v_old.item_id=v_new_item then
    select stock into v_stock from public.items where id=v_new_item;
    v_new_stock := coalesce(v_stock,0)-v_old_eff+v_new_eff;
    if v_new_stock<0 and not (coalesce(p_allow_negative,false) and (public.rx_is_admin() or public.rx_has_perm('mov_neg'))) then raise exception 'RX_INSUFFICIENT'; end if;
    update public.items set stock=v_new_stock where id=v_new_item;
    v_stocks := jsonb_build_object(v_new_item,v_new_stock);
  else
    select stock into v_stock from public.items where id=v_old.item_id;
    v_new_stock := coalesce(v_stock,0)-v_old_eff;
    if v_new_stock<0 and not (coalesce(p_allow_negative,false) and (public.rx_is_admin() or public.rx_has_perm('mov_neg'))) then raise exception 'RX_INSUFFICIENT'; end if;
    update public.items set stock=v_new_stock where id=v_old.item_id;
    v_stocks := v_stocks || jsonb_build_object(v_old.item_id,v_new_stock);
    select stock into v_stock from public.items where id=v_new_item;
    v_new_stock := coalesce(v_stock,0)+v_new_eff;
    if v_new_stock<0 and not (coalesce(p_allow_negative,false) and (public.rx_is_admin() or public.rx_has_perm('mov_neg'))) then raise exception 'RX_INSUFFICIENT'; end if;
    update public.items set stock=v_new_stock where id=v_new_item;
    v_stocks := v_stocks || jsonb_build_object(v_new_item,v_new_stock);
  end if;
  update public.movements set type=v_type,item_id=v_new_item,item_name=coalesce(p_movement->>'item_name',item_name),
    qty=v_qty,doc_no=coalesce(p_movement->>'doc_no',doc_no),party=coalesce(p_movement->>'party',party),
    staff_id=coalesce(p_movement->>'staff_id',staff_id),staff_name=coalesce(p_movement->>'staff_name',staff_name),
    date=coalesce(nullif(p_movement->>'date','')::date,date),notes=coalesce(p_movement->>'notes',notes),
    expiry=coalesce(p_movement->>'expiry',''),
    unit_cost=coalesce(nullif(p_movement->>'unit_cost','')::numeric,unit_cost),
    supplier=coalesce(p_movement->>'supplier',supplier)
  where id=p_id;
  return jsonb_build_object('stocks',v_stocks);
end $$;

create or replace function public.rx_adjust_stock(p_item_id text,p_actual numeric,p_reason text default '')
returns jsonb language plpgsql security definer set search_path=public as $$
declare v_old numeric;
begin
  if auth.uid() is null then raise exception 'RX_AUTH_REQUIRED'; end if;
  if not (public.rx_is_admin() or public.rx_has_perm('inventory_adjust')) then raise exception 'RX_FORBIDDEN'; end if;
  perform set_config('rx.bypass_stock_guard','1',true);
  if p_actual is null or p_actual<0 or p_actual<>floor(p_actual) then raise exception 'RX_INVALID_ACTUAL'; end if;
  select stock into v_old from public.items where id=p_item_id for update;
  if not found then raise exception 'RX_NOT_FOUND'; end if;
  update public.items set stock=p_actual where id=p_item_id;
  insert into public.rx_audit_log(id,user_id,"user",type,detail,before,after)
  values('au_'||replace(gen_random_uuid()::text,'-',''),auth.uid()::text,'','تسوية جرد',coalesce(p_reason,''),jsonb_build_object('itemId',p_item_id,'stock',v_old),jsonb_build_object('itemId',p_item_id,'stock',p_actual));
  return jsonb_build_object('itemId',p_item_id,'before',v_old,'stock',p_actual);
end $$;

create or replace function public.rx_renumber_movements()
returns jsonb language plpgsql security definer set search_path=public as $$
declare v_count bigint;
begin
  if auth.uid() is null then raise exception 'RX_AUTH_REQUIRED'; end if;
  if not (public.rx_is_admin() or public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage')) then raise exception 'RX_FORBIDDEN'; end if;
  perform pg_advisory_xact_lock(hashtext('rx_renumber_movements'));
  with ordered as (
    select id,row_number() over(order by date nulls last,created_at nulls last,serial nulls last,id) rn
    from public.movements)
  update public.movements m set serial=-o.rn from ordered o where m.id=o.id;
  update public.movements set serial=-serial where serial<0;
  select count(*) into v_count from public.movements;
  perform setval('public.rx_movement_serial_seq',greatest(v_count,1),v_count>0);
  return jsonb_build_object('count',v_count);
end $$;

-- Operational inbox events; schedule through Supabase Cron -> Edge Function action=cron-check, or call manually.
create or replace function public.rx_create_operational_notifications()
returns integer language plpgsql security definer set search_path=public as $$
declare v_count integer:=0; v_id text; v_payload jsonb;
begin
  v_id := 'stock-'||current_date::text||'-'||md5(coalesce((select string_agg(id,',' order by id) from public.items where stock<=min_stock),''));
  if exists(select 1 from public.items where stock<=min_stock) then
    v_payload := jsonb_build_object('id',v_id,'type','low_stock','title',(select count(*) from public.items where stock<=0)||' صنف نافذ و '||(select count(*) from public.items where stock>0 and stock<=min_stock)||' تحت الحد الأدنى','body',(select string_agg(name,'، ') from (select name from public.items where stock<=min_stock order by stock limit 5)x),'url','./#management','tag','stock','sig',v_id,'createdAt',now());
    insert into public.rx_notifications(id,payload,type) values(v_id,v_payload,'low_stock') on conflict(id) do nothing;
    v_count:=v_count+1;
  end if;
  v_id := 'expiry-'||current_date::text||'-'||md5(coalesce((select string_agg(item_id||expiry,',' order by expiry) from public.movements where expiry ~ '^\d{4}-\d{2}-\d{2}$' and expiry::date<=current_date+30),''));
  if exists(select 1 from public.movements where expiry ~ '^\d{4}-\d{2}-\d{2}$' and expiry::date<=current_date+30) then
    v_payload := jsonb_build_object('id',v_id,'type','expiry','title','دفعات قرب/منتهية الصلاحية','body','راجع لوحة الإدارة وقسم الصلاحية وFEFO','url','./#management','tag','expiry','sig',v_id,'createdAt',now());
    insert into public.rx_notifications(id,payload,type) values(v_id,v_payload,'expiry') on conflict(id) do nothing;
    v_count:=v_count+1;
  end if;
  if exists(select 1 from public.rx_backup_state where payload->>'status'='fail') then
    v_id := 'backup-fail-'||current_date::text;
    v_payload := jsonb_build_object('id',v_id,'type','backup_fail','title','فشل النسخة الاحتياطية','body','راجع حالة النسخ الاحتياطي المتزامن','url','./#settings','tag','backup-fail','sig',v_id,'createdAt',now());
    insert into public.rx_notifications(id,payload,type) values(v_id,v_payload,'backup_fail') on conflict(id) do nothing;
    v_count:=v_count+1;
  end if;
  return v_count;
end $$;

-- RLS: remove old policies (including allow-all) on RxStore tables, then recreate least-privilege policies
do $$
declare r record;
begin
  for r in select schemaname,tablename,policyname from pg_policies
           where schemaname='public' and tablename in
           ('items','movements','staff','app_settings','inventory_sessions','app_profiles',
            'rx_pending_moves','rx_idempotency','rx_audit_log','rx_notifications',
            'rx_notification_reads','rx_push_subscriptions','rx_backups','rx_backup_state')
  loop execute format('drop policy if exists %I on %I.%I',r.policyname,r.schemaname,r.tablename); end loop;
end $$;

alter table public.items enable row level security;
alter table public.movements enable row level security;
alter table public.staff enable row level security;
alter table public.app_settings enable row level security;
alter table public.inventory_sessions enable row level security;
alter table public.app_profiles enable row level security;
alter table public.rx_pending_moves enable row level security;
alter table public.rx_idempotency enable row level security;
alter table public.rx_audit_log enable row level security;
alter table public.rx_notifications enable row level security;
alter table public.rx_notification_reads enable row level security;
alter table public.rx_push_subscriptions enable row level security;
alter table public.rx_backups enable row level security;
alter table public.rx_backup_state enable row level security;

revoke all on public.items,public.movements,public.staff,public.app_settings,public.inventory_sessions,
  public.app_profiles,public.rx_pending_moves,public.rx_idempotency,public.rx_audit_log,
  public.rx_notifications,public.rx_notification_reads,public.rx_push_subscriptions,public.rx_backups,public.rx_backup_state
from anon,public;
grant select,insert,update,delete on public.items,public.movements,public.staff,public.app_settings,
  public.inventory_sessions,public.rx_pending_moves,public.rx_audit_log,
  public.rx_notifications,public.rx_notification_reads,public.rx_push_subscriptions,public.rx_backups,public.rx_backup_state
to authenticated;
grant select,insert,update,delete on public.app_profiles to authenticated;
revoke all on public.rx_idempotency from authenticated,anon,public;

create policy rx_items_select on public.items for select to authenticated
using(public.rx_is_admin() or public.rx_has_perm('dash_view') or public.rx_has_perm('items_view') or public.rx_has_perm('mov_view') or public.rx_has_perm('request') or public.rx_has_perm('reports'));
create policy rx_items_insert on public.items for insert to authenticated
with check(public.rx_is_admin() or public.rx_has_perm('item_add') or public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage'));
create policy rx_items_update on public.items for update to authenticated
using(public.rx_is_admin() or public.rx_has_perm('item_edit') or public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage'))
with check(public.rx_is_admin() or public.rx_has_perm('item_edit') or public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage'));
create policy rx_items_delete on public.items for delete to authenticated
using(public.rx_is_admin() or public.rx_has_perm('item_delete') or public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage'));

create policy rx_movements_select on public.movements for select to authenticated
using(public.rx_is_admin() or public.rx_has_perm('reports') or public.rx_has_perm('audit')
  or ((public.rx_has_perm('mov_view') or public.rx_has_perm('dash_view') or public.rx_has_perm('request'))
      and (public.rx_place()='' or party=public.rx_place())));
-- Direct movement writes are admin/backup only; normal execution must use atomic RPC.
create policy rx_movements_insert on public.movements for insert to authenticated
with check(public.rx_is_admin() or public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage'));
create policy rx_movements_update on public.movements for update to authenticated
using(public.rx_is_admin() or public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage'))
with check(public.rx_is_admin() or public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage'));
create policy rx_movements_delete on public.movements for delete to authenticated
using(public.rx_is_admin() or public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage'));

create policy rx_staff_select on public.staff for select to authenticated using(auth.uid() is not null);
create policy rx_staff_write on public.staff for all to authenticated
using(public.rx_is_admin() or public.rx_has_perm('staff_manage'))
with check(public.rx_is_admin() or public.rx_has_perm('staff_manage'));

create policy rx_settings_select on public.app_settings for select to authenticated
using(public.rx_is_admin()
  or key not in ('admin_auth','app_users','gs_url')
  or key='notif_read_'||auth.uid()::text);
create policy rx_settings_insert on public.app_settings for insert to authenticated
with check(public.rx_is_admin() or public.rx_has_perm('set_edit') or public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage')
  or key in ('item_requests','app_messages','pending_moves','audit_log','stock_log','notif_inbox_v9')
  or (key='item_meta_v9' and public.rx_has_perm('item_edit')) or public.rx_has_perm('mov_edit') or public.rx_has_perm('mov_delete')))
  or key='notif_read_'||auth.uid()::text
  or (key in ('last_backup','backup_state_v9') and (public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage'))));
create policy rx_settings_update on public.app_settings for update to authenticated
using(public.rx_is_admin() or public.rx_has_perm('set_edit') or public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage')
  or key in ('item_requests','app_messages','pending_moves','audit_log','stock_log','notif_inbox_v9')
  or (key='item_meta_v9' and public.rx_has_perm('item_edit')) or public.rx_has_perm('mov_edit') or public.rx_has_perm('mov_delete')))
  or key='notif_read_'||auth.uid()::text
  or (key in ('last_backup','backup_state_v9') and (public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage'))))
with check(public.rx_is_admin() or public.rx_has_perm('set_edit') or public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage')
  or key in ('item_requests','app_messages','pending_moves','audit_log','stock_log','notif_inbox_v9')
  or (key='item_meta_v9' and public.rx_has_perm('item_edit')) or public.rx_has_perm('mov_edit') or public.rx_has_perm('mov_delete')))
  or key='notif_read_'||auth.uid()::text
  or (key in ('last_backup','backup_state_v9') and (public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage'))));
create policy rx_settings_delete on public.app_settings for delete to authenticated
using(public.rx_is_admin() or public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage'));

create policy rx_inventory_select on public.inventory_sessions for select to authenticated
using(public.rx_is_admin() or public.rx_has_perm('inv_view') or public.rx_has_perm('reports'));
create policy rx_inventory_write on public.inventory_sessions for all to authenticated
using(public.rx_is_admin() or public.rx_has_perm('inv_run') or public.rx_has_perm('inv_delete'))
with check(public.rx_is_admin() or public.rx_has_perm('inv_run'));

create policy rx_profiles_select on public.app_profiles for select to authenticated
using(public.rx_is_admin() or user_id=auth.uid());
create policy rx_profiles_write on public.app_profiles for all to authenticated
using(public.rx_is_admin()) with check(public.rx_is_admin());

create policy rx_pending_all on public.rx_pending_moves for all to authenticated
using(public.rx_is_admin() or public.rx_has_perm('mov_add') or public.rx_has_perm('mov_edit') or public.rx_has_perm('mov_delete'))
with check(public.rx_is_admin() or public.rx_has_perm('mov_add') or public.rx_has_perm('mov_edit') or public.rx_has_perm('mov_delete'));

create policy rx_audit_select on public.rx_audit_log for select to authenticated
using(public.rx_is_admin() or public.rx_has_perm('audit'));
create policy rx_audit_insert on public.rx_audit_log for insert to authenticated with check(auth.uid() is not null);
create policy rx_audit_update on public.rx_audit_log for update to authenticated
using(public.rx_is_admin()) with check(public.rx_is_admin());
create policy rx_audit_delete on public.rx_audit_log for delete to authenticated using(public.rx_is_admin());

create policy rx_notif_select on public.rx_notifications for select to authenticated
using(target_user_id is null or public.rx_own_text_id(target_user_id) or public.rx_is_admin());
create policy rx_notif_insert on public.rx_notifications for insert to authenticated with check(auth.uid() is not null);
create policy rx_notif_update on public.rx_notifications for update to authenticated
using(public.rx_is_admin()) with check(public.rx_is_admin());
create policy rx_notif_delete on public.rx_notifications for delete to authenticated using(public.rx_is_admin());

create policy rx_notif_reads_all on public.rx_notification_reads for all to authenticated
using(public.rx_own_text_id(user_id)) with check(public.rx_own_text_id(user_id));

create policy rx_push_all on public.rx_push_subscriptions for all to authenticated
using(public.rx_own_text_id(user_id)) with check(public.rx_own_text_id(user_id));

create policy rx_backups_all on public.rx_backups for all to authenticated
using(public.rx_is_admin() or public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage'))
with check(public.rx_is_admin() or public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage'));
create policy rx_backup_state_select on public.rx_backup_state for select to authenticated using(auth.uid() is not null);
create policy rx_backup_state_write on public.rx_backup_state for all to authenticated
using(public.rx_is_admin() or public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage'))
with check(public.rx_is_admin() or public.rx_has_perm('set_backup') or public.rx_has_perm('backup_manage'));

grant execute on function public.next_movement_serial() to authenticated;
grant execute on function public.rx_execute_movement_request(jsonb,text) to authenticated;
grant execute on function public.rx_delete_movement(text,boolean) to authenticated;
grant execute on function public.rx_update_movement(text,jsonb,boolean) to authenticated;
grant execute on function public.rx_adjust_stock(text,numeric,text) to authenticated;
grant execute on function public.rx_renumber_movements() to authenticated;
grant execute on function public.rx_create_operational_notifications() to authenticated;
revoke execute on function public.rx_batch_available(text,text,text),public.rx_reserved_total(text,text) from public,anon;

-- v10 cleanup: remove the former two-step approval feature from existing v9 installs.
drop table if exists public.rx_approvals cascade;
delete from public.app_settings where key='approvals_v9';
update public.app_profiles set perms=coalesce(perms,'{}'::jsonb)-'approve_ops'
where coalesce(perms,'{}'::jsonb) ? 'approve_ops';

commit;

-- Optional daily server checks (requires pg_cron + pg_net and your own Edge Function URL/secret; do not paste secrets here):
-- 1) Supabase Dashboard -> Integrations -> Cron: schedule POST to Edge Function rx-push with {"action":"cron-check"} and header x-rx-cron-secret.
-- 2) Or manually run: select public.rx_create_operational_notifications();
