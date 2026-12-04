create schema dashboard_feedback;
revoke all on schema dashboard_feedback from public, anon, authenticated;
grant usage on schema dashboard_feedback to authenticated;

create table dashboard_feedback.messages (
  id uuid primary key default gen_random_uuid(),
  sender_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  sender_role text not null default (public.kpi_access()->>'role'),
  sender_label text not null default coalesce(nullif(public.kpi_access()->>'display_name',''),nullif(public.kpi_access()->>'employee_no',''),'کاربر سامانه'),
  kind text not null check (kind in ('opinion','suggestion','criticism')),
  message text not null check (char_length(message)<=2000 and message ~ '[^[:space:]]'),
  created_at timestamptz not null default now(),
  reply text check (reply is null or (char_length(reply)<=2000 and reply ~ '[^[:space:]]')),
  replied_at timestamptz
);
create index messages_sender_newest on dashboard_feedback.messages(sender_id,created_at desc,id desc);
create index messages_newest on dashboard_feedback.messages(created_at desc,id desc);
alter table dashboard_feedback.messages enable row level security;
revoke all on dashboard_feedback.messages from public, anon, authenticated;
grant select on dashboard_feedback.messages to authenticated;
grant insert (kind,message) on dashboard_feedback.messages to authenticated;
grant update (reply) on dashboard_feedback.messages to authenticated;

create policy feedback_read on dashboard_feedback.messages for select to authenticated
  using ((select auth.uid()) is not null
    and ((select (public.kpi_access()->>'role')) is not null)
    and (sender_id=(select auth.uid()) or (select (public.kpi_access()->>'role'))='admin'));
create policy feedback_send on dashboard_feedback.messages for insert to authenticated
  with check (sender_id=(select auth.uid()) and (select (public.kpi_access()->>'role')) is not null);
create policy feedback_reply on dashboard_feedback.messages for update to authenticated
  using ((select (public.kpi_access()->>'role'))='admin' and reply is null)
  with check ((select (public.kpi_access()->>'role'))='admin' and reply is not null);

create function dashboard_feedback.stamp_reply()
returns trigger language plpgsql set search_path='' as $$
begin
  new.replied_at := clock_timestamp();
  return new;
end;
$$;
revoke all on function dashboard_feedback.stamp_reply() from public, anon, authenticated;
create trigger feedback_stamp before update of reply on dashboard_feedback.messages
  for each row execute function dashboard_feedback.stamp_reply();

create function public.kpi_feedback_list(p_before uuid default null)
returns jsonb language sql stable security invoker set search_path='' as $$
  with cursor_row as (
    select m.created_at,m.id from dashboard_feedback.messages m where m.id=p_before
  ),
  page as (
    select m.id,m.sender_role,m.sender_label,m.kind,m.message,m.created_at,m.reply,m.replied_at
    from dashboard_feedback.messages m
    where p_before is null or exists (
      select 1 from cursor_row c where (m.created_at,m.id)<(c.created_at,c.id)
    )
    order by m.created_at desc,m.id desc limit 31
  ),
  visible as (
    select * from page order by created_at desc,id desc limit 30
  )
  select jsonb_build_object(
    'messages',coalesce((select jsonb_agg(to_jsonb(v) order by v.created_at desc,v.id desc) from visible v),'[]'::jsonb),
    'next_cursor',case when (select count(*) from page)>30 then
      (select id from visible order by created_at,id limit 1) end
  );
$$;

create function public.kpi_feedback_send(p_kind text,p_message text)
returns uuid language sql security invoker set search_path='' as $$
  insert into dashboard_feedback.messages(kind,message) values(p_kind,btrim(p_message))
  returning id;
$$;

create function public.kpi_feedback_reply(p_id uuid,p_reply text)
returns boolean language plpgsql security invoker set search_path='' as $$
begin
  if (public.kpi_access()->>'role') is distinct from 'admin' then
    raise exception 'فقط ادمین می‌تواند پاسخ بدهد.' using errcode='42501';
  end if;
  update dashboard_feedback.messages set reply=btrim(p_reply) where id=p_id and reply is null;
  if not found then
    raise exception 'پیام پیدا نشد یا قبلاً پاسخ داده شده است.' using errcode='22023';
  end if;
  return true;
end;
$$;
revoke all on function public.kpi_feedback_list(uuid),public.kpi_feedback_send(text,text),public.kpi_feedback_reply(uuid,text) from public, anon, authenticated;
grant execute on function public.kpi_feedback_list(uuid),public.kpi_feedback_send(text,text),public.kpi_feedback_reply(uuid,text) to authenticated;