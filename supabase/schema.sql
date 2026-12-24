-- 潮运莱排班：云端数据库
-- 所有表都在 cyl 这个不对外的 schema 里，网页只能调用下面 public 里的几个函数。
-- 谁能看什么由这些函数决定：店长（manager）读不到、也写不了工资（pay）。
create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;
create schema if not exists cyl;
revoke all on schema cyl from public;

create table if not exists cyl.meta(one int primary key default 1 check(one=1), ver bigint not null default 0, form_key text not null, kiosk_key text not null);
create table if not exists cyl.members(id uuid primary key default gen_random_uuid(), login text not null unique, name text not null, role text not null check(role in('owner','manager')), pw text not null, at timestamptz not null default now());
create table if not exists cyl.invites(hash bytea primary key, role text not null check(role in('owner','manager')), member uuid references cyl.members on delete cascade, expires timestamptz not null);
create table if not exists cyl.sessions(hash bytea primary key, member uuid not null references cyl.members on delete cascade, seen timestamptz not null default now());
create table if not exists cyl.tries(who text not null, at timestamptz not null default now());
create index if not exists tries_i on cyl.tries(who,at);
create table if not exists cyl.docs(key text primary key, body jsonb, ver bigint not null, by_name text, at timestamptz not null default now());
create table if not exists cyl.hist(key text not null, ver bigint not null, body jsonb, by_name text, at timestamptz not null, primary key(key,ver));
create table if not exists cyl.inbox(id bigint primary key, kind text not null, body jsonb not null, at timestamptz not null default now());
create index if not exists inbox_i on cyl.inbox(kind,at);
alter table cyl.meta enable row level security; alter table cyl.members enable row level security; alter table cyl.invites enable row level security;
alter table cyl.sessions enable row level security; alter table cyl.tries enable row level security; alter table cyl.docs enable row level security;
alter table cyl.hist enable row level security; alter table cyl.inbox enable row level security;
insert into cyl.meta(form_key,kiosk_key) values(encode(extensions.gen_random_bytes(12),'hex'),encode(extensions.gen_random_bytes(18),'hex')) on conflict do nothing;

create or replace function cyl.h(t text) returns bytea language sql immutable set search_path='' as $$ select extensions.digest(coalesce(t,''),'sha256') $$;

create or replace function cyl.who(token text) returns cyl.members language plpgsql set search_path='' as $$
declare m cyl.members;
begin
  select x.* into m from cyl.sessions s join cyl.members x on x.id=s.member where s.hash=cyl.h(token) and s.seen>now()-interval '90 days';
  if m.id is not null then update cyl.sessions set seen=now() where hash=cyl.h(token) and seen<now()-interval '1 hour'; end if;
  return m;
end $$;

create or replace function cyl.open(m cyl.members) returns jsonb language plpgsql set search_path='' as $$
declare t text:=encode(extensions.gen_random_bytes(32),'hex');
begin
  delete from cyl.sessions where seen<now()-interval '90 days';
  insert into cyl.sessions(hash,member) values(cyl.h(t),m.id);
  return jsonb_build_object('token',t,'id',m.id,'name',m.name,'login',m.login,'role',m.role);
end $$;

-- 用邀请码设账号。邀请码只能用一次；带着成员的邀请码是给他重设密码
create or replace function public.cyl_join(code text, login text, pw text, name text) returns jsonb language plpgsql security definer set search_path='' as $$
declare i cyl.invites; m cyl.members; l text:=lower(btrim(coalesce(login,''))); n text:=left(btrim(coalesce(name,'')),20);
begin
  select * into i from cyl.invites where hash=cyl.h(code) and expires>now() for update;
  if i.hash is null then return '{"err":"code"}'; end if;
  if length(coalesce(pw,''))<8 or length(pw)>72 then return '{"err":"pw"}'; end if;
  if i.member is not null then
    update cyl.members x set pw=extensions.crypt(cyl_join.pw,extensions.gen_salt('bf',10)) where x.id=i.member returning * into m;
    delete from cyl.sessions where member=m.id;
  else
    if l !~ '^[^\s]{2,40}$' then return '{"err":"login"}'; end if;
    if exists(select 1 from cyl.members x where x.login=l) then return '{"err":"taken"}'; end if;
    insert into cyl.members(login,name,role,pw) values(l,case when n='' then l else n end,i.role,extensions.crypt(pw,extensions.gen_salt('bf',10))) returning * into m;
  end if;
  delete from cyl.invites where hash=i.hash; delete from cyl.tries where who='l:'||m.login;
  return cyl.open(m);
end $$;

-- 打开邀请链接时看一眼：还能不能用，是新账号还是重设密码
create or replace function public.cyl_code(code text) returns jsonb language sql security definer set search_path='' as $$
  select coalesce((select jsonb_build_object('role',i.role,'login',m.login) from cyl.invites i left join cyl.members m on m.id=i.member where i.hash=cyl.h(code) and i.expires>now()),'{"err":"code"}') $$;

create or replace function public.cyl_login(login text, pw text) returns jsonb language plpgsql security definer set search_path='' as $$
declare m cyl.members; l text:=left(lower(btrim(coalesce(login,''))),40); ok boolean;
begin
  delete from cyl.tries where at<now()-interval '1 day';
  if (select count(*) from cyl.tries where who='l:'||l and at>now()-interval '15 minutes')>=8 or (select count(*) from cyl.tries where who like 'l:%' and at>now()-interval '15 minutes')>=60 then return '{"err":"slow"}'; end if;
  insert into cyl.tries(who) values('l:'||l);
  select * into m from cyl.members x where x.login=l;
  ok:=extensions.crypt(left(coalesce(cyl_login.pw,''),72),coalesce(m.pw,'$2a$10$CwTycUXWue0Thq9StjUM0uJ8y0Q5Y1Z3n4sR1m1s1gq2q2q2q2q2q'))=m.pw;
  if ok is not true then return '{"err":"wrong"}'; end if;
  delete from cyl.tries where who='l:'||l;
  return cyl.open(m);
end $$;

create or replace function public.cyl_logout(token text) returns jsonb language sql security definer set search_path='' as $$
  with d as(delete from cyl.sessions where hash=cyl.h(token)) select '{"ok":1}'::jsonb $$;

create or replace function public.cyl_pw(token text, old text, pw text) returns jsonb language plpgsql security definer set search_path='' as $$
declare m cyl.members:=cyl.who(token);
begin
  if m.id is null then return '{"err":"auth"}'; end if;
  if (select count(*) from cyl.tries where who='p:'||m.id and at>now()-interval '15 minutes')>=8 then return '{"err":"slow"}'; end if;
  insert into cyl.tries(who) values('p:'||m.id);
  if extensions.crypt(left(coalesce(old,''),72),m.pw)<>m.pw then return '{"err":"wrong"}'; end if;
  if length(coalesce(pw,''))<8 or length(pw)>72 then return '{"err":"pw"}'; end if;
  update cyl.members x set pw=extensions.crypt(cyl_pw.pw,extensions.gen_salt('bf',10)) where x.id=m.id;
  delete from cyl.sessions where member=m.id and hash<>cyl.h(token); delete from cyl.tries where who='p:'||m.id;
  return '{"ok":1}';
end $$;

-- 老板管人：列出、邀请（mid 有值就是给他重设密码）、移除
create or replace function public.cyl_team(token text, act text default 'list', mid uuid default null, as_role text default 'manager') returns jsonb language plpgsql security definer set search_path='' as $$
declare m cyl.members:=cyl.who(token); c text; r jsonb:='{}'; t cyl.members;
begin
  if m.id is null then return '{"err":"auth"}'; end if;
  if m.role<>'owner' then return '{"err":"deny"}'; end if;
  if act='invite' then
    if mid is not null then select * into t from cyl.members where id=mid; if t.id is null then return '{"err":"gone"}'; end if; as_role:=t.role; end if;
    if as_role is null or as_role not in('owner','manager') then return '{"err":"deny"}'; end if;
    delete from cyl.invites where expires<now() or (mid is not null and member=mid);
    c:=encode(extensions.gen_random_bytes(18),'hex');
    insert into cyl.invites values(cyl.h(c),as_role,mid,now()+interval '7 days'); r:=jsonb_build_object('code',c);
  elsif act='remove' then
    if mid=m.id then return '{"err":"self"}'; end if;
    delete from cyl.members where id=mid;
  end if;
  return r||jsonb_build_object('list',(select jsonb_agg(jsonb_build_object('id',x.id,'login',x.login,'name',x.name,'role',x.role,'seen',(select max(s.seen) from cyl.sessions s where s.member=x.id)) order by x.at) from cyl.members x));
end $$;

-- 同步：push 里每份带着它是在哪个版本上改的。云端已经更新过就整批不写，把新的还回去，由网页合并后再送
create or replace function public.cyl_sync(token text, since bigint default 0, inb bigint default 0, push jsonb default '[]') returns jsonb language plpgsql security definer set search_path='' as $$
declare m cyl.members:=cyl.who(token); p jsonb; k text; d cyl.docs; v bigint; bad text[]:='{}'; done jsonb:='{}'; z cyl.meta;
begin
  if m.id is null then return '{"err":"auth"}'; end if;
  if jsonb_typeof(push)<>'array' or jsonb_array_length(push)>200 then return '{"err":"bad"}'; end if;
  if jsonb_array_length(push)>0 then
    select ver into v from cyl.meta for update;
    for p in select * from jsonb_array_elements(push) loop
      k:=p->>'k';
      if k is null or k !~ '^(cfg|pay|kiosk|d:[A-Za-z0-9_-]{1,40}|p:\d{4}-\d\d)$' or length((p->'body')::text)>3000000 then return '{"err":"bad"}'; end if;
      if m.role<>'owner' and (k='pay' or (k='cfg' and jsonb_typeof(p->'body')='object' and (p->'body') ? 'pay')) then return '{"err":"deny"}'; end if;
      select * into d from cyl.docs where key=k;
      if k<>'kiosk' and coalesce(d.ver,0)<>coalesce((p->>'base')::bigint,0) then bad:=bad||k; end if;
    end loop;
    if cardinality(bad)=0 then
      for p in select * from jsonb_array_elements(push) loop
        k:=p->>'k'; v:=v+1;
        select * into d from cyl.docs where key=k;
        -- 免费版没有自动备份，这里自己留：每份资料最多十分钟记一次旧版，留 40 份
        if d.key is not null and k<>'kiosk' and not exists(select 1 from cyl.hist h where h.key=k and h.at>now()-interval '10 minutes') then
          insert into cyl.hist values(d.key,d.ver,d.body,d.by_name,now()) on conflict do nothing;
          delete from cyl.hist h where h.key=k and h.ver not in(select ver from cyl.hist where key=k order by ver desc limit 40);
        end if;
        insert into cyl.docs(key,body,ver,by_name) values(k,nullif(p->'body','null'::jsonb),v,m.name) on conflict(key) do update set body=excluded.body,ver=excluded.ver,by_name=excluded.by_name,at=now();
        done:=done||jsonb_build_object(k,v);
      end loop;
      update cyl.meta set ver=v where one=1;
    end if;
  end if;
  select * into z from cyl.meta;
  return jsonb_build_object('ver',z.ver,'role',m.role,'name',m.name,'id',m.id,'fk',z.form_key,'kk',z.kiosk_key,'bad',to_jsonb(bad),'done',done,
    'docs',(select coalesce(jsonb_agg(jsonb_build_object('k',key,'ver',ver,'body',body,'by',by_name)),'[]') from cyl.docs where ver>since and ver<=z.ver and not done ? key and key<>'kiosk' and (m.role='owner' or key<>'pay')),
    'inbox',(select coalesce(jsonb_agg(jsonb_build_object('id',id,'kind',kind,'body',body) order by id),'[]') from (select * from cyl.inbox where id>inb and id<=z.ver order by id limit 500) q));
end $$;

create or replace function cyl.drop_in(knd text, b jsonb, lim int) returns boolean language plpgsql set search_path='' as $$
declare v bigint;
begin
  select ver into v from cyl.meta for update;
  if (select count(*) from cyl.inbox where kind=knd and at>now()-interval '1 hour')>=lim then return false; end if;
  insert into cyl.inbox(id,kind,body) values(v+1,knd,b); update cyl.meta set ver=v+1 where one=1; return true;
end $$;

-- 员工填写：只能交，什么也读不到
create or replace function public.cyl_submit(key text, code text, period jsonb) returns jsonb language plpgsql security definer set search_path='' as $$
begin
  if not exists(select 1 from cyl.meta where form_key=key) then return '{"err":"key"}'; end if;
  if code is null or code !~ '^[A-Za-z0-9_-]+$' or length(code)>3000 or period is null or length(period::text)>1500 then return '{"err":"bad"}'; end if;
  if not cyl.drop_in('r',jsonb_build_object('r',code,'c',period),300) then return '{"err":"slow"}'; end if;
  return '{"ok":1}';
end $$;

-- 店里的打卡页：交打卡，取本周班表（没有工资和时薪）
create or replace function public.cyl_punch(key text, items jsonb default '[]') returns jsonb language plpgsql security definer set search_path='' as $$
begin
  if not exists(select 1 from cyl.meta where kiosk_key=key) then return '{"err":"key"}'; end if;
  if jsonb_typeof(items)<>'array' or jsonb_array_length(items)>200 or length(items::text)>30000 then return '{"err":"bad"}'; end if;
  if jsonb_array_length(items)>0 and not cyl.drop_in('p',items,400) then return '{"err":"slow"}'; end if;
  return jsonb_build_object('ok',1,'k',(select body from cyl.docs where docs.key='kiosk'));
end $$;

revoke all on all functions in schema cyl from public;
revoke all on all tables in schema cyl from public;
do $$ declare f text; begin
  foreach f in array array['cyl_join(text,text,text,text)','cyl_code(text)','cyl_login(text,text)','cyl_logout(text)','cyl_pw(text,text,text)','cyl_team(text,text,uuid,text)','cyl_sync(text,bigint,bigint,jsonb)','cyl_submit(text,text,jsonb)','cyl_punch(text,jsonb)'] loop
    execute format('revoke all on function public.%s from public',f); execute format('grant execute on function public.%s to anon, authenticated',f);
  end loop; end $$;
