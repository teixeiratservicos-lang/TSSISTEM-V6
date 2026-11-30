-- =====================================================================================================
-- TS SISTEM X - preparação do Supabase  (SQL Editor > New query > Run)
-- Pode rodar quantas vezes quiser: NÃO apaga tabelas nem dados. Se você já rodou o SQL anterior (com "Acesso total"), este arquivo
-- REMOVE aquelas políticas, que deixavam qualquer pessoa com a chave anon (que vai dentro de cada .exe) ler, alterar e subir arquivos.
-- =====================================================================================================

-- 1) Tabelas (só cria se não existirem)
create table if not exists public.system_usage (
  id uuid default gen_random_uuid() primary key,
  client_name text not null default '',
  cnpj_or_id text,
  is_online boolean default false,
  is_active_account boolean default true,
  uses_nf boolean default false,
  uses_coupon_only boolean default false,
  uses_daily boolean default false,
  days_active_week integer default 0,
  total_sales_today integer default 0,
  total_nf_issued integer default 0,
  total_coupons_issued integer default 0,
  system_version text default 'v1.0',
  last_ping timestamp with time zone default timezone('utc'::text, now()) not null
);
create table if not exists public.deploys (
  id uuid default gen_random_uuid() primary key,
  version_name text not null,
  notes text,
  app_py_url text,
  templates_urls jsonb default '[]'::jsonb,
  status text default 'active',
  created_at timestamp with time zone default timezone('utc'::text, now()) not null
);
alter table public.system_usage
  add column if not exists extra jsonb not null default '{}'::jsonb,          -- dados para o site: vendas em R$, licença, ambiente fiscal, LINK DO TÚNEL (extra->>'tunnel_url')...
  add column if not exists first_seen timestamptz not null default now();
create unique index if not exists system_usage_cnpj_or_id_key on public.system_usage (cnpj_or_id);
-- (se der "duplicate key" aqui, apague as linhas de exemplo/duplicadas de system_usage e rode de novo)

-- 2) Função que o sistema do cliente chama (heartbeat). SECURITY DEFINER = o cliente não precisa de acesso direto à tabela.
create or replace function public.tsx_heartbeat(p jsonb)
returns void language plpgsql security definer set search_path = public as $$
declare cid text := nullif(trim(p->>'cnpj_or_id'), '');
begin
  if cid is null then raise exception 'cnpj_or_id obrigatorio'; end if;
  if coalesce((p->>'only_status')::boolean, false) then           -- só troca o status (cliente mudou o CNPJ cadastrado)
    update public.system_usage set is_online = coalesce((p->>'is_online')::boolean, false) where cnpj_or_id = cid;
    return;
  end if;
  insert into public.system_usage as s
    (client_name, cnpj_or_id, is_online, is_active_account, uses_nf, uses_coupon_only, uses_daily,
     days_active_week, total_sales_today, total_nf_issued, total_coupons_issued, system_version, last_ping, extra)
  values
    (coalesce(p->>'client_name', ''), cid, coalesce((p->>'is_online')::boolean, true),
     coalesce((p->>'is_active_account')::boolean, false), coalesce((p->>'uses_nf')::boolean, false),
     coalesce((p->>'uses_coupon_only')::boolean, false), coalesce((p->>'uses_daily')::boolean, false),
     coalesce((p->>'days_active_week')::int, 0), coalesce((p->>'total_sales_today')::int, 0),
     coalesce((p->>'total_nf_issued')::int, 0), coalesce((p->>'total_coupons_issued')::int, 0),
     p->>'system_version', now(), coalesce(p->'extra', '{}'::jsonb))
  on conflict (cnpj_or_id) do update set
    client_name = excluded.client_name, is_online = excluded.is_online, is_active_account = excluded.is_active_account,
    uses_nf = excluded.uses_nf, uses_coupon_only = excluded.uses_coupon_only, uses_daily = excluded.uses_daily,
    days_active_week = excluded.days_active_week, total_sales_today = excluded.total_sales_today,
    total_nf_issued = excluded.total_nf_issued, total_coupons_issued = excluded.total_coupons_issued,
    system_version = excluded.system_version, last_ping = now(), extra = excluded.extra;   -- last_ping = hora do servidor
end $$;
revoke all on function public.tsx_heartbeat(jsonb) from public;
grant execute on function public.tsx_heartbeat(jsonb) to anon, authenticated;

-- 3) Segurança (RLS): remove as políticas abertas e deixa só o painel LOGADO ler. Escrever: só pela função acima / service_role.
drop policy if exists "Acesso total deploys" on public.deploys;
drop policy if exists "Acesso total usage"   on public.system_usage;
drop policy if exists "Permitir upload publico" on storage.objects;      -- quem tinha a chave anon podia subir arquivo no bucket de deploy
alter table public.system_usage enable row level security;
alter table public.deploys      enable row level security;
drop policy if exists "painel le usage"   on public.system_usage;
drop policy if exists "painel le deploys" on public.deploys;
create policy "painel le usage"   on public.system_usage for select to authenticated using (true);
create policy "painel le deploys" on public.deploys      for select to authenticated using (true);
--  ATENÇÃO: o seu painel precisa ENTRAR COM LOGIN (Supabase > Authentication > Users > Add user, e supabase.auth.signInWithPassword).
--  Se ele ler com a chave anon, deixa de enxergar os dados - e isso é o correto: a chave anon vai dentro de todos os executáveis.

-- 4) Realtime (o painel recebe o status "online" ao vivo). Ignora se a tabela já estiver na publicação.
do $$ begin
  begin alter publication supabase_realtime add table public.system_usage; exception when duplicate_object then null; end;
  begin alter publication supabase_realtime add table public.deploys;      exception when duplicate_object then null; end;
end $$;

-- 5) Regra dos 3 minutos: view com "online_agora" (vale mesmo se o PC do cliente desligar sem avisar)
create or replace view public.system_usage_live with (security_invoker = true) as
select u.*, (u.is_online and u.last_ping > now() - interval '3 minutes') as online_agora
from public.system_usage u;

-- 6) (Recomendado) grava is_online=false depois de 3 min sem ping. Se der erro, ative antes: Database > Extensions > pg_cron.
do $$ begin
  create extension if not exists pg_cron;
  perform cron.schedule('tsx-marcar-offline', '* * * * *',
    $q$ update public.system_usage set is_online = false where is_online and last_ping < now() - interval '3 minutes' $q$);
exception when others then raise notice 'pg_cron indisponivel (ative em Database > Extensions): %', sqlerrm; end $$;

-- 7) Bucket PÚBLICO só para LEITURA dos arquivos de deploy. Só quem tem a service_role key (você) consegue publicar.
insert into storage.buckets (id, name, public) values ('system-deploys', 'system-deploys', true) on conflict (id) do nothing;

-- =====================================================================================================
-- 8) v6.1 - CONTATOS / CHAMADOS (Ajuda & Suporte do sistema, chat ao vivo) ------------------------------
--    O cliente chama só as funções tsx_* (chave anon). As tabelas ficam fechadas (RLS sem política para anon).
-- =====================================================================================================
create table if not exists public.tsx_support_cats (
  id uuid default gen_random_uuid() primary key, name text not null, sort int not null default 0, active boolean not null default true);
insert into public.tsx_support_cats (name, sort)
select v.n, v.s from (values ('Dúvida de uso',1),('Erro / Problema',2),('Financeiro / Planos',3),('Nota Fiscal',4),('Sugestão',5)) as v(n,s)
where not exists (select 1 from public.tsx_support_cats);

create table if not exists public.tsx_tickets (
  id uuid primary key,                                   -- gerado no cliente
  client_id text not null, client_name text not null default '', cnpj text not null default '',
  subject text not null default '', category_id uuid references public.tsx_support_cats(id) on delete set null,
  status text not null default 'aberto' check (status in ('aberto','atendimento','resolvido')),
  secret text not null, reopened_count int not null default 0,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now());
create index if not exists tsx_tickets_client on public.tsx_tickets (client_id);
create table if not exists public.tsx_messages (
  id bigint generated always as identity primary key,
  ticket_id uuid not null references public.tsx_tickets(id) on delete cascade,
  sender text not null check (sender in ('cliente','dev')),
  body text not null default '', image text, created_at timestamptz not null default now());
create index if not exists tsx_messages_ticket on public.tsx_messages (ticket_id, id);
alter table public.tsx_support_cats enable row level security;
alter table public.tsx_tickets  enable row level security;
alter table public.tsx_messages enable row level security;
drop policy if exists "painel le categorias" on public.tsx_support_cats;
drop policy if exists "painel le chamados"   on public.tsx_tickets;
drop policy if exists "painel le mensagens"  on public.tsx_messages;
create policy "painel le categorias" on public.tsx_support_cats for select to authenticated using (true);
create policy "painel le chamados"   on public.tsx_tickets  for select to authenticated using (true);
create policy "painel le mensagens"  on public.tsx_messages for select to authenticated using (true);

create or replace function public.tsx_support_categories(p jsonb default '{}'::jsonb)
returns jsonb language sql security definer set search_path = public as $$
  select coalesce(jsonb_agg(jsonb_build_object('id', id, 'name', name) order by sort, name), '[]'::jsonb) from public.tsx_support_cats where active $$;

create or replace function public.tsx_ticket_create(p jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare tid uuid := (p->>'ticket_id')::uuid; cid text := nullif(trim(p->>'client_id'),''); t public.tsx_tickets; h jsonb; sec text;
begin
  if cid is null then raise exception 'client_id obrigatorio'; end if;
  select * into t from public.tsx_tickets where id = tid;
  if found then                                                   -- já existe: só devolve o segredo (se for do mesmo cliente)
    if t.client_id <> cid then raise exception 'chamado de outro cliente'; end if;
    return jsonb_build_object('secret', t.secret, 'status', t.status);
  end if;
  sec := replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '');
  insert into public.tsx_tickets (id, client_id, client_name, cnpj, subject, category_id, secret, reopened_count)
  values (tid, cid, left(coalesce(p->>'client_name',''),120), left(coalesce(p->>'cnpj',''),30), left(coalesce(p->>'subject',''),200),
          case when nullif(p->>'category_id','') is null then null else (p->>'category_id')::uuid end, sec, coalesce((p->>'reopened_count')::int,0));
  for h in select * from jsonb_array_elements(coalesce(p->'history','[]'::jsonb)) loop    -- histórico guardado no cliente (recriação)
    insert into public.tsx_messages (ticket_id, sender, body, created_at)
    values (tid, case when h->>'sender' = 'dev' then 'dev' else 'cliente' end, left(coalesce(h->>'body',''),4000), coalesce((h->>'created_at')::timestamptz, now()));
  end loop;
  if coalesce(p->>'body','') <> '' or coalesce(p->>'image','') <> '' then
    insert into public.tsx_messages (ticket_id, sender, body, image) values (tid, 'cliente', left(coalesce(p->>'body',''),4000), nullif(left(coalesce(p->>'image',''),400000),''));
  end if;
  return jsonb_build_object('secret', sec, 'status', 'aberto');
end $$;

create or replace function public.tsx_msg_send(p jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare t public.tsx_tickets; mid bigint;
begin
  select * into t from public.tsx_tickets where id = (p->>'ticket_id')::uuid and client_id = p->>'client_id' and secret = p->>'secret';
  if not found then return jsonb_build_object('gone', true); end if;
  insert into public.tsx_messages (ticket_id, sender, body, image) values (t.id, 'cliente', left(coalesce(p->>'body',''),4000), nullif(left(coalesce(p->>'image',''),400000),'')) returning id into mid;
  update public.tsx_tickets set updated_at = now(), status = case when status = 'resolvido' then 'aberto' else status end where id = t.id;
  return jsonb_build_object('id', mid);
end $$;

create or replace function public.tsx_msg_list(p jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare t public.tsx_tickets; since bigint := coalesce((p->>'since')::bigint, 0);
begin
  select * into t from public.tsx_tickets where id = (p->>'ticket_id')::uuid and client_id = p->>'client_id' and secret = p->>'secret';
  if not found then return jsonb_build_object('gone', true); end if;
  return jsonb_build_object('status', t.status, 'messages', coalesce((
    select jsonb_agg(jsonb_build_object('id', m.id, 'sender', m.sender, 'body', m.body, 'image', coalesce(m.image,''), 'created_at', m.created_at) order by m.id)
    from public.tsx_messages m where m.ticket_id = t.id and m.id > since), '[]'::jsonb));
end $$;

create or replace function public.tsx_ticket_reopen(p jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare t public.tsx_tickets;
begin
  select * into t from public.tsx_tickets where id = (p->>'ticket_id')::uuid and client_id = p->>'client_id' and secret = p->>'secret';
  if not found then return jsonb_build_object('gone', true); end if;
  update public.tsx_tickets set status = 'aberto', reopened_count = reopened_count + 1, updated_at = now() where id = t.id;
  insert into public.tsx_messages (ticket_id, sender, body) values (t.id, 'cliente', '[Chamado reaberto pelo cliente]');
  return jsonb_build_object('ok', true);
end $$;

-- imagens dos chamados somem sozinhas depois de 20 min (economiza espaço)
do $$ begin
  perform cron.schedule('tsx-limpar-imagens', '*/5 * * * *', $q$ update public.tsx_messages set image = null where image is not null and created_at < now() - interval '20 minutes' $q$);
exception when others then raise notice 'pg_cron indisponivel: %', sqlerrm; end $$;

-- =====================================================================================================
-- 9) v6.1 - PAGAMENTOS (Mercado Pago via Edge Function 'mp-mensalidade') ---------------------------------
--    Tabela fechada: só a Edge Function (service_role) escreve/lê. O cliente nunca altera preço nem status.
-- =====================================================================================================
create table if not exists public.tsx_payments (
  ref text primary key, instance text not null, store text not null default '',
  months int not null default 1, nf boolean not null default false, modules jsonb not null default '[]'::jsonb,
  machines int not null default 0, upgrade boolean not null default false, total numeric(10,2) not null,
  status text not null default 'pending', mp_payment_id text, mp_preference_id text,
  created_at timestamptz not null default now(), approved_at timestamptz);
create index if not exists tsx_payments_instance on public.tsx_payments (instance, status);
alter table public.tsx_payments enable row level security;
drop policy if exists "painel le pagamentos" on public.tsx_payments;
create policy "painel le pagamentos" on public.tsx_payments for select to authenticated using (true);

-- =====================================================================================================
-- 10) v6.1 - CÓDIGOS de liberação (dias) e de redefinição de senha - conferidos AQUI, não dentro do .exe ---
-- =====================================================================================================
create table if not exists public.tsx_codes (
  code text primary key, kind text not null check (kind in ('license','reset')), days int,
  used boolean not null default false, used_at timestamptz, used_by_instance text, used_by text, created_at timestamptz not null default now());
alter table public.tsx_codes enable row level security;
drop policy if exists "painel le codigos" on public.tsx_codes;
create policy "painel le codigos" on public.tsx_codes for select to authenticated using (true);

create or replace function public.tsx_redeem_code(p jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare k text := coalesce(p->>'kind','license'); c text := upper(regexp_replace(coalesce(p->>'code',''), '[^A-Za-z0-9]', '', 'g')); r public.tsx_codes;
begin
  if c = '' or k not in ('license','reset') then return jsonb_build_object('ok', false, 'error', 'Código inválido.'); end if;
  select * into r from public.tsx_codes where code = c and kind = k for update;
  if not found or r.used then return jsonb_build_object('ok', false, 'error', 'Código inválido ou já utilizado!'); end if;
  if not coalesce((p->>'dry')::boolean, false) then
    update public.tsx_codes set used = true, used_at = now(), used_by_instance = left(p->>'instance',64), used_by = left(coalesce(p->>'who',''),60) where code = c;
  end if;
  return jsonb_build_object('ok', true, 'days', coalesce(r.days, 30));
end $$;

-- permissões das funções novas
do $$ declare f text; begin
  foreach f in array array['tsx_support_categories(jsonb)','tsx_ticket_create(jsonb)','tsx_msg_send(jsonb)','tsx_msg_list(jsonb)','tsx_ticket_reopen(jsonb)','tsx_redeem_code(jsonb)'] loop
    execute format('revoke all on function public.%s from public', f);
    execute format('grant execute on function public.%s to anon, authenticated', f);
  end loop;
end $$;
do $$ begin
  begin alter publication supabase_realtime add table public.tsx_tickets;  exception when duplicate_object then null; end;
  begin alter publication supabase_realtime add table public.tsx_messages; exception when duplicate_object then null; end;
  begin alter publication supabase_realtime add table public.tsx_payments; exception when duplicate_object then null; end;
end $$;

-- Pronto. Banco NOVO e LIMPO: nenhuma linha de cliente, chamado, pagamento ou código.
