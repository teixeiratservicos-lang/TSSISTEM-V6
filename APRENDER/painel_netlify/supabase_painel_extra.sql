-- =====================================================================================================
-- TS SISTEM X - PAINEL DO DESENVOLVEDOR: SQL EXTRA  (Supabase > SQL Editor > New query > cole tudo > Run)
-- Pode rodar quantas vezes quiser. NÃO apaga nada. Rode DEPOIS do supabase_setup.sql.
-- Serve para o painel ter HISTÓRICO por dia (gráficos de vendas, notas e clientes online ao longo do tempo).
-- =====================================================================================================

-- 1) Tabela de histórico diário (uma linha por cliente por dia, no horário de Brasília)
create table if not exists public.tsx_usage_daily (
  cnpj_or_id   text    not null,
  day          date    not null,
  sales        int     not null default 0,      -- vendas do dia
  sales_value  numeric not null default 0,      -- valor vendido no dia (R$)
  nf_issued    int     not null default 0,      -- notas fiscais autorizadas no dia
  coupons      int     not null default 0,      -- cupons não fiscais do dia
  nfce         int     not null default 0,      -- NFC-e do dia
  nfe          int     not null default 0,      -- NF-e do dia
  users_active int     not null default 0,      -- perfis (usuários) ativos nos últimos 7 dias
  max_online   boolean not null default false,  -- o cliente ficou online em algum momento do dia
  primary key (cnpj_or_id, day)
);
create index if not exists tsx_usage_daily_day on public.tsx_usage_daily (day);
alter table public.tsx_usage_daily enable row level security;
drop policy if exists "painel le historico" on public.tsx_usage_daily;
create policy "painel le historico" on public.tsx_usage_daily for select to authenticated using (true);
-- (o painel usa a service_role, que ignora o RLS; o cliente/anon NÃO enxerga esta tabela)

-- 2) Função do heartbeat: igual à anterior + grava/atualiza o histórico do dia.
--    Se a gravação do histórico falhar por qualquer motivo, o heartbeat normal NÃO é afetado.
create or replace function public.tsx_heartbeat(p jsonb)
returns void language plpgsql security definer set search_path = public as $$
declare
  cid text := nullif(trim(p->>'cnpj_or_id'), '');
  ex  jsonb := coalesce(p->'extra', '{}'::jsonb);
  dia date := (now() at time zone 'America/Sao_Paulo')::date;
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

  -- histórico do dia (horário de Brasília). greatest(): dentro do dia os números só crescem.
  begin
    insert into public.tsx_usage_daily as d
      (cnpj_or_id, day, sales, sales_value, nf_issued, coupons, nfce, nfe, users_active, max_online)
    values
      (cid, dia,
       coalesce((p->>'total_sales_today')::int, 0),
       coalesce(floor(nullif(ex->>'sales_today_value', '')::numeric * 100) / 100, 0),
       coalesce((p->>'total_nf_issued')::int, 0),
       coalesce((p->>'total_coupons_issued')::int, 0),
       coalesce(floor(nullif(ex->'nf_stats'->>'today_nfce', '')::numeric)::int, 0),
       coalesce(floor(nullif(ex->'nf_stats'->>'today_nfe', '')::numeric)::int, 0),
       coalesce(floor(nullif(ex->>'profiles_active_7d', '')::numeric)::int, 0),
       coalesce((p->>'is_online')::boolean, true))
    on conflict (cnpj_or_id, day) do update set
      sales        = greatest(d.sales,        excluded.sales),
      sales_value  = greatest(d.sales_value,  excluded.sales_value),
      nf_issued    = greatest(d.nf_issued,    excluded.nf_issued),
      coupons      = greatest(d.coupons,      excluded.coupons),
      nfce         = greatest(d.nfce,         excluded.nfce),
      nfe          = greatest(d.nfe,          excluded.nfe),
      users_active = greatest(d.users_active, excluded.users_active),
      max_online   = d.max_online or excluded.max_online;
  exception when others then
    null;   -- nunca deixa o histórico derrubar o heartbeat
  end;
end $$;
revoke all on function public.tsx_heartbeat(jsonb) from public;
grant execute on function public.tsx_heartbeat(jsonb) to anon, authenticated;

-- 3) Índice para listar os chamados mais recentes rapidamente
create index if not exists tsx_tickets_updated_at on public.tsx_tickets (updated_at);

-- Pronto. Os gráficos "por dia" do painel começam a se encher a partir de agora (um ponto por dia).
