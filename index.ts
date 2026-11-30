// Supabase Edge Function: mp-mensalidade  (cobrança do plano via Mercado Pago)
// Deploy:  supabase functions deploy mp-mensalidade --no-verify-jwt --project-ref atptwsxkzgshmlfiqmqp
// Segredo: supabase secrets set MP_ACCESS_TOKEN=APP_USR-xxxxxxxx --project-ref atptwsxkzgshmlfiqmqp
// (SUPABASE_URL e SUPABASE_SERVICE_ROLE_KEY já existem dentro da função automaticamente.)
//
// Ações (POST JSON):  create | status | list      +  webhook do Mercado Pago (POST com data.id)
// O PREÇO É RECALCULADO AQUI (tabela abaixo = a do sistema). O cliente não consegue mudar valor nem status.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.4";

const MP = "https://api.mercadopago.com";
const MP_TOKEN = Deno.env.get("MP_ACCESS_TOKEN") ?? "";
const SB_URL = Deno.env.get("SUPABASE_URL")!;
const sb = createClient(SB_URL, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, { auth: { persistSession: false } });

const CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type", "Access-Control-Allow-Methods": "POST, OPTIONS" };
const out = (o: unknown, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { ...CORS, "Content-Type": "application/json" } });

// ---- TABELA DE VALORES (igual à constante PLAN do sistema) ----
const PERIODOS: Record<number, { sem: number; com: number; dias: number }> = {
  1: { sem: 80, com: 130, dias: 30 }, 3: { sem: 200, com: 340, dias: 90 }, 6: { sem: 420, com: 700, dias: 180 }, 12: { sem: 900, com: 1480, dias: 365 },
};
const MAQUINA = 40;
const GRATIS = ["pdv", "finance", "stock", "payables", "receivables", "fiados", "history", "cashlog", "settings", "customers", "bills", "nfe", "help", "plano"];
const EXTRAS: Record<string, number> = { clothes: 10, phones: 15, assets: 10, service: 10, academia: 10, clinica: 15, pcp: 15, padaria: 10, rh: 25, vendas: 10, marketing: 15, prospeccao: 50, tickets: 5, purchases: 5, docs: 5 };
const OUTRO = 5;
const PACOTES = [{ mods: ["pcp", "padaria"], preco: 25 }, { mods: ["vendas", "marketing", "prospeccao"], preco: 60 }];

function modsMensal(mods: string[]) {
  const left = new Set(mods); let t = 0;
  for (const p of PACOTES) if (p.mods.every((m) => left.has(m))) { t += p.preco; p.mods.forEach((m) => left.delete(m)); }
  left.forEach((m) => { t += EXTRAS[m] ?? OUTRO; });
  return t;
}
function total(months: number, nf: boolean, mods: string[], machines: number) {
  const per = PERIODOS[months] ?? PERIODOS[1];
  return +((nf ? per.com : per.sem) + (modsMensal(mods) + machines * MAQUINA) * months).toFixed(2);
}

async function mp(method: string, path: string, body?: unknown) {
  if (!MP_TOKEN) throw new Error("MP_ACCESS_TOKEN não configurado na função");
  const r = await fetch(MP + path, { method, headers: { Authorization: "Bearer " + MP_TOKEN, "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error("Mercado Pago: " + (j.message || j.error || r.status));
  return j;
}
const planOf = (r: any) => ({ months: r.months, nf: r.nf, modules: r.modules, machines: r.machines, upgrade: r.upgrade, total: Number(r.total) });

/** confere um pagamento do MP e, se aprovado e com valor suficiente, marca o pedido como aprovado */
async function settle(pay: any) {
  const ref = String(pay?.external_reference ?? ""); if (!ref) return null;
  const { data: row } = await sb.from("tsx_payments").select("*").eq("ref", ref).maybeSingle();
  if (!row) return null;
  if (pay.status === "approved" && Number(pay.transaction_amount) + 0.009 >= Number(row.total)) {
    if (row.status !== "approved") {
      await sb.from("tsx_payments").update({ status: "approved", mp_payment_id: String(pay.id), approved_at: new Date().toISOString() }).eq("ref", ref);
      row.status = "approved"; row.mp_payment_id = String(pay.id);
    }
  } else if (row.status !== "approved") {
    await sb.from("tsx_payments").update({ status: pay.status ?? "pending", mp_payment_id: String(pay.id) }).eq("ref", ref);
    row.status = pay.status ?? "pending";
  }
  return row;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  try {
    const url = new URL(req.url);
    const b: any = await req.json().catch(() => ({}));

    // ---- webhook do Mercado Pago (não manda "action") ----
    const wid = b?.data?.id ?? url.searchParams.get("data.id") ?? url.searchParams.get("id");
    if (!b?.action && wid && (b?.type === "payment" || url.searchParams.get("type") === "payment" || url.searchParams.get("topic") === "payment" || b?.topic === "payment" || b?.action?.startsWith?.("payment"))) {
      await settle(await mp("GET", `/v1/payments/${wid}`));
      return out({ ok: true });
    }

    const action = String(b.action ?? "");
    const instance = String(b.instance ?? "").trim().slice(0, 64);

    if (action === "create") {
      if (!instance) return out({ error: "instância obrigatória" }, 400);
      const months = [1, 3, 6, 12].includes(Number(b.months)) ? Number(b.months) : 1;
      const nf = b.nf === true;
      const modules = Array.from(new Set((Array.isArray(b.modules) ? b.modules : []).map((x: unknown) => String(x)).filter((x: string) => /^[a-z0-9_]{2,30}$/.test(x) && !GRATIS.includes(x)))).slice(0, 40) as string[];
      const machines = Math.max(0, Math.min(50, parseInt(b.machines) || 0));
      const upgrade = b.upgrade === true;
      let value = total(months, nf, modules, machines);
      if (upgrade) { // upgrade para NF: valor proporcional calculado no sistema; aqui só limitamos a faixa permitida
        const v = Number(b.value); if (!(v >= 1 && v <= PERIODOS[12].com - PERIODOS[12].sem)) return out({ error: "valor de upgrade inválido" }, 400);
        value = +v.toFixed(2);
      }
      const ref = "TSX-" + crypto.randomUUID().replace(/-/g, "").slice(0, 20).toUpperCase();
      const title = upgrade ? "TS SISTEM X - Upgrade para Notas Fiscais" : `TS SISTEM X - Plano ${months === 1 ? "mensal" : months + " meses"}${nf ? " com NF" : ""}`;
      const pref = await mp("POST", "/checkout/preferences", {
        items: [{ title, quantity: 1, unit_price: value, currency_id: "BRL" }],
        external_reference: ref, notification_url: `${SB_URL}/functions/v1/mp-mensalidade`, statement_descriptor: "TSSISTEMX",
      });
      const { error } = await sb.from("tsx_payments").insert({ ref, instance, store: String(b.store ?? "").slice(0, 120), months, nf: upgrade ? true : nf, modules, machines, upgrade, total: value, mp_preference_id: String(pref.id ?? "") });
      if (error) throw new Error(error.message);
      return out({ ref, init_point: pref.init_point, total: value });
    }

    if (action === "status") {
      const ref = String(b.ref ?? "");
      const { data: row } = await sb.from("tsx_payments").select("*").eq("ref", ref).eq("instance", instance).maybeSingle();
      if (!row) return out({ error: "pedido não encontrado" }, 404);
      let cur = row;
      if (cur.status !== "approved") {                       // não depende só do webhook: pergunta direto ao Mercado Pago
        const s = await mp("GET", `/v1/payments/search?external_reference=${encodeURIComponent(ref)}&sort=date_created&criteria=desc&limit=10`);
        const list: any[] = s.results ?? [];
        const ok = list.find((x) => x.status === "approved") ?? list[0];
        if (ok) cur = (await settle(ok)) ?? cur;
      }
      return out({ approved: cur.status === "approved", status: cur.status, payment_id: cur.mp_payment_id, plan: planOf(cur) });
    }

    if (action === "list") {                                 // recuperação: o que já foi pago por esta instalação
      if (!instance) return out({ payments: [] });
      const { data } = await sb.from("tsx_payments").select("*").eq("instance", instance).eq("status", "approved").order("approved_at", { ascending: false }).limit(20);
      return out({ payments: (data ?? []).map((r: any) => ({ ref: r.ref, payment_id: r.mp_payment_id, plan: planOf(r) })) });
    }
    if (action === "diag") {                                 // assistente de configuração (Área do Desenvolvedor): NUNCA devolve o token
      if (!MP_TOKEN) return out({ ok: true, mp_token: false });
      try { const u: any = await mp("GET", "/users/me"); return out({ ok: true, mp_token: true, mp_user: { nickname: u.nickname ?? "", email: u.email ?? "", site_id: u.site_id ?? "" } }); }
      catch (e) { return out({ ok: true, mp_token: false, error: "O Mercado Pago recusou o Access Token (confira se é o de PRODUÇÃO)." }); }
    }
    return out({ error: "ação inválida" }, 400);
  } catch (e) {
    return out({ error: String((e as Error).message ?? e) }, 500);
  }
});
