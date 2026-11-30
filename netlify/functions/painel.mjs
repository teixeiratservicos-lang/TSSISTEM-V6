// =====================================================================================================
// TS SISTEM X - Painel do desenvolvedor: função única (Netlify Functions v2, Node 18+, SEM dependências).
// Variáveis de ambiente (Netlify > Site configuration > Environment variables):
//   SUPABASE_SERVICE_KEY   (obrigatória)  chave service_role do Supabase
//   UPDATE_PRIVATE_KEY_PEM (para publicar atualizações)  conteúdo do arquivo chave_privada_update.pem
//   MP_ACCESS_TOKEN        (opcional)     Access Token do Mercado Pago (para o assistente de pagamentos)
//   PAINEL_CHAVE           (opcional)     se definida, o painel pede essa chave (cabeçalho x-painel-chave)
//   SUPABASE_URL           (opcional)     padrão: https://atptwsxkzgshmlfiqmqp.supabase.co
// =====================================================================================================
import crypto from 'node:crypto';

const BUCKET = 'system-deploys';
const PUBKEY_APP = 'PwAfqFxCqjiKgRndL2J4lFxiwUUsW5hR4oOaH1nhNhU=';   // UPD_PUBKEY do app.py (pública, pode ficar aqui)
const env = (k) => String(process.env[k] ?? '').trim();
const SUPA = () => (env('SUPABASE_URL') || 'https://atptwsxkzgshmlfiqmqp.supabase.co').replace(/\/+$/, '');
const KEY = () => env('SUPABASE_SERVICE_KEY');

class Erro extends Error { constructor(msg, status = 400, extra) { super(msg); this.status = status; this.extra = extra; } }
const json = (o, status = 200) => new Response(JSON.stringify(o), {
  status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'content-type, x-painel-chave', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS' } });

// ---------------------------------------------------------------- utilidades
const mask = (t) => { t = String(t || ''); return t ? '•'.repeat(Math.max(4, Math.min(t.length - 4, 16))) + t.slice(-4) : ''; };
const clean = (s, n) => String(s ?? '').slice(0, n);
/** igual ao urllib.parse.quote do Python (safe='/'): mantém A-Z a-z 0-9 _ . - ~ / */
const pyQuote = (s) => Array.from(Buffer.from(String(s), 'utf8')).map((b) => {
  const c = String.fromCharCode(b);
  return /[A-Za-z0-9_.\-~/]/.test(c) ? c : '%' + b.toString(16).toUpperCase().padStart(2, '0');
}).join('');
/** JSON canônico IDÊNTICO ao canon() do publicar_update.py: sort_keys, separators (',',':'), ensure_ascii=False */
function canonStr(o) {
  if (o === null || typeof o !== 'object') return JSON.stringify(o);
  if (Array.isArray(o)) return '[' + o.map(canonStr).join(',') + ']';
  return '{' + Object.keys(o).sort().map((k) => JSON.stringify(k) + ':' + canonStr(o[k])).join(',') + '}';
}
const canon = (o) => Buffer.from(canonStr(o), 'utf8');
/** json.dumps(ensure_ascii=False) padrão do Python (separadores ', ' e ': ') - só estética do manifest.json */
function pyDumps(o) {
  if (o === null || typeof o !== 'object') return JSON.stringify(o);
  if (Array.isArray(o)) return '[' + o.map(pyDumps).join(', ') + ']';
  return '{' + Object.keys(o).map((k) => JSON.stringify(k) + ': ' + pyDumps(o[k])).join(', ') + '}';
}
const verTuple = (v) => { const m = String(v || '').match(/\d+/g); return m ? m.map(Number) : [0]; };
function verCmp(a, b) {
  const x = verTuple(a), y = verTuple(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (x[i] ?? 0) - (y[i] ?? 0); if (d) return d < 0 ? -1 : 1; }
  return 0;
}
/** "2025-01-31T14:03:00" no horário de Brasília (como datetime.now().isoformat(timespec='seconds') do Python) */
function agoraBR() {
  const p = new Intl.DateTimeFormat('sv-SE', { timeZone: 'America/Sao_Paulo', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }).format(new Date());
  return p.replace(' ', 'T');
}

// ---------------------------------------------------------------- Supabase (REST + Storage)
const hdr = (extra = {}) => ({ apikey: KEY(), Authorization: 'Bearer ' + KEY(), ...extra });
function precisaSupabase() { if (!KEY()) throw new Erro('Falta a variável SUPABASE_SERVICE_KEY no Netlify (veja o LEIA-ME).', 500); }
async function lerResp(r) { const t = await r.text(); try { return t ? JSON.parse(t) : null; } catch { return t; } }
async function rest(method, path, { body, prefer, headers } = {}) {
  precisaSupabase();
  let r;
  try {
    r = await fetch(`${SUPA()}/rest/v1/${path}`, { method, headers: hdr({ 'Content-Type': 'application/json', ...(prefer ? { Prefer: prefer } : {}), ...(headers || {}) }), body: body === undefined ? undefined : JSON.stringify(body) });
  } catch (e) { throw new Erro('Não consegui falar com o Supabase: ' + e.message, 502); }
  const d = await lerResp(r);
  if (!r.ok) throw new Erro(`Supabase ${r.status}: ${clean(typeof d === 'string' ? d : (d?.message || d?.hint || JSON.stringify(d)), 300)}`, r.status === 401 || r.status === 403 ? 502 : (r.status >= 500 ? 502 : r.status), { supabase: d });
  return d;
}
/** lê todas as linhas (páginas de 1000 via Range) */
async function restTudo(path, maxPaginas = 10) {
  let out = [];
  for (let i = 0; i < maxPaginas; i++) {
    const page = await rest('GET', path, { headers: { Range: `${i * 1000}-${i * 1000 + 999}`, 'Range-Unit': 'items' } });
    if (!Array.isArray(page)) break;
    out = out.concat(page);
    if (page.length < 1000) break;
  }
  return out;
}
async function storageUpload(path, data, contentType, cache = 'max-age=31536000') {
  precisaSupabase();
  const r = await fetch(`${SUPA()}/storage/v1/object/${BUCKET}/${pyQuote(path)}`, { method: 'POST', body: data,
    headers: hdr({ 'Content-Type': contentType, 'x-upsert': 'true', 'cache-control': cache }) });
  if (!r.ok) throw new Erro(`Falha no upload de ${path}: ${r.status} ${clean(await r.text(), 200)}`, 502);
}
const urlPublica = (versao, role, nome) => `${SUPA()}/storage/v1/object/public/${BUCKET}/releases/${pyQuote(versao)}/${role}/${pyQuote(nome)}`;

// ---------------------------------------------------------------- chave de assinatura (Ed25519)
function carregarChave() {
  let pem = env('UPDATE_PRIVATE_KEY_PEM');
  if (!pem) throw new Erro('Falta a variável UPDATE_PRIVATE_KEY_PEM no Netlify (conteúdo do arquivo chave_privada_update.pem).', 500);
  pem = pem.replace(/^["']|["']$/g, '').replace(/\\n/g, '\n').replace(/\r/g, '');
  const m = pem.match(/-----BEGIN ([A-Z ]+)-----([\s\S]*?)-----END \1-----/);
  const rotulo = m ? m[1] : 'PRIVATE KEY';
  const b64 = (m ? m[2] : pem).replace(/\s+/g, '');             // Netlify às vezes junta as linhas: reconstrói
  const pemOk = `-----BEGIN ${rotulo}-----\n${b64.match(/.{1,64}/g)?.join('\n') ?? ''}\n-----END ${rotulo}-----\n`;
  let priv;
  try { priv = crypto.createPrivateKey(pemOk); } catch (e) { throw new Erro('A chave em UPDATE_PRIVATE_KEY_PEM não é válida (cole o arquivo .pem inteiro, com as linhas BEGIN/END).', 500); }
  if (priv.asymmetricKeyType !== 'ed25519') throw new Erro('A chave em UPDATE_PRIVATE_KEY_PEM não é do tipo Ed25519.', 500);
  const pub = crypto.createPublicKey(priv).export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64');
  return { priv, pub, confere: pub === (env('UPDATE_PUBKEY_ESPERADA') || PUBKEY_APP) };
}
function assinar(payload) {
  const k = carregarChave();
  if (!k.confere) throw new Erro('A chave privada NÃO corresponde à chave pública que está no app.py dos clientes (' + k.pub + '). Os clientes recusariam a atualização. Use o chave_privada_update.pem correto.', 409);
  return { sig: crypto.sign(null, canon(payload), k.priv).toString('base64'), pub: k.pub };
}

// ---------------------------------------------------------------- autenticação opcional
function autorizado(req) {
  const c = env('PAINEL_CHAVE'); if (!c) return true;
  const a = Buffer.from(String(req.headers.get('x-painel-chave') || '')), b = Buffer.from(c);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// ---------------------------------------------------------------- ações
const A = {};

A.ping = async () => {
  let pubOk = null, pub = null;
  if (env('UPDATE_PRIVATE_KEY_PEM')) { try { const k = carregarChave(); pub = k.pub; pubOk = k.confere; } catch { pubOk = false; } }
  return { ok: true, hora: new Date().toISOString(), protegido: !!env('PAINEL_CHAVE'),
    config: { supabase: !!KEY(), chave_privada: !!env('UPDATE_PRIVATE_KEY_PEM'), chave_confere: pubOk, mp: !!env('MP_ACCESS_TOKEN'), painel_chave: !!env('PAINEL_CHAVE') }, chave_publica: pub, supabase_url: SUPA() };
};
A.autenticar = async () => ({ ok: true });

async function historico(dias) {
  const desde = new Date(Date.now() - dias * 86400e3).toISOString().slice(0, 10);
  try { return { rows: await restTudo(`tsx_usage_daily?select=*&day=gte.${desde}&order=day.asc`), ok: true }; }
  catch (e) { return { rows: [], ok: false, aviso: 'Histórico indisponível (rode o supabase_painel_extra.sql): ' + e.message }; }
}
async function resumoChamados() {
  const t = await rest('GET', 'tsx_tickets?select=id,client_id,client_name,subject,status,category_id,created_at,updated_at,reopened_count&order=updated_at.desc&limit=500');
  let msgs = [];
  try { msgs = await rest('GET', 'tsx_messages?select=id,ticket_id,sender&order=id.desc&limit=1500'); } catch { /* sem mensagens */ }
  const ultimo = {}, qtd = {};
  for (const m of msgs) { if (!(m.ticket_id in ultimo)) ultimo[m.ticket_id] = m.sender; qtd[m.ticket_id] = (qtd[m.ticket_id] || 0) + 1; }
  for (const x of t) { x.ultimo_remetente = ultimo[x.id] || null; x.qtd_msgs = qtd[x.id] || 0; x.aguardando_dev = x.status !== 'resolvido' && ultimo[x.id] === 'cliente'; }
  return t;
}
function contarChamados(t) {
  return { abertos: t.filter((x) => x.status === 'aberto').length, atendimento: t.filter((x) => x.status === 'atendimento').length,
    resolvidos: t.filter((x) => x.status === 'resolvido').length, total: t.length, aguardando_dev: t.filter((x) => x.aguardando_dev).length };
}

A.resumo = async () => {
  const [clientes, chamados, deploys, pagamentos, hist, cats] = await Promise.all([
    restTudo('system_usage_live?select=*&order=last_ping.desc', 5),
    resumoChamados(),
    rest('GET', 'deploys?select=*&order=created_at.desc&limit=20'),
    rest('GET', 'tsx_payments?select=*&order=created_at.desc&limit=200'),
    historico(60),
    rest('GET', 'tsx_support_cats?select=*&order=sort.asc').catch(() => []),
  ]);
  return { agora: new Date().toISOString(), clientes, chamados: contarChamados(chamados), deploys, pagamentos, historico: hist.rows,
    historico_ok: hist.ok, aviso_historico: hist.aviso || null, categorias: cats };
};
A.clientes = async () => {
  const clientes = await restTudo('system_usage_live?select=*&order=last_ping.desc', 5);
  return { agora: new Date().toISOString(), clientes };
};

// ---- chamados
const STATUS = ['aberto', 'atendimento', 'resolvido'];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const idChamado = (b) => { const id = String(b.id || ''); if (!UUID.test(id)) throw new Erro('id de chamado inválido'); return id; };
A.chamados_listar = async (b) => {
  const todos = await resumoChamados();
  const t = b.status && STATUS.includes(b.status) ? todos.filter((x) => x.status === b.status) : todos;
  const cats = await rest('GET', 'tsx_support_cats?select=*&order=sort.asc').catch(() => []);
  return { chamados: t, contagem: contarChamados(todos), categorias: cats };
};
A.chamado_ver = async (b) => {
  const id = idChamado(b);
  const [t, m] = await Promise.all([
    rest('GET', `tsx_tickets?id=eq.${id}&select=id,client_id,client_name,cnpj,subject,category_id,status,reopened_count,created_at,updated_at`),
    rest('GET', `tsx_messages?ticket_id=eq.${id}&select=id,sender,body,image,created_at&order=id.asc`)]);
  if (!t.length) throw new Erro('Chamado não encontrado', 404);
  return { chamado: t[0], mensagens: m };
};
A.chamado_responder = async (b) => {
  const id = idChamado(b); const body = clean(b.texto, 4000).trim();
  if (!body) throw new Erro('Escreva uma mensagem');
  const t = await rest('GET', `tsx_tickets?id=eq.${id}&select=id,status`);
  if (!t.length) throw new Erro('Chamado não encontrado', 404);
  const m = await rest('POST', 'tsx_messages', { body: { ticket_id: id, sender: 'dev', body }, prefer: 'return=representation' });
  await rest('PATCH', `tsx_tickets?id=eq.${id}`, { body: { status: 'atendimento', updated_at: new Date().toISOString() }, prefer: 'return=minimal' });
  return { ok: true, mensagem: m?.[0] || null, status: 'atendimento' };
};
A.chamado_status = async (b) => {
  const id = idChamado(b);
  if (!STATUS.includes(b.status)) throw new Erro('status inválido');
  await rest('PATCH', `tsx_tickets?id=eq.${id}`, { body: { status: b.status, updated_at: new Date().toISOString() }, prefer: 'return=minimal' });
  return { ok: true, status: b.status };
};

// ---- atualizações
const regRel = /^[\p{L}\p{N}_. -]{1,80}$/u;
function relOk(nome) {
  if (!nome || nome.startsWith('/')) return false;
  const p = nome.split('/');
  return p.length >= 1 && p.length <= 3 && p.every((x) => regRel.test(x) && x !== '.' && x !== '..');
}
/** valida a lista vinda do navegador e devolve [{role,name,sha256,tamanho?}] */
function validarArquivos(lista) {
  if (!Array.isArray(lista) || !lista.length) throw new Erro('Escolha ao menos um arquivo.');
  if (lista.length > 80) throw new Erro('Arquivos demais (máximo 80).');
  const out = [], vistos = new Set();
  for (const f of lista) {
    const role = f.role === 'html' ? 'template' : String(f.role || '');
    let nome = String(f.name || '').replace(/\\/g, '/');
    const sha = String(f.sha256 || '').toLowerCase();
    if (!['app', 'template', 'exe'].includes(role)) throw new Erro(`Tipo inválido para ${nome}`);
    if (!/^[0-9a-f]{64}$/.test(sha)) throw new Erro(`SHA-256 inválido para ${nome}`);
    if (role === 'app') nome = 'app.py';
    else if (role === 'exe') { nome = nome.split('/').pop(); if (!regRel.test(nome)) throw new Erro(`Nome de exe inválido: ${nome}`); }
    else {
      if (!relOk(nome)) throw new Erro(`Nome/caminho inválido em templates: ${nome} (use letras, números, ponto, traço e no máximo 3 níveis de pasta)`);
      if (nome.startsWith('ts_sistem_x') && !nome.endsWith('.html')) throw new Erro('O HTML do sistema precisa se chamar ts_sistem_x*.html');
    }
    const k = role + '/' + nome;
    if (vistos.has(k)) throw new Erro(`Arquivo repetido: ${k}`);
    vistos.add(k);
    out.push({ role, name: nome, sha256: sha, tamanho: Number(f.size) || 0 });
  }
  return out;
}
async function versaoAtiva() {
  const d = await rest('GET', 'deploys?select=version_name,created_at,status&order=created_at.desc&limit=50');
  let max = null;
  for (const x of d) if (!max || verCmp(x.version_name, max) > 0) max = x.version_name;
  const ativa = d.find((x) => x.status === 'active');
  return { ativa: ativa?.version_name || null, maior: max };
}
async function validarVersao(versao, { exigirMaior = true } = {}) {
  versao = String(versao || '').trim();
  if (!/^\d+(\.\d+){0,3}$/.test(versao)) throw new Erro('Versão inválida. Use números separados por ponto, ex.: 6.1.1');
  const v = await versaoAtiva();
  if (exigirMaior) for (const ref of [v.ativa, v.maior]) if (ref && verCmp(versao, ref) <= 0) throw new Erro(`A versão ${versao} precisa ser MAIOR que a atual (${ref}). Os clientes só atualizam para versões maiores.`, 409);
  return { versao, atual: v.ativa };
}
function montarPayload(versao, notas, arquivos) {
  return { version: versao, released: agoraBR(), notes: clean(notas, 2000),
    files: arquivos.map((f) => ({ role: f.role, name: f.name, sha256: f.sha256, url: urlPublica(versao, f.role, f.name) })) };
}
A.atualizar_simular = async (b) => {
  const v = await validarVersao(b.versao, { exigirMaior: false });
  let aviso = null;
  try { await validarVersao(b.versao); } catch (e) { aviso = e.message; }
  const arquivos = validarArquivos(b.arquivos);
  const payload = montarPayload(v.versao, b.notas, arquivos);
  let manifest = null, erro_assinatura = null, chave_publica = null;
  try { const s = assinar(payload); manifest = { payload, sig: s.sig }; chave_publica = s.pub; } catch (e) { erro_assinatura = e.message; manifest = { payload, sig: null }; }
  return { simulacao: true, manifest, aviso_versao: aviso, erro_assinatura, chave_publica, versao_atual: v.atual };
};
/** devolve URLs assinadas para o navegador enviar cada arquivo direto ao Storage (sem o limite de 6 MB da função) */
A.atualizar_urls = async (b) => {
  const { versao } = await validarVersao(b.versao);
  const arquivos = validarArquivos(b.arquivos);
  const out = [];
  for (const f of arquivos) {
    const caminho = `releases/${versao}/${f.role}/${f.name}`;
    precisaSupabase();
    const r = await fetch(`${SUPA()}/storage/v1/object/upload/sign/${BUCKET}/${pyQuote(caminho)}`, { method: 'POST', headers: hdr({ 'Content-Type': 'application/json', 'x-upsert': 'true' }), body: '{}' });
    const d = await lerResp(r);
    if (!r.ok || !d?.url) throw new Erro(`Não consegui o link de envio de ${f.name}: ${r.status} ${clean(JSON.stringify(d), 200)}`, 502);
    let url = String(d.url);
    if (!/^https?:/.test(url)) url = url.startsWith('/storage') ? SUPA() + url : SUPA() + '/storage/v1' + (url.startsWith('/') ? url : '/' + url);
    out.push({ role: f.role, name: f.name, url_envio: url });
  }
  return { urls: out };
};
/** alternativa para arquivos pequenos (até ~3 MB): o navegador manda em base64 e a função envia */
A.atualizar_enviar_b64 = async (b) => {
  const { versao } = await validarVersao(b.versao);
  const [f] = validarArquivos([{ role: b.role, name: b.name, sha256: b.sha256 }]);
  const buf = Buffer.from(String(b.b64 || ''), 'base64');
  if (!buf.length) throw new Erro('Arquivo vazio');
  if (buf.length > 4.5 * 1024 * 1024) throw new Erro('Arquivo grande demais para este método (use o envio direto).', 413);
  if (crypto.createHash('sha256').update(buf).digest('hex') !== f.sha256) throw new Erro('SHA-256 não confere com o arquivo recebido', 400);
  await storageUpload(`releases/${versao}/${f.role}/${f.name}`, buf, 'application/octet-stream');
  return { ok: true };
};
async function conferirNoStorage(versao, f) {
  const url = urlPublica(versao, f.role, f.name);
  let r;
  try { r = await fetch(url, { method: 'GET', headers: { 'Cache-Control': 'no-cache' } }); } catch (e) { throw new Erro(`Não consegui conferir ${f.name} no Storage: ${e.message}`, 502); }
  if (!r.ok) throw new Erro(`O arquivo ${f.role}/${f.name} não está no Storage (${r.status}). Envie de novo.`, 409);
  const len = Number(r.headers.get('content-length') || 0);
  if (len && len > 40 * 1024 * 1024) { try { await r.body?.cancel(); } catch {} return 'tamanho grande: conferido só a existência'; }
  const h = crypto.createHash('sha256'); const buf = Buffer.from(await r.arrayBuffer()); h.update(buf);
  if (h.digest('hex') !== f.sha256) throw new Erro(`O arquivo ${f.name} no Storage não confere com o SHA-256 enviado (upload corrompido ou cache). Envie de novo.`, 409);
  return 'ok';
}
A.atualizar_publicar = async (b) => {
  const { versao } = await validarVersao(b.versao);
  const arquivos = validarArquivos(b.arquivos);
  const payload = montarPayload(versao, b.notas, arquivos);
  const { sig } = assinar(payload);                                    // falha cedo se a chave estiver errada
  for (const f of arquivos) await conferirNoStorage(versao, f);        // só anuncia o que já está no ar
  const manifest = { payload, sig };
  await storageUpload('manifest.json', Buffer.from(pyDumps(manifest), 'utf8'), 'application/json', 'max-age=60');   // manifesto POR ÚLTIMO
  let aviso = null;
  try {
    await rest('PATCH', 'deploys?status=eq.active', { body: { status: 'superseded' }, prefer: 'return=minimal' });
    await rest('POST', 'deploys', { body: { version_name: versao, notes: clean(b.notas, 2000), status: 'active',
      app_py_url: payload.files.find((x) => x.role === 'app')?.url || null, templates_urls: payload.files.filter((x) => x.role === 'template').map((x) => x.url) }, prefer: 'return=minimal' });
  } catch (e) { aviso = 'Manifesto publicado, mas o histórico (deploys) não foi gravado: ' + e.message; }
  return { ok: true, versao, manifest, aviso };
};
A.deploys = async () => ({ deploys: await rest('GET', 'deploys?select=*&order=created_at.desc&limit=50') });

// ---- códigos
const ALF = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
A.codigos_listar = async () => ({ codigos: await rest('GET', 'tsx_codes?select=*&order=created_at.desc&limit=300') });
A.codigos_gerar = async (b) => {
  const kind = b.tipo === 'reset' ? 'reset' : 'license';
  const qtd = Math.floor(Number(b.qtd) || 0);
  if (qtd < 1 || qtd > 100) throw new Erro('Quantidade deve ser de 1 a 100');
  let dias = null;
  if (kind === 'license') { dias = Math.floor(Number(b.dias) || 0); if (dias < 1 || dias > 3650) throw new Erro('Dias deve ser de 1 a 3650'); }
  const linhas = [], usados = new Set();
  while (linhas.length < qtd) {
    let c = kind === 'license' ? 'TS' : 'RS';
    for (let i = 0; i < 8; i++) c += ALF[crypto.randomInt(ALF.length)];
    if (usados.has(c)) continue; usados.add(c);
    linhas.push({ code: c, kind, days: dias });
  }
  await rest('POST', 'tsx_codes', { body: linhas, prefer: 'return=minimal' });
  return { codigos: linhas };
};

// ---- pagamentos
A.pagamentos = async () => ({ pagamentos: await rest('GET', 'tsx_payments?select=*&order=created_at.desc&limit=500') });

// ---- Mercado Pago
const MP = 'https://api.mercadopago.com';
const WEBHOOK = () => `${SUPA()}/functions/v1/mp-mensalidade`;
async function mp(method, path, body) {
  const t = env('MP_ACCESS_TOKEN');
  if (!t) throw new Erro('Falta a variável MP_ACCESS_TOKEN no Netlify (Access Token do Mercado Pago).', 500);
  let r;
  try { r = await fetch(MP + path, { method, headers: { Authorization: 'Bearer ' + t, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined }); }
  catch (e) { throw new Erro('Não consegui falar com o Mercado Pago: ' + e.message, 502); }
  const d = await lerResp(r);
  if (!r.ok) throw new Erro('Mercado Pago recusou (' + r.status + '): ' + clean(d?.message || d?.error || JSON.stringify(d), 200), 502);
  return d;
}
A.mp_testar_token = async () => {
  const d = await mp('GET', '/users/me');
  return { ok: true, token: mask(env('MP_ACCESS_TOKEN')), conta: { id: d.id, apelido: d.nickname, email: d.email, pais: d.site_id || d.country_id, nome: [d.first_name, d.last_name].filter(Boolean).join(' ') },
    modo: /^TEST-/.test(env('MP_ACCESS_TOKEN')) ? 'teste' : 'produção' };
};
A.mp_cobranca_teste = async () => {
  const ref = 'TESTE-' + crypto.randomBytes(6).toString('hex').toUpperCase();
  const d = await mp('POST', '/checkout/preferences', { items: [{ title: 'TS SISTEM X - cobrança de teste', quantity: 1, unit_price: 1, currency_id: 'BRL' }], external_reference: ref, statement_descriptor: 'TSSISTEMX' });
  return { ok: true, ref, valor: 1, init_point: d.init_point, sandbox_init_point: d.sandbox_init_point || null, preference_id: d.id };
};
A.mp_status = async () => {
  const token = env('MP_ACCESS_TOKEN');
  const out = { token: { configurado: !!token, mascarado: mask(token) }, webhook_url: WEBHOOK(), edge: { ok: false, status: null, ms: null, erro: null } };
  const t0 = Date.now();
  try {
    const r = await fetch(WEBHOOK(), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action: 'list', instance: 'x' }) });
    out.edge.status = r.status; out.edge.ok = r.status === 200; out.edge.ms = Date.now() - t0;
    if (!out.edge.ok) out.edge.erro = clean(await r.text(), 200);
  } catch (e) { out.edge.erro = e.message; out.edge.ms = Date.now() - t0; }
  return out;
};

// ---------------------------------------------------------------- entrada
export default async (req) => {
  if (req.method === 'OPTIONS') return json({ ok: true });
  try {
    let b = {};
    if (req.method === 'GET') b = Object.fromEntries(new URL(req.url).searchParams);
    else if (req.method === 'POST') { try { b = await req.json(); } catch { throw new Erro('Corpo da requisição não é um JSON válido'); } }
    else throw new Erro('Método não permitido', 405);
    const acao = String(b?.acao || '');
    if (!acao) throw new Erro('Informe a ação (acao)');
    const fn = Object.prototype.hasOwnProperty.call(A, acao) ? A[acao] : null;
    if (!fn) throw new Erro('Ação desconhecida: ' + acao, 404);
    if (acao !== 'ping' && !autorizado(req)) throw new Erro('Chave do painel incorreta ou ausente.', 401);
    return json(await fn(b));
  } catch (e) {
    const status = e instanceof Erro ? e.status : 500;
    if (!(e instanceof Erro)) console.error(e);
    return json({ erro: e instanceof Erro ? e.message : 'Erro interno: ' + (e?.message || e), ...(e?.extra ? { detalhe: e.extra } : {}) }, status);
  }
};
