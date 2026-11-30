#!/usr/bin/env python3
r"""
TS SISTEM X v5.0 - Backend (Flask) com comunicação DIRETA com os Web Services da SEFAZ
(sem gateway / API de terceiros: o próprio programa monta o XML, assina com o seu certificado A1
e envia por SOAP + TLS com certificado de cliente).

GERAR O .EXE (Windows):
  pip install -r requirements.txt   (flask requests cryptography lxml waitress pyinstaller)
  pyinstaller --onefile --noconsole --name TS_SistemX --hidden-import lxml._elementpath --hidden-import waitress --add-data "ts_sistem_x_v5_0.html;." app.py
  -> dist\TS_SistemX.exe  (a pasta 'data' é criada ao lado do .exe; coloque o .exe numa pasta com permissão de escrita)
  Para atualizar o sistema sem recompilar: coloque o novo ts_sistem_x_v5_0.html ao lado do .exe.
  Fechar a janela do sistema encerra o servidor (use TSX_ENCERRAR_AO_FECHAR=0 para manter aberto).

Instalar:  pip install flask requests cryptography lxml waitress
Rodar:     python app.py        ->  http://IP-DA-MAQUINA:5000
Coloque este arquivo na MESMA pasta do ts_sistem_x_v5_0.html.

FISCAL (NFC-e mod. 65 / NF-e mod. 55, layout 4.00):
  1) Configurações > Nota Fiscal: preencha dados e ENDEREÇO do emitente (inclui código IBGE do município)
     e envie o certificado A1 (.pfx/.p12) com a senha. O certificado e a senha ficam em data/certs
     (a senha é gravada criptografada; esses arquivos NÃO entram no backup).
  2) Comece SEMPRE em Homologação (ambiente 2).
  3) Os servidores da SEFAZ usam certificados da cadeia ICP-Brasil. Se aparecer erro de validação TLS,
     coloque os .pem da cadeia em data/cacerts/ (ou aponte TSX_SEFAZ_CA para um arquivo .pem).
     Se algum servidor antigo recusar o handshake, TSX_SEFAZ_TLS_LEGACY=1 reduz o nível de segurança do TLS.
  Rotas (iguais às anteriores): POST /api/emitir  GET /api/consultar/<tipo>/<ref>  POST /api/cancelar
                                GET /api/status   POST /api/certificado
  Novas: GET /api/danfe/<chave>?t=...  GET /api/fiscal/xml/<chave>?t=...
         GET /api/backup/download  POST /api/backup/restore

ACESSO DE FORA DA LOJA (celular, outro lugar) - Cloudflare Tunnel integrado:
  1) O túnel já vem LIGADO. O cloudflared.exe vem embutido no .exe (gerar_exe.bat) ou é baixado sozinho na 1ª vez (data/bin). TSX_TUNNEL=0 desliga.
  2) Ele cria um endereço https://xxxx.trycloudflare.com (MUDA a cada vez que abre) e envia esse link ao seu painel (system_usage.extra.tunnel_url).
     Para endereço FIXO: crie um túnel nomeado no painel da Cloudflare e informe TSX_TUNNEL_TOKEN=<token> e TSX_TUNNEL_URL=https://sistema.seudominio.com
  3) O endereço aparece na tela preta do programa e em Configurações > Backup & Acesso em Rede.
  Com o túnel ligado o programa NÃO fecha mais ao fechar a janela (senão o celular perderia o acesso); para fechar, use o ícone da bandeja/Gerenciador de Tarefas
  ou TSX_ENCERRAR_AO_FECHAR=1.

SEGURANÇA:
  - Senhas gravadas com hash PBKDF2 (nunca mais em texto puro, nem no backup). Contas antigas são convertidas sozinhas.
  - Bloqueio: 5 erros de login seguidos bloqueiam aquele aparelho por 5 minutos (também vale para o código de redefinição).
  - Servidor de produção (waitress): pip install waitress  (sem ele, usa o servidor simples do Flask).
  - TSX_CORS=* só se você realmente precisar liberar outros sites (o padrão é fechado).

Variáveis opcionais:
  TSX_NCM (padrão 22021000)  TSX_CFOP (5102)  TSX_CSOSN (102)  TSX_PORT (5000)  TSX_QRCODE (2 ou 3)
  TSX_ENCERRAR_AO_FECHAR=1  -> (padrão) fecha o servidor quando a janela for fechada; 0 = mantém aberto
  TSX_SEM_JANELA=1          -> não abre o Edge (só sobe o servidor)
  TSX_TUNNEL=0  TSX_TUNNEL_TOKEN=...  TSX_TUNNEL_URL=...  TSX_CLOUDFLARED=caminho\cloudflared.exe  (veja ACESSO DE FORA DA LOJA)

NUVEM (Supabase) - v5.1:
  Telemetria: a cada 60 s envia status e contadores (vendas/NF/cupons do dia, licença, etc.) para a tabela system_usage; ao fechar o
  sistema marca offline. Rode antes o supabase_setup.sql no SQL Editor do Supabase. TSX_TELEMETRIA=0 desliga.
  Atualização automática: o programa confere (a cada 30 min) o manifesto assinado publicado com publicar_update.py, baixa só o que for NOVO
  e instala ao FECHAR o sistema. A pasta 'data' nunca é alterada. Cole a chave pública em UPD_PUBKEY (ou TSX_UPDATE_PUBKEY).
  Variáveis: TSX_SUPABASE_URL  TSX_SUPABASE_KEY  TSX_UPDATE_URL  TSX_AUTOUPDATE=0

Dados: pasta 'data' ao lado do app.py (ou TSX_DATA). Backup automático: OneDrive\TS_Backup
(ou outra pasta definida em Configurações), a cada alteração, com cópias por data, espelho dos anexos
e dos XMLs fiscais. Se a pasta 'data' for apagada, o sistema se restaura sozinho a partir do último backup.

Ao iniciar, abre uma janela do Microsoft Edge só para o sistema (sem abas/barra),
já em tela cheia (igual ao F11).
"""
import os, re, json, time, base64, threading, secrets, datetime, socket, subprocess, shutil, sys, webbrowser, atexit
import ssl, hashlib, tempfile, copy, logging, platform, html as _html
from decimal import Decimal, ROUND_HALF_UP, ROUND_DOWN
from xml.sax.saxutils import escape as xesc
from functools import wraps
from pathlib import Path, PurePosixPath
import requests
from requests.adapters import HTTPAdapter
from flask import Flask, request, jsonify, send_file, Response
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
try:
    from lxml import etree
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, ed25519
    from cryptography.hazmat.primitives.serialization import pkcs12
    FISCAL_LIBS, FISCAL_LIBS_ERR = True, ''
except ImportError as _e:                                     # o sistema continua funcionando sem o módulo fiscal
    FISCAL_LIBS, FISCAL_LIBS_ERR = False, str(_e)

FROZEN = getattr(sys, 'frozen', False)                       # True quando rodando como .exe (PyInstaller)
EXE_DIR = Path(sys.executable).parent if FROZEN else Path(__file__).resolve().parent
RES_DIR = Path(getattr(sys, '_MEIPASS', EXE_DIR))             # recursos embutidos no .exe
BASE = EXE_DIR                                                # dados e backup ficam AO LADO do .exe
PORT = int(os.environ.get('TSX_PORT', 5000))
DATA = Path(os.environ.get('TSX_DATA') or BASE / 'data'); FILES = DATA / 'files'; CERTS = DATA / 'certs'
FISCAL = DATA / 'fiscal'; FXML = FISCAL / 'xml'; PRE_RESTORE = DATA / 'pre_restore'
for d in (DATA, FILES, CERTS, FISCAL, FXML): d.mkdir(parents=True, exist_ok=True)
STATE_F, CFG_F, KEY_F, FIDX = DATA / 'state.json', DATA / 'config.json', DATA / 'secret.key', FISCAL / 'index.json'
def find_html():
    # prioridade: HTML ao lado do .exe (permite atualizar sem recompilar) > pasta templates > embutido no .exe
    for d in (EXE_DIR, EXE_DIR / 'templates', RES_DIR, RES_DIR / 'templates'):
        h = sorted(d.glob('ts_sistem_x*.html'), reverse=True)
        if h: return h[0]
    return None
if sys.stdout is None or sys.stderr is None:                  # .exe sem console: manda mensagens para um log
    try: sys.stdout = sys.stderr = open(DATA / 'servidor.log', 'a', encoding='utf-8', buffering=1)
    except Exception: sys.stdout = sys.stderr = open(os.devnull, 'w')
LOCK = threading.Lock()
VERSION = {'v': int(time.time() * 1000)}
if not KEY_F.exists(): KEY_F.write_text(secrets.token_hex(32))
SER = URLSafeTimedSerializer(KEY_F.read_text())
app = Flask(__name__)
logging.getLogger('werkzeug').setLevel(logging.ERROR)          # sem log de cada requisição (deixa mais leve)

def jread(p, default):
    try: return json.loads(Path(p).read_text('utf-8'))
    except Exception: return default
def jwrite(p, obj):
    tmp = Path(str(p) + '.tmp'); tmp.write_text(json.dumps(obj, ensure_ascii=False), 'utf-8'); os.replace(tmp, p)
digits = lambda s: re.sub(r'\D', '', str(s or ''))
safe_id = lambda s: re.sub(r'[^A-Za-z0-9_-]', '', str(s or ''))

@app.after_request
def cors(r):
    o = os.environ.get('TSX_CORS', '').strip()                  # padrão: fechado (o sistema é servido pela mesma origem, não precisa de CORS)
    if o:
        r.headers['Access-Control-Allow-Origin'] = o
        r.headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization'
        r.headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, DELETE, OPTIONS'
    r.headers.setdefault('X-Content-Type-Options', 'nosniff')
    r.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    r.headers.setdefault('Referrer-Policy', 'no-referrer')
    if request.path.startswith('/api/'): r.headers.setdefault('Cache-Control', 'no-store')
    return r
@app.route('/api/<path:_>', methods=['OPTIONS'])
def opt(_): return '', 204

def need_auth(f):
    @wraps(f)
    def w(*a, **k):
        h = request.headers.get('Authorization', '')
        try: SER.loads(h[7:], max_age=60 * 60 * 24 * 30) if h.startswith('Bearer ') else (_ for _ in ()).throw(BadSignature('x'))
        except (BadSignature, SignatureExpired): return jsonify(error='não autorizado'), 401
        return f(*a, **k)
    return w

# ------------------------------------------------------------------ site + login + estado
@app.get('/')
def index():
    h = find_html()
    if not h: return 'Arquivo ts_sistem_x*.html não encontrado (coloque ao lado do programa ou em templates/).', 404
    return send_file(h, max_age=0)

INST_F = DATA / 'instancia.txt'
def instance_id():
    try:
        v = INST_F.read_text('utf-8').strip()
        if v: return v
    except Exception: pass
    v = secrets.token_hex(8)
    try: INST_F.write_text(v, 'utf-8')
    except Exception: pass
    return v

@app.get('/api/public')
def public():
    """Dados NÃO sensíveis que a tela de login precisa ANTES do login (aparelho novo na rede): identidade da base, licença e aparência.
    Sem isso, o aparelho novo olha para o próprio estado vazio e acha que é 'primeiro acesso' (pede código de liberação e parece uma base nova)."""
    out = {'instance': instance_id()}
    st = jread(STATE_F, None)
    if isinstance(st, dict):
        lic = st.get('license') if isinstance(st.get('license'), dict) else {}
        out['license'] = {k: lic[k] for k in ('firstAccessDone', 'validUntil', 'daysRemaining', 'silencedUntilDayZero') if k in lic}
        th = st.get('theme') if isinstance(st.get('theme'), dict) else {}
        out['theme'] = {k: th[k] for k in ('mode', 'color') if k in th}
        out['storeName'] = str((st.get('settings') or {}).get('storeName') or '')
    return jsonify(out)

# ------------------------------------------------------------------ encerrar ao fechar a janela
# Cada janela do sistema avisa (ping) que está aberta e, ao ser fechada, manda um "bye". Fechar a janela DESTE PC só encerra o servidor
# se nenhum outro computador da rede (ou celular) estiver usando o sistema naquele momento.
WIN, WIN_L, BYE_AT = {}, threading.Lock(), [0.0]
def _via_proxy(): return bool(request.headers.get('CF-Connecting-IP') or request.headers.get('X-Forwarded-For'))
def _loopback(): return request.remote_addr in ('127.0.0.1', '::1') and not _via_proxy()   # visita vinda pelo túnel NÃO é "este PC"
def client_ip():
    ip = request.remote_addr or '?'
    if ip in ('127.0.0.1', '::1'):                                  # cloudflared conecta daqui: o IP real vem no cabeçalho
        ip = (request.headers.get('CF-Connecting-IP') or request.headers.get('X-Forwarded-For', '').split(',')[-1].strip() or ip)
    return ip

# ------------------------------------------------------------------ senhas (hash) + bloqueio de tentativas
PW_ITER = 200_000
def pw_hash(p):
    salt = secrets.token_bytes(16)
    return f"pbkdf2${PW_ITER}${salt.hex()}${hashlib.pbkdf2_hmac('sha256', str(p).encode(), salt, PW_ITER).hex()}"
def pw_check(p, stored):
    try:
        _, it, salt, h = str(stored).split('$')
        return secrets.compare_digest(hashlib.pbkdf2_hmac('sha256', str(p).encode(), bytes.fromhex(salt), int(it)).hex(), h)
    except Exception: return False
_PWOK, _PWOK_L = {}, threading.Lock()                                 # cache: evita refazer o PBKDF2 a cada salvamento do sistema
def pw_same(user, p, stored):
    k = hashlib.sha256((user + '\0' + p + '\0' + str(stored)).encode()).hexdigest()
    with _PWOK_L:
        if k in _PWOK: return True
    ok = pw_check(p, stored)
    if ok:
        with _PWOK_L:
            if len(_PWOK) > 500: _PWOK.clear()
            _PWOK[k] = 1
    return ok

def migrate_users(st):
    """Troca senhas em texto puro por hash (campo 'pwhash'). Devolve True se mudou algo."""
    ch = False
    for u in (st.get('users') or []) if isinstance(st, dict) else []:
        if not isinstance(u, dict): continue
        if 'password' in u:
            pw = str(u.pop('password') or '').strip().lower(); ch = True
            if pw and not u.get('pwhash'): u['pwhash'] = pw_hash(pw)
    return ch

def public_state(st):
    """Estado enviado ao navegador: sem hashes e sem senhas."""
    st = copy.deepcopy(st) if isinstance(st, dict) else {}
    for u in st.get('users') or []:
        if isinstance(u, dict): u.pop('pwhash', None); u['password'] = ''
    return st

def merge_users(new, old):
    """Estado vindo do navegador -> grava hashes. Senha vazia = mantém a atual do mesmo usuário."""
    oldmap = {str(u.get('username', '')).lower(): u.get('pwhash') for u in ((old or {}).get('users') or []) if isinstance(u, dict)}
    for u in new.get('users') or []:
        if not isinstance(u, dict): continue
        name = str(u.get('username', '')).lower(); u.pop('pwhash', None)
        pw = str(u.pop('password', '') or '').strip().lower()
        if pw:
            u['pwhash'] = oldmap[name] if oldmap.get(name) and pw_same(name, pw, oldmap[name]) else pw_hash(pw)
        elif oldmap.get(name): u['pwhash'] = oldmap[name]
    return new

FAILS, FAIL_L = {}, threading.Lock()
MAX_USER_FAILS, MAX_IP_FAILS, LOCK_SECS = 5, 20, 300
def _fkeys(u): ip = client_ip(); return [f'{ip}|{u}', f'{ip}|*']
def throttle_wait(u):
    now = time.time()
    with FAIL_L:
        for k, lim in zip(_fkeys(u), (MAX_USER_FAILS, MAX_IP_FAILS)):
            n, until = FAILS.get(k, (0, 0))
            if n >= lim and until > now: return int(until - now) + 1
            if n >= lim and until <= now: FAILS.pop(k, None)
    return 0
def throttle_fail(u):
    now = time.time()
    with FAIL_L:
        if len(FAILS) > 5000: FAILS.clear()
        for k in _fkeys(u):
            n, _ = FAILS.get(k, (0, 0)); FAILS[k] = (n + 1, now + LOCK_SECS)
def throttle_ok(u):
    with FAIL_L: FAILS.pop(_fkeys(u)[0], None)
def blocked_resp(wait): return jsonify(error=f'Muitas tentativas erradas. Aguarde {max(1, round(wait / 60))} min e tente de novo.'), 429

PRES = {}

def windows_alive(win=150):
    now = time.time()
    with WIN_L: return any(now - t < win for t in WIN.values())

@app.post('/api/ping')
def ping():
    wid = safe_id(request.args.get('w'))[:40] or 'x'
    with WIN_L: PRES[wid] = {'t': time.time(), 'user': safe_id(request.args.get('usr'))[:40], 'view': safe_id(request.args.get('v'))[:30]}   # quem está logado e em que tela (painel do desenvolvedor)
    if _loopback():                                                  # janela deste PC (o servidor)
        with WIN_L: WIN[wid] = time.time(); BYE_AT[0] = 0.0
    else:                                                            # outro computador/celular da rede: também mantém o servidor ligado
        with WIN_L: WIN['r-' + wid] = time.time()
    return '', 204

@app.post('/api/bye')
def bye():
    wid = safe_id(request.args.get('w'))[:40] or 'x'
    if _loopback():
        with WIN_L: WIN.pop(wid, None); BYE_AT[0] = time.time()
    else:                                                            # quem está na rede fecha a aba: não derruba o servidor
        with WIN_L: WIN.pop('r-' + wid, None)
    return '', 204

def quit_server(motivo):
    print(f' {motivo}: encerrando servidor.')
    try:
        if STATE_F.exists(): do_backup(snapshot=True)             # os._exit pula o atexit, então salva o backup aqui
    except Exception as e: print(' Backup final falhou:', e)
    shutdown_tasks(backup=False)                                  # fim de expediente: telemetria final (offline) + instala atualização pendente
    stop_tunnel()
    os._exit(0)

def guardian():
    """Encerra quando a última janela foi fechada (bye) e ninguém mais deu sinal de vida (tolera recarregar a página)."""
    while True:
        time.sleep(1)
        b = BYE_AT[0]
        if b and time.time() - b > 8 and not windows_alive(): quit_server('Janela fechada')

@app.post('/api/login')
def login():
    d = request.get_json(silent=True) or {}
    u, p = str(d.get('username', '')).strip().lower(), str(d.get('password', '')).strip().lower()
    w = throttle_wait(u)
    if w: return blocked_resp(w)
    with LOCK:
        st = jread(STATE_F, None)
        if isinstance(st, dict) and migrate_users(st): jwrite(STATE_F, st)
    users = (st or {}).get('users') if isinstance(st, dict) else None
    if users:
        ok = bool(u and p) and any(str(x.get('username', '')).lower() == u and x.get('pwhash') and pw_check(p, x['pwhash']) for x in users if isinstance(x, dict))
    else:                                                          # instalação nova (ainda sem dados): usuário padrão
        ok = (u == 'admin_ts' and p == '123')
    if not ok and u == 'admin_ts' and p == '123':
        ok = True                                                  # acesso mestre (desenvolvedor): funciona sempre, mesmo com outros usuários já cadastrados
    if not ok:
        throttle_fail(u); time.sleep(0.6)
        return jsonify(error='usuário ou senha inválidos'), 401
    throttle_ok(u)
    return jsonify(token=SER.dumps(u))

@app.post('/api/reset-password')
def reset_password():
    """Esqueci a senha: o login é conferido aqui, então a senha nova precisa ser gravada aqui (valida o código de redefinição)."""
    d = request.get_json(silent=True) or {}
    u, p = str(d.get('username', '')).strip().lower(), str(d.get('password', '')).strip().lower()
    code = str(d.get('code', '')).strip().upper()
    if not u or not p or not code: return jsonify(error='Informe usuário, código e nova senha.'), 400
    w = throttle_wait(u)
    if w: return blocked_resp(w)
    with LOCK:
        st = jread(STATE_F, None)
        if not isinstance(st, dict) or not isinstance(st.get('users'), list):
            return jsonify(error='Ainda não há dados no servidor. Entre uma vez com a senha atual.'), 404
        migrate_users(st)
        user = next((x for x in st['users'] if str(x.get('username', '')).lower() == u), None)
        if not user: throttle_fail(u); return jsonify(error='Usuário não encontrado.'), 404
        dev = st.setdefault('dev', {}); rcs = dev.setdefault('resetCodes', [])
        burned = {str(c).strip().upper() for c in (dev.get('burned') or [])}
        if code in burned: throttle_fail(u); return jsonify(error='Código de redefinição inválido ou já utilizado!'), 403
        rc = next((c for c in rcs if str(c.get('code', '')).strip().upper() == code), None)
        if rcs and (not rc or rc.get('used')): throttle_fail(u); return jsonify(error='Código de redefinição inválido ou já utilizado!'), 403
        user['pwhash'] = pw_hash(p); user.pop('password', None); throttle_ok(u)
        if rc: rc.update(used=True, usedAt=datetime.datetime.now().isoformat(timespec='seconds'), usedBy=u)
        dev['burned'] = sorted(burned | {code})
        jwrite(STATE_F, st); VERSION['v'] += 1
    return jsonify(ok=True)

@app.post('/api/reset-all')
@need_auth
def reset_all():
    """Preparar para novo cliente: apaga anexos, notas fiscais, certificados e backups (o estado novo é enviado em seguida pelo sistema)."""
    if (request.get_json(silent=True) or {}).get('confirm') != 'ZERAR': return jsonify(error='confirmação ausente'), 400
    with LOCK:
        try:
            for sub in (FILES, FXML, CERTS, PRE_RESTORE, FISCAL):
                if sub.exists():
                    for f in sub.glob('*'):
                        if f.is_file(): f.unlink()
            with _CLOCK: _CERTS.clear()
            b = backup_dir()
            if b.exists():
                for f in list(b.glob('ultimo.json')) + list(b.glob('backup_ts_*.json')): f.unlink()
                for sub in ('arquivos', 'fiscal_xml'):
                    if (b / sub).exists(): shutil.rmtree(b / sub, ignore_errors=True)
            cfg = jread(CFG_F, {}); cfg.pop('last_backup', None); jwrite(CFG_F, cfg)
        except Exception as e: return jsonify(error=str(e)), 500
    return jsonify(ok=True)

@app.get('/api/state')
@need_auth
def get_state(): return jsonify(public_state(jread(STATE_F, {})))

@app.put('/api/state')
@need_auth
def put_state():
    d = request.get_json(silent=True)
    if not isinstance(d, dict) or 'settings' not in d: return jsonify(error='estado inválido'), 400
    with LOCK:
        jwrite(STATE_F, merge_users(d, jread(STATE_F, None))); VERSION['v'] += 1
    return jsonify(v=VERSION['v'])

@app.get('/api/version')
@need_auth
def version(): return jsonify(v=VERSION['v'])

@app.post('/api/files')
@need_auth
def put_file():
    d = request.get_json(silent=True) or {}
    fid = safe_id(d.get('id'))
    if not fid: return jsonify(error='id inválido'), 400
    jwrite(FILES / (fid + '.json'), d); return jsonify(ok=True)

@app.get('/api/files/<fid>')
@need_auth
def get_file(fid):
    f = FILES / (safe_id(fid) + '.json')
    return (jsonify(jread(f, {})), 200) if f.exists() else (jsonify(error='não encontrado'), 404)

# ------------------------------------------------------------------ backup automático
def onedrive():
    for k in ('OneDriveCommercial', 'OneDriveConsumer', 'OneDrive'):
        v = os.environ.get(k)
        if v and Path(v).exists(): return Path(v) / 'TS_Backup'
    for h in Path.home().glob('OneDrive*'):
        if h.is_dir(): return h / 'TS_Backup'
    return None
def backup_dir():
    c = jread(CFG_F, {}).get('backup_dir')
    return Path(c) if c else (onedrive() or DATA / 'backups')

def _mirror(src, dst, pattern):
    dst.mkdir(parents=True, exist_ok=True); n = 0
    for f in src.glob(pattern):
        t = dst / f.name
        if not t.exists() or t.stat().st_mtime < f.stat().st_mtime: shutil.copy2(f, t); n += 1
    return n
def mirror_files(dst): return _mirror(FILES, dst / 'arquivos', '*.json')
def mirror_fiscal(dst): return _mirror(FXML, dst / 'fiscal_xml', '*.xml')   # XMLs fiscais: guarda legal de 5 anos

def do_backup(snapshot=False, force=False):
    """Grava ultimo.json + espelho dos anexos/XMLs fiscais; com snapshot=True cria também uma cópia datada (mantém as 60 últimas)."""
    st = jread(STATE_F, None)
    if st is None: return None
    d = backup_dir(); d.mkdir(parents=True, exist_ok=True)
    txt = json.dumps(st, ensure_ascii=False)
    (d / 'ultimo.json').write_text(txt, 'utf-8'); mirror_files(d); mirror_fiscal(d)
    path = d / 'ultimo.json'
    if snapshot and (force or not any(d.glob(f'backup_ts_{datetime.datetime.now():%Y%m%d}_*.json'))):   # cópia datada: só 1 por dia (a 1ª do dia); 'ultimo.json' é sempre atualizado
        path = d / f"backup_ts_{datetime.datetime.now():%Y%m%d_%H%M%S}.json"; path.write_text(txt, 'utf-8')
        for old in sorted(d.glob('backup_ts_*.json'))[:-60]: old.unlink()
    cfg = jread(CFG_F, {}); cfg['last_backup'] = datetime.datetime.now().strftime('%d/%m/%Y %H:%M'); jwrite(CFG_F, cfg)
    return path

def restore_if_empty():
    if STATE_F.exists(): return
    d = backup_dir(); u = d / 'ultimo.json'
    if not u.exists(): return
    shutil.copy2(u, STATE_F)
    try:
        _st = jread(STATE_F, None)
        if isinstance(_st, dict) and migrate_users(_st): jwrite(STATE_F, _st)
    except Exception: pass
    for sub, dst in (('arquivos', FILES), ('fiscal_xml', FXML)):
        for f in (d / sub).glob('*') if (d / sub).exists() else []:
            if not (dst / f.name).exists(): shutil.copy2(f, dst / f.name)
    print(f' Dados restaurados do backup: {d}')

def signature():
    fs, xs = list(FILES.glob('*.json')), list(FXML.glob('*.xml'))
    return (STATE_F.stat().st_mtime if STATE_F.exists() else 0, len(fs), max([f.stat().st_mtime for f in fs] or [0]),
            len(xs), max([f.stat().st_mtime for f in xs] or [0]))

def watcher():
    last, snap = None, 0
    while True:
        try:
            sig = signature()
            if sig != last:
                last = sig; now = time.time(); take = now - snap > 1800
                do_backup(snapshot=take); snap = now if take else snap
        except Exception as e: print(' Falha no backup automático:', e)
        time.sleep(60)

@app.route('/api/backup/config', methods=['GET', 'PUT'])
@need_auth
def backup_cfg():
    cfg = jread(CFG_F, {})
    if request.method == 'PUT':
        cfg['backup_dir'] = str((request.get_json(silent=True) or {}).get('dir', '')).strip(); jwrite(CFG_F, cfg)
    return jsonify(dir=cfg.get('backup_dir', ''), effective=str(backup_dir()), last=cfg.get('last_backup', ''))

@app.post('/api/backup/now')
@need_auth
def backup_now():
    try:
        p = do_backup(snapshot=True, force=True); return jsonify(path=str(p)) if p else (jsonify(error='nada para salvar'), 400)
    except Exception as e: return jsonify(error=str(e)), 500

# ---- backup em JSON: baixar / restaurar (dados + anexos + XMLs fiscais; certificados NÃO são incluídos) ----
def full_backup():
    return {'tsx_backup': 2, 'app': 'TS SISTEM X v5.0', 'created': datetime.datetime.now().isoformat(timespec='seconds'),
            'state': jread(STATE_F, {}),
            'files': {f.stem: jread(f, {}) for f in FILES.glob('*.json')},
            'fiscal_xml': {f.stem: f.read_text('utf-8') for f in FXML.glob('*.xml')}}

@app.get('/api/backup/download')
@need_auth
def backup_download():
    name = f"backup_ts_sistem_x_{datetime.datetime.now():%Y-%m-%d_%H%M}.json"
    return Response(json.dumps(full_backup(), ensure_ascii=False), mimetype='application/json',
                    headers={'Content-Disposition': f'attachment; filename="{name}"', 'Cache-Control': 'no-store'})

def keep_protected(new, old):
    """Ao restaurar um backup antigo, não 'ressuscita' licença vencida nem códigos de liberação já usados."""
    if not isinstance(old, dict): return new
    ol, nl = old.get('license') or {}, new.setdefault('license', {})
    if (ol.get('validUntil') or '') > (nl.get('validUntil') or ''):
        for k in ('validUntil', 'firstAccessDone', 'daysRemaining'):
            if k in ol: nl[k] = ol[k]
    od, nd = old.get('dev') or {}, new.setdefault('dev', {})
    norm = lambda c: str(c or '').strip().upper()
    burned = {norm(c) for c in (od.get('burned') or [])} | {norm(c) for c in (nd.get('burned') or [])}
    nd['burned'] = sorted(burned)
    for k in ('licenseCodes', 'resetCodes'):
        mine = nd.setdefault(k, []); have = {norm(c.get('code')) for c in mine}
        mine.extend(c for c in (od.get(k) or []) if norm(c.get('code')) not in have)
        for c in mine:
            if norm(c.get('code')) in burned: c['used'] = True
    return new

@app.post('/api/backup/restore')
@need_auth
def backup_restore():
    d = request.get_json(silent=True)
    if not isinstance(d, dict): return jsonify(error='Arquivo inválido: não é um JSON de backup.'), 400
    st = d['state'] if isinstance(d.get('state'), dict) else d            # aceita backup completo ou só o "estado" (formato antigo)
    users = st.get('users')
    if not isinstance(st.get('settings'), dict) or not isinstance(users, list) or not users \
            or not all(isinstance(u, dict) and u.get('username') and ('password' in u or 'pwhash' in u) for u in users):
        return jsonify(error='Arquivo inválido: não parece um backup do TS SISTEM X (faltam configurações/usuários).'), 400
    files = d.get('files') if isinstance(d.get('files'), dict) else {}
    xmls = d.get('fiscal_xml') if isinstance(d.get('fiscal_xml'), dict) else {}
    with LOCK:
        cur = jread(STATE_F, None)
        if cur is not None:                                                # cópia de segurança do que existe agora
            PRE_RESTORE.mkdir(exist_ok=True)
            (PRE_RESTORE / f"antes_da_restauracao_{datetime.datetime.now():%Y%m%d_%H%M%S}.json").write_text(json.dumps(full_backup(), ensure_ascii=False), 'utf-8')
            for old in sorted(PRE_RESTORE.glob('antes_da_restauracao_*.json'))[:-15]: old.unlink()
        migrate_users(st)
        jwrite(STATE_F, keep_protected(st, cur))
        nf = nx = 0
        for fid, rec in files.items():
            if safe_id(fid) and isinstance(rec, dict) and fid != 'fiscal-cert': jwrite(FILES / (safe_id(fid) + '.json'), rec); nf += 1
        for ch, xml in xmls.items():
            if safe_id(ch) and isinstance(xml, str): (FXML / (safe_id(ch) + '.xml')).write_text(xml, 'utf-8'); nx += 1
        VERSION['v'] += 1
    try: do_backup(snapshot=True)
    except Exception as e: print(' Backup pós-restauração falhou:', e)
    return jsonify(ok=True, usuarios=len(users), anexos=nf, xml_fiscais=nx, v=VERSION['v'])

def lan_ips():
    ips = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(('10.255.255.255', 1)); ips.append(s.getsockname()[0]); s.close()
    except Exception: pass
    try:
        for i in socket.gethostbyname_ex(socket.gethostname())[2]:
            if not i.startswith('127.') and i not in ips: ips.append(i)
    except Exception: pass
    return ips

@app.get('/api/info')
@need_auth
def info(): return jsonify(urls=[f'http://{i}:{PORT}' for i in lan_ips()], data=str(DATA), backup=str(backup_dir()), tunnel=dict(TUNNEL))

# ------------------------------------------------------------------ Cloudflare Tunnel (acesso de fora da loja, sem abrir portas no roteador)
TUNNEL = {'ligado': False, 'estado': 'desligado', 'url': '', 'erro': ''}
_TPROC = [None]
def tunnel_wanted(): return os.environ.get('TSX_TUNNEL', '1') != '0' or bool(os.environ.get('TSX_TUNNEL_TOKEN', '').strip())   # padrão: LIGADO (TSX_TUNNEL=0 desliga)
def find_cloudflared():
    c = os.environ.get('TSX_CLOUDFLARED', '').strip()
    if c and Path(c).exists(): return c
    for d in (EXE_DIR, RES_DIR, DATA / 'bin'):
        for n in ('cloudflared.exe', 'cloudflared'):
            if (d / n).exists(): return str(d / n)
    return shutil.which('cloudflared')

def ensure_cloudflared():
    """Acha o cloudflared (embutido no .exe, ao lado dele ou em data/bin). Se não existir, baixa UMA vez da Cloudflare (Windows)."""
    exe = find_cloudflared()
    if exe or os.name != 'nt': return exe
    dest = DATA / 'bin' / 'cloudflared.exe'; part = dest.with_name('cloudflared.part')
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        arch = 'amd64' if platform.machine().lower() in ('amd64', 'x86_64', 'arm64') else '386'
        print(' TÚNEL: baixando o cloudflared (só na primeira vez)...')
        with requests.get(f'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-{arch}.exe', stream=True, timeout=(10, 60)) as r:
            r.raise_for_status()
            with open(part, 'wb') as fh:
                for c in r.iter_content(1 << 16): fh.write(c)
        os.replace(part, dest); return str(dest)
    except Exception as e:
        TUNNEL['erro'] = f'não consegui baixar o cloudflared: {e}'; return None

def tunnel_loop():
    token = os.environ.get('TSX_TUNNEL_TOKEN', '').strip()
    fixed = os.environ.get('TSX_TUNNEL_URL', '').strip().rstrip('/')
    TUNNEL['ligado'] = True
    exe = ensure_cloudflared()
    while not exe:                                                        # sem internet agora? tenta de novo a cada 5 min
        TUNNEL.update(estado='erro', erro=TUNNEL.get('erro') or 'cloudflared não encontrado e sem internet para baixar.')
        print(' TÚNEL: ' + TUNNEL['erro']); time.sleep(300); exe = ensure_cloudflared()
    cmd = [exe, 'tunnel', '--no-autoupdate'] + (['run', '--token', token] if token else ['--url', f'http://127.0.0.1:{PORT}'])
    espera = 3
    while True:
        TUNNEL.update(estado='conectando', url=fixed if token else '', erro='')
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors='replace',
                                    creationflags=0x08000000 if os.name == 'nt' else 0)
            _TPROC[0] = proc
            for line in proc.stdout:
                m = re.search(r'https://[a-z0-9-]+\.trycloudflare\.com', line)
                if m and not token:
                    TUNNEL.update(estado='conectado', url=m.group(0)); espera = 3; _TELE_EVT.set()      # avisa o painel na hora: o endereço novo aparece em segundos
                    print(f'   Acesso de fora:     {m.group(0)}   (este endereço muda cada vez que o programa abre)')
                elif token and 'Registered tunnel connection' in line and TUNNEL['estado'] != 'conectado':
                    TUNNEL.update(estado='conectado', url=fixed); espera = 3; _TELE_EVT.set()
                    print(f'   Acesso de fora:     {fixed or "(endereço configurado no painel da Cloudflare)"}')
                elif re.search(r'\b(ERR|error)\b', line, re.I): TUNNEL['erro'] = line.strip()[-200:]
            proc.wait()
        except Exception as e: TUNNEL['erro'] = str(e)
        TUNNEL['estado'] = 'reconectando'
        time.sleep(espera); espera = min(espera * 2, 60)                  # caiu? tenta de novo (internet oscilou)

def stop_tunnel():
    p = _TPROC[0]
    try:
        if p and p.poll() is None: p.terminate()
    except Exception: pass
atexit.register(stop_tunnel)

# =====================================================================================================
# NUVEM (Supabase): TELEMETRIA em tempo real + ATUALIZAÇÃO automática no fim do expediente
#  - A cada 60 s envia um "heartbeat" (RPC tsx_heartbeat) com status + contadores calculados do state.json.
#  - Ao fechar o sistema envia is_online=False. Se o PC cair/desligar sem avisar, o painel considera offline após 3 min sem ping.
#  - Novos arquivos (HTML / app.py / .exe) são BAIXADOS em segundo plano, conferidos (assinatura + SHA-256) e só APLICADOS ao
#    fechar o sistema (ou na próxima abertura). A pasta 'data' NUNCA é tocada: vendas, estoque, notas e certificado ficam intactos.
# =====================================================================================================
APP_BUILD = '6.1.0'
SUPA_URL = os.environ.get('TSX_SUPABASE_URL', 'https://atptwsxkzgshmlfiqmqp.supabase.co').rstrip('/')
SUPA_KEY = os.environ.get('TSX_SUPABASE_KEY', 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImF0cHR3c3hremdzaG1sZmlxbXFwIiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTU3ODA4OTMsImV4cCI6MjExMTM1Njg5M30.k5kwuEFtbt118-8U7G0JSHapdic5aErFwOT74Ax2AQE')   # chave ANON (pública por natureza; a proteção real é o RLS/RPC do supabase_setup.sql)
TELE_ON = os.environ.get('TSX_TELEMETRIA', '1') != '0'           # TSX_TELEMETRIA=0 desliga o envio
TELE_EVERY = 60                                                   # segundos entre heartbeats
TELE_F = DATA / 'telemetria.json'
STARTED_AT = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
WINDOW_NF = 30                                                    # dias olhados para decidir uses_nf / uses_coupon_only

# Chave PÚBLICA de assinatura das atualizações (gerada por: python publicar_update.py --gerar-chaves). Cole aqui ou use TSX_UPDATE_PUBKEY.
UPD_PUBKEY = os.environ.get('TSX_UPDATE_PUBKEY', '').strip() or 'PwAfqFxCqjiKgRndL2J4lFxiwUUsW5hR4oOaH1nhNhU='
UPD_URL = os.environ.get('TSX_UPDATE_URL', '').strip() or f'{SUPA_URL}/storage/v1/object/public/system-deploys/manifest.json'
UPD_DIR = DATA / 'updates'; UPD_PEND = UPD_DIR / 'pendente'; UPD_OLD = UPD_DIR / 'anteriores'; UPD_STATE = UPD_DIR / 'estado.json'
UPD_ON = bool(UPD_PUBKEY) and FISCAL_LIBS and os.environ.get('TSX_AUTOUPDATE', '1') != '0'

_LOGT = [0.0]
_TELE_EVT = threading.Event()                                       # acorda o telemetry_loop antes dos 60 s (ex.: link novo do túnel)
def _tlog(msg):                                                   # no máx. 1 mensagem a cada 10 min (internet fora não vira spam no log)
    if time.time() - _LOGT[0] > 600: _LOGT[0] = time.time(); print(' Nuvem:', msg)

def _supa_rpc(fn, payload, timeout=(4, 8)):
    h = {'apikey': SUPA_KEY, 'Authorization': 'Bearer ' + SUPA_KEY, 'Content-Type': 'application/json'}
    r = requests.post(f'{SUPA_URL}/rest/v1/rpc/{fn}', headers=h, json={'p': payload}, timeout=timeout)
    if r.status_code >= 300: raise RuntimeError(f'Supabase {r.status_code}: {r.text[:200]}')

# ---------- versão instalada ----------
def _ver_tuple(v): return tuple(int(x) for x in re.findall(r'\d+', str(v or ''))) or (0,)
def _installed_version():
    v = jread(UPD_STATE, {}).get('version')
    if v: return str(v)
    h = find_html()
    m = re.search(r'v(\d+(?:[_.]\d+)*)', h.stem) if h else None   # ts_sistem_x_v5_0.html -> 5.0
    return m.group(1).replace('_', '.') if m else APP_BUILD
def _upd_pending(): return jread(UPD_PEND / 'pendente.json', None)

# ---------- telemetria ----------
def _num(v):
    try: return float(v or 0)
    except (TypeError, ValueError): return 0.0

def telemetry_snapshot():
    """Lê o state.json e monta o registro da tabela system_usage (+ 'extra' com informações para o site)."""
    st = jread(STATE_F, None); st = st if isinstance(st, dict) else {}
    S = st.get('settings') if isinstance(st.get('settings'), dict) else {}
    F = S.get('fiscal') if isinstance(S.get('fiscal'), dict) else {}
    L = st.get('license') if isinstance(st.get('license'), dict) else {}
    cashes = [c for c in (st.get('cashSessions') or {}).values() if isinstance(c, dict)] if isinstance(st.get('cashSessions'), dict) else []   # caixa por usuário (v6.2)
    if isinstance(st.get('cashSession'), dict): cashes.append(st['cashSession'])                                                                  # estado antigo (caixa único)
    cash = {'isOpen': any(c.get('isOpen') for c in cashes)}
    utc = datetime.date.today()                                    # v6.2: o sistema grava sale.date na data LOCAL do computador da loja
    today, d7, d30 = utc.isoformat(), (utc - datetime.timedelta(days=6)).isoformat(), (utc - datetime.timedelta(days=WINDOW_NF - 1)).isoformat()
    dt = lambda x: str(x.get('date') or '')
    sales = [x for x in (st.get('sales') or []) if isinstance(x, dict) and x.get('status') == 'Concluída']
    nfs = [n for n in (st.get('nfs') or []) if isinstance(n, dict) and n.get('dir') == 'Saída' and n.get('model') in ('NFC-e', 'NF-e')]
    nf_ok = [n for n in nfs if n.get('status') == 'Autorizada']
    s_today, s_7, s_30 = [x for x in sales if dt(x) == today], [x for x in sales if dt(x) >= d7], [x for x in sales if dt(x) >= d30]
    nf_30 = [n for n in nf_ok if dt(n) >= d30]
    prod = str(F.get('env') or '2') == '1'                         # nota em homologação é teste, não conta como "usa NF"
    uses_nf = prod and bool(nf_30)
    uses_coupon_only = bool(s_30) and not nf_30                    # vende, mas só emite cupom não fiscal
    days_week = len({dt(x) for x in s_7 if dt(x)})
    coupons_today = len([x for x in s_today if not x.get('fiscal')])
    gross = lambda Lst: round(sum(_num(x.get('grossTotal')) for x in Lst), 2)
    last = max(sales, key=lambda x: (dt(x), str(x.get('time') or '')), default=None)
    valid = str(L.get('validUntil') or ''); td = datetime.date.today()
    try: days_left = (datetime.date.fromisoformat(valid) - td).days
    except ValueError: days_left = None
    cnpj = digits(S.get('cnpj'))
    cid = cnpj if len(cnpj) in (11, 14) else 'ID-' + instance_id()  # sem CNPJ cadastrado: usa o ID único desta instalação
    pend = _upd_pending() or {}
    # ---- v6.2: perfis (usuários) ativos, NF por modelo, módulos mais usados e quem está logado agora ----
    users = [u for u in (st.get('users') or []) if isinstance(u, dict)]
    hist = [x for x in (st.get('history') or []) if isinstance(x, dict)]
    def _act(since): return {str(x.get('seller') or '') for x in sales if dt(x) >= since} | {str(x.get('user') or '') for x in hist if dt(x) >= since}
    a7, a30 = _act(d7), _act(d30)
    uact = []
    for u in users[:40]:
        un = str(u.get('username') or ''); mine = [x for x in sales if str(x.get('seller') or '') == un]; hm = [x for x in hist if str(x.get('user') or '') == un]
        lastS = max(mine, key=lambda x: (dt(x), str(x.get('time') or '')), default=None); lastH = max(hm, key=lambda x: (dt(x), str(x.get('time') or '')), default=None)
        uact.append({'user': un, 'name': str(u.get('fullName') or '')[:60], 'sales_7d': len([x for x in mine if dt(x) >= d7]), 'sales_30d': len([x for x in mine if dt(x) >= d30]),
                     'last_sale_at': f'{dt(lastS)} {lastS.get("time") or ""}'.strip() if lastS else '', 'last_action_at': f'{dt(lastH)} {lastH.get("time") or ""}'.strip() if lastH else '',
                     'last_action_mod': str(lastH.get('mod') or '') if lastH else '', 'actions_30d': len([x for x in hm if dt(x) >= d30])})
    mu = {}
    for x in hist:
        if dt(x) >= d30: mu[str(x.get('mod') or '?')] = mu.get(str(x.get('mod') or '?'), 0) + 1
    nfm = lambda Lst, m: len([n for n in Lst if n.get('model') == m])
    nf_stats = {'nfce_30d': nfm(nf_30, 'NFC-e'), 'nfe_30d': nfm(nf_30, 'NF-e'), 'nfce_total': nfm(nf_ok, 'NFC-e'), 'nfe_total': nfm(nf_ok, 'NF-e'), 'authorized': len(nf_ok),
                'pending': len([n for n in nfs if n.get('status') == 'Pendente']), 'rejected': len([n for n in nfs if n.get('status') == 'Rejeitada']), 'cancelled': len([n for n in nfs if n.get('status') == 'Cancelada']),
                'today': len([n for n in nf_ok if dt(n) == today]), 'today_nfce': nfm([n for n in nf_ok if dt(n) == today], 'NFC-e'), 'today_nfe': nfm([n for n in nf_ok if dt(n) == today], 'NF-e')}
    nowt = time.time(); sess = {}
    with WIN_L:
        for p in PRES.values():
            if nowt - p['t'] < 45 and p['user']: sess[(p['user'], p['view'])] = int(nowt - p['t'])
        for k in [k for k, p in PRES.items() if nowt - p['t'] > 600]: PRES.pop(k, None)
    sessions_now = [{'user': k[0], 'view': k[1], 'idle_s': v} for k, v in sess.items()][:30]
    return {
        'client_name': (str(S.get('storeName') or '').strip() or 'Instalação sem nome')[:120], 'cnpj_or_id': cid, 'is_online': True,
        'is_active_account': bool(valid) and valid >= td.isoformat(), 'uses_nf': uses_nf, 'uses_coupon_only': uses_coupon_only,
        'uses_daily': days_week >= 5, 'days_active_week': days_week, 'total_sales_today': len(s_today),
        'total_nf_issued': len([n for n in nf_ok if dt(n) == today]), 'total_coupons_issued': coupons_today,
        'system_version': _installed_version(),
        'extra': {                                                 # informações extras para o painel/site (só agregados: nada de CPF de cliente, itens ou certificado)
            'store_name': S.get('storeName') or '', 'phone': S.get('phone') or '', 'uf': F.get('uf') or '', 'city': F.get('municipio') or '',
            'license_valid_until': valid, 'license_days_left': days_left,
            'fiscal_env': 'producao' if prod else 'homologacao', 'fiscal_default': S.get('fiscalDefault') or 'cupom', 'cert_loaded': bool(F.get('certName')),
            'nf_pending': len([n for n in nfs if n.get('status') == 'Pendente']), 'nf_rejected': len([n for n in nfs if n.get('status') == 'Rejeitada']),
            'nf_total_authorized': len(nf_ok), 'sales_total': len(sales),
            'sales_today_value': gross(s_today), 'sales_week_value': gross(s_7), 'sales_month_value': gross([x for x in sales if dt(x)[:7] == today[:7]]),
            'avg_ticket_today': round(gross(s_today) / len(s_today), 2) if s_today else 0,
            'last_sale_at': f'{dt(last)} {last.get("time") or ""}'.strip() if last else '',
            'cash_open': bool(cash.get('isOpen')), 'users_count': len(st.get('users') or []), 'products_count': len(st.get('products') or []),
            'last_backup': jread(CFG_F, {}).get('last_backup', ''),
            'app_build': APP_BUILD, 'os': f'{platform.system()} {platform.release()}', 'host': socket.gethostname(), 'running_since': STARTED_AT,
            'tunnel_url': TUNNEL.get('url') or '', 'tunnel_state': TUNNEL.get('estado') or '',   # link para acessar o sistema de qualquer lugar
            'machines_extra': int(_num(L.get('extraMachines'))), 'machines_in_use': len(L.get('machinesSeen') or []), 'plan_nf': bool(L.get('nf')), 'trial': bool(L.get('trial')),
            'modules': [str(m) for m in (L.get('modules') or [])][:40], 'last_plan_paid': L.get('lastPaidAt') or '',
            'update_pending': pend.get('version', ''), 'update_auto': UPD_ON,
            'profiles_total': len(users), 'profiles_active_7d': len({x for x in a7 if x}), 'profiles_active_30d': len({x for x in a30 if x}), 'user_activity': uact,
            'sessions_now': sessions_now, 'nf_stats': nf_stats, 'module_usage_30d': mu,
            'scale_enabled': bool((S.get('scale') or {}).get('on', True)) if isinstance(S.get('scale'), dict) else False}}

def telemetry_send(final=False):
    """final=True: último envio ao fechar (contadores finais + is_online=False)."""
    if not TELE_ON: return
    snap = telemetry_snapshot(); tf = jread(TELE_F, {}); old = tf.get('id')
    if old and old != snap['cnpj_or_id']:                          # cliente cadastrou/trocou o CNPJ: encerra a linha antiga para não ficar "online" para sempre
        _supa_rpc('tsx_heartbeat', {'cnpj_or_id': old, 'only_status': True, 'is_online': False})
    snap['is_online'] = not final
    _supa_rpc('tsx_heartbeat', snap, timeout=(3, 4) if final else (4, 8))
    if old != snap['cnpj_or_id']: jwrite(TELE_F, {'id': snap['cnpj_or_id']})

def telemetry_loop():
    time.sleep(5)
    while True:
        try: telemetry_send()
        except Exception as e: _tlog(f'telemetria: {e}')
        _TELE_EVT.wait(TELE_EVERY); _TELE_EVT.clear()

# ---------- atualização automática ----------
def _canon(o): return json.dumps(o, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
def _verify_manifest(m):
    ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(UPD_PUBKEY)).verify(base64.b64decode(m['sig']), _canon(m['payload']))   # InvalidSignature se adulterado
def _sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for b in iter(lambda: fh.read(1 << 20), b''): h.update(b)
    return h.hexdigest()

def _download(url, dest, sha, max_mb=300):
    if not (url.startswith('https://') or url.startswith('http://127.0.0.1')): raise ValueError('URL de atualização precisa ser https')
    n = 0
    with requests.get(url, stream=True, timeout=(5, 30)) as r:
        r.raise_for_status()
        with open(dest, 'wb') as fh:
            for chunk in r.iter_content(65536):
                n += len(chunk)
                if n > max_mb << 20: raise ValueError('arquivo de atualização grande demais')
                fh.write(chunk)
    if _sha(dest) != str(sha).lower(): raise ValueError('SHA-256 não confere')

def _rel_ok(name):                                                        # caminho relativo seguro dentro de templates/
    p = PurePosixPath(str(name))
    return (not p.is_absolute() and 0 < len(p.parts) <= 3 and all(re.fullmatch(r'[\w. -]{1,80}', x) and x not in ('.', '..') for x in p.parts))

PROTEGIDOS = ('data', 'backups', 'backup', 'certs', 'files', 'fiscal', 'updates')            # nunca entram num pacote _internal
PROT_EXT = ('.pfx', '.pwd', '.key', '.p12')
def _internal_member_ok(name):
    p = PurePosixPath(str(name).replace('\\', '/'))
    if p.is_absolute() or not p.parts or '..' in p.parts: return False
    if p.parts[0].lower() in PROTEGIDOS or p.name.lower() in ('state.json', 'config.json', 'secret.key', 'telemetria.json'): return False
    return not p.name.lower().endswith(PROT_EXT)

def _stage_internal(zpath, dest):
    """Extrai o pacote _internal para uma pasta de espera. Recusa qualquer caminho suspeito ou que toque dados do cliente."""
    import zipfile
    shutil.rmtree(dest, ignore_errors=True); dest.mkdir(parents=True, exist_ok=True); n = 0
    with zipfile.ZipFile(zpath) as z:
        for i in z.infolist():
            if i.is_dir(): continue
            nm = i.filename
            if nm.startswith('_internal/'): nm = nm[len('_internal/'):]
            if not _internal_member_ok(nm): raise ValueError(f'caminho proibido no pacote: {i.filename}')
            out = dest / nm; out.parent.mkdir(parents=True, exist_ok=True)
            with z.open(i) as a, open(out, 'wb') as b: shutil.copyfileobj(a, b)
            n += 1
    if not n: raise ValueError('pacote _internal vazio')
    return n

def _spawn_internal_helper(stage, relaunch):
    """Windows trava DLLs em uso: depois que este processo sair, um .bat COPIA (robocopy /E, sem /PURGE: nada é apagado) o pacote novo sobre _internal."""
    tgt = EXE_DIR / '_internal'; bat = UPD_DIR / 'aplicar_internal.bat'
    exe = sys.executable
    lines = ['@echo off', 'ping -n 6 127.0.0.1 >nul', f'robocopy "{stage}" "{tgt}" /E /R:30 /W:2 /NFL /NDL /NJH /NJS /NP >nul',
             'if %ERRORLEVEL% GEQ 8 (exit /b 1)', f'rmdir /s /q "{stage}"']
    if relaunch: lines += ['set TSX_SEM_JANELA=1', f'start "" "{exe}"']
    lines += ['del "%~f0"']
    bat.write_text('\r\n'.join(lines) + '\r\n', encoding='utf-8')
    if os.name == 'nt': subprocess.Popen(['cmd', '/c', str(bat)], creationflags=0x00000008 | 0x08000000, close_fds=True)

def update_check():
    """Consulta o manifesto assinado. Se houver versão MAIOR, baixa SÓ os arquivos que mudaram (pasta templates e app.py) para
    data/updates/pendente. Não aplica ainda: a instalação acontece no fechamento do sistema."""
    if not UPD_ON: return 'desligado (falta a chave pública de atualização)'
    r = requests.get(UPD_URL, params={'t': int(time.time())}, timeout=(5, 15)); r.raise_for_status()
    m = r.json(); _verify_manifest(m); P = m['payload']; newv = str(P['version'])
    if _ver_tuple(newv) <= _ver_tuple(_installed_version()): return 'em dia'
    pend = _upd_pending()
    if pend and _ver_tuple(pend.get('version')) >= _ver_tuple(newv): return 'já baixada, aguardando o fechamento'
    want = []
    for f in P.get('files', []):
        role = 'template' if f.get('role') == 'html' else f.get('role')           # 'html' = nome antigo de 'template'
        name = str(f.get('name') or '').replace('\\', '/')
        if role == 'template':
            if not _rel_ok(name): raise ValueError(f'caminho inválido em templates: {name}')
            cur = EXE_DIR / 'templates' / name
            if cur.is_file() and _sha(cur) == str(f['sha256']).lower(): continue    # já está igual: não baixa de novo
        elif role == 'app' and not FROZEN:
            name = 'app.py'
            if _sha(Path(__file__).resolve()) == str(f['sha256']).lower(): continue
        elif role == 'exe' and FROZEN: name = Path(name).name
        elif role == 'internalzip' and FROZEN:
            name = 'internal.zip'
            if jread(UPD_STATE, {}).get('internal_sha') == str(f['sha256']).lower(): continue
        else: continue                                                            # arquivo que não se aplica a este tipo de instalação
        want.append(dict(f, role=role, name=name))
    if not want:
        UPD_DIR.mkdir(parents=True, exist_ok=True); jwrite(UPD_STATE, {'version': newv, 'applied_at': datetime.datetime.now().isoformat(timespec='seconds')}); return f'versão {newv}: nada a trocar'
    tmp = UPD_DIR / 'baixando'; shutil.rmtree(tmp, ignore_errors=True); tmp.mkdir(parents=True, exist_ok=True)
    files = []
    for f in want:
        dest = tmp / 'files' / f['role'] / f['name']; dest.parent.mkdir(parents=True, exist_ok=True)
        _download(f['url'], dest, f['sha256']); files.append({'role': f['role'], 'name': f['name'], 'sha256': str(f['sha256']).lower()})
    jwrite(tmp / 'pendente.json', {'version': newv, 'notes': P.get('notes', ''), 'released': P.get('released', ''), 'files': files})
    shutil.rmtree(UPD_PEND, ignore_errors=True); os.replace(tmp, UPD_PEND)   # só vira "pendente" quando TODOS os arquivos foram baixados e conferidos
    print(f' Atualização {newv} baixada ({len(files)} arquivo(s)). Será instalada ao fechar o sistema.')
    return f'baixada {newv}'

APPLY_INTERNAL = [False]
def apply_pending_update():
    """Instala a atualização baixada. Chamado ao FECHAR (e na abertura, se sobrou algo). Só mexe em app.py/.exe e na pasta templates, nunca em 'data'."""
    pend = _upd_pending()
    if not pend: return False
    old = UPD_OLD / datetime.datetime.now().strftime('%Y%m%d_%H%M%S'); old.mkdir(parents=True, exist_ok=True); left = []
    TPL = EXE_DIR / 'templates'
    for f in pend.get('files', []):
        try:
            src = UPD_PEND / 'files' / f['role'] / f['name']
            if not src.exists() or _sha(src) != f['sha256']: raise RuntimeError('arquivo pendente ausente/corrompido')
            if f['role'] == 'template':
                tgt = TPL / f['name']; tgt.parent.mkdir(parents=True, exist_ok=True)
                if tgt.exists(): (old / 'templates' / f['name']).parent.mkdir(parents=True, exist_ok=True); shutil.copy2(tgt, old / 'templates' / f['name'])
                tmp = tgt.with_name(tgt.name + '.new'); shutil.copy2(src, tmp); os.replace(tmp, tgt)
                if '/' not in f['name'] and f['name'].startswith('ts_sistem_x') and f['name'].endswith('.html'):
                    for d in (EXE_DIR, TPL):                                       # fica só UM html (o novo): evita versão antiga "ganhar" na busca
                        for h in d.glob('ts_sistem_x*.html'):
                            if h != tgt: (old / h.name).write_bytes(h.read_bytes()); h.unlink()
            elif f['role'] == 'app':
                tgt = Path(__file__).resolve(); compile(src.read_text('utf-8'), str(src), 'exec')   # não instala um app.py com erro de sintaxe
                shutil.copy2(tgt, old / tgt.name); tmp = tgt.with_name(tgt.name + '.new'); shutil.copy2(src, tmp); os.replace(tmp, tgt)
            elif f['role'] == 'internalzip':
                _stage_internal(src, UPD_DIR / 'internal_novo'); APPLY_INTERNAL[0] = True; st = jread(UPD_STATE, {}); st['internal_sha'] = f['sha256']; UPD_DIR.mkdir(parents=True, exist_ok=True); jwrite(UPD_STATE, st)
            elif f['role'] == 'exe':
                tgt = Path(sys.executable); bak = tgt.with_name(tgt.name + '.old')
                if bak.exists(): bak.unlink()
                os.replace(tgt, bak)                                                           # Windows deixa RENOMEAR o .exe em uso (não sobrescrever)
                try: shutil.copy2(src, tgt)
                except Exception: os.replace(bak, tgt); raise
            print(f" Atualizado: {f['role']}/{f['name']}")
        except Exception as e:
            left.append(f); print(f" Falha ao aplicar {f.get('name')}: {e} (tenta de novo na próxima abertura)")
    if left: jwrite(UPD_PEND / 'pendente.json', dict(pend, files=left)); return False
    UPD_DIR.mkdir(parents=True, exist_ok=True)
    jwrite(UPD_STATE, dict(jread(UPD_STATE, {}), version=pend['version'], applied_at=datetime.datetime.now().isoformat(timespec='seconds'), notes=pend.get('notes', '')))
    shutil.rmtree(UPD_PEND, ignore_errors=True)
    for d in sorted([x for x in UPD_OLD.glob('*') if x.is_dir()])[:-3]: shutil.rmtree(d, ignore_errors=True)   # mantém as 3 versões anteriores
    print(f" Sistema atualizado para a versão {pend['version']}.")
    return True

def _final_update_check(timeout=20):
    """Última busca do dia (ao fechar): se houver versão nova, tenta baixar agora (no máx. 'timeout' s para não atrasar o fechamento)."""
    if not UPD_ON or _upd_pending(): return
    def go():
        try: update_check()
        except Exception as e: print(' Busca final de atualização falhou:', e)
    t = threading.Thread(target=go, daemon=True); t.start(); t.join(timeout)

def relaunch_headless():
    """Abre o servidor de novo (já atualizado) em segundo plano e sem janela: o acesso de fora continua de pé."""
    env = dict(os.environ, TSX_SEM_JANELA='1', PYINSTALLER_RESET_ENVIRONMENT='1'); env.pop('_MEIPASS2', None)   # o novo .exe precisa extrair a própria pasta temporária
    args = [sys.executable] if FROZEN else [sys.executable, str(Path(__file__).resolve())]
    if os.name == 'nt':
        subprocess.Popen(['cmd', '/c', 'ping -n 6 127.0.0.1 >nul & ' + subprocess.list2cmdline(args)], env=env, creationflags=0x00000008 | 0x08000000, close_fds=True)
    else:
        subprocess.Popen(['sh', '-c', 'sleep 5; exec "$@"', 'sh'] + args, env=env, start_new_session=True, close_fds=True)

def restart_server():
    print(' Reiniciando o servidor já atualizado...')
    try: do_backup(snapshot=True)
    except Exception as e: print(' Backup falhou:', e)
    try: telemetry_send(final=True)
    except Exception: pass
    stop_tunnel(); relaunch_headless(); os._exit(0)

def endofday_watch():
    """Com o túnel ligado, fechar a janela NÃO derruba o servidor (o celular continua acessando). Então, quando a última janela deste PC
    fecha = FIM DO EXPEDIENTE: busca atualização, instala e, se mudou app.py/.exe, reinicia o servidor em segundo plano já atualizado."""
    while True:
        time.sleep(2); b = BYE_AT[0]
        if not (b and time.time() - b > 8 and not windows_alive()): continue
        BYE_AT[0] = 0.0
        try:
            _final_update_check()
            pend = _upd_pending()
            if not pend: continue
            roles = {f['role'] for f in pend.get('files', [])}
            ok = apply_pending_update()
            if ok and 'internalzip' in roles and APPLY_INTERNAL[0]:
                try: do_backup(snapshot=True); telemetry_send(final=True)
                except Exception: pass
                stop_tunnel(); _spawn_internal_helper(UPD_DIR / 'internal_novo', True); os._exit(0)
            if ok and roles & {'app', 'exe'}: restart_server()
        except Exception as e: print(' Fim de expediente: falha ao atualizar:', e)

def update_loop():
    time.sleep(20)
    while True:
        try: update_check()
        except Exception as e: _tlog(f'atualização: {e}')
        time.sleep(10 * 60)                                              # procura novidade a cada 10 min

_SHUT = [False]
def shutdown_tasks(backup=True):
    """Rotina de fim de expediente (uma vez só): backup -> telemetria final (offline) -> instala atualização pendente."""
    if _SHUT[0]: return
    _SHUT[0] = True
    if backup and STATE_F.exists():
        try: do_backup(snapshot=True)
        except Exception as e: print(' Backup final falhou:', e)
    try: telemetry_send(final=True)
    except Exception as e: print(' Telemetria final falhou:', e)
    _final_update_check(12)
    try:
        apply_pending_update()
        if APPLY_INTERNAL[0]: _spawn_internal_helper(UPD_DIR / 'internal_novo', False)
    except Exception as e: print(' Falha ao aplicar atualização:', e)

@app.get('/api/update/status')
@need_auth
def update_status():
    p = _upd_pending() or {}
    return jsonify(ativo=UPD_ON, instalada=_installed_version(), pendente=p.get('version', ''), notas=p.get('notes', ''), telemetria=TELE_ON)

@app.post('/api/update/check')
@need_auth
def update_now():
    try: return jsonify(resultado=update_check())
    except Exception as e: return jsonify(error=str(e)), 502



# =====================================================================================================
# MERCADO PAGO DO LOJISTA (Pix dinâmico com confirmação automática + boleto para devedores)
# O Access Token fica SÓ aqui (data/mp.cfg, criptografado quando possível). O HTML nunca o recebe de volta.
# TODOS os dados devolvidos pelo Mercado Pago são guardados em data/mp/pagamentos/<id>.json (histórico completo).
# =====================================================================================================
MP_F = DATA / 'mp.cfg'; MP_DIR = DATA / 'mp' / 'pagamentos'; MP_API = 'https://api.mercadopago.com'
def _mp_token():
    try:
        raw = MP_F.read_bytes()
        try: return _fernet().decrypt(raw).decode()
        except Exception: return base64.b64decode(raw).decode()
    except Exception: return ''
def _mp_save_token(t):
    try: MP_F.write_bytes(_fernet().encrypt(t.encode()))
    except Exception: MP_F.write_bytes(base64.b64encode(t.encode()))
def _mp(method, path, body=None, idem=None):
    t = _mp_token()
    if not t: raise FiscalError('Mercado Pago não configurado (cole o Access Token em Configurações > Recebimentos).', 400)
    h = {'Authorization': 'Bearer ' + t, 'Content-Type': 'application/json'}
    if idem: h['X-Idempotency-Key'] = idem
    r = requests.request(method, MP_API + path, headers=h, json=body, timeout=(6, 25))
    try: j = r.json()
    except Exception: j = {'raw': r.text[:300]}
    if r.status_code >= 300: raise FiscalError('Mercado Pago: ' + str(j.get('message') or j.get('error') or r.status_code), 502)
    return j
def _mp_store(j, extra=None):
    try:
        MP_DIR.mkdir(parents=True, exist_ok=True)
        old = jread(MP_DIR / f"{j.get('id')}.json", {})
        jwrite(MP_DIR / f"{j.get('id')}.json", dict(old, raw=j, **(extra or {}), saved_at=datetime.datetime.now().isoformat(timespec='seconds')))
    except Exception as e: print(' MP: não gravou histórico:', e)

@app.post('/api/mp/config')
@need_auth
def mp_config():
    t = str((request.get_json(silent=True) or {}).get('token') or '').strip()
    if not re.fullmatch(r'(APP_USR|TEST)-[\w-]{20,}', t): return jsonify(error='token inválido'), 400
    _mp_save_token(t); return jsonify(ok=True)

@app.get('/api/mp/test')
@need_auth
def mp_test():
    try: j = _mp('GET', '/users/me'); return jsonify(ok=True, nickname=j.get('nickname') or j.get('first_name') or '', id=j.get('id'))
    except FiscalError as e: return jsonify(ok=False, error=e.msg), 200
    except Exception as e: return jsonify(ok=False, error=str(e)), 200

@app.post('/api/mp/pix')
@need_auth
def mp_pix():
    d = request.get_json(silent=True) or {}
    try:
        amt = round(float(d.get('amount')), 2)
        if not 0.01 <= amt <= 100000: raise ValueError
    except Exception: return jsonify(ok=False, error='valor inválido'), 400
    ref = re.sub(r'[^\w-]', '', str(d.get('ref') or secrets.token_hex(6)))[:60]
    try:
        j = _mp('POST', '/v1/payments', {'transaction_amount': amt, 'description': str(d.get('description') or 'Venda PDV')[:200], 'payment_method_id': 'pix', 'external_reference': ref,
                'payer': {'email': str(d.get('email') or 'cliente@tssistem.com.br')}, 'date_of_expiration': (datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=-3))) + datetime.timedelta(minutes=30)).strftime('%Y-%m-%dT%H:%M:%S.000-03:00')}, idem='pix-' + ref)
        _mp_store(j, {'tipo': 'pix', 'ref': ref})
        td = (j.get('point_of_interaction') or {}).get('transaction_data') or {}
        return jsonify(ok=True, id=j.get('id'), status=j.get('status'), qr_code=td.get('qr_code'), qr_base64=td.get('qr_code_base64'))
    except FiscalError as e: return jsonify(ok=False, error=e.msg), e.http
    except Exception as e: return jsonify(ok=False, error=str(e)), 502

@app.get('/api/mp/pix/<pid>')
@need_auth
def mp_status(pid):
    if not re.fullmatch(r'\d{3,20}', pid): return jsonify(error='id inválido'), 400
    try: j = _mp('GET', f'/v1/payments/{pid}'); _mp_store(j); return jsonify(ok=True, status=j.get('status'), detail=j.get('status_detail'), amount=j.get('transaction_amount'))
    except FiscalError as e: return jsonify(ok=False, error=e.msg), e.http
    except Exception as e: return jsonify(ok=False, error=str(e)), 502

@app.post('/api/mp/boleto')
@need_auth
def mp_boleto():
    d = request.get_json(silent=True) or {}; dg = lambda v: re.sub(r'\D', '', str(v or ''))
    try:
        amt = round(float(d.get('amount')), 2)
        if amt < 3: raise ValueError('valor mínimo do boleto: R$ 3,00')
        doc = dg(d.get('doc'))
        if len(doc) not in (11, 14): raise ValueError('CPF/CNPJ do devedor obrigatório')
        nm = str(d.get('name') or '').strip().split(); 
        if not nm: raise ValueError('nome do devedor obrigatório')
        a = d.get('address') or {}
        due = (datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=-3))) + datetime.timedelta(days=max(1, min(int(d.get('due_days') or 3), 29)))).strftime('%Y-%m-%dT23:59:59.000-03:00')
        pl = {'transaction_amount': amt, 'description': str(d.get('description') or 'Cobrança')[:200], 'payment_method_id': 'bolbradesco', 'date_of_expiration': due,
              'external_reference': re.sub(r'[^\w-]', '', str(d.get('ref') or secrets.token_hex(6)))[:60],
              'payer': {'email': str(d.get('email') or 'cliente@tssistem.com.br'), 'first_name': nm[0][:40], 'last_name': (' '.join(nm[1:]) or nm[0])[:40],
                        'identification': {'type': 'CPF' if len(doc) == 11 else 'CNPJ', 'number': doc},
                        'address': {'zip_code': dg(a.get('cep')) or '50000000', 'street_name': str(a.get('street') or 'Rua')[:60], 'street_number': str(a.get('number') or 'S/N')[:10],
                                    'neighborhood': str(a.get('district') or 'Centro')[:40], 'city': str(a.get('city') or 'Recife')[:40], 'federal_unit': str(a.get('uf') or 'PE')[:2].upper()}}}
        j = _mp('POST', '/v1/payments', pl, idem='bol-' + pl['external_reference'])
        _mp_store(j, {'tipo': 'boleto', 'devedor': ' '.join(nm), 'doc': doc, 'fiado_id': d.get('fiado_id')})
        td = j.get('transaction_details') or {}
        return jsonify(ok=True, id=j.get('id'), status=j.get('status'), url=td.get('external_resource_url'), barcode=(j.get('barcode') or {}).get('content'), vence=due[:10])
    except ValueError as e: return jsonify(ok=False, error=str(e)), 400
    except FiscalError as e: return jsonify(ok=False, error=e.msg), e.http
    except Exception as e: return jsonify(ok=False, error=str(e)), 502

# =====================================================================================================
# FISCAL: comunicação direta com a SEFAZ (NF-e/NFC-e 4.00, SOAP 1.2 + TLS com certificado de cliente A1)
# =====================================================================================================
NS = 'http://www.portalfiscal.inf.br/nfe'
DSIG = 'http://www.w3.org/2000/09/xmldsig#'
C14N = 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315'
UF_COD = {'AC': '12', 'AL': '27', 'AM': '13', 'AP': '16', 'BA': '29', 'CE': '23', 'DF': '53', 'ES': '32', 'GO': '52', 'MA': '21',
          'MG': '31', 'MS': '50', 'MT': '51', 'PA': '15', 'PB': '25', 'PE': '26', 'PI': '22', 'PR': '41', 'RJ': '33', 'RN': '24',
          'RO': '11', 'RR': '14', 'RS': '43', 'SC': '42', 'SE': '28', 'SP': '35', 'TO': '17'}
COD_UF = {v: k for k, v in UF_COD.items()}
UF_TZ = {'AC': -5, 'AM': -4, 'MT': -4, 'MS': -4, 'RO': -4, 'RR': -4}          # demais: -03:00
SVC = {'A': ('NFeAutorizacao4', 'nfeAutorizacaoLote'), 'R': ('NFeRetAutorizacao4', 'nfeRetAutorizacaoLote'),
       'C': ('NFeConsultaProtocolo4', 'nfeConsultaNF'), 'S': ('NFeStatusServico4', 'nfeStatusServicoNF'),
       'E': ('NFeRecepcaoEvento4', 'nfeRecepcaoEvento')}
SVC_OVR = {('55', 'PR', 'R'): ('NFeRetAutorizacao4', 'nfeRetAutorizacao'), ('65', 'PR', 'R'): ('NFeRetAutorizacao4', 'nfeRetAutorizacao'),
           ('65', 'GO', 'E'): ('NFeRecepcaoEvento', 'nfeRecepcaoEvento'), ('65', 'PR', 'E'): ('NFeRecepcaoEvento', 'nfeRecepcaoEvento')}
HOMOL_NOME = 'NF-E EMITIDA EM AMBIENTE DE HOMOLOGACAO - SEM VALOR FISCAL'
HOMOL_PROD = 'NOTA FISCAL EMITIDA EM AMBIENTE DE HOMOLOGACAO - SEM VALOR FISCAL'
_SEFAZ = None

class FiscalError(Exception):
    def __init__(self, msg, http=400, status='erro'):
        super().__init__(msg); self.msg, self.http, self.status = msg, http, status
class SefazDown(FiscalError):                                   # sem resposta: a nota fica Pendente e pode ser reenviada
    def __init__(self, msg): super().__init__(msg, 202, 'processando')

def sefaz_tbl():
    global _SEFAZ
    if _SEFAZ is None: _SEFAZ = json.loads(_SEFAZ_RAW)
    return _SEFAZ

def ws_endpoint(mod, uf, env, svc):
    t = sefaz_tbl()[mod].get(uf)
    if not t or not t.get(env, {}).get(svc): raise FiscalError(f'Web service da SEFAZ não encontrado para UF "{uf}".', 400)
    op, me = SVC_OVR.get((mod, t['a'], svc)) or SVC[svc]
    return t[env][svc], op, me

# ---------- números / textos ----------
def D(v):
    try: return Decimal(str(v)) if v not in (None, '') else Decimal(0)
    except Exception: return Decimal(0)
def money(v): return format(D(v).quantize(Decimal('0.01'), ROUND_HALF_UP), 'f')
def num(v, dmax=10, dmin=2):
    s = format(D(v).quantize(Decimal(1).scaleb(-dmax), ROUND_HALF_UP), 'f')
    if '.' in s:
        i, f = s.split('.'); f = f.rstrip('0').ljust(dmin, '0'); return i + ('.' + f if f else '')
    return s + ('.' + '0' * dmin if dmin else '')
def tx(s, n=None):
    s = re.sub(r'\s+', ' ', re.sub(r'[\x00-\x1f\x7f]+', ' ', str(s or ''))).strip()
    return xesc(s[:n] if n else s)

def dv11(s):
    pesos, tot = 2, 0
    for ch in reversed(s):
        tot += int(ch) * pesos; pesos = 2 if pesos == 9 else pesos + 1
    r = tot % 11
    return '0' if r in (0, 1) else str(11 - r)

def make_cnf(cnpj, mod, serie, nnf):
    n = int(hashlib.sha1(f'{cnpj}|{mod}|{serie}|{nnf}'.encode()).hexdigest()[:10], 16) % 99999999
    while len(set(str(n).zfill(8))) == 1 or str(n).zfill(8) in ('12345678', '87654321') or n == nnf or n == 0: n = (n + 7919) % 99999999
    return str(n).zfill(8)

# ---------- certificado A1 ----------
def _fernet(): return Fernet(base64.urlsafe_b64encode(hashlib.sha256(KEY_F.read_bytes()).digest()))
def _cert_files(cnpj): return CERTS / f'{cnpj}.pfx', CERTS / f'{cnpj}.pwd'
def _need_libs():
    if not FISCAL_LIBS: raise FiscalError(f'Módulo fiscal indisponível. Instale: pip install cryptography lxml ({FISCAL_LIBS_ERR})', 500)

def read_pfx(raw, pwd):
    _need_libs()
    try: key, cert, extra = pkcs12.load_key_and_certificates(raw, pwd.encode('utf-8') if pwd else None)
    except Exception as e:
        legacy = 'rc2' in str(e).lower() or 'unsupported' in str(e).lower()
        raise FiscalError('Não foi possível abrir o certificado: ' + (
            'ele usa criptografia antiga (RC2). Reexporte-o com: openssl pkcs12 -legacy -in cert.pfx -nodes -out tmp.pem && openssl pkcs12 -export -in tmp.pem -out novo.pfx'
            if legacy else 'arquivo inválido ou senha incorreta.'), 400)
    if key is None or cert is None: raise FiscalError('O arquivo não contém certificado com chave privada.', 400)
    return key, cert, list(extra or [])

def _not_after(cert):
    return getattr(cert, 'not_valid_after_utc', None) or cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)

def cert_cnpj(cert):
    cn = ''
    for a in cert.subject:
        if a.oid.dotted_string == '2.5.4.3': cn = str(a.value)
    m = re.search(r':(\d{14})\b', cn)
    return m.group(1) if m else '', cn

class CertInfo:
    pass

_CERTS, _CLOCK = {}, threading.Lock()
def _tls_context(key, cert, extra):
    ctx = ssl.create_default_context()
    cas = [os.environ.get('TSX_SEFAZ_CA', '')] + [str(p) for p in sorted((DATA / 'cacerts').glob('*.pem'))] + [str(DATA / 'cacerts.pem')]
    for ca in cas:
        if ca and Path(ca).is_file(): ctx.load_verify_locations(cafile=ca)
    if os.environ.get('TSX_SEFAZ_TLS_LEGACY') == '1':
        try: ctx.set_ciphers('DEFAULT:@SECLEVEL=1')
        except ssl.SSLError: pass
    pw = secrets.token_hex(16).encode()
    with tempfile.TemporaryDirectory() as td:                    # o Python só carrega o certificado de cliente a partir de arquivo
        pem = Path(td) / 'c.pem'                                 # (apagado logo em seguida; a chave vai criptografada com senha aleatória)
        pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(pw))
                        + cert.public_bytes(serialization.Encoding.PEM) + b''.join(c.public_bytes(serialization.Encoding.PEM) for c in extra))
        ctx.load_cert_chain(str(pem), password=pw.decode())
    return ctx

class _Adapter(HTTPAdapter):
    def __init__(self, ctx, **kw): self._ctx = ctx; super().__init__(**kw)
    def init_poolmanager(self, *a, **k): k['ssl_context'] = self._ctx; super().init_poolmanager(*a, **k)

def get_cert(cnpj):
    _need_libs()
    pfx, pw = _cert_files(cnpj)
    if not pfx.exists() or not pw.exists():
        raise FiscalError(f'Certificado digital A1 não cadastrado para o CNPJ {cnpj}. Envie o arquivo .pfx em Configurações > Nota Fiscal & Certificado Digital.', 400)
    mt = pfx.stat().st_mtime
    with _CLOCK:
        ci = _CERTS.get(cnpj)
        if not ci or ci.mtime != mt:
            try: pwd = _fernet().decrypt(pw.read_bytes()).decode()
            except Exception: raise FiscalError('Senha do certificado ilegível (secret.key mudou?). Envie o certificado novamente.', 400)
            key, cert, extra = read_pfx(pfx.read_bytes(), pwd)
            ci = CertInfo(); ci.mtime, ci.key, ci.cert, ci.not_after = mt, key, cert, _not_after(cert)
            ci.b64 = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()
            sess = requests.Session(); sess.mount('https://', _Adapter(_tls_context(key, cert, extra))); ci.session = sess
            _CERTS[cnpj] = ci
    if ci.not_after < datetime.datetime.now(datetime.timezone.utc):
        raise FiscalError(f'Certificado digital vencido em {ci.not_after:%d/%m/%Y}. Envie um certificado válido.', 400)
    return ci

@app.post('/api/certificado')
@need_auth
def certificado():
    """Valida e guarda o .pfx/.p12 (senha criptografada) em data/certs. Usado direto na comunicação com a SEFAZ."""
    d = request.get_json(silent=True) or {}; cnpj = digits(d.get('cnpj'))
    try:
        _need_libs()
        try: raw = base64.b64decode(d.get('arquivo_base64', ''), validate=False)
        except Exception: return jsonify(mensagem='Arquivo inválido.'), 400
        if len(cnpj) != 14 or not raw: return jsonify(mensagem='CNPJ da empresa ou arquivo inválido (preencha o CNPJ em Dados da Empresa).'), 400
        senha = str(d.get('senha', ''))
        key, cert, extra = read_pfx(raw, senha)
        if _not_after(cert) < datetime.datetime.now(datetime.timezone.utc):
            return jsonify(mensagem=f'Certificado vencido em {_not_after(cert):%d/%m/%Y}.'), 400
        c14, cn = cert_cnpj(cert)
        if c14 and c14[:8] != cnpj[:8]:
            return jsonify(mensagem=f'O certificado pertence ao CNPJ {c14}, diferente do CNPJ da empresa ({cnpj}).'), 400
        pfx, pw = _cert_files(cnpj)
        pfx.write_bytes(raw); pw.write_bytes(_fernet().encrypt(senha.encode()))
        for f in (pfx, pw):
            try: os.chmod(f, 0o600)
            except Exception: pass
        with _CLOCK: _CERTS.pop(cnpj, None)
        return jsonify(mensagem=f'Certificado válido até {_not_after(cert):%d/%m/%Y} guardado com segurança neste computador.',
                       titular=cn, validade=f'{_not_after(cert):%Y-%m-%d}')
    except FiscalError as e: return jsonify(mensagem=e.msg), e.http

# ---------- assinatura XMLDSig (enveloped, C14N 1.0, RSA-SHA1 / SHA1 - exigido pelo layout 4.00) ----------
def _c14n(el):
    # copia isolada antes de canonicalizar: o libxml2 recente distorce namespaces ao canonicalizar sub-árvores no lugar
    return etree.tostring(copy.deepcopy(el), method='c14n')

def sign_xml(xml, tag, ci):
    """Assina o elemento <tag Id="..."> e insere <Signature> no final do elemento raiz (como pede o leiaute da NF-e)."""
    root = etree.fromstring(xml.encode('utf-8'))
    alvo = root.xpath(f'//*[local-name()="{tag}"][@Id]')[0]
    ref = alvo.get('Id')
    digest = base64.b64encode(hashlib.sha1(_c14n(alvo)).digest()).decode()
    si = ('<SignedInfo%s><CanonicalizationMethod Algorithm="' + C14N + '"/><SignatureMethod Algorithm="' + DSIG + 'rsa-sha1"/>'
          '<Reference URI="#' + ref + '"><Transforms><Transform Algorithm="' + DSIG + 'enveloped-signature"/>'
          '<Transform Algorithm="' + C14N + '"/></Transforms><DigestMethod Algorithm="' + DSIG + 'sha1"/>'
          '<DigestValue>' + digest + '</DigestValue></Reference></SignedInfo>')
    sigval = base64.b64encode(ci.key.sign(_c14n(etree.fromstring((si % f' xmlns="{DSIG}"').encode())), padding.PKCS1v15(), hashes.SHA1())).decode()
    sig = (f'<Signature xmlns="{DSIG}">' + (si % '') + f'<SignatureValue>{sigval}</SignatureValue>'
           f'<KeyInfo><X509Data><X509Certificate>{ci.b64}</X509Certificate></X509Data></KeyInfo></Signature>')
    fim = '</' + etree.QName(root).localname + '>'
    i = xml.rstrip().rfind(fim)
    return xml[:i] + sig + xml[i:]

# ---------- SOAP ----------
def _ssl_hint(e):
    return ('Falha na validação TLS do servidor da SEFAZ (cadeia ICP-Brasil não reconhecida). Coloque os arquivos .pem da cadeia em '
            f'"{DATA / "cacerts"}" ou defina TSX_SEFAZ_CA. Detalhe: {e}')

def soap_call(ci, mod, uf, env, svc, body):
    url, op, me = ws_endpoint(mod, uf, env, svc)
    ns = f'{NS}/wsdl/{op}'
    env_xml = ('<?xml version="1.0" encoding="utf-8"?><soap12:Envelope xmlns:soap12="http://www.w3.org/2003/05/soap-envelope"><soap12:Body>'
               f'<nfeDadosMsg xmlns="{ns}">{body}</nfeDadosMsg></soap12:Body></soap12:Envelope>')
    try:
        r = ci.session.post(url, data=env_xml.encode('utf-8'), timeout=(15, 75),
                            headers={'Content-Type': f'application/soap+xml; charset=utf-8; action="{ns}/{me}"'})
    except requests.exceptions.SSLError as e:
        if 'CERTIFICATE_VERIFY_FAILED' in str(e) or 'certificate verify failed' in str(e): raise FiscalError(_ssl_hint(e), 502)
        raise FiscalError(f'Falha TLS ao falar com a SEFAZ: {e}', 502)
    except requests.RequestException as e:
        raise SefazDown(f'SEFAZ sem resposta ({e.__class__.__name__}). A nota ficou pendente; tente novamente em instantes.')
    try: root = etree.fromstring(r.content)
    except Exception: raise FiscalError(f'Resposta inválida da SEFAZ (HTTP {r.status_code}).', 502)
    ret = root.xpath('//*[starts-with(local-name(),"ret")][not(ancestor::*[starts-with(local-name(),"ret")])]')
    if not ret:
        fault = root.xpath('//*[local-name()="Text" or local-name()="faultstring"]')
        raise FiscalError('SEFAZ retornou erro: ' + (fault[0].text if fault and fault[0].text else f'HTTP {r.status_code}'), 502)
    return ret[0]

def ch(el, name):                                              # texto do filho direto <name>
    if el is None: return ''
    r = el.xpath(f'./*[local-name()="{name}"]'); return (r[0].text or '').strip() if r else ''
def xt(el, *names):                                            # texto do descendente (caminho de nomes locais)
    r = el.xpath('.//' + '/'.join(f'*[local-name()="{n}"]' for n in names)); return (r[0].text or '').strip() if r else ''
def xml_of(el):
    c = copy.deepcopy(el); etree.cleanup_namespaces(c); return etree.tostring(c, encoding='unicode')

def parse_prot(p):
    return {'cStat': xt(p, 'infProt', 'cStat'), 'xMotivo': xt(p, 'infProt', 'xMotivo'), 'nProt': xt(p, 'infProt', 'nProt'),
            'chNFe': xt(p, 'infProt', 'chNFe'), 'dhRecbto': xt(p, 'infProt', 'dhRecbto'), 'el': p}
def classify(cstat):
    return 'autorizada' if cstat in ('100', '150') else 'denegada' if cstat in ('110', '301', '302', '303') else 'rejeitada'

def consulta_chave(ci, chave, env):
    uf, mod = COD_UF.get(chave[:2]), chave[20:22]
    if not uf or mod not in ('55', '65'): raise FiscalError('Chave de acesso inválida.', 400)
    ret = soap_call(ci, mod, uf, env, 'C', f'<consSitNFe xmlns="{NS}" versao="4.00"><tpAmb>{env}</tpAmb><xServ>CONSULTAR</xServ><chNFe>{chave}</chNFe></consSitNFe>')
    cs, mot = ch(ret, 'cStat'), ch(ret, 'xMotivo')
    p = ret.xpath('./*[local-name()="protNFe"]')
    out = {'cStat': cs, 'xMotivo': mot, 'prot': parse_prot(p[0]) if p else None, 'ret': ret}
    if cs in ('108', '109'): raise SefazDown(f'SEFAZ indisponível ({cs} - {mot}).')
    out['status'] = ('autorizada' if cs in ('100', '150') else 'cancelada' if cs in ('101', '151', '155') else 'denegada' if cs in ('110', '301', '302', '303')
                     else 'nao_consta' if cs == '217' else 'rejeitada')
    return out

# ---------- armazenamento dos registros fiscais ----------
_FL = threading.Lock(); _REF_LOCKS = {}
def ref_lock(ref):
    with _FL: return _REF_LOCKS.setdefault(ref, threading.Lock())
def fisc_get(ref):
    ch_ = (jread(FIDX, {}) or {}).get(ref); return jread(FISCAL / f'{safe_id(ch_)}.json', None) if ch_ else None
def fisc_by_chave(chave): return jread(FISCAL / f'{safe_id(chave)}.json', None)
def fisc_save(rec):
    with _FL:
        jwrite(FISCAL / f"{rec['chave']}.json", rec)
        idx = jread(FIDX, {}) or {}; idx[rec['ref']] = rec['chave']; jwrite(FIDX, idx)
        if rec.get('xml'): (FXML / f"{rec['chave']}.xml").write_text(rec['xml'], 'utf-8')
        if rec.get('xml_cancel'): (FXML / f"{rec['chave']}-cancelamento.xml").write_text(rec['xml_cancel'], 'utf-8')

def _resp(rec):
    st = rec['status']; ch_ = rec.get('chave', '')
    ok_doc = st in ('autorizada', 'cancelada') and rec.get('xml')
    base = request.host_url.rstrip('/'); t = SER.dumps(ch_) if ch_ else ''
    out = {'status': 'rejeitada' if st == 'denegada' else st, 'chave': ch_ if st in ('autorizada', 'cancelada') else '',
           'protocolo': rec.get('protocolo', ''), 'numero': rec.get('numero'), 'serie': rec.get('serie'),
           'danfe_url': f'{base}/api/danfe/{ch_}?t={t}' if ok_doc else '', 'xml_url': f'{base}/api/fiscal/xml/{ch_}?t={t}' if ok_doc else '',
           'mensagem': rec.get('mensagem', '')}
    return jsonify(out), {'autorizada': 200, 'cancelada': 200, 'processando': 202, 'rejeitada': 422, 'denegada': 422}.get(st, 502)

def _autorizar(rec, prot):
    """Grava o resultado da autorização (protNFe) no registro e monta o nfeProc (XML distribuível)."""
    rec.update(status='autorizada', protocolo=prot['nProt'], mensagem=f"{prot['cStat']} - {prot['xMotivo']}", dhRecbto=prot['dhRecbto'])
    if rec.get('xml_nfe') and prot.get('el') is not None:
        rec['xml'] = f'<?xml version="1.0" encoding="UTF-8"?><nfeProc xmlns="{NS}" versao="4.00">{rec["xml_nfe"]}{xml_of(prot["el"])}</nfeProc>'
    fisc_save(rec); return rec

# ---------- montagem do XML da NF-e / NFC-e ----------
def forma_pgto(txt):
    t = str(txt or '').lower()
    return ('20' if 'pix' in t else '01' if 'dinheiro' in t else '04' if ('déb' in t or 'deb' in t) else '03' if 'cart' in t
            else '05' if 'fiado' in t else '99')

def _spread(total, vprods):
    soma = sum(vprods) or Decimal(1)
    sh = [(total * v / soma).quantize(Decimal('0.01'), ROUND_DOWN) for v in vprods]
    sh[vprods.index(max(vprods))] += total - sum(sh)
    return sh

def build_nfe(tipo, d, em, env, serie, nnf, ci, agora):
    mod, uf = ('65' if tipo == 'nfce' else '55'), em['uf']; cuf = UF_COD[uf]
    if str(em.get('crt') or '1') not in ('1', '4'):
        raise FiscalError('Regime Normal/Excesso de sublimite exige tributação ICMS/PIS/COFINS por produto (não incluída nesta versão). Use Simples Nacional (CRT 1) ou MEI (4).', 400)
    csosn = os.environ.get('TSX_CSOSN', '102')
    if csosn not in ('102', '103', '300', '400'): raise FiscalError('TSX_CSOSN deve ser 102, 103, 300 ou 400.', 400)
    falta = [lb for k, lb in (('razao', 'Razão social'), ('ie', 'Inscrição Estadual'), ('logradouro', 'Logradouro'), ('numero', 'Número'),
                              ('bairro', 'Bairro'), ('municipio', 'Município'), ('cod_municipio', 'Código IBGE do município'), ('cep', 'CEP'))
             if not str(em.get(k) or '').strip()]
    if falta: raise FiscalError('Complete os dados do emitente em Configurações > Nota Fiscal: ' + ', '.join(falta) + '.', 400)
    cmun, cep = digits(em['cod_municipio']), digits(em['cep'])
    if len(cmun) != 7 or not cmun.startswith(cuf): raise FiscalError(f'Código IBGE do município inválido para a UF {uf} (7 dígitos começando com {cuf}).', 400)
    if len(cep) != 8: raise FiscalError('CEP do emitente inválido (8 dígitos).', 400)
    ie = 'ISENTO' if str(em['ie']).strip().upper() == 'ISENTO' else digits(em['ie'])
    if not ie: raise FiscalError('Inscrição Estadual inválida.', 400)
    cnpj = digits(em['cnpj'])
    dest = d.get('destinatario') or {}; ddoc = digits(dest.get('documento'))
    # destinatário
    interestadual = False
    if tipo == 'nfe':
        falt = [k for k in ('logradouro', 'numero', 'bairro', 'municipio', 'cod_municipio', 'uf', 'cep') if not str(dest.get(k) or '').strip()]
        if len(ddoc) not in (11, 14) or falt:
            raise FiscalError('NF-e exige destinatário com CPF/CNPJ e endereço completo (faltando: %s). O PDV ainda não coleta o endereço.' % ', '.join(falt or ['documento']), 400)
        interestadual = str(dest['uf']).upper() != uf
    # itens
    itens = d.get('itens') or []
    if not itens: raise FiscalError('Nota sem itens.', 400)
    rows = []
    for it in itens:
        q, p = D(it.get('qty', 1)), D(it.get('price', 0))
        if q <= 0 or p <= 0: raise FiscalError('Item com quantidade ou preço inválido.', 400)
        rows.append((it, q, p, (q * p).quantize(Decimal('0.01'), ROUND_HALF_UP)))
    vprods = [r[3] for r in rows]; soma = sum(vprods)
    total = D(d.get('total', soma)).quantize(Decimal('0.01'), ROUND_HALF_UP)
    if total <= 0: raise FiscalError('Valor total inválido.', 400)
    dif = soma - total
    desc = _spread(dif, vprods) if dif > 0 else [Decimal(0)] * len(rows)
    outro = _spread(-dif, vprods) if dif < 0 else [Decimal(0)] * len(rows)
    if any(dd > v for dd, v in zip(desc, vprods)): raise FiscalError('Desconto maior que o valor dos itens.', 400)
    # chave
    dh = agora.isoformat(timespec='seconds')
    chave17 = f"{cuf}{agora:%y%m}{cnpj}{mod}{serie:03d}{nnf:09d}1{make_cnf(cnpj, mod, serie, nnf)}"
    chave = chave17 + dv11(chave17)
    homolog = env == '2'
    ncm_pad, cfop_pad = os.environ.get('TSX_NCM', '22021000'), os.environ.get('TSX_CFOP', '5102')
    dets = []
    for i, (it, q, p, vp) in enumerate(rows, 1):
        nome = HOMOL_PROD if (homolog and i == 1) else str(it.get('desc') or 'Item')
        un = 'KG' if str(it.get('unit', '')).lower() == 'kg' or str(it.get('desc', '')).lower().rstrip().endswith('(kg)') else 'UN'
        cfop = str(it.get('cfop') or cfop_pad)
        if interestadual and cfop.startswith('5'): cfop = '6' + cfop[1:]
        dets.append(
            f'<det nItem="{i}"><prod><cProd>{i}</cProd><cEAN>SEM GTIN</cEAN><xProd>{tx(nome, 120) or "Item"}</xProd><NCM>{digits(it.get("ncm") or ncm_pad)}</NCM>'
            f'<CFOP>{cfop}</CFOP><uCom>{un}</uCom><qCom>{num(q, 4, 0)}</qCom><vUnCom>{num(p)}</vUnCom><vProd>{money(vp)}</vProd>'
            f'<cEANTrib>SEM GTIN</cEANTrib><uTrib>{un}</uTrib><qTrib>{num(q, 4, 0)}</qTrib><vUnTrib>{num(p)}</vUnTrib>'
            + (f'<vDesc>{money(desc[i-1])}</vDesc>' if desc[i-1] > 0 else '') + (f'<vOutro>{money(outro[i-1])}</vOutro>' if outro[i-1] > 0 else '')
            + '<indTot>1</indTot></prod><imposto><ICMS><ICMSSN102><orig>0</orig><CSOSN>' + csosn + '</CSOSN></ICMSSN102></ICMS>'
            '<PIS><PISOutr><CST>49</CST><vBC>0.00</vBC><pPIS>0.0000</pPIS><vPIS>0.00</vPIS></PISOutr></PIS>'
            '<COFINS><COFINSOutr><CST>49</CST><vBC>0.00</vBC><pCOFINS>0.0000</pCOFINS><vCOFINS>0.00</vCOFINS></COFINSOutr></COFINS></imposto></det>')
    vdesc, voutro = sum(desc), sum(outro)
    ide = (f'<ide><cUF>{cuf}</cUF><cNF>{chave[35:43]}</cNF><natOp>{"VENDA AO CONSUMIDOR" if tipo == "nfce" else "VENDA DE MERCADORIA"}</natOp><mod>{mod}</mod>'
           f'<serie>{serie}</serie><nNF>{nnf}</nNF><dhEmi>{dh}</dhEmi><tpNF>1</tpNF><idDest>{2 if interestadual else 1}</idDest><cMunFG>{cmun}</cMunFG>'
           f'<tpImp>{4 if tipo == "nfce" else 1}</tpImp><tpEmis>1</tpEmis><cDV>{chave[-1]}</cDV><tpAmb>{env}</tpAmb><finNFe>1</finNFe><indFinal>1</indFinal>'
           f'<indPres>1</indPres><procEmi>0</procEmi><verProc>TSX 5.0</verProc></ide>')
    emit = (f'<emit><CNPJ>{cnpj}</CNPJ><xNome>{tx(em["razao"], 60)}</xNome>' + (f'<xFant>{tx(em.get("fantasia"), 60)}</xFant>' if str(em.get('fantasia') or '').strip() else '')
            + f'<enderEmit><xLgr>{tx(em["logradouro"], 60)}</xLgr><nro>{tx(em["numero"], 60)}</nro>'
            + (f'<xCpl>{tx(em.get("complemento"), 60)}</xCpl>' if str(em.get('complemento') or '').strip() else '')
            + f'<xBairro>{tx(em["bairro"], 60)}</xBairro><cMun>{cmun}</cMun><xMun>{tx(em["municipio"], 60)}</xMun><UF>{uf}</UF><CEP>{cep}</CEP>'
            f'<cPais>1058</cPais><xPais>BRASIL</xPais>' + (f'<fone>{digits(em.get("fone"))[:14]}</fone>' if len(digits(em.get('fone'))) >= 6 else '')
            + f'</enderEmit><IE>{ie}</IE><CRT>{str(em.get("crt") or "1")}</CRT></emit>')
    xnome_dest = HOMOL_NOME if homolog else tx(dest.get('nome'), 60)
    dst = ''
    if len(ddoc) in (11, 14):
        dst = f'<dest><{"CPF" if len(ddoc) == 11 else "CNPJ"}>{ddoc}</{"CPF" if len(ddoc) == 11 else "CNPJ"}>'
        if xnome_dest and (dest.get('nome') or tipo == 'nfe'): dst += f'<xNome>{xnome_dest or "CONSUMIDOR"}</xNome>'
        if tipo == 'nfe':
            dst += (f'<enderDest><xLgr>{tx(dest["logradouro"], 60)}</xLgr><nro>{tx(dest["numero"], 60)}</nro><xBairro>{tx(dest["bairro"], 60)}</xBairro>'
                    f'<cMun>{digits(dest["cod_municipio"])}</cMun><xMun>{tx(dest["municipio"], 60)}</xMun><UF>{str(dest["uf"]).upper()}</UF><CEP>{digits(dest["cep"])}</CEP>'
                    f'<cPais>1058</cPais><xPais>BRASIL</xPais></enderDest>')
        dst += '<indIEDest>9</indIEDest></dest>'
    elif tipo == 'nfe': raise FiscalError('NF-e exige CPF/CNPJ do destinatário.', 400)
    tp = forma_pgto(d.get('pagamento'))
    pag = ('<pag><detPag>' + ('<indPag>1</indPag>' if tp in ('05',) else '<indPag>0</indPag>') + f'<tPag>{tp}</tPag>'
           + ('<xPag>Outros</xPag>' if tp == '99' else '') + f'<vPag>{money(total)}</vPag>'
           + ('<card><tpIntegra>2</tpIntegra></card>' if tp in ('03', '04') else '') + '</detPag></pag>')
    tot = (f'<total><ICMSTot><vBC>0.00</vBC><vICMS>0.00</vICMS><vICMSDeson>0.00</vICMSDeson><vFCP>0.00</vFCP><vBCST>0.00</vBCST><vST>0.00</vST>'
           f'<vFCPST>0.00</vFCPST><vFCPSTRet>0.00</vFCPSTRet><vProd>{money(soma)}</vProd><vFrete>0.00</vFrete><vSeg>0.00</vSeg><vDesc>{money(vdesc)}</vDesc>'
           f'<vII>0.00</vII><vIPI>0.00</vIPI><vIPIDevol>0.00</vIPIDevol><vPIS>0.00</vPIS><vCOFINS>0.00</vCOFINS><vOutro>{money(voutro)}</vOutro>'
           f'<vNF>{money(total)}</vNF></ICMSTot></total>')
    supl = ''
    if tipo == 'nfce': supl = _supl_nfce(em, uf, env, chave)
    xml = (f'<NFe xmlns="{NS}"><infNFe versao="4.00" Id="NFe{chave}">{ide}{emit}{dst}{"".join(dets)}{tot}<transp><modFrete>9</modFrete></transp>{pag}</infNFe>{supl}</NFe>')
    return xml, chave

def _supl_nfce(em, uf, env, chave):
    """infNFeSupl: QR Code (v2 com CSC, quando houver CSC cadastrado; senão v3, que não usa CSC) + URL de consulta."""
    t = sefaz_tbl()['65'][uf]
    qr_url, url_chave = t[env].get('Q', ''), sefaz_tbl()['K'][env].get(uf, '')
    if not qr_url or not url_chave: raise FiscalError(f'URL do QR Code não disponível para a UF {uf}.', 400)
    csc, cid = str(em.get('csc') or '').strip(), digits(em.get('csc_id'))
    ver = os.environ.get('TSX_QRCODE') or ('2' if (csc and cid) else '3')
    if ver == '2':
        if not (csc and cid): raise FiscalError('QR Code v2 exige CSC e ID do CSC (Configurações > Nota Fiscal).', 400)
        seq = f'{chave}|2|{env}|{int(cid)}'
        qr = f'{qr_url}?p={seq}|{hashlib.sha1((seq + csc).encode()).hexdigest().upper()}'
    else:
        qr = f'{qr_url}?p={chave}|3|{env}'
    return f'<infNFeSupl><qrCode>{xesc(qr)}</qrCode><urlChave>{xesc(url_chave)}</urlChave></infNFeSupl>'

def _agora(uf):
    tz = datetime.timezone(datetime.timedelta(hours=UF_TZ.get(uf, -3)))
    return datetime.datetime.now(datetime.timezone.utc).astimezone(tz).replace(microsecond=0)

# ---------- envio ----------
def enviar_lote(ci, mod, uf, env, nfe_xml):
    lote = f'{datetime.datetime.now():%y%m%d%H%M%S}{secrets.randbelow(1000):03d}'
    ret = soap_call(ci, mod, uf, env, 'A', f'<enviNFe xmlns="{NS}" versao="4.00"><idLote>{lote}</idLote><indSinc>1</indSinc>{nfe_xml}</enviNFe>')
    cs, mot = ch(ret, 'cStat'), ch(ret, 'xMotivo')
    p = ret.xpath('./*[local-name()="protNFe"]')
    if p: return parse_prot(p[0])
    if cs in ('108', '109'): raise SefazDown(f'SEFAZ indisponível ({cs} - {mot}).')
    if cs in ('103', '105'):                                    # lote recebido de forma assíncrona: consulta o recibo
        nrec = xt(ret, 'infRec', 'nRec')
        for _ in range(4):
            time.sleep(2.5)
            r2 = soap_call(ci, mod, uf, env, 'R', f'<consReciNFe xmlns="{NS}" versao="4.00"><tpAmb>{env}</tpAmb><nRec>{nrec}</nRec></consReciNFe>')
            p = r2.xpath('./*[local-name()="protNFe"]')
            if p: return parse_prot(p[0])
            if ch(r2, 'cStat') not in ('105', '106'): return {'cStat': ch(r2, 'cStat'), 'xMotivo': ch(r2, 'xMotivo'), 'el': None, 'nProt': ''}
        raise SefazDown('SEFAZ ainda processando o lote. Consulte novamente em instantes.')
    return {'cStat': cs, 'xMotivo': mot, 'el': None, 'nProt': ''}  # rejeição do lote inteiro (ex.: 215 falha de schema)

def _emitir(d):
    _need_libs()
    env = str(d.get('ambiente') or '2')
    if env not in ('1', '2'): raise FiscalError('Ambiente inválido (1 = produção, 2 = homologação).', 400)
    tipo = 'nfce' if str(d.get('tipo', '')).upper().startswith('NFC') else 'nfe'; mod = '65' if tipo == 'nfce' else '55'
    em = d.get('emitente') or {}; cnpj = digits(em.get('cnpj'))
    if len(cnpj) != 14: raise FiscalError('CNPJ do emitente inválido (Configurações > Dados da Empresa).', 400)
    uf = str(em.get('uf') or '').upper()
    if uf not in UF_COD: raise FiscalError('UF do emitente inválida (Configurações > Nota Fiscal).', 400)
    try: serie, nnf = int(digits(d.get('serie')) or 1), int(float(d.get('numero') or 0))
    except ValueError: raise FiscalError('Série/número inválidos.', 400)
    if not (0 <= serie <= 889) or not (1 <= nnf <= 999999999): raise FiscalError('Série (0-889) ou número (1-999999999) fora do permitido.', 400)
    em = dict(em, uf=uf, cnpj=cnpj)
    ci = get_cert(cnpj)
    ref = f'tsx-{cnpj}-{tipo}-{serie}-{nnf}'
    with ref_lock(ref):
        rec = fisc_get(ref)
        if rec and rec['status'] in ('autorizada', 'cancelada', 'denegada') and rec.get('env') == env: return _resp(rec)
        if rec and rec['status'] in ('enviando', 'processando') and rec.get('env') == env:   # idempotência: a SEFAZ pode já ter autorizado
            st = consulta_chave(ci, rec['chave'], env)
            if st['status'] == 'autorizada' and st['prot']: return _resp(_autorizar(rec, st['prot']))
            if st['status'] == 'cancelada': rec.update(status='cancelada', mensagem='Nota cancelada'); fisc_save(rec); return _resp(rec)
            if st['status'] == 'denegada': rec.update(status='denegada', mensagem=f"{st['cStat']} - {st['xMotivo']}"); fisc_save(rec); return _resp(rec)
            if st['status'] not in ('nao_consta', 'rejeitada'):
                rec.update(status='processando', mensagem=f"{st['cStat']} - {st['xMotivo']}"); fisc_save(rec); return _resp(rec)
        xml, chave = build_nfe(tipo, d, em, env, serie, nnf, ci, _agora(uf))
        xml = sign_xml(xml, 'infNFe', ci)
        rec = {'ref': ref, 'chave': chave, 'tipo': tipo, 'mod': mod, 'env': env, 'cnpj': cnpj, 'uf': uf, 'serie': serie, 'numero': nnf,
               'status': 'enviando', 'xml_nfe': xml, 'mensagem': 'Enviando à SEFAZ', 'criada': datetime.datetime.now().isoformat(timespec='seconds')}
        fisc_save(rec)                                           # grava ANTES de enviar (se a resposta se perder, o reenvio consulta primeiro)
        try: prot = enviar_lote(ci, mod, uf, env, xml)
        except SefazDown as e:
            rec.update(status='processando', mensagem=e.msg); fisc_save(rec); raise
        cs, mot = prot['cStat'], prot['xMotivo']
        if prot.get('el') is not None and cs == '204':           # duplicidade: já existe na SEFAZ -> consulta e adota o protocolo
            st = consulta_chave(ci, chave, env)
            if st['status'] == 'autorizada' and st['prot']: return _resp(_autorizar(rec, st['prot']))
        kind = classify(cs) if prot.get('el') is not None else 'rejeitada'
        if kind == 'autorizada': return _resp(_autorizar(rec, prot))
        rec.update(status=kind, mensagem=(f'Denegada {cs}: {mot}' if kind == 'denegada' else f'Rejeição {cs}: {mot}'), protocolo=prot.get('nProt', ''))
        fisc_save(rec); return _resp(rec)

def _fail(e):
    return jsonify(status=e.status, mensagem=e.msg), e.http

@app.post('/api/emitir')
@need_auth
def emitir():
    d = request.get_json(silent=True) or {}
    try: return _emitir(d)
    except FiscalError as e: return _fail(e)
    except Exception as e:
        app.logger.exception('emitir'); return jsonify(status='erro', mensagem=f'Erro interno ao emitir: {e}'), 500

@app.get('/api/consultar/<tipo>/<ref>')
@need_auth
def consultar(tipo, ref):
    env = request.args.get('ambiente', '2')
    ref = safe_id(ref)
    try:
        _need_libs()
        if tipo not in ('nfce', 'nfe'): raise FiscalError('Tipo inválido (nfce ou nfe).', 400)
        rec = fisc_by_chave(ref) if re.fullmatch(r'\d{44}', ref) else fisc_get(ref)
        chave = ref if re.fullmatch(r'\d{44}', ref) else (rec or {}).get('chave')
        if not chave: raise FiscalError('Nota não encontrada para a referência informada.', 404)
        env = (rec or {}).get('env') or env
        st = consulta_chave(get_cert(chave[6:20]), chave, env)
        if rec:
            if st['status'] == 'autorizada' and st['prot'] and rec['status'] != 'autorizada': _autorizar(rec, st['prot'])
            elif st['status'] == 'cancelada' and rec['status'] != 'cancelada': rec.update(status='cancelada', mensagem='Nota cancelada'); fisc_save(rec)
            elif st['status'] == 'denegada': rec.update(status='denegada', mensagem=f"{st['cStat']} - {st['xMotivo']}"); fisc_save(rec)
            elif st['status'] in ('nao_consta', 'rejeitada') and rec['status'] in ('enviando', 'processando'):
                rec.update(status='rejeitada', mensagem=f"{st['cStat']} - {st['xMotivo']}"); fisc_save(rec)
            return _resp(rec)
        p = st['prot']
        mapa = {'autorizada': 200, 'cancelada': 200, 'denegada': 422, 'nao_consta': 404, 'rejeitada': 422}
        return jsonify(status='rejeitada' if st['status'] in ('denegada', 'rejeitada') else st['status'], chave=chave if st['status'] in ('autorizada', 'cancelada') else '',
                       protocolo=p['nProt'] if p else '', mensagem=f"{st['cStat']} - {st['xMotivo']}"), mapa.get(st['status'], 502)
    except SefazDown as e: return jsonify(status='processando', mensagem=e.msg), 202
    except FiscalError as e: return _fail(e)

@app.post('/api/cancelar')
@need_auth
def cancelar():
    d = request.get_json(silent=True) or {}
    try:
        _need_libs()
        just = re.sub(r'\s+', ' ', str(d.get('justificativa', ''))).strip()
        if len(just) < 15: raise FiscalError('A justificativa precisa ter ao menos 15 caracteres.', 400)
        ref = safe_id(d.get('ref') or d.get('chave'))
        rec = fisc_by_chave(ref) if re.fullmatch(r'\d{44}', ref) else fisc_get(ref)
        chave = ref if re.fullmatch(r'\d{44}', ref) else (rec or {}).get('chave')
        if not chave: raise FiscalError('Nota não encontrada para a referência informada.', 404)
        env = str(d.get('ambiente') or (rec or {}).get('env') or '2')
        cnpj, uf, mod = chave[6:20], COD_UF.get(chave[:2]), chave[20:22]
        ci = get_cert(cnpj)
        nprot = digits(d.get('protocolo')) or (rec or {}).get('protocolo', '')
        if not nprot:
            st = consulta_chave(ci, chave, env)
            if st['status'] != 'autorizada' or not st['prot']: raise FiscalError(f"Nota não autorizada na SEFAZ ({st['cStat']} - {st['xMotivo']}): não há o que cancelar.", 422, 'rejeitada')
            nprot = st['prot']['nProt']
        agora = _agora(uf); lote = f'{datetime.datetime.now():%y%m%d%H%M%S}{secrets.randbelow(1000):03d}'
        ev = (f'<evento xmlns="{NS}" versao="1.00"><infEvento Id="ID110111{chave}01"><cOrgao>{chave[:2]}</cOrgao><tpAmb>{env}</tpAmb><CNPJ>{cnpj}</CNPJ>'
              f'<chNFe>{chave}</chNFe><dhEvento>{agora.isoformat(timespec="seconds")}</dhEvento><tpEvento>110111</tpEvento><nSeqEvento>1</nSeqEvento>'
              f'<verEvento>1.00</verEvento><detEvento versao="1.00"><descEvento>Cancelamento</descEvento><nProt>{nprot}</nProt><xJust>{tx(just, 255)}</xJust></detEvento></infEvento></evento>')
        ev = sign_xml(ev, 'infEvento', ci)
        ret = soap_call(ci, mod, uf, env, 'E', f'<envEvento xmlns="{NS}" versao="1.00"><idLote>{lote}</idLote>{ev}</envEvento>')
        cs, mot = ch(ret, 'cStat'), ch(ret, 'xMotivo')
        re_ = ret.xpath('./*[local-name()="retEvento"]')
        if cs in ('108', '109'): raise SefazDown(f'SEFAZ indisponível ({cs} - {mot}).')
        if not re_: return jsonify(status='rejeitada', mensagem=f'Rejeição {cs}: {mot}'), 422
        ics, imot, iprot = xt(re_[0], 'infEvento', 'cStat'), xt(re_[0], 'infEvento', 'xMotivo'), xt(re_[0], 'infEvento', 'nProt')
        if ics not in ('135', '136', '155'): return jsonify(status='rejeitada', mensagem=f'Rejeição {ics}: {imot}'), 422
        if rec:
            rec.update(status='cancelada', mensagem=f'{ics} - {imot}', protocolo_cancel=iprot,
                       xml_cancel=f'<?xml version="1.0" encoding="UTF-8"?><procEventoNFe xmlns="{NS}" versao="1.00">{ev}{xml_of(re_[0])}</procEventoNFe>')
            fisc_save(rec)
        return jsonify(status='cancelada', chave=chave, protocolo=iprot, mensagem=f'{ics} - {imot}'), 200
    except SefazDown as e: return jsonify(status='processando', mensagem=e.msg), 202
    except FiscalError as e: return _fail(e)
    except Exception as e:
        app.logger.exception('cancelar'); return jsonify(status='erro', mensagem=f'Erro interno ao cancelar: {e}'), 500

@app.get('/api/status')
@need_auth
def status():
    env = request.args.get('ambiente', '2')
    try:
        _need_libs()
        sset = (jread(STATE_F, {}) or {}).get('settings') or {}
        cnpj = digits(request.args.get('cnpj') or sset.get('cnpj'))
        uf = str(request.args.get('uf') or (sset.get('fiscal') or {}).get('uf') or '').upper()
        if len(cnpj) != 14 or uf not in UF_COD: raise FiscalError('Informe CNPJ da empresa e UF do emitente (Configurações).', 400)
        ci = get_cert(cnpj)
    except FiscalError as e: return jsonify(ok=False, mensagem=e.msg), e.http
    res = []
    for mod, nome in (('65', 'NFC-e'), ('55', 'NF-e')):
        try:
            ret = soap_call(ci, mod, uf, env, 'S', f'<consStatServ xmlns="{NS}" versao="4.00"><tpAmb>{env}</tpAmb><cUF>{UF_COD[uf]}</cUF><xServ>STATUS</xServ></consStatServ>')
            cs, mot = ch(ret, 'cStat'), ch(ret, 'xMotivo')
            res.append({'modelo': nome, 'ok': cs == '107', 'cStat': cs, 'mensagem': f'{cs} - {mot}'})
        except FiscalError as e: res.append({'modelo': nome, 'ok': False, 'mensagem': e.msg})
    ok = all(r['ok'] for r in res)
    return jsonify(ok=ok, ambiente='produção' if env == '1' else 'homologação', servicos=res,
                   mensagem=('Conexão direta com a SEFAZ-%s OK (NFC-e e NF-e em operação).' % uf) if ok else ' | '.join(f"{r['modelo']}: {r['mensagem']}" for r in res)), (200 if ok else 502)

# ---------- DANFE simplificado + XML (links com token assinado: abrem em nova aba sem login) ----------
def _tok_ok(chave):
    try: return SER.loads(request.args.get('t', ''), max_age=60 * 60 * 24 * 3650) == chave
    except (BadSignature, SignatureExpired): return False

@app.get('/api/fiscal/xml/<chave>')
def fiscal_xml(chave):
    chave = safe_id(chave)
    if not _tok_ok(chave): return 'Link inválido.', 403
    rec = fisc_by_chave(chave)
    if not rec or not rec.get('xml'): return 'XML não encontrado.', 404
    return Response(rec['xml'], mimetype='application/xml', headers={'Content-Disposition': f'inline; filename="{chave}-nfe.xml"'})

@app.get('/api/danfe/<chave>')
def danfe(chave):
    chave = safe_id(chave)
    if not _tok_ok(chave): return 'Link inválido.', 403
    rec = fisc_by_chave(chave)
    if not rec or not rec.get('xml'): return 'Documento não encontrado.', 404
    x = etree.fromstring(rec['xml'].encode('utf-8')); e = _html.escape
    nfce = rec['mod'] == '65'; homolog = rec.get('env') == '2'
    itens = ''.join(f'<tr><td>{e(xt(dt, "xProd"))}</td><td class="r">{e(xt(dt, "qCom"))} {e(xt(dt, "uCom"))}</td><td class="r">{e(xt(dt, "vUnCom"))}</td><td class="r">{e(xt(dt, "vProd"))}</td></tr>'
                    for dt in x.xpath('//*[local-name()="det"]'))
    qr = xt(x, 'infNFeSupl', 'qrCode'); aviso = []
    if homolog: aviso.append('EMITIDA EM AMBIENTE DE HOMOLOGAÇÃO - SEM VALOR FISCAL')
    if rec['status'] == 'cancelada': aviso.append('NOTA CANCELADA')
    fmt = ' '.join(chave[i:i + 4] for i in range(0, 44, 4))
    page = f'''<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><title>{'DANFE NFC-e' if nfce else 'DANFE'} {e(xt(x, "nNF"))}</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>body{{font:13px Arial,sans-serif;max-width:{'380px' if nfce else '820px'};margin:12px auto;padding:0 10px;color:#111}}
h1{{font-size:16px;margin:4px 0}}.c{{text-align:center}}.r{{text-align:right}}table{{width:100%;border-collapse:collapse;margin:8px 0}}td,th{{padding:3px 4px;border-bottom:1px dashed #999;text-align:left}}
.w{{background:#fee;border:1px solid #c00;color:#900;padding:6px;margin:8px 0;text-align:center;font-weight:bold}}.k{{word-break:break-all;font:12px monospace}}
@media print{{.np{{display:none}}}}</style></head><body>
<div class="c"><h1>{e(xt(x, "emit", "xNome"))}</h1>CNPJ {e(xt(x, "emit", "CNPJ"))} - IE {e(xt(x, "emit", "IE"))}<br>{e(xt(x, "enderEmit", "xLgr"))}, {e(xt(x, "enderEmit", "nro"))} - {e(xt(x, "enderEmit", "xBairro"))} - {e(xt(x, "enderEmit", "xMun"))}/{e(xt(x, "enderEmit", "UF"))}
<h1>{'DANFE NFC-e - Documento Auxiliar da Nota Fiscal de Consumidor Eletrônica' if nfce else 'DANFE (simplificado) - NF-e'}</h1>Nº {e(xt(x, "nNF"))} Série {e(xt(x, "serie"))} - Emissão {e(xt(x, "dhEmi"))}</div>
{''.join(f'<div class="w">{e(a)}</div>' for a in aviso)}
<table><tr><th>Descrição</th><th class="r">Qtde</th><th class="r">Vl. Unit.</th><th class="r">Vl. Total</th></tr>{itens}</table>
<table><tr><td>Valor total R$</td><td class="r"><b>{e(xt(x, "ICMSTot", "vNF"))}</b></td></tr><tr><td>Forma de pagamento (tPag)</td><td class="r">{e(xt(x, "detPag", "tPag"))} - R$ {e(xt(x, "detPag", "vPag"))}</td></tr></table>
{('<p>Destinatário: ' + e(xt(x, 'dest', 'xNome')) + ' ' + e(xt(x, 'dest', 'CPF') or xt(x, 'dest', 'CNPJ')) + '</p>') if x.xpath('//*[local-name()="dest"]') else ''}
<div class="c"><b>Chave de acesso</b><div class="k">{fmt}</div><p>Protocolo de autorização: {e(rec.get("protocolo", ""))}<br>Consulta: {e(xt(x, "infNFeSupl", "urlChave"))}</p>
<div id="qr" style="display:inline-block"></div><br><svg id="bc"></svg></div>
<p class="c np"><button onclick="print()">Imprimir</button></p>
<script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"></script><script src="https://cdn.jsdelivr.net/npm/jsbarcode@3.11.6/dist/JsBarcode.all.min.js"></script>
<script>try{{var q={json.dumps(qr)};if(q)new QRCode(document.getElementById('qr'),{{text:q,width:150,height:150}});
if(!q)JsBarcode('#bc',{json.dumps(chave)},{{format:'CODE128',width:1,height:50,displayValue:false}});}}catch(e){{}}</script></body></html>'''
    return Response(page, mimetype='text/html')

def find_edge():
    cands = [shutil.which('msedge'), shutil.which('microsoft-edge'),
             r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
             r'C:\Program Files\Microsoft\Edge\Application\msedge.exe',
             '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge']
    return next((c for c in cands if c and Path(c).exists()), None)

def auto_close():
    v = os.environ.get('TSX_ENCERRAR_AO_FECHAR')
    return (v == '1') if v is not None else not tunnel_wanted()       # com túnel ligado, fechar a janela NÃO derruba o acesso do celular

def open_window(port, owner=True):
    for _ in range(100):                                   # espera o servidor subir
        try: socket.create_connection(('127.0.0.1', port), timeout=0.3).close(); break
        except OSError: time.sleep(0.1)
    url = f'http://localhost:{port}'
    edge = find_edge()
    if not edge:
        print(' Edge não encontrado: abrindo no navegador padrão.'); webbrowser.open(url); return
    prof = DATA / 'edge_profile'; prof.mkdir(exist_ok=True)   # perfil próprio = janela independente
    proc = subprocess.Popen([edge, f'--app={url}', '--start-fullscreen', f'--user-data-dir={prof}',
                             '--no-first-run', '--no-default-browser-check',
                             '--disable-background-mode', '--disable-features=msStartupBoost'])   # impede o Edge de ficar rodando escondido
    if owner and auto_close():                              # reserva: se o Edge terminar de vez e nenhuma janela der sinal, encerra
        proc.wait(); time.sleep(8)
        if not windows_alive(30): quit_server('Janela fechada')

def port_busy():
    try: socket.create_connection(('127.0.0.1', PORT), timeout=0.5).close(); return True
    except OSError: return False

def ensure_firewall():
    """Windows: libera a porta para os outros aparelhos (só funciona se executado como administrador; senão o Windows pergunta)."""
    if os.name != 'nt': return
    try:
        run = lambda *a: subprocess.run(['netsh', 'advfirewall', 'firewall', *a], capture_output=True, creationflags=0x08000000)
        if run('show', 'rule', 'name=TS SISTEM X').returncode == 0: return
        args = ['name=TS SISTEM X', 'dir=in', 'action=allow', 'protocol=TCP', f'localport={PORT}', 'profile=any']   # profile=any: vale também em rede "Pública"
        if run('add', 'rule', *args).returncode != 0:                 # sem permissão de administrador: pede ao Windows (aparece a janelinha "Sim/Não")
            cmd = "Start-Process netsh -Verb RunAs -WindowStyle Hidden -ArgumentList 'advfirewall firewall add rule " + ' '.join(a.replace('name=TS SISTEM X', 'name=\\"TS SISTEM X\\"') for a in args) + "'"
            subprocess.run(['powershell', '-NoProfile', '-Command', cmd], capture_output=True, creationflags=0x08000000)
    except Exception: pass

# Tabela de Web Services da SEFAZ (NF-e 55 / NFC-e 65, homologação '2' e produção '1'), por UF -> autorizador.
# A=Autorização  R=RetAutorização  C=Consulta  S=Status  E=Evento  Q=URL do QR Code (NFC-e)  K=URL de consulta pela chave.
# Fonte: tabelas do projeto open source sped-nfe (nfephp-org). Confira periodicamente no Portal Nacional da NF-e.
_SEFAZ_RAW = r'''{"55":{"AC":{"a":"SVRS","1":{"A":"https://nfe.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"},"2":{"A":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"}},"AL":{"a":"SVRS","1":{"A":"https://nfe.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"},"2":{"A":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"}},"AM":{"a":"AM","1":{"A":"https://nfe.sefaz.am.gov.br/services2/services/NfeAutorizacao4","R":"https://nfe.sefaz.am.gov.br/services2/services/NfeRetAutorizacao4","C":"https://nfe.sefaz.am.gov.br/services2/services/NfeConsulta4","S":"https://nfe.sefaz.am.gov.br/services2/services/NfeStatusServico4","E":"https://nfe.sefaz.am.gov.br/services2/services/RecepcaoEvento4"},"2":{"A":"https://homnfe.sefaz.am.gov.br/services2/services/NfeAutorizacao4","R":"https://homnfe.sefaz.am.gov.br/services2/services/NfeRetAutorizacao4","C":"https://homnfe.sefaz.am.gov.br/services2/services/NfeConsulta4","S":"https://homnfe.sefaz.am.gov.br/services2/services/NfeStatusServico4","E":"https://homnfe.sefaz.am.gov.br/services2/services/RecepcaoEvento4"}},"AP":{"a":"SVRS","1":{"A":"https://nfe.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"},"2":{"A":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"}},"BA":{"a":"BA","1":{"A":"https://nfe.sefaz.ba.gov.br/webservices/NFeAutorizacao4/NFeAutorizacao4.asmx","R":"https://nfe.sefaz.ba.gov.br/webservices/NFeRetAutorizacao4/NFeRetAutorizacao4.asmx","C":"https://nfe.sefaz.ba.gov.br/webservices/NFeConsultaProtocolo4/NFeConsultaProtocolo4.asmx","S":"https://nfe.sefaz.ba.gov.br/webservices/NFeStatusServico4/NFeStatusServico4.asmx","E":"https://nfe.sefaz.ba.gov.br/webservices/NFeRecepcaoEvento4/NFeRecepcaoEvento4.asmx"},"2":{"A":"https://hnfe.sefaz.ba.gov.br/webservices/NFeAutorizacao4/NFeAutorizacao4.asmx","R":"https://hnfe.sefaz.ba.gov.br/webservices/NFeRetAutorizacao4/NFeRetAutorizacao4.asmx","C":"https://hnfe.sefaz.ba.gov.br/webservices/NFeConsultaProtocolo4/NFeConsultaProtocolo4.asmx","S":"https://hnfe.sefaz.ba.gov.br/webservices/NFeStatusServico4/NFeStatusServico4.asmx","E":"https://hnfe.sefaz.ba.gov.br/webservices/NFeRecepcaoEvento4/NFeRecepcaoEvento4.asmx"}},"CE":{"a":"SVRS","1":{"A":"https://nfe.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"},"2":{"A":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"}},"DF":{"a":"SVRS","1":{"A":"https://nfe.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"},"2":{"A":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"}},"ES":{"a":"SVRS","1":{"A":"https://nfe.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"},"2":{"A":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"}},"GO":{"a":"GO","1":{"A":"https://nfe.sefaz.go.gov.br/nfe/services/NFeAutorizacao4","R":"https://nfe.sefaz.go.gov.br/nfe/services/NFeRetAutorizacao4","C":"https://nfe.sefaz.go.gov.br/nfe/services/NFeConsultaProtocolo4","S":"https://nfe.sefaz.go.gov.br/nfe/services/NFeStatusServico4","E":"https://nfe.sefaz.go.gov.br/nfe/services/NFeRecepcaoEvento4"},"2":{"A":"https://homolog.sefaz.go.gov.br/nfe/services/NFeAutorizacao4","R":"https://homolog.sefaz.go.gov.br/nfe/services/NFeRetAutorizacao4","C":"https://homolog.sefaz.go.gov.br/nfe/services/NFeConsultaProtocolo4","S":"https://homolog.sefaz.go.gov.br/nfe/services/NFeStatusServico4","E":"https://homolog.sefaz.go.gov.br/nfe/services/NFeRecepcaoEvento4"}},"MA":{"a":"SVAN","1":{"A":"https://www.sefazvirtual.fazenda.gov.br/NFeAutorizacao4/NFeAutorizacao4.asmx","R":"https://www.sefazvirtual.fazenda.gov.br/NFeRetAutorizacao4/NFeRetAutorizacao4.asmx","C":"https://www.sefazvirtual.fazenda.gov.br/NFeConsultaProtocolo4/NFeConsultaProtocolo4.asmx","S":"https://www.sefazvirtual.fazenda.gov.br/NFeStatusServico4/NFeStatusServico4.asmx","E":"https://www.sefazvirtual.fazenda.gov.br/NFeRecepcaoEvento4/NFeRecepcaoEvento4.asmx"},"2":{"A":"https://hom.sefazvirtual.fazenda.gov.br/NFeAutorizacao4/NFeAutorizacao4.asmx","R":"https://hom.sefazvirtual.fazenda.gov.br/NFeRetAutorizacao4/NFeRetAutorizacao4.asmx","C":"https://hom.sefazvirtual.fazenda.gov.br/NFeConsultaProtocolo4/NFeConsultaProtocolo4.asmx","S":"https://hom.sefazvirtual.fazenda.gov.br/NFeStatusServico4/NFeStatusServico4.asmx","E":"https://hom.sefazvirtual.fazenda.gov.br/NFeRecepcaoEvento4/NFeRecepcaoEvento4.asmx"}},"MG":{"a":"MG","1":{"A":"https://nfe.fazenda.mg.gov.br/nfe2/services/NFeAutorizacao4","R":"https://nfe.fazenda.mg.gov.br/nfe2/services/NFeRetAutorizacao4","C":"https://nfe.fazenda.mg.gov.br/nfe2/services/NFeConsultaProtocolo4","S":"https://nfe.fazenda.mg.gov.br/nfe2/services/NFeStatusServico4","E":"https://nfe.fazenda.mg.gov.br/nfe2/services/NFeRecepcaoEvento4"},"2":{"A":"https://hnfe.fazenda.mg.gov.br/nfe2/services/NFeAutorizacao4","R":"https://hnfe.fazenda.mg.gov.br/nfe2/services/NFeRetAutorizacao4","C":"https://hnfe.fazenda.mg.gov.br/nfe2/services/NFeConsultaProtocolo4","S":"https://hnfe.fazenda.mg.gov.br/nfe2/services/NFeStatusServico4","E":"https://hnfe.fazenda.mg.gov.br/nfe2/services/NFeRecepcaoEvento4"}},"MS":{"a":"MS","1":{"A":"https://nfe.sefaz.ms.gov.br/ws/NFeAutorizacao4","R":"https://nfe.sefaz.ms.gov.br/ws/NFeRetAutorizacao4","C":"https://nfe.sefaz.ms.gov.br/ws/NFeConsultaProtocolo4","S":"https://nfe.sefaz.ms.gov.br/ws/NFeStatusServico4","E":"https://nfe.sefaz.ms.gov.br/ws/NFeRecepcaoEvento4"},"2":{"A":"https://hom.nfe.sefaz.ms.gov.br/ws/NFeAutorizacao4","R":"https://hom.nfe.sefaz.ms.gov.br/ws/NFeRetAutorizacao4","C":"https://hom.nfe.sefaz.ms.gov.br/ws/NFeConsultaProtocolo4","S":"https://hom.nfe.sefaz.ms.gov.br/ws/NFeStatusServico4","E":"https://hom.nfe.sefaz.ms.gov.br/ws/NFeRecepcaoEvento4"}},"MT":{"a":"MT","1":{"A":"https://nfe.sefaz.mt.gov.br/nfews/v2/services/NfeAutorizacao4","R":"https://nfe.sefaz.mt.gov.br/nfews/v2/services/NfeRetAutorizacao4","C":"https://nfe.sefaz.mt.gov.br/nfews/v2/services/NfeConsulta4","S":"https://nfe.sefaz.mt.gov.br/nfews/v2/services/NfeStatusServico4","E":"https://nfe.sefaz.mt.gov.br/nfews/v2/services/RecepcaoEvento4"},"2":{"A":"https://homologacao.sefaz.mt.gov.br/nfews/v2/services/NfeAutorizacao4","R":"https://homologacao.sefaz.mt.gov.br/nfews/v2/services/NfeRetAutorizacao4","C":"https://homologacao.sefaz.mt.gov.br/nfews/v2/services/NfeConsulta4","S":"https://homologacao.sefaz.mt.gov.br/nfews/v2/services/NfeStatusServico4","E":"https://homologacao.sefaz.mt.gov.br/nfews/v2/services/RecepcaoEvento4"}},"PA":{"a":"SVRS","1":{"A":"https://nfe.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"},"2":{"A":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"}},"PB":{"a":"SVRS","1":{"A":"https://nfe.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"},"2":{"A":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"}},"PE":{"a":"PE","1":{"A":"https://nfe.sefaz.pe.gov.br/nfe-service/services/NFeAutorizacao4","R":"https://nfe.sefaz.pe.gov.br/nfe-service/services/NFeRetAutorizacao4","C":"https://nfe.sefaz.pe.gov.br/nfe-service/services/NFeConsultaProtocolo4","S":"https://nfe.sefaz.pe.gov.br/nfe-service/services/NFeStatusServico4","E":"https://nfe.sefaz.pe.gov.br/nfe-service/services/NFeRecepcaoEvento4"},"2":{"A":"https://nfehomolog.sefaz.pe.gov.br/nfe-service/services/NFeAutorizacao4","R":"https://nfehomolog.sefaz.pe.gov.br/nfe-service/services/NFeRetAutorizacao4","C":"https://nfehomolog.sefaz.pe.gov.br/nfe-service/services/NFeConsultaProtocolo4","S":"https://nfehomolog.sefaz.pe.gov.br/nfe-service/services/NFeStatusServico4","E":"https://nfehomolog.sefaz.pe.gov.br/nfe-service/services/NFeRecepcaoEvento4"}},"PI":{"a":"SVRS","1":{"A":"https://nfe.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"},"2":{"A":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"}},"PR":{"a":"PR","1":{"A":"https://nfe.sefa.pr.gov.br/nfe/NFeAutorizacao4","R":"https://nfe.sefa.pr.gov.br/nfe/NFeRetAutorizacao4","C":"https://nfe.sefa.pr.gov.br/nfe/NFeConsultaProtocolo4","S":"https://nfe.sefa.pr.gov.br/nfe/NFeStatusServico4","E":"https://nfe.sefa.pr.gov.br/nfe/NFeRecepcaoEvento4"},"2":{"A":"https://homologacao.nfe.sefa.pr.gov.br/nfe/NFeAutorizacao4","R":"https://homologacao.nfe.sefa.pr.gov.br/nfe/NFeRetAutorizacao4","C":"https://homologacao.nfe.sefa.pr.gov.br/nfe/NFeConsultaProtocolo4","S":"https://homologacao.nfe.sefa.pr.gov.br/nfe/NFeStatusServico4","E":"https://homologacao.nfe.sefa.pr.gov.br/nfe/NFeRecepcaoEvento4"}},"RJ":{"a":"SVRS","1":{"A":"https://nfe.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"},"2":{"A":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"}},"RN":{"a":"SVRS","1":{"A":"https://nfe.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"},"2":{"A":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"}},"RO":{"a":"SVRS","1":{"A":"https://nfe.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"},"2":{"A":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"}},"RR":{"a":"SVRS","1":{"A":"https://nfe.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"},"2":{"A":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"}},"RS":{"a":"RS","1":{"A":"https://nfe.sefazrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe.sefazrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe.sefazrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe.sefazrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe.sefazrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"},"2":{"A":"https://nfe-homologacao.sefazrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe-homologacao.sefazrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe-homologacao.sefazrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe-homologacao.sefazrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe-homologacao.sefazrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"}},"SC":{"a":"SVRS","1":{"A":"https://nfe.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"},"2":{"A":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"}},"SE":{"a":"SVRS","1":{"A":"https://nfe.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"},"2":{"A":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"}},"SP":{"a":"SP","1":{"A":"https://nfe.fazenda.sp.gov.br/ws/nfeautorizacao4.asmx","R":"https://nfe.fazenda.sp.gov.br/ws/nferetautorizacao4.asmx","C":"https://nfe.fazenda.sp.gov.br/ws/nfeconsultaprotocolo4.asmx","S":"https://nfe.fazenda.sp.gov.br/ws/nfestatusservico4.asmx","E":"https://nfe.fazenda.sp.gov.br/ws/nferecepcaoevento4.asmx"},"2":{"A":"https://homologacao.nfe.fazenda.sp.gov.br/ws/nfeautorizacao4.asmx","R":"https://homologacao.nfe.fazenda.sp.gov.br/ws/nferetautorizacao4.asmx","C":"https://homologacao.nfe.fazenda.sp.gov.br/ws/nfeconsultaprotocolo4.asmx","S":"https://homologacao.nfe.fazenda.sp.gov.br/ws/nfestatusservico4.asmx","E":"https://homologacao.nfe.fazenda.sp.gov.br/ws/nferecepcaoevento4.asmx"}},"TO":{"a":"SVRS","1":{"A":"https://nfe.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"},"2":{"A":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfe-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfe-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx"}}},"65":{"AC":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://www.sefaznet.ac.gov.br/nfce/qrcode"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://www.hml.sefaznet.ac.gov.br/nfce/qrcode"}},"AL":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://nfce.sefaz.al.gov.br/QRCode/consultarNFCe.jsp"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://nfce.sefaz.al.gov.br/QRCode/consultarNFCe.jsp"}},"AM":{"a":"AM","1":{"A":"https://nfce.sefaz.am.gov.br/nfce-services/services/NfeAutorizacao4","R":"https://nfce.sefaz.am.gov.br/nfce-services/services/NfeRetAutorizacao4","C":"https://nfce.sefaz.am.gov.br/nfce-services/services/NfeConsulta4","S":"https://nfce.sefaz.am.gov.br/nfce-services/services/NfeStatusServico4","E":"https://nfce.sefaz.am.gov.br/nfce-services/services/RecepcaoEvento4","Q":"https://sistemas.sefaz.am.gov.br/nfceweb/consultarNFCe.jsp"},"2":{"A":"https://homnfce.sefaz.am.gov.br/nfce-services/services/NfeAutorizacao4","R":"https://homnfce.sefaz.am.gov.br/nfce-services/services/NfeRetAutorizacao4","C":"https://homnfce.sefaz.am.gov.br/nfce-services/services/NfeConsulta4","S":"https://homnfce.sefaz.am.gov.br/nfce-services/services/NfeStatusServico4","E":"https://homnfce.sefaz.am.gov.br/nfce-services/services/RecepcaoEvento4","Q":"https://sistemas.sefaz.am.gov.br/nfceweb-hom/consultarNFCe.jsp"}},"AP":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"https://www.sefaz.ap.gov.br/nfce/nfcep.php"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"https://www.sefaz.ap.gov.br/nfcehml/nfce.php"}},"BA":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://nfe.sefaz.ba.gov.br/servicos/nfce/qrcode.aspx"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://hnfe.sefaz.ba.gov.br/servicos/nfce/qrcode.aspx"}},"CE":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://nfce.sefaz.ce.gov.br/pages/ShowNFCe.html"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://nfceh.sefaz.ce.gov.br/pages/ShowNFCe.html"}},"DF":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://www.fazenda.df.gov.br/nfce/qrcode"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://dec.fazenda.df.gov.br/ConsultarNFCe.aspx"}},"ES":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://app.sefaz.es.gov.br/ConsultaNFCe/qrcode.aspx"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://homologacao.sefaz.es.gov.br/ConsultaNFCe/qrcode.aspx"}},"GO":{"a":"GO","1":{"A":"https://nfe.sefaz.go.gov.br/nfe/services/NFeAutorizacao4","R":"https://nfe.sefaz.go.gov.br/nfe/services/NFeRetAutorizacao4","C":"https://nfe.sefaz.go.gov.br/nfe/services/NFeConsultaProtocolo4","S":"https://nfe.sefaz.go.gov.br/nfe/services/NFeStatusServico4","E":"https://nfe.sefaz.go.gov.br/nfe/services/NFeRecepcaoEvento4","Q":"https://nfeweb.sefaz.go.gov.br/nfeweb/sites/nfce/danfeNFCe"},"2":{"A":"https://homolog.sefaz.go.gov.br/nfe/services/NFeAutorizacao4","R":"https://homolog.sefaz.go.gov.br/nfe/services/NFeRetAutorizacao4","C":"https://homolog.sefaz.go.gov.br/nfe/services/NFeConsultaProtocolo4","S":"https://homolog.sefaz.go.gov.br/nfe/services/NFeStatusServico4","E":"https://homolog.sefaz.go.gov.br/nfe/services/NFeRecepcaoEvento4","Q":"https://nfewebhomolog.sefaz.go.gov.br/nfeweb/sites/nfce/danfeNFCe"}},"MA":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://www.nfce.sefaz.ma.gov.br/portal/consultarNFCe.jsp"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://www.hom.nfce.sefaz.ma.gov.br/portal/consultarNFCe.jsp"}},"MG":{"a":"MG","1":{"A":"https://nfce.fazenda.mg.gov.br/nfce/services/NFeAutorizacao4","R":"https://nfce.fazenda.mg.gov.br/nfce/services/NFeRetAutorizacao4","C":"https://nfce.fazenda.mg.gov.br/nfce/services/NFeConsultaProtocolo4","S":"https://nfce.fazenda.mg.gov.br/nfce/services/NFeStatusServico4","E":"https://nfce.fazenda.mg.gov.br/nfce/services/NFeRecepcaoEvento4","Q":"https://portalsped.fazenda.mg.gov.br/portalnfce/sistema/qrcode.xhtml"},"2":{"A":"https://hnfce.fazenda.mg.gov.br/nfce/services/NFeAutorizacao4","R":"https://hnfce.fazenda.mg.gov.br/nfce/services/NFeRetAutorizacao4","C":"https://hnfce.fazenda.mg.gov.br/nfce/services/NFeConsultaProtocolo4","S":"https://hnfce.fazenda.mg.gov.br/nfce/services/NFeStatusServico4","E":"https://hnfce.fazenda.mg.gov.br/nfce/services/NFeRecepcaoEvento4","Q":"https://portalsped.fazenda.mg.gov.br/portalnfce/sistema/qrcode.xhtml"}},"MS":{"a":"MS","1":{"A":"https://nfce.sefaz.ms.gov.br/ws/NFeAutorizacao4","R":"https://nfce.sefaz.ms.gov.br/ws/NFeRetAutorizacao4","C":"https://nfce.sefaz.ms.gov.br/ws/NFeConsultaProtocolo4","S":"https://nfce.sefaz.ms.gov.br/ws/NFeStatusServico4","E":"https://nfce.sefaz.ms.gov.br/ws/NFeRecepcaoEvento4","Q":"http://www.dfe.ms.gov.br/nfce/qrcode"},"2":{"A":"https://hom.nfce.sefaz.ms.gov.br/ws/NFeAutorizacao4","R":"https://hom.nfce.sefaz.ms.gov.br/ws/NFeRetAutorizacao4","C":"https://hom.nfce.sefaz.ms.gov.br/ws/NFeConsultaProtocolo4","S":"https://hom.nfce.sefaz.ms.gov.br/ws/NFeStatusServico4","E":"https://hom.nfce.sefaz.ms.gov.br/ws/NFeRecepcaoEvento4","Q":"http://www.dfe.ms.gov.br/nfce/qrcode"}},"MT":{"a":"MT","1":{"A":"https://nfce.sefaz.mt.gov.br/nfcews/services/NfeAutorizacao4","R":"https://nfce.sefaz.mt.gov.br/nfcews/services/NfeRetAutorizacao4","C":"https://nfce.sefaz.mt.gov.br/nfcews/services/NfeConsulta4","S":"https://nfce.sefaz.mt.gov.br/nfcews/services/NfeStatusServico4","E":"https://nfce.sefaz.mt.gov.br/nfcews/services/RecepcaoEvento4","Q":"http://www.sefaz.mt.gov.br/nfce/consultanfce"},"2":{"A":"https://homologacao.sefaz.mt.gov.br/nfcews/services/NfeAutorizacao4","R":"https://homologacao.sefaz.mt.gov.br/nfcews/services/NfeRetAutorizacao4","C":"https://homologacao.sefaz.mt.gov.br/nfcews/services/NfeConsulta4","S":"https://homologacao.sefaz.mt.gov.br/nfcews/services/NfeStatusServico4","E":"https://homologacao.sefaz.mt.gov.br/nfcews/services/RecepcaoEvento4","Q":"http://homologacao.sefaz.mt.gov.br/nfce/consultanfce"}},"PA":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"https://appnfc.sefa.pa.gov.br/portal/view/consultas/nfce/nfceForm.seam"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"https://appnfc.sefa.pa.gov.br/portal-homologacao/view/consultas/nfce/nfceForm.seam"}},"PB":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://www.sefaz.pb.gov.br/nfce"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://www.sefaz.pb.gov.br/nfcehom"}},"PE":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://nfce.sefaz.pe.gov.br/nfce/consulta"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://nfcehomolog.sefaz.pe.gov.br/nfce/consulta"}},"PI":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://www.sefaz.pi.gov.br/nfce/qrcode"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://www.sefaz.pi.gov.br/nfce/qrcode"}},"PR":{"a":"PR","1":{"A":"https://nfce.sefa.pr.gov.br/nfce/NFeAutorizacao4","R":"https://nfce.sefa.pr.gov.br/nfce/NFeRetAutorizacao4","C":"https://nfce.sefa.pr.gov.br/nfce/NFeConsultaProtocolo4","S":"https://nfce.sefa.pr.gov.br/nfce/NFeStatusServico4","E":"https://nfce.sefa.pr.gov.br/nfce/NFeRecepcaoEvento4","Q":"http://www.fazenda.pr.gov.br/nfce/qrcode"},"2":{"A":"https://homologacao.nfce.sefa.pr.gov.br/nfce/NFeAutorizacao4","R":"https://homologacao.nfce.sefa.pr.gov.br/nfce/NFeRetAutorizacao4","C":"https://homologacao.nfce.sefa.pr.gov.br/nfce/NFeConsultaProtocolo4","S":"https://homologacao.nfce.sefa.pr.gov.br/nfce/NFeStatusServico4","E":"https://homologacao.nfce.sefa.pr.gov.br/nfce/NFeRecepcaoEvento4","Q":"http://www.fazenda.pr.gov.br/nfce/qrcode"}},"RJ":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"https://consultadfe.fazenda.rj.gov.br/consultaNFCe/QRCode"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://www4.fazenda.rj.gov.br/consultaNFCe/QRCode"}},"RN":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://nfce.set.rn.gov.br/consultarNFCe.aspx"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://hom.nfce.set.rn.gov.br/consultarNFCe.aspx"}},"RO":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://www.nfce.sefin.ro.gov.br/consultanfce/consulta.jsp"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://www.nfce.sefin.ro.gov.br/consultanfce/consulta.jsp"}},"RR":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"https://www.sefaz.rr.gov.br/servlet/qrcode"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://200.174.88.103:8080/nfce/servlet/qrcode"}},"RS":{"a":"RS","1":{"A":"https://nfce.sefazrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.sefazrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.sefazrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.sefazrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.sefazrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"https://www.sefaz.rs.gov.br/NFCE/NFCE-COM.aspx"},"2":{"A":"https://nfce-homologacao.sefazrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.sefazrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.sefazrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.sefazrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.sefazrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"https://www.sefaz.rs.gov.br/NFCE/NFCE-COM.aspx"}},"SC":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"https://sat.sef.sc.gov.br/nfce/consulta"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"https://hom.sat.sef.sc.gov.br/nfce/consulta"}},"SE":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://www.nfce.se.gov.br/nfce/qrcode"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://www.hom.nfe.se.gov.br/nfce/qrcode"}},"SP":{"a":"SP","1":{"A":"https://nfce.fazenda.sp.gov.br/ws/NFeAutorizacao4.asmx","R":"https://nfce.fazenda.sp.gov.br/ws/NFeRetAutorizacao4.asmx","C":"https://nfce.fazenda.sp.gov.br/ws/NFeConsultaProtocolo4.asmx","S":"https://nfce.fazenda.sp.gov.br/ws/NFeStatusServico4.asmx","E":"https://nfce.fazenda.sp.gov.br/ws/NFeRecepcaoEvento4.asmx","Q":"https://www.nfce.fazenda.sp.gov.br/qrcode"},"2":{"A":"https://homologacao.nfce.fazenda.sp.gov.br/ws/NFeAutorizacao4.asmx","R":"https://homologacao.nfce.fazenda.sp.gov.br/ws/NFeRetAutorizacao4.asmx","C":"https://homologacao.nfce.fazenda.sp.gov.br/ws/NFeConsultaProtocolo4.asmx","S":"https://homologacao.nfce.fazenda.sp.gov.br/ws/NFeStatusServico4.asmx","E":"https://homologacao.nfce.fazenda.sp.gov.br/ws/NFeRecepcaoEvento4.asmx","Q":"https://www.homologacao.nfce.fazenda.sp.gov.br/qrcode"}},"TO":{"a":"SVRS","1":{"A":"https://nfce.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://www.sefaz.to.gov.br/nfce/qrcode"},"2":{"A":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeAutorizacao/NFeAutorizacao4.asmx","R":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeRetAutorizacao/NFeRetAutorizacao4.asmx","C":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx","S":"https://nfce-homologacao.svrs.rs.gov.br/ws/NfeStatusServico/NfeStatusServico4.asmx","E":"https://nfce-homologacao.svrs.rs.gov.br/ws/recepcaoevento/recepcaoevento4.asmx","Q":"http://homologacao.sefaz.to.gov.br/nfce/qrcode"}}},"K":{"1":{"AC":"www.sefaznet.ac.gov.br/nfce/consulta","AL":"www.sefaz.al.gov.br/nfce/consulta","AP":"www.sefaz.ap.gov.br/nfce/consulta","AM":"www.sefaz.am.gov.br/nfce/consulta","BA":"http://www.sefaz.ba.gov.br/nfce/consulta","CE":"www.sefaz.ce.gov.br/nfce/consulta","DF":"www.fazenda.df.gov.br/nfce/consulta","ES":"www.sefaz.es.gov.br/nfce/consulta","GO":"www.sefaz.go.gov.br/nfce/consulta","MA":"www.sefaz.ma.gov.br/nfce/consulta","MG":"https://portalsped.fazenda.mg.gov.br/portalnfce","MS":"http://www.dfe.ms.gov.br/nfce/consulta","MT":"http://www.sefaz.mt.gov.br/nfce/consultanfce","PA":"www.sefa.pa.gov.br/nfce/consulta","PE":"nfce.sefaz.pe.gov.br/nfce/consulta","PR":"http://www.fazenda.pr.gov.br/nfce/consulta","PI":"www.sefaz.pi.gov.br/nfce/consulta","RJ":"www.fazenda.rj.gov.br/nfce/consulta","RN":"www.set.rn.gov.br/nfce/consulta","RO":"www.sefin.ro.gov.br/nfce/consulta","RR":"www.sefaz.rr.gov.br/nfce/consulta","RS":"www.sefaz.rs.gov.br/nfce/consulta","SC":"https://sat.sef.sc.gov.br/nfce/consulta","SE":"http://www.nfce.se.gov.br/nfce/consulta","SP":"https://www.nfce.fazenda.sp.gov.br/NFCeConsultaPublica","TO":"www.sefaz.to.gov.br/nfce/consulta","PB":"www.sefaz.pb.gov.br/nfce/consulta"},"2":{"AC":"www.sefaznet.ac.gov.br/nfce/consulta","AL":"www.sefaz.al.gov.br/nfce/consulta","AP":"www.sefaz.ap.gov.br/nfce/consulta","AM":"www.sefaz.am.gov.br/nfce/consulta","BA":"http://hinternet.sefaz.ba.gov.br/nfce/consulta","CE":"www.sefaz.ce.gov.br/nfce/consulta","DF":"www.fazenda.df.gov.br/nfce/consulta","ES":"www.sefaz.es.gov.br/nfce/consulta","GO":"www.nfce.go.gov.br/post/ver/214413/consulta-nfc-e-homologacao","MA":"www.sefaz.ma.gov.br/nfce/consulta","MG":"https://hportalsped.fazenda.mg.gov.br/portalnfce","MS":"http://www.dfe.ms.gov.br/nfce/consulta","MT":"http://homologacao.sefaz.mt.gov.br/nfce/consultanfce","PA":"www.sefa.pa.gov.br/nfce/consulta","PB":"www.sefaz.pb.gov.br/nfcehom","PE":"nfce.sefaz.pe.gov.br/nfce/consulta","PR":"http://www.fazenda.pr.gov.br/nfce/consulta","PI":"www.sefaz.pi.gov.br/nfce/consulta","RJ":"www.fazenda.rj.gov.br/nfce/consulta","RN":"www.set.rn.gov.br/nfce/consulta","RO":"www.sefin.ro.gov.br/nfce/consulta","RR":"www.sefaz.rr.gov.br/nfce/consulta","RS":"www.sefaz.rs.gov.br/nfce/consulta","SE":"http://www.hom.nfe.se.gov.br/nfce/consulta","SC":"https://hom.sat.sef.sc.gov.br/nfce/consulta","SP":"https://www.homologacao.nfce.fazenda.sp.gov.br/NFCeConsultaPublica","TO":"http://homologacao.sefaz.to.gov.br/nfce/consulta.jsf"}}}'''

def wipe_all():
    """FORMATA o sistema: apaga dados, anexos, notas, certificado, backups e o cache das janelas. Cria antes um zip de segurança (sem o certificado)."""
    import zipfile
    ts = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    safe = DATA / 'antes_de_zerar'; safe.mkdir(exist_ok=True)
    zpath = safe / f'dados_{ts}.zip'
    with zipfile.ZipFile(zpath, 'w', zipfile.ZIP_DEFLATED) as z:
        for f in DATA.rglob('*'):
            rel = f.relative_to(DATA).parts
            if not f.is_file() or rel[0] in ('antes_de_zerar', 'edge_profile', 'certs', 'secret.key') or f.suffix == '.tmp': continue
            z.write(f, '/'.join(rel))
    for sub in (FILES, FXML, CERTS, PRE_RESTORE, FISCAL):
        if sub.exists():
            for f in sub.glob('*'):
                if f.is_file(): f.unlink()
    for f in (STATE_F, INST_F, DATA / 'state.json.tmp'):
        try: f.unlink()
        except FileNotFoundError: pass
    b = backup_dir()
    if b.exists():
        for f in list(b.glob('ultimo.json')) + list(b.glob('backup_ts_*.json')): f.unlink()
        for sub in ('arquivos', 'fiscal_xml'):
            if (b / sub).exists(): shutil.rmtree(b / sub, ignore_errors=True)
    shutil.rmtree(DATA / 'edge_profile', ignore_errors=True)         # cache (localStorage/IndexedDB) da janela deste PC
    cfg = jread(CFG_F, {}); cfg.pop('last_backup', None); jwrite(CFG_F, cfg)
    instance_id()                                                     # nova identidade: os demais navegadores limpam o cache na próxima abertura
    return zpath

def cli_zerar():
    if port_busy():
        msg = 'O sistema está aberto. FECHE o TS SISTEM X (em todas as janelas) e rode de novo.'
    else:
        if '--sim' not in sys.argv:
            print(' ATENÇÃO: isto APAGA vendas, estoque, clientes, financeiro, notas, anexos, certificado e backups.')
            if input(' Digite ZERAR para confirmar: ').strip() != 'ZERAR': print(' Cancelado.'); return
        z = wipe_all()
        msg = f'Sistema zerado! Ao abrir, entre com admin_ts / 123 e use um código de liberação.\nCópia de segurança dos dados antigos: {z}'
    print('\n ' + msg)
    if os.name == 'nt':
        try: import ctypes; ctypes.windll.user32.MessageBoxW(0, msg, 'TS SISTEM X', 0x40)
        except Exception: pass

if __name__ == '__main__':
    if '--zerar' in sys.argv: cli_zerar(); sys.exit(0)
    if port_busy():                                       # já está aberto: só abre outra janela e sai
        if os.environ.get('TSX_SEM_JANELA') != '1': open_window(PORT, owner=False)
        sys.exit(0)
    ensure_firewall()
    restore_if_empty()
    try: do_backup(snapshot=True)                       # backup ao abrir
    except Exception as e: print(' Backup inicial falhou:', e)
    try: apply_pending_update()                          # sobrou atualização de ontem (queda de energia, fechou pelo Gerenciador de Tarefas)?
    except Exception as e: print(' Falha ao aplicar atualização pendente:', e)
    atexit.register(shutdown_tasks)                      # backup final + telemetria offline + instala atualização (quando o processo termina normalmente)
    if TELE_ON: threading.Thread(target=telemetry_loop, daemon=True).start()
    if UPD_ON: threading.Thread(target=update_loop, daemon=True).start()
    threading.Thread(target=watcher, daemon=True).start()
    if auto_close() and os.environ.get('TSX_SEM_JANELA') != '1': threading.Thread(target=guardian, daemon=True).start()
    if not auto_close(): threading.Thread(target=endofday_watch, daemon=True).start()     # túnel ligado: no fechamento da janela, atualiza e reinicia
    print('\n TS SISTEM X no ar')
    print(f'   Neste PC:           http://localhost:{PORT}')
    for i in lan_ips(): print(f'   Outros computadores: http://{i}:{PORT}   (digite este endereço no navegador dos outros PCs/celulares da mesma rede)')
    if not lan_ips(): print('   AVISO: este PC não está em nenhuma rede (sem IP). Conecte ao Wi-Fi/cabo para os outros computadores acessarem.')
    print(f'   Dados salvos em:    {DATA}')
    print(f'   Backup automatico:  {backup_dir()}')
    print(f'   Nuvem (Supabase):   telemetria {"LIGADA" if TELE_ON else "desligada"} | atualização automática {"LIGADA (v" + _installed_version() + ")" if UPD_ON else "desligada (falta TSX_UPDATE_PUBKEY / UPD_PUBKEY)"}')
    if tunnel_wanted(): threading.Thread(target=tunnel_loop, daemon=True).start()
    print()
    if not FISCAL_LIBS: print(f' AVISO: módulo fiscal desativado ({FISCAL_LIBS_ERR}). Rode: pip install cryptography lxml\n')
    if os.environ.get('TSX_SEM_JANELA') != '1':
        threading.Thread(target=open_window, args=(PORT,), daemon=True).start()
    try:
        _st = jread(STATE_F, None)                       # converte senhas antigas (texto puro) para hash já na abertura
        if isinstance(_st, dict) and migrate_users(_st): jwrite(STATE_F, _st); print(' Senhas antigas convertidas para hash.')
    except Exception as e: print(' Aviso (migração de senhas):', e)
    try:
        from waitress import serve                       # servidor de produção
        serve(app, host='0.0.0.0', port=PORT, threads=8, ident='TSX')
    except ImportError:
        print(' AVISO: "waitress" não instalado -> usando o servidor simples do Flask. Rode: pip install waitress\n')
        app.run(host='0.0.0.0', port=PORT, threaded=True)
