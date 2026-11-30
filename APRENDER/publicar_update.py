#!/usr/bin/env python3
"""
FERRAMENTA DO DESENVOLVEDOR - fica só no SEU computador (nunca vai para o cliente).

1) Uma vez só, gerar o par de chaves de assinatura:
     python publicar_update.py --gerar-chaves
   -> cria chave_privada_update.pem (GUARDE e NUNCA envie a ninguém) e imprime a chave PÚBLICA para colar em UPD_PUBKEY no app.py.

2) A cada deploy:
     set SUPABASE_SERVICE_KEY=<service_role key do Supabase>      (Windows)   |   export SUPABASE_SERVICE_KEY=...   (Linux/Mac)
     python publicar_update.py --versao 6.1.1 --app app.py --templates templates --notas "Correção no PDV"
     (--templates = a PASTA templates inteira; só o que mudou é baixado pelo cliente. Opcional: --exe dist\\TS_SistemX.exe)
   Envia os arquivos para o Storage (bucket 'system-deploys'), publica o manifesto ASSINADO e registra o deploy na tabela 'deploys'
   (histórico para o seu painel). Os clientes procuram novidade a cada 10 min e instalam ao fechar o sistema.
   Sempre AUMENTE o número da versão: o cliente só atualiza quando a versão publicada é maior que a instalada.

   --simular  mostra o manifesto sem enviar nada.
"""
import argparse, base64, datetime, hashlib, json, os, sys
from pathlib import Path
from urllib.parse import quote
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

def _env():
    f = Path(__file__).with_name('.env.dev')
    if f.exists():
        for ln in f.read_text('utf-8').splitlines():
            if '=' in ln and not ln.strip().startswith('#'):
                k, v = ln.split('=', 1); os.environ.setdefault(k.strip(), v.strip())
_env()
SUPA_URL = os.environ.get('TSX_SUPABASE_URL', 'https://atptwsxkzgshmlfiqmqp.supabase.co').rstrip('/')
BUCKET = 'system-deploys'
KEY_FILE = Path(os.environ.get('TSX_UPDATE_KEYFILE', 'chave_privada_update.pem'))

def canon(o): return json.dumps(o, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
def sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as fh:
        for b in iter(lambda: fh.read(1 << 20), b''): h.update(b)
    return h.hexdigest()

def gerar_chaves():
    if KEY_FILE.exists(): sys.exit(f'{KEY_FILE} já existe. Apague-o só se quiser trocar a chave (todos os clientes precisarão de um app.py novo).')
    k = ed25519.Ed25519PrivateKey.generate()
    KEY_FILE.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    try: os.chmod(KEY_FILE, 0o600)
    except Exception: pass
    pub = base64.b64encode(k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    print(f'Chave privada salva em: {KEY_FILE.resolve()}  (GUARDE EM LOCAL SEGURO)\n\nChave PÚBLICA (cole em UPD_PUBKEY no app.py):\n{pub}')

def upload(path, data, ctype, service_key, cache='max-age=31536000'):
    r = requests.post(f'{SUPA_URL}/storage/v1/object/{BUCKET}/{quote(path)}', data=data, timeout=300,
                      headers={'apikey': service_key, 'Authorization': 'Bearer ' + service_key, 'Content-Type': ctype, 'x-upsert': 'true', 'cache-control': cache})
    if r.status_code >= 300: sys.exit(f'Falha no upload de {path}: {r.status_code} {r.text[:300]}')

def registrar_deploy(a, payload, sk):
    """Histórico para o painel (tabela deploys). Os clientes NÃO leem essa tabela: confiam só no manifesto assinado."""
    h = {'apikey': sk, 'Authorization': 'Bearer ' + sk, 'Content-Type': 'application/json', 'Prefer': 'return=minimal'}
    try:
        requests.patch(f'{SUPA_URL}/rest/v1/deploys?status=eq.active', headers=h, json={'status': 'superseded'}, timeout=30)
        f = payload['files']
        r = requests.post(f'{SUPA_URL}/rest/v1/deploys', headers=h, timeout=30, json={
            'version_name': a.versao, 'notes': a.notas or '', 'status': 'active',
            'app_py_url': next((x['url'] for x in f if x['role'] == 'app'), None),
            'templates_urls': [x['url'] for x in f if x['role'] == 'template']})
        if r.status_code >= 300: print(f'(aviso) histórico em deploys não gravado: {r.status_code} {r.text[:200]}')
    except Exception as e: print(f'(aviso) histórico em deploys não gravado: {e}')

def publicar(a):
    files = []                                                       # (role, caminho no cliente, arquivo local)
    for role, p in (('app', a.app), ('exe', a.exe)):
        if p:
            p = Path(p)
            if not p.is_file(): sys.exit(f'Arquivo não encontrado: {p}')
            files.append((role, 'app.py' if role == 'app' else p.name, p))
    if a.html:                                                       # atalho: um HTML só
        p = Path(a.html)
        if not p.is_file(): sys.exit(f'Arquivo não encontrado: {p}')
        files.append(('template', p.name, p))
    if a.templates:
        d = Path(a.templates)
        if not d.is_dir(): sys.exit(f'Pasta não encontrada: {d}')
        for p in sorted(x for x in d.rglob('*') if x.is_file() and '__pycache__' not in x.parts):
            rel = p.relative_to(d).as_posix()
            if len(rel.split('/')) > 3: sys.exit(f'Subpastas demais em templates: {rel}')
            files.append(('template', rel, p))
    for role, name, p in files:
        if role == 'template' and name.startswith('ts_sistem_x') and not name.endswith('.html'): sys.exit('O HTML do sistema precisa se chamar ts_sistem_x*.html')
    if not files: sys.exit('Informe ao menos um item: --templates <pasta>, --html <arquivo>, --app app.py ou --exe <arquivo>')
    if not KEY_FILE.exists(): sys.exit(f'{KEY_FILE} não encontrado. Rode primeiro: python publicar_update.py --gerar-chaves')
    priv = serialization.load_pem_private_key(KEY_FILE.read_bytes(), None)
    payload = {'version': a.versao, 'released': datetime.datetime.now().isoformat(timespec='seconds'), 'notes': a.notas or '',
               'files': [{'role': r, 'name': n, 'sha256': sha256(p),
                          'url': f'{SUPA_URL}/storage/v1/object/public/{BUCKET}/releases/{quote(a.versao)}/{r}/{quote(n)}'} for r, n, p in files]}
    manifest = {'payload': payload, 'sig': base64.b64encode(priv.sign(canon(payload))).decode()}
    if a.simular: print(json.dumps(manifest, indent=2, ensure_ascii=False)); return
    sk = os.environ.get('SUPABASE_SERVICE_KEY', '').strip()
    if not sk: sys.exit('Defina SUPABASE_SERVICE_KEY (Supabase > Project Settings > API > service_role). Nunca coloque essa chave no app.py.')
    for r, n, p in files:
        print(f'Enviando {r}/{n} ...'); upload(f'releases/{a.versao}/{r}/{n}', p.read_bytes(), 'application/octet-stream', sk)
    upload('manifest.json', json.dumps(manifest, ensure_ascii=False).encode('utf-8'), 'application/json', sk, cache='max-age=60')   # manifesto por último: só anuncia depois que os arquivos já estão no ar
    registrar_deploy(a, payload, sk)
    print(f'\nVersão {a.versao} publicada. Os clientes procuram novidade a cada 10 min e instalam ao fechar o sistema.')

if __name__ == '__main__':
    ap = argparse.ArgumentParser(description='Publica atualizações do TS SISTEM X')
    ap.add_argument('--gerar-chaves', action='store_true'); ap.add_argument('--versao'); ap.add_argument('--html'); ap.add_argument('--templates'); ap.add_argument('--app'); ap.add_argument('--exe')
    ap.add_argument('--notas'); ap.add_argument('--simular', action='store_true')
    a = ap.parse_args()
    if a.gerar_chaves: gerar_chaves()
    elif a.versao: publicar(a)
    else: ap.print_help()
