#!/usr/bin/env python3
"""
FERRAMENTAS DO DESENVOLVEDOR (só no SEU computador - NUNCA vai para o cliente). Usa a service_role do arquivo .env.dev

  python dev_tools.py clientes                      -> lista clientes (online, versão, plano, LINK DO TÚNEL)
  python dev_tools.py chamados [aberto|atendimento|resolvido]
  python dev_tools.py ver <id-do-chamado>           -> mostra a conversa
  python dev_tools.py responder <id> "texto"        -> responde (aparece no chat do cliente) e põe em 'atendimento'
  python dev_tools.py resolver <id>
  python dev_tools.py codigos licenca <dias> <qtd>  -> gera códigos de liberação (30, 90, 180, 365 dias...)
  python dev_tools.py codigos reset <qtd>           -> gera códigos de redefinição de senha
  python dev_tools.py pagamentos                    -> últimos pagamentos
"""
import json, os, secrets, sys
from pathlib import Path
import requests

def load_env():
    f = Path(__file__).with_name('.env.dev')
    if f.exists():
        for ln in f.read_text('utf-8').splitlines():
            if '=' in ln and not ln.strip().startswith('#'):
                k, v = ln.split('=', 1); os.environ.setdefault(k.strip(), v.strip())
load_env()
URL = os.environ.get('TSX_SUPABASE_URL', 'https://atptwsxkzgshmlfiqmqp.supabase.co').rstrip('/')
KEY = os.environ.get('SUPABASE_SERVICE_KEY', '').strip()
if not KEY: sys.exit('Falta SUPABASE_SERVICE_KEY (arquivo .env.dev).')
H = {'apikey': KEY, 'Authorization': 'Bearer ' + KEY, 'Content-Type': 'application/json'}

def rest(method, path, **kw):
    r = requests.request(method, f'{URL}/rest/v1/{path}', headers=dict(H, Prefer='return=representation'), timeout=30, **kw)
    if r.status_code >= 300: sys.exit(f'Erro {r.status_code}: {r.text[:300]}')
    return r.json() if r.text else []

def clientes():
    for u in rest('GET', 'system_usage_live?select=*&order=last_ping.desc'):
        e = u.get('extra') or {}
        print(f"{'ON ' if u.get('online_agora') else 'off'} {u['client_name'] or '?':30} {u['cnpj_or_id']:20} v{u.get('system_version')}  plano:{'NF' if e.get('plan_nf') else 'sem NF'}{' (teste)' if e.get('trial') else ''}  túnel: {e.get('tunnel_url') or '-'}")

def chamados(st=None):
    q = 'tsx_tickets?select=id,client_name,subject,status,updated_at&order=updated_at.desc&limit=50' + (f'&status=eq.{st}' if st else '')
    for t in rest('GET', q): print(f"{t['id']}  [{t['status']:11}] {t['client_name'][:25]:25} {t['subject'][:50]}  ({t['updated_at'][:16]})")

def ver(tid):
    for m in rest('GET', f'tsx_messages?ticket_id=eq.{tid}&select=sender,body,created_at&order=id.asc'):
        print(f"[{m['created_at'][:16]}] {m['sender'].upper():7}: {m['body']}")

def responder(tid, txt):
    rest('POST', 'tsx_messages', json={'ticket_id': tid, 'sender': 'dev', 'body': txt})
    rest('PATCH', f'tsx_tickets?id=eq.{tid}', json={'status': 'atendimento', 'updated_at': 'now()'}); print('Resposta enviada.')

def resolver(tid):
    rest('PATCH', f'tsx_tickets?id=eq.{tid}', json={'status': 'resolvido', 'updated_at': 'now()'}); print('Chamado resolvido.')

def codigos(kind, days, qtd):
    al = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; out = []
    for _ in range(qtd):
        c = ('TS' if kind == 'license' else 'RS') + ''.join(secrets.choice(al) for _ in range(8))
        out.append({'code': c, 'kind': kind, 'days': days if kind == 'license' else None})
    rest('POST', 'tsx_codes', json=out)
    for o in out: print(o['code'], f"({o['days']} dias)" if o['days'] else '')

def pagamentos():
    for p in rest('GET', 'tsx_payments?select=*&order=created_at.desc&limit=30'):
        print(f"{p['created_at'][:16]} {p['status']:9} R$ {p['total']:>8} {p['months']}m {'NF' if p['nf'] else '--'} mods={len(p['modules'])} máq+{p['machines']}  {p['store'][:25]} [{p['instance'][:8]}]")

if __name__ == '__main__':
    a = sys.argv[1:]
    try:
        if a[:1] == ['clientes']: clientes()
        elif a[:1] == ['chamados']: chamados(a[1] if len(a) > 1 else None)
        elif a[:1] == ['ver']: ver(a[1])
        elif a[:1] == ['responder']: responder(a[1], a[2])
        elif a[:1] == ['resolver']: resolver(a[1])
        elif a[:2] == ['codigos', 'licenca']: codigos('license', int(a[2]), int(a[3]))
        elif a[:2] == ['codigos', 'reset']: codigos('reset', None, int(a[2]))
        elif a[:1] == ['pagamentos']: pagamentos()
        else: print(__doc__)
    except IndexError: print(__doc__)
