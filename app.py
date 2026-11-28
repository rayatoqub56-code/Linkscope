import os, re, csv, io, sqlite3, ipaddress, socket
from urllib.parse import urlparse, urljoin, parse_qs, unquote
from functools import wraps
from flask import Flask, request, redirect, url_for, session, render_template_string, flash, Response
from werkzeug.security import generate_password_hash, check_password_hash
import requests
from bs4 import BeautifulSoup

app = Flask(__name__)
app.secret_key = os.environ.get('APP_SECRET', 'CHANGE_THIS_SECRET')
PASSWORD_HASH = generate_password_hash(os.environ.get('ADMIN_PASSWORD', 'ChangeMe123!'))
DB = os.environ.get('DB_PATH', 'contacts.db')
ALLOWED_HOSTS = {x.strip().lower() for x in os.environ.get('ALLOWED_HOSTS', '').split(',') if x.strip()}
WA_HOSTS = {'wa.me', 'api.whatsapp.com', 'www.whatsapp.com', 'whatsapp.com', 'web.whatsapp.com'}
MAX_BYTES = 1_500_000


def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

with db() as c:
    c.execute('''CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT, source_url TEXT UNIQUE,
        final_url TEXT DEFAULT '', status TEXT, title TEXT DEFAULT '',
        phone TEXT DEFAULT '', message TEXT DEFAULT '', details TEXT DEFAULT '')''')
    # Upgrade an existing V2 database without losing previous scans.
    cols = {r[1] for r in c.execute('PRAGMA table_info(scans)').fetchall()}
    for name, declaration in [('source_url', "TEXT DEFAULT ''"), ('final_url', "TEXT DEFAULT ''"),
                              ('phone', "TEXT DEFAULT ''"), ('message', "TEXT DEFAULT ''"),
                              ('details', "TEXT DEFAULT ''")]:
        if name not in cols:
            c.execute(f'ALTER TABLE scans ADD COLUMN {name} {declaration}')
    # Carry over V2 rows when upgrading its database.
    cols = {r[1] for r in c.execute('PRAGMA table_info(scans)').fetchall()}
    if 'url' in cols:
        c.execute("UPDATE scans SET source_url=url, final_url=url WHERE (source_url IS NULL OR source_url='') AND url IS NOT NULL")


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get('ok'):
            return redirect(url_for('login'))
        return fn(*args, **kwargs)
    return wrapper


def validate_url(url, allow_whatsapp=False):
    p = urlparse(url)
    if p.scheme not in ('http', 'https') or not p.hostname:
        raise ValueError('URL http(s) invalide.')
    host = p.hostname.lower().rstrip('.')
    if allow_whatsapp and host in WA_HOSTS:
        return url
    if host not in ALLOWED_HOSTS:
        raise ValueError('Domaine non autorisé. Ajoute uniquement un domaine que tu possèdes ou es autorisé à analyser dans ALLOWED_HOSTS.')
    try:
        infos = socket.getaddrinfo(host, p.port or (443 if p.scheme == 'https' else 80), type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise ValueError('Domaine introuvable.')
    for item in infos:
        if not ipaddress.ip_address(item[4][0]).is_global:
            raise ValueError('Adresse IP privée bloquée.')
    return url


def parse_whatsapp_url(url):
    """Only extract data explicitly encoded in a WhatsApp click-to-chat URL."""
    p = urlparse(url)
    host = (p.hostname or '').lower().rstrip('.')
    if host not in WA_HOSTS:
        return None
    query = parse_qs(p.query, keep_blank_values=True)
    phone = ''
    if host == 'wa.me':
        phone = p.path.strip('/').split('/')[0]
    else:
        phone = (query.get('phone') or [''])[0]
    message = (query.get('text') or [''])[0]
    phone = re.sub(r'[^0-9+]', '', unquote(phone))
    message = unquote(message).replace('\r', ' ').replace('\n', ' ').strip()
    if phone and not re.fullmatch(r'\+?\d{7,15}', phone):
        phone = ''
    if not phone and not message:
        return None
    return {'phone': phone, 'message': message[:2000], 'url': url}


def scan_link(source_url):
    validate_url(source_url)
    current = source_url
    visited = set()
    session_http = requests.Session()
    session_http.headers.update({'User-Agent': 'LinkScope/3.0 (authorized link inspection)'})
    title = ''
    found = None
    details = []

    for _ in range(6):
        if current in visited:
            raise ValueError('Boucle de redirection détectée.')
        visited.add(current)
        # WhatsApp destination may be supplied directly by an HTTP redirect.
        wa = parse_whatsapp_url(current)
        if wa:
            found = wa
            details.append('Destination WhatsApp détectée dans la redirection.')
            break
        validate_url(current)
        with session_http.get(current, timeout=(5, 12), allow_redirects=False, stream=True) as resp:
            if resp.is_redirect or resp.is_permanent_redirect or resp.status_code in (300, 301, 302, 303, 307, 308):
                location = resp.headers.get('Location', '')
                if not location:
                    raise ValueError('Redirection sans destination.')
                target = urljoin(current, location)
                wa = parse_whatsapp_url(target)
                if wa:
                    found = wa
                    current = target
                    details.append('Destination WhatsApp détectée dans la redirection HTTP.')
                    break
                validate_url(target)
                current = target
                continue
            resp.raise_for_status()
            ctype = resp.headers.get('Content-Type', '').lower()
            if 'text/html' not in ctype:
                raise ValueError('La destination ne renvoie pas une page HTML.')
            raw = b''
            for chunk in resp.iter_content(8192):
                raw += chunk
                if len(raw) > MAX_BYTES:
                    raise ValueError('Page trop volumineuse (limite 1,5 Mo).')
            soup = BeautifulSoup(raw.decode(resp.encoding or 'utf-8', errors='replace'), 'html.parser')
            if soup.title:
                title = soup.title.get_text(' ', strip=True)[:250]
            # Inspect only explicit anchors to WhatsApp click-to-chat endpoints.
            for a in soup.find_all('a', href=True):
                candidate = urljoin(current, a['href'].strip())
                wa = parse_whatsapp_url(candidate)
                if wa:
                    found = wa
                    details.append('Lien WhatsApp trouvé dans les liens HTML de la page.')
                    break
            if not found:
                # Recognize simple HTML meta refresh only; no JavaScript execution.
                meta = soup.find('meta', attrs={'http-equiv': re.compile('refresh', re.I)})
                if meta and meta.get('content'):
                    match = re.search(r'url\s*=\s*[\'\"]?([^\'\";]+)', meta['content'], re.I)
                    if match:
                        target = urljoin(current, match.group(1).strip())
                        wa = parse_whatsapp_url(target)
                        if wa:
                            found = wa
                            current = target
                            details.append('Destination WhatsApp détectée dans une redirection HTML.')
            break
    else:
        raise ValueError('Trop de redirections (maximum 6).')

    if found:
        return current, title, found['phone'], found['message'], 'WhatsApp détecté', ' '.join(details)
    return current, title, '', '', 'Aucun lien WhatsApp trouvé', 'Aucun lien click-to-chat WhatsApp explicite détecté. Les redirections JavaScript ne sont pas exécutées.'

LOGIN = '''<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connexion</title><style>body{background:#0b0e18;color:#fff;font:15px system-ui;display:grid;place-items:center;min-height:100vh;margin:0}.box{background:#161e31;padding:28px;border:1px solid #253047;border-radius:16px;width:min(90%,380px)}input,button{width:100%;padding:13px;margin-top:12px;border-radius:8px;border:1px solid #34425d;background:#0f1627;color:#fff}button{background:#315fc0}</style><div class="box"><h2>LinkScope V3</h2><p>Connexion privée</p><form method="post"><input type="password" name="password" placeholder="Mot de passe" required><button>Se connecter</button></form>{% for m in get_flashed_messages() %}<p>{{m}}</p>{% endfor %}</div></html>'''

DASH = '''<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>LinkScope V3</title><style>
:root{color-scheme:dark;--bg:#0b0e18;--panel:#161e31;--line:#253047;--muted:#9aa8bf;--blue:#69a0ff;--green:#16c79a;--purple:#a477ff}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:#f4f7ff;font:14px Inter,system-ui,Arial}.wrap{max-width:1450px;margin:32px auto;padding:0 22px}.top{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--line);padding-bottom:18px;margin-bottom:20px}.pill{display:inline-block;background:#102d2b;color:#19d4a3;padding:9px 13px;border-radius:22px;font-size:12px}.muted,.notice{color:var(--muted);font-size:12px;line-height:1.55}.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:13px;margin:20px 0}.card,.formbox,.panel{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:17px}.label{color:#aab7cb;font-size:12px}.num{font-size:25px;font-weight:750;margin-top:5px}.green{color:var(--green)}.violet{color:var(--purple)}input{background:#0f1627;color:white;border:1px solid #2c3a55;border-radius:8px;padding:13px;min-width:0}.formrow{display:flex;gap:8px;margin-top:12px}.formrow input{flex:1}button,.btn{background:#1b263c;color:#eaf0ff;border:1px solid #2c3a55;padding:11px 15px;border-radius:8px;text-decoration:none;cursor:pointer}.formrow button{background:#315fc0}.search{width:100%;margin:12px 0}.notice{margin-top:12px}.flash{padding:10px;background:#253047;border-radius:8px;margin:10px 0}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:13px;border-bottom:1px solid var(--line);vertical-align:top}th{color:#aab7cb;font-size:12px}td a{color:var(--blue)}.message{max-width:430px;line-height:1.5;overflow-wrap:anywhere}.phone{white-space:nowrap;color:#19d4a3;font-weight:700}.status{white-space:nowrap;color:#aab7cb}@media(max-width:850px){.wrap{padding:0 12px}.cards{grid-template-columns:repeat(2,1fr)}.formrow,.top{align-items:stretch;flex-direction:column}.panel{overflow:auto}table{min-width:850px}}
</style></head><body><main class="wrap"><div class="top"><div><div class="pill">● LinkScope V3 · Détection des liens WhatsApp</div><p class="muted">Analyse de liens autorisés · Extraction des données préremplies des liens click-to-chat</p></div><div><a class="btn" href="{{url_for('export')}}">Export CSV</a> <a class="btn" href="{{url_for('logout')}}">Déconnexion</a></div></div>
<div class="cards"><div class="card"><div class="label">Liens analysés</div><div class="num">{{total}}</div></div><div class="card"><div class="label">WhatsApp détectés</div><div class="num green">{{wa_count}}</div></div><div class="card"><div class="label">Numéros trouvés</div><div class="num violet">{{phone_count}}</div></div><div class="card"><div class="label">Messages préremplis</div><div class="num">{{msg_count}}</div></div></div>
<div class="formbox"><b>Analyser un lien</b><form class="formrow" method="post" action="{{url_for('scan')}}"><input type="url" name="url" placeholder="https://ton-domaine-autorise.com/lien" required><button>Analyser le lien</button></form><div class="notice">V3 suit jusqu'à 6 redirections HTTP/HTML et repère les liens WhatsApp explicites (wa.me, api.whatsapp.com/send…). Il extrait uniquement le numéro et le texte encodés dans le lien click-to-chat. Il ne lit aucun message privé, n'envoie rien et n'exécute pas de JavaScript. Utilise uniquement des domaines que tu possèdes ou que tu es autorisé à analyser.</div></div>
<input class="search" id="q" placeholder="Rechercher un numéro, un message ou un domaine…" oninput="filterRows()"><div class="panel"><table id="t"><thead><tr><th>Lien source</th><th>Numéro WhatsApp</th><th>Message prérempli</th><th>Statut</th></tr></thead><tbody>{% for r in rows %}<tr><td><a href="{{r.source_url}}" target="_blank" rel="noopener">Ouvrir le lien source</a><div class="muted">{{r.final_url}}</div></td><td class="phone">{{r.phone or '—'}}</td><td class="message">{{r.message or '—'}}</td><td class="status">{{r.status}}</td></tr>{% else %}<tr><td colspan="4">Aucune analyse pour le moment.</td></tr>{% endfor %}</tbody></table></div>{% for m in get_flashed_messages() %}<div class="flash">{{m}}</div>{% endfor %}</main><script>function filterRows(){let q=document.getElementById('q').value.toLowerCase();document.querySelectorAll('#t tbody tr').forEach(r=>r.style.display=r.innerText.toLowerCase().includes(q)?'':'none')}</script></body></html>'''

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        if check_password_hash(PASSWORD_HASH, request.form.get('password', '')):
            session['ok'] = True
            return redirect(url_for('home'))
        flash('Mot de passe incorrect.')
    return render_template_string(LOGIN)

@app.route('/')
@login_required
def home():
    with db() as c:
        rows = c.execute('SELECT * FROM scans ORDER BY id DESC').fetchall()
        total = c.execute('SELECT COUNT(*) FROM scans').fetchone()[0]
        wa_count = c.execute("SELECT COUNT(*) FROM scans WHERE status='WhatsApp détecté'").fetchone()[0]
        phone_count = c.execute("SELECT COUNT(*) FROM scans WHERE phone<>''").fetchone()[0]
        msg_count = c.execute("SELECT COUNT(*) FROM scans WHERE message<>''").fetchone()[0]
    return render_template_string(DASH, rows=rows, total=total, wa_count=wa_count, phone_count=phone_count, msg_count=msg_count)

@app.post('/scan')
@login_required
def scan():
    source = request.form.get('url', '').strip()
    try:
        final, title, phone, message, status, details = scan_link(source)
        with db() as c:
            existing = c.execute('SELECT id FROM scans WHERE source_url=? LIMIT 1', (source,)).fetchone()
            values = (final, status, title, phone, message, details)
            if existing:
                c.execute('UPDATE scans SET final_url=?,status=?,title=?,phone=?,message=?,details=? WHERE id=?', values + (existing['id'],))
            else:
                c.execute('INSERT INTO scans(source_url,final_url,status,title,phone,message,details) VALUES(?,?,?,?,?,?,?)', (source,) + values)
        flash('Analyse terminée : ' + status + ((' · ' + phone) if phone else ''))
    except Exception as e:
        with db() as c:
            existing = c.execute('SELECT id FROM scans WHERE source_url=? LIMIT 1', (source,)).fetchone()
            details = str(e)[:250]
            if existing:
                c.execute("UPDATE scans SET status='Erreur',phone='',message='',details=? WHERE id=?", (details, existing['id']))
            else:
                c.execute('INSERT INTO scans(source_url,final_url,status,title,phone,message,details) VALUES(?,?,?,?,?,?,?)', (source, '', 'Erreur', '', '', '', details))
        flash('Analyse impossible : ' + str(e)[:220])
    return redirect(url_for('home'))

@app.route('/export.csv')
@login_required
def export():
    with db() as c:
        rows = c.execute('SELECT source_url,final_url,phone,message,status,details FROM scans ORDER BY id DESC').fetchall()
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(['source_url', 'final_url', 'whatsapp_phone', 'prefilled_message', 'status', 'details'])
    for r in rows:
        writer.writerow([r['source_url'], r['final_url'], r['phone'], r['message'], r['status'], r['details']])
    return Response('\ufeff' + out.getvalue(), mimetype='text/csv', headers={'Content-Disposition': 'attachment; filename=linkscope_v3.csv'})

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', '5000')))
