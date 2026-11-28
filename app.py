import os, re, csv, io, sqlite3, ipaddress, socket
from urllib.parse import urlparse, urljoin, parse_qs, quote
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
SUPABASE_URL = os.environ.get('SUPABASE_URL', '').strip().rstrip('/')
SUPABASE_KEY = os.environ.get('SUPABASE_SERVICE_ROLE_KEY', '').strip()
SUPABASE_ANON_KEY = os.environ.get('SUPABASE_ANON_KEY', '').strip()
ADMIN_EMAIL = os.environ.get('ADMIN_EMAIL', '').strip().lower()
SUPABASE_TABLE = os.environ.get('SUPABASE_TABLE', 'scan_results').strip() or 'scan_results'
USE_SUPABASE = bool(SUPABASE_URL and SUPABASE_KEY)
WA_HOSTS = {'wa.me', 'api.whatsapp.com', 'www.whatsapp.com', 'whatsapp.com', 'web.whatsapp.com'}
MAX_BYTES = 1_500_000


def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c


def sb_endpoint():
    root = SUPABASE_URL[:-8] if SUPABASE_URL.endswith('/rest/v1') else SUPABASE_URL
    return f"{root}/rest/v1/{SUPABASE_TABLE}"


def sb_headers(prefer=None):
    h = {'apikey': SUPABASE_KEY, 'Authorization': f'Bearer {SUPABASE_KEY}',
         'Content-Type': 'application/json'}
    if prefer:
        h['Prefer'] = prefer
    return h


def sb_insert(row):
    r = requests.post(sb_endpoint(), headers=sb_headers('return=minimal'),
                      json=row, timeout=20)
    r.raise_for_status()


def sb_list(limit=500, offset=0, user_id=None):
    params = {'select': '*', 'order': 'id.desc', 'limit': limit, 'offset': offset}
    if user_id:
        params['user_id'] = f'eq.{user_id}'
    r = requests.get(sb_endpoint(), headers=sb_headers(), params=params, timeout=20)
    r.raise_for_status()
    return r.json()


def sb_count(filters=None):
    h = sb_headers()
    h['Prefer'] = 'count=exact'
    r = requests.get(sb_endpoint(), headers=h, params={'select': 'id', **(filters or {})},
                     timeout=20)
    r.raise_for_status()
    try:
        return int(r.headers.get('Content-Range', '').rsplit('/', 1)[1])
    except (ValueError, IndexError):
        return len(r.json())


def save_result(source, final, status, title, phone, message, details, batch, attempt, user_id=None):
    row = {'user_id': user_id, 'source_url': source, 'final_url': final or '', 'status': status or '',
           'title': title or '', 'phone': phone or '', 'message': message or '',
           'details': details or '', 'batch_id': batch or '', 'attempt': int(attempt)}
    if USE_SUPABASE:
        sb_insert(row)
    else:
        with db() as c:
            c.execute("INSERT INTO scan_results(source_url,final_url,status,title,phone,message,details,batch_id,attempt) VALUES(?,?,?,?,?,?,?,?,?)",
                      (row['source_url'], row['final_url'], row['status'], row['title'],
                       row['phone'], row['message'], row['details'], row['batch_id'], row['attempt']))


def fetch_results(limit=500):
    if USE_SUPABASE:
        return sb_list(limit=limit)
    with db() as c:
        return [dict(r) for r in c.execute(
            'SELECT * FROM scan_results ORDER BY id DESC LIMIT ?', (limit,)).fetchall()]


def count_results():
    if USE_SUPABASE:
        return (sb_count(), sb_count({'status': 'eq.WhatsApp détecté'}),
                sb_count({'phone': 'neq.'}), sb_count({'message': 'neq.'}))
    with db() as c:
        return (c.execute('SELECT COUNT(*) FROM scan_results').fetchone()[0],
                c.execute("SELECT COUNT(*) FROM scan_results WHERE status='WhatsApp détecté'").fetchone()[0],
                c.execute("SELECT COUNT(*) FROM scan_results WHERE phone<>''").fetchone()[0],
                c.execute("SELECT COUNT(*) FROM scan_results WHERE message<>''").fetchone()[0])

with db() as c:
    # V4 stores every attempt separately: the same source URL may yield
    # a different authorized click-to-chat destination on each visit.
    c.execute("""CREATE TABLE IF NOT EXISTS scan_results(
        id INTEGER PRIMARY KEY AUTOINCREMENT, source_url TEXT NOT NULL,
        final_url TEXT DEFAULT '', status TEXT, title TEXT DEFAULT '',
        phone TEXT DEFAULT '', message TEXT DEFAULT '', details TEXT DEFAULT '',
        batch_id TEXT DEFAULT '', attempt INTEGER DEFAULT 1,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    # Import the previous V2/V3 history once, preserving existing records.
    old_tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if 'scans' in old_tables:
        already = c.execute('SELECT COUNT(*) FROM scan_results').fetchone()[0]
        if already == 0:
            old_cols = {r[1] for r in c.execute('PRAGMA table_info(scans)').fetchall()}
            if {'source_url','final_url','phone','message','status'}.issubset(old_cols):
                c.execute("INSERT INTO scan_results(source_url,final_url,status,title,phone,message,details) SELECT COALESCE(source_url,''),COALESCE(final_url,''),status,COALESCE(title,''),COALESCE(phone,''),COALESCE(message,''),COALESCE(details,'') FROM scans")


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


def fix_encoding(text):
    """Répare les textes UTF-8 interprétés à tort comme du latin-1."""
    if not text:
        return text

    markers = ("Ã", "Â", "â€", "ðŸ")
    if not any(marker in text for marker in markers):
        return text

    try:
        fixed = text.encode("latin-1").decode("utf-8")
        if fixed.count("�") <= text.count("�"):
            return fixed
    except (UnicodeEncodeError, UnicodeDecodeError):
        pass

    return text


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
    message = fix_encoding((query.get('text') or [''])[0])
    phone = re.sub(r'[^0-9+]', '', phone)
    message = message.replace('\r', ' ').replace('\n', ' ').strip()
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
    session_http.headers.update({'User-Agent': 'LinkScope/6.0 (authorized link inspection)'})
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
            soup = BeautifulSoup(raw, 'html.parser', from_encoding='utf-8')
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

LOGIN = '''<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connexion</title><style>body{background:#0b0e18;color:#fff;font:15px system-ui;display:grid;place-items:center;min-height:100vh;margin:0}.box{background:#161e31;padding:28px;border:1px solid #253047;border-radius:16px;width:min(90%,380px)}input,button{width:100%;padding:13px;margin-top:12px;border-radius:8px;border:1px solid #34425d;background:#0f1627;color:#fff}button{background:#315fc0}</style><div class="box"><h2>LinkScope V6</h2><p>Connexion privée</p><form method="post"><input type="password" name="password" placeholder="Mot de passe" required><button>Se connecter</button></form>{% for m in get_flashed_messages() %}<p>{{m}}</p>{% endfor %}</div></html>'''

DASH = '''<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>LinkScope V6</title><style>
:root{color-scheme:dark;--bg:#0b0e18;--panel:#161e31;--line:#253047;--muted:#9aa8bf;--blue:#69a0ff;--green:#16c79a;--purple:#a477ff}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:#f4f7ff;font:14px Inter,system-ui,Arial}.wrap{max-width:1450px;margin:32px auto;padding:0 22px}.top{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--line);padding-bottom:18px;margin-bottom:20px}.pill{display:inline-block;background:#102d2b;color:#19d4a3;padding:9px 13px;border-radius:22px;font-size:12px}.muted,.notice{color:var(--muted);font-size:12px;line-height:1.55}.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:13px;margin:20px 0}.card,.formbox,.panel{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:17px}.label{color:#aab7cb;font-size:12px}.num{font-size:25px;font-weight:750;margin-top:5px}.green{color:var(--green)}.violet{color:var(--purple)}input{background:#0f1627;color:white;border:1px solid #2c3a55;border-radius:8px;padding:13px;min-width:0}.formrow{display:flex;gap:8px;margin-top:12px}.formrow input{flex:1}button,.btn{background:#1b263c;color:#eaf0ff;border:1px solid #2c3a55;padding:11px 15px;border-radius:8px;text-decoration:none;cursor:pointer}.formrow button{background:#315fc0}.search{width:100%;margin:12px 0}.notice{margin-top:12px}.flash{padding:10px;background:#253047;border-radius:8px;margin:10px 0}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:13px;border-bottom:1px solid var(--line);vertical-align:top}th{color:#aab7cb;font-size:12px}td a{color:var(--blue)}.message{max-width:430px;line-height:1.5;overflow-wrap:anywhere}.phone{white-space:nowrap;color:#19d4a3;font-weight:700}.status{white-space:nowrap;color:#aab7cb}@media(max-width:850px){.wrap{padding:0 12px}.cards{grid-template-columns:repeat(2,1fr)}.formrow,.top{align-items:stretch;flex-direction:column}.panel{overflow:auto}table{min-width:850px}}
</style></head><body><main class="wrap"><div class="top"><div><div class="pill">● LinkScope V6 · Analyse multi-tentatives WhatsApp</div><p class="muted">Analyse de liens autorisés · Extraction des données préremplies des liens click-to-chat</p></div><div><a class="btn" href="{{url_for('export')}}">Export CSV</a> <a class="btn" href="{{url_for('logout')}}">Déconnexion</a></div></div>
<div class="cards"><div class="card"><div class="label">Liens analysés</div><div class="num">{{total}}</div></div><div class="card"><div class="label">WhatsApp détectés</div><div class="num green">{{wa_count}}</div></div><div class="card"><div class="label">Numéros trouvés</div><div class="num violet">{{phone_count}}</div></div><div class="card"><div class="label">Messages préremplis</div><div class="num">{{msg_count}}</div></div></div>
<div class="formbox"><b>Analyser un lien</b><form class="formrow" method="post" action="{{url_for('scan')}}"><input type="url" name="url" placeholder="https://ton-domaine-autorise.com/lien" required><input type="number" name="attempts" min="1" max="50" value="20" style="width:90px" aria-label="Maximum de tentatives (50)"><button>Analyser jusqu'au doublon</button></form><div class="notice">V6 effectue jusqu’à 50 tentatives par lot et s’arrête dès qu’un numéro se répète dans le lot. Tous les résultats uniques sont conservés dans l’historique. Elle suit jusqu'à 6 redirections HTTP/HTML et repère les liens WhatsApp explicites (wa.me, api.whatsapp.com/send…). Il extrait uniquement le numéro et le texte encodés dans le lien click-to-chat. Il ne lit aucun message privé, n'envoie rien et n'exécute pas de JavaScript. Utilise uniquement des domaines que tu possèdes ou que tu es autorisé à analyser.</div></div>
<input class="search" id="q" placeholder="Rechercher un numéro, un message ou un domaine…" oninput="filterRows()"><div class="panel"><table id="t"><thead><tr><th>Numéro WhatsApp</th><th>Message prérempli</th><th>Statut</th></tr></thead><tbody>{% for r in rows %}<tr><td class="phone">{% if r.phone %}<a class="phone" href="https://wa.me/{{r.phone|replace('+','')}}?text={{r.message|urlencode}}" target="_blank" rel="noopener">{{r.phone}}</a>{% else %}—{% endif %}</td><td class="message">{{r.message or '—'}}</td><td class="status">{{r.status}}</td></tr>{% else %}<tr><td colspan="3">Aucune analyse pour le moment.</td></tr>{% endfor %}</tbody></table></div>{% for m in get_flashed_messages() %}<div class="flash">{{m}}</div>{% endfor %}</main><script>function filterRows(){let q=document.getElementById('q').value.toLowerCase();document.querySelectorAll('#t tbody tr').forEach(r=>r.style.display=r.innerText.toLowerCase().includes(q)?'':'none')}</script></body></html>'''


def get_user():
    return session.get('user')

def is_admin():
    u = get_user() or {}
    return bool(ADMIN_EMAIL and (u.get('email') or '').lower() == ADMIN_EMAIL)

def require_user(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not get_user():
            return redirect(url_for('login'))
        return fn(*args, **kwargs)
    return wrapped

def require_admin(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not get_user():
            return redirect(url_for('login'))
        if not is_admin():
            flash("Accès réservé à l'administrateur.")
            return redirect(url_for('home'))
        return fn(*args, **kwargs)
    return wrapped

def auth_user(access_token):
    if not (SUPABASE_URL and SUPABASE_ANON_KEY and access_token):
        return None
    r = requests.get(SUPABASE_URL + '/auth/v1/user',
        headers={'apikey': SUPABASE_ANON_KEY, 'Authorization': 'Bearer ' + access_token},
        timeout=15)
    if r.status_code != 200:
        return None
    return r.json()

def upsert_profile(user):
    meta = user.get('user_metadata') or {}
    data = {'user_id': user['id'], 'email': user.get('email', ''),
            'discord_id': str(meta.get('discord_id') or '')[:64]}
    r = requests.post(SUPABASE_URL + '/rest/v1/user_profiles',
        headers={**sb_headers('resolution=merge-duplicates,return=minimal')},
        json=data, timeout=15)
    r.raise_for_status()

def update_presence():
    u = get_user()
    if not u or not SUPABASE_URL or not SUPABASE_KEY:
        return
    try:
        requests.post(SUPABASE_URL + '/rest/v1/user_presence',
            headers=sb_headers('resolution=merge-duplicates,return=minimal'),
            json={'user_id':u['id'], 'email':u.get('email',''),
                  'last_seen':__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat()},
            timeout=10).raise_for_status()
    except requests.RequestException:
        app.logger.exception('Presence update failed')

LOGIN_AUTH = r"""<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>LinkScope V6</title>
<script src="https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2"></script>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0e18;color:#fff;font:15px system-ui}.box{width:min(92%,410px);background:#161e31;padding:26px;border:1px solid #253047;border-radius:16px}input,button{box-sizing:border-box;width:100%;padding:13px;margin-top:11px;border-radius:8px;border:1px solid #34425d;background:#0f1627;color:#fff}button{background:#315fc0;cursor:pointer}.google{background:#fff;color:#222}.muted{color:#9aa8bf;font-size:12px}a{color:#8db5ff}</style>
<div class="box"><h2>LinkScope V6</h2><p class="muted">Connexion ou création de compte client</p>
<input id="email" type="email" placeholder="Adresse e-mail"><input id="password" type="password" placeholder="Mot de passe">
<input id="discord" placeholder="ID Discord (obligatoire à l'inscription)">
<button onclick="login()">Se connecter</button><button onclick="signup()">Créer mon compte</button><button class="google" onclick="google()">Continuer avec Google</button>
<p><a href="#" onclick="forgot();return false">Mot de passe oublié ?</a></p><p id="msg" class="muted"></p></div>
<script>
const sb=window.supabase.createClient({{url|tojson}},{{key|tojson}});
async function finish(session){if(!session){msg("Confirme ton e-mail puis reconnecte-toi.");return;}let r=await fetch('/auth/session',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({access_token:session.access_token})});location.href=r.ok?'/':'/login';}
function msg(t){document.getElementById('msg').textContent=t;}
async function login(){let {data,error}=await sb.auth.signInWithPassword({email:email.value,password:password.value});if(error)msg(error.message);else finish(data.session);}
async function signup(){if(!discord.value.trim()){msg("Ton ID Discord est obligatoire.");return;}let {data,error}=await sb.auth.signUp({email:email.value,password:password.value,options:{data:{discord_id:discord.value.trim()}}});if(error)msg(error.message);else if(data.session)finish(data.session);else msg("Compte créé. Vérifie tes e-mails pour confirmer l'inscription.");}
async function google(){let {error}=await sb.auth.signInWithOAuth({provider:'google',options:{redirectTo:location.origin+'/auth/callback'}});if(error)msg(error.message);}
async function forgot(){if(!email.value){msg("Entre ton e-mail d'abord.");return;}let {error}=await sb.auth.resetPasswordForEmail(email.value,{redirectTo:location.origin+'/reset-password'});msg(error?error.message:"Si le compte existe, un lien vient d'être envoyé.");}
</script></html>"""

RESET_AUTH = r"""<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><script src="https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2"></script><style>body{background:#0b0e18;color:white;font:15px system-ui;display:grid;place-items:center;min-height:100vh}.box{background:#161e31;padding:25px;border-radius:15px}input,button{display:block;padding:12px;margin:12px;width:280px}</style><div class="box"><h2>Nouveau mot de passe</h2><input id="pw" type="password" placeholder="Nouveau mot de passe"><button onclick="save()">Enregistrer</button><p id="msg"></p></div><script>
const sb=window.supabase.createClient({{url|tojson}},{{key|tojson}});
async function save(){let {error}=await sb.auth.updateUser({password:pw.value});msg.textContent=error?error.message:"Mot de passe modifié. Reconnecte-toi.";}
</script>"""

CLIENT_PAGE = r"""<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>body{background:#0b0e18;color:#fff;font:14px system-ui;margin:0}.wrap{max-width:950px;margin:30px auto;padding:12px}.box{background:#161e31;border:1px solid #253047;border-radius:14px;padding:17px;margin:12px 0}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:12px;border-bottom:1px solid #34425d;vertical-align:top}a{color:#19d4a3}.muted{color:#9aa8bf;font-size:12px}.msg{overflow-wrap:anywhere}</style><main class="wrap"><div class="box"><b>LinkScope V6 · Espace client</b><p class="muted">{{user.email}} · Discord : {{discord or 'Non renseigné'}}</p><a href="/logout">Déconnexion</a></div><div class="box"><b>Mes résultats attribués</b><p class="muted">Tu peux ouvrir les numéros dans WhatsApp. L'analyse et l'administration sont réservées à l'administrateur.</p><table><tr><th>Numéro</th><th>Message</th><th>Statut</th></tr>{% for r in rows %}<tr><td>{% if r.phone %}<a target="_blank" rel="noopener" href="https://wa.me/{{r.phone|replace('+','')}}?text={{r.message|urlencode}}">{{r.phone}}</a>{% else %}—{% endif %}</td><td class="msg">{{r.message or '—'}}</td><td>{{r.status}}</td></tr>{% else %}<tr><td colspan="3">Aucun résultat attribué pour le moment.</td></tr>{% endfor %}</table></div></main></html>"""

ADMIN_PAGE = r"""<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>
body{background:#0b0e18;color:#fff;font:14px system-ui;margin:0}.wrap{max-width:1400px;margin:25px auto;padding:12px}.box{background:#161e31;border:1px solid #253047;border-radius:14px;padding:16px;margin:12px 0}.menu{font-size:23px;background:#243451;color:white;border:0;padding:7px 13px;border-radius:8px}.drawer{display:none;background:#111a2b;padding:12px}.drawer.show{display:block}.drawer a{display:block;color:#9fc0ff;padding:8px}.top{display:flex;justify-content:space-between;align-items:center}.muted{color:#9aa8bf;font-size:12px}.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}.num{font-size:24px;font-weight:bold}table{border-collapse:collapse;width:100%;min-width:650px}td,th{text-align:left;padding:10px;border-bottom:1px solid #34425d;vertical-align:top}input,select{background:#0f1627;color:white;padding:9px;border:1px solid #34425d;border-radius:7px}button,.btn{background:#315fc0;color:white;border:0;padding:10px;border-radius:7px}a{color:#8db5ff}.scroll{overflow:auto}.form{display:flex;gap:7px;flex-wrap:wrap}@media(max-width:700px){.cards{grid-template-columns:repeat(2,1fr)}}
</style><main class="wrap"><div class="top"><div><b>LinkScope V6 · Administration</b><p class="muted">{{user.email}}</p></div><div><button class="menu" onclick="drawer.classList.toggle('show')">☰</button> <a href="/logout">Déconnexion</a></div></div><nav id="drawer" class="drawer"><a href="#users">Utilisateurs connectés</a><a href="#scan">Analyse</a><a href="#results">Attribution des résultats</a></nav>
<section class="cards"><div class="box">Clients<div class="num">{{users|length}}</div></div><div class="box">En ligne<div class="num">{{online}}</div></div><div class="box">Résultats<div class="num">{{total}}</div></div><div class="box">WhatsApp<div class="num">{{wa}}</div></div></section>
<section id="users" class="box"><h3>Utilisateurs / présence</h3><div class="scroll"><table><tr><th>E-mail</th><th>ID Discord</th><th>Statut</th><th>Dernière activité</th></tr>{% for u in users %}<tr><td>{{u.email}}</td><td>{{u.discord_id or '—'}}</td><td>{{'En ligne' if u.online else 'Hors ligne'}}</td><td>{{u.last_seen or '—'}}</td></tr>{% else %}<tr><td colspan="4">Aucun client.</td></tr>{% endfor %}</table></div></section>
<section id="scan" class="box"><h3>Analyser un lien</h3><form class="form" method="post" action="/scan"><input type="url" name="url" placeholder="Lien à analyser" required style="flex:1"><input type="number" name="attempts" value="5" min="1" max="50"><button>Analyser</button></form></section>
<section id="results" class="box"><h3>Attribuer les résultats</h3><div class="scroll"><table><tr><th>ID</th><th>Numéro</th><th>Message</th><th>Client</th><th>Action</th></tr>{% for r in rows %}<tr><td>{{r.id}}</td><td>{{r.phone or '—'}}</td><td>{{r.message or '—'}}</td><td>{{r.assigned or 'Non attribué'}}</td><td><form class="form" method="post" action="/assign/{{r.id}}"><select name="user_id"><option value="">Non attribué</option>{% for u in users %}<option value="{{u.user_id}}" {{'selected' if r.user_id==u.user_id else ''}}>{{u.email}}</option>{% endfor %}</select><button>OK</button></form></td></tr>{% endfor %}</table></div></section>{% for m in get_flashed_messages() %}<p>{{m}}</p>{% endfor %}</main></html>"""

@app.route('/login')
def login():
    if get_user():
        return redirect(url_for('home'))
    return render_template_string(LOGIN_AUTH, url=SUPABASE_URL, key=SUPABASE_ANON_KEY)

@app.post('/auth/session')
def auth_session():
    data = request.get_json(silent=True) or {}
    user = auth_user(data.get('access_token', ''))
    if not user or not user.get('id') or not user.get('email'):
        return {'error':'Session invalide'}, 401
    session.clear()
    session['user'] = {'id':user['id'], 'email':user['email']}
    session['access_token'] = data.get('access_token')
    try:
        upsert_profile(user)
    except requests.RequestException:
        app.logger.exception('Profile upsert failed')
        return {'error':'Profil non enregistré. Vérifie Supabase.'}, 503
    update_presence()
    return {'ok':True}

@app.get('/auth/callback')
def auth_callback():
    return """<!doctype html><meta charset="utf-8"><p>Connexion en cours…</p><script>
(async()=>{const p=new URLSearchParams(location.hash.slice(1));let token=p.get('access_token');if(!token){document.body.textContent='Connexion non finalisée. Retourne à la page de connexion.';return;}let r=await fetch('/auth/session',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({access_token:token})});location.href=r.ok?'/':'/login';})();
</script>"""

@app.get('/reset-password')
def reset_password():
    return render_template_string(RESET_AUTH, url=SUPABASE_URL, key=SUPABASE_ANON_KEY)

@app.route('/')
@require_user
def home():
    update_presence()
    if is_admin():
        return redirect(url_for('admin'))
    return redirect(url_for('client'))

@app.get('/client')
@require_user
def client():
    update_presence()
    uid = get_user()['id']
    try:
        rows = sb_list(500, 0, uid) if USE_SUPABASE else []
        p = requests.get(SUPABASE_URL+'/rest/v1/user_profiles',
            headers=sb_headers(), params={'select':'discord_id','user_id':'eq.'+uid,'limit':1}, timeout=15)
        p.raise_for_status()
        profile = p.json()
        discord = profile[0].get('discord_id','') if profile else ''
    except requests.RequestException:
        app.logger.exception('Client data read failed')
        rows, discord = [], ''
        flash('Erreur de chargement des données.')
    return render_template_string(CLIENT_PAGE, rows=rows, discord=discord, user=get_user())

@app.get('/admin')
@require_admin
def admin():
    update_presence()
    try:
        pr = requests.get(SUPABASE_URL+'/rest/v1/user_profiles', headers=sb_headers(),
            params={'select':'user_id,email,discord_id,created_at','order':'created_at.desc','limit':500}, timeout=15)
        pr.raise_for_status()
        users = pr.json()
        pres = requests.get(SUPABASE_URL+'/rest/v1/user_presence', headers=sb_headers(),
            params={'select':'user_id,last_seen','limit':1000}, timeout=15)
        pres.raise_for_status()
        last = {x['user_id']:x.get('last_seen') for x in pres.json()}
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc)
        for u in users:
            u['last_seen'] = last.get(u['user_id'])
            try:
                dt = datetime.fromisoformat(u['last_seen'].replace('Z','+00:00'))
                u['online'] = (now-dt).total_seconds() < 120
            except Exception:
                u['online'] = False
        rows = sb_list(500)
        names = {u['user_id']:u['email'] for u in users}
        for r in rows:
            r['assigned'] = names.get(r.get('user_id'), '')
        total = sb_count()
        wa = sb_count({'status':'eq.WhatsApp détecté'})
    except requests.RequestException as e:
        response = getattr(e, 'response', None)
        status = getattr(response, 'status_code', 'inconnu')
        body = (getattr(response, 'text', '') or '')[:1200]
        app.logger.exception(
            'Admin panel read failed | HTTP=%s | Supabase response=%s',
            status, body
        )
        users, rows, total, wa = [], [], 0, 0
        flash(f'Erreur Supabase (HTTP {status}). Consulte les logs Render pour le détail.')
    return render_template_string(ADMIN_PAGE, users=users, rows=rows, total=total,
        wa=wa, online=sum(1 for u in users if u['online']), user=get_user())

@app.post('/scan')
@require_admin
def scan():
    source = request.form.get('url','').strip()
    try: attempts = max(1,min(int(request.form.get('attempts','5')),50))
    except (ValueError,TypeError): attempts=5
    import uuid, time
    batch_id=uuid.uuid4().hex[:12]; successes=0; seen=set(); stopped=False
    for number in range(1,attempts+1):
        try:
            final,title,phone,message,status,details=scan_link(source)
            normalized=re.sub(r'\D','',phone)
            if normalized and normalized in seen:
                save_result(source,final,'Doublon — arrêt du lot',title,phone,message,
                    'Numéro déjà rencontré dans ce lot ; arrêt automatique.',batch_id,number)
                stopped=True; break
            if normalized: seen.add(normalized)
            if phone or message: successes+=1
            save_result(source,final,status,title,phone,message,details,batch_id,number)
        except Exception as e:
            try: save_result(source,'','Erreur','','','',str(e)[:250],batch_id,number)
            except Exception: app.logger.exception('Save failed')
        if number<attempts: time.sleep(.4)
    flash(f'Lot {batch_id} terminé : {number} tentative(s), {successes} résultat(s).' + (' Arrêt au doublon.' if stopped else ''))
    return redirect(url_for('admin'))

@app.post('/assign/<int:result_id>')
@require_admin
def assign(result_id):
    uid=(request.form.get('user_id') or '').strip() or None
    if uid:
        check=requests.get(SUPABASE_URL+'/rest/v1/user_profiles',headers=sb_headers(),
            params={'select':'user_id','user_id':'eq.'+uid,'limit':1},timeout=15)
        check.raise_for_status()
        if not check.json():
            flash('Client introuvable.')
            return redirect(url_for('admin'))
    r=requests.patch(sb_endpoint(),headers=sb_headers('return=minimal'),
        params={'id':'eq.'+str(result_id)},json={'user_id':uid},timeout=15)
    r.raise_for_status()
    flash('Attribution enregistrée.')
    return redirect(url_for('admin'))

@app.route('/export.csv')
@require_admin
def export():
    try:
        rows=[]
        offset=0
        while True:
            page=sb_list(1000,offset)
            rows.extend(page)
            if len(page)<1000: break
            offset+=1000
    except Exception as e:
        return Response('Erreur export : '+str(e)[:200],status=503)
    out=io.StringIO(); writer=csv.writer(out)
    writer.writerow(['source_url','final_url','whatsapp_phone','prefilled_message','status','details','batch_id','attempt','created_at'])
    for r in rows:
        writer.writerow([r.get(k,'') for k in ['source_url','final_url','phone','message','status','details','batch_id','attempt','created_at']])
    return Response('\ufeff'+out.getvalue(),mimetype='text/csv',
        headers={'Content-Disposition':'attachment; filename=linkscope_v6.csv'})

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.after_request
def secure_headers(response):
    response.headers['Cache-Control']='no-store'
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['X-Frame-Options']='DENY'
    return response

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT','5000')))
