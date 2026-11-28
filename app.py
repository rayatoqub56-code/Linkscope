import os, re, csv, io, sqlite3, ipaddress, socket
from urllib.parse import urlparse, urljoin
from functools import wraps
from flask import Flask, request, redirect, url_for, session, render_template_string, flash, Response
from werkzeug.security import generate_password_hash, check_password_hash
import requests
from bs4 import BeautifulSoup

app=Flask(__name__)
app.secret_key=os.environ.get("APP_SECRET","change-this-secret-before-deploying")
PASSWORD_HASH=generate_password_hash(os.environ.get("ADMIN_PASSWORD","ChangeMe123!"))
DB=os.environ.get("DB_PATH","contacts.db")
ALLOWED_HOSTS={x.strip().lower() for x in os.environ.get("ALLOWED_HOSTS","").split(",") if x.strip()}

def db():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c
with db() as c:
    c.execute("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT,url TEXT UNIQUE,status TEXT,title TEXT DEFAULT '',page_text TEXT DEFAULT '')")

def login_required(fn):
    @wraps(fn)
    def w(*a,**k):
        if not session.get("ok"): return redirect(url_for("login"))
        return fn(*a,**k)
    return w

def check_url(url):
    p=urlparse(url)
    if p.scheme not in ("http","https") or not p.hostname: raise ValueError("URL http(s) invalide.")
    host=p.hostname.lower()
    if host not in ALLOWED_HOSTS: raise ValueError("Domaine non autorisé. Ajoute uniquement un domaine que tu possèdes ou es autorisé à analyser dans ALLOWED_HOSTS.")
    infos=socket.getaddrinfo(host,p.port or (443 if p.scheme=="https" else 80))
    for item in infos:
        if not ipaddress.ip_address(item[4][0]).is_global: raise ValueError("Adresse IP privée bloquée.")
    return url

def scan_page(url):
    url=check_url(url)
    resp=requests.get(url,headers={"User-Agent":"LinkScope/2.0"},timeout=12,allow_redirects=False,stream=True)
    if resp.is_redirect or resp.is_permanent_redirect:
        target=check_url(urljoin(url,resp.headers.get("Location","")))
        resp=requests.get(target,headers={"User-Agent":"LinkScope/2.0"},timeout=12,allow_redirects=False,stream=True)
        url=target
    resp.raise_for_status()
    if "text/html" not in resp.headers.get("Content-Type",""): raise ValueError("La page ne renvoie pas de HTML.")
    data=b""
    for chunk in resp.iter_content(8192):
        data+=chunk
        if len(data)>1500000: raise ValueError("Page trop volumineuse (limite 1,5 Mo).")
    soup=BeautifulSoup(data.decode(resp.encoding or "utf-8",errors="replace"),"html.parser")
    for x in soup(["script","style","noscript","svg"]): x.decompose()
    title=soup.title.get_text(" ",strip=True) if soup.title else ""
    text=" ".join(soup.get_text(" ",strip=True).split())[:12000]
    return url,title,text or "(Aucun texte HTML lisible détecté.)"

LOGIN = '''<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connexion</title><style>body{background:#0b0e18;color:white;font:15px system-ui;display:grid;place-items:center;min-height:100vh;margin:0}.box{background:#161e31;padding:28px;border:1px solid #253047;border-radius:16px;width:min(90%,380px)}input,button{width:100%;padding:13px;margin-top:12px;border-radius:8px;border:1px solid #34425d;background:#0f1627;color:white}button{background:#315fc0}</style><div class="box"><h2>LinkScope</h2><p>Connexion privée</p><form method="post"><input type="password" name="password" placeholder="Mot de passe" required><button>Se connecter</button></form>{% for m in get_flashed_messages() %}<p>{{m}}</p>{% endfor %}</div></html>'''
DASH = '''<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>LinkScope V2</title><style>
:root{color-scheme:dark;--bg:#0b0e18;--panel:#161e31;--line:#253047;--muted:#9aa8bf;--blue:#4e8cff;--green:#16c79a;--purple:#a477ff}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:#f4f7ff;font:14px Inter,system-ui,Arial}.wrap{max-width:1380px;margin:34px auto;padding:0 24px}.top{display:flex;justify-content:space-between;border-bottom:1px solid var(--line);padding-bottom:18px;margin-bottom:20px}.pill{background:#102d2b;color:#19d4a3;padding:10px 14px;border-radius:22px;font-size:12px}.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin:20px 0}.card,.formbox,.panel{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px}.label{color:#aab7cb;font-size:12px}.num{font-size:25px;font-weight:750;margin-top:5px}.green{color:var(--green)}.violet{color:var(--purple)}input{background:#0f1627;color:white;border:1px solid #2c3a55;border-radius:8px;padding:13px;min-width:0}.formrow{display:flex;gap:8px;margin-top:12px}.formrow input{flex:1}button,.btn{background:#1b263c;color:#eaf0ff;border:1px solid #2c3a55;padding:11px 15px;border-radius:8px;text-decoration:none}.search{width:100%;margin:12px 0}.notice,.muted{color:var(--muted);font-size:12px;line-height:1.5;margin-top:12px}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:14px;border-bottom:1px solid var(--line);vertical-align:top}th{color:#aab7cb;font-size:12px}td a{color:var(--blue)}.page-text{max-width:650px;line-height:1.5}.flash{padding:10px;background:#253047;border-radius:8px;margin:10px 0}@media(max-width:700px){.wrap{padding:0 12px}.cards{grid-template-columns:1fr}.formrow,.top{flex-direction:column}.panel{overflow:auto}table{min-width:650px}}</style></head><body><main class="wrap">
<div class="top"><div><div class="pill">● LinkScope V2 · Analyse de pages autorisées</div><p class="muted">Tableau de bord</p></div><div><a class="btn" href="{{url_for('export')}}">Export CSV</a> <a class="btn" href="{{url_for('logout')}}">Déconnexion</a></div></div>
<div class="cards"><div class="card"><div class="label">Liens analysés</div><div class="num">{{total}}</div></div><div class="card"><div class="label">Analyses réussies</div><div class="num green">{{ok}}</div></div><div class="card"><div class="label">Pages avec texte</div><div class="num violet">{{with_text}}</div></div></div>
<div class="formbox"><b>Analyser une page</b><form class="formrow" method="post" action="{{url_for('scan')}}"><input type="url" name="url" placeholder="https://ton-site.com/page" required><button>Analyser</button></form><div class="notice">Analyse le texte HTML visible des domaines que tu possèdes ou es autorisé à inspecter. Configure-les dans ALLOWED_HOSTS. Pas d'extraction automatique de numéros personnels.</div></div>
<input class="search" id="q" placeholder="Rechercher dans les pages…" oninput="filterRows()">
<div class="panel"><table id="t"><thead><tr><th>Lien</th><th>Titre</th><th>Texte extrait</th><th>Statut</th></tr></thead><tbody>{% for r in rows %}<tr><td><a href="{{r.url}}" target="_blank" rel="noopener">Ouvrir</a></td><td>{{r.title}}</td><td class="page-text">{{r.page_text}}</td><td>{{r.status}}</td></tr>{% else %}<tr><td colspan="4">Aucune analyse.</td></tr>{% endfor %}</tbody></table></div>
{% for m in get_flashed_messages() %}<div class="flash">{{m}}</div>{% endfor %}</main><script>function filterRows(){let q=document.getElementById('q').value.toLowerCase();document.querySelectorAll('#t tbody tr').forEach(r=>r.style.display=r.innerText.toLowerCase().includes(q)?'':'none')}</script></body></html>'''

@app.route("/login",methods=["GET","POST"])
def login():
    if request.method=="POST":
        if check_password_hash(PASSWORD_HASH,request.form.get("password","")): session["ok"]=True; return redirect(url_for("home"))
        flash("Mot de passe incorrect.")
    return render_template_string(LOGIN)
@app.route("/")
@login_required
def home():
    with db() as c:
        rows=c.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
        total=c.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        ok=c.execute("SELECT COUNT(*) FROM scans WHERE status='OK'").fetchone()[0]
        with_text=c.execute("SELECT COUNT(*) FROM scans WHERE page_text<>''").fetchone()[0]
    return render_template_string(DASH,rows=rows,total=total,ok=ok,with_text=with_text)
@app.post("/scan")
@login_required
def scan():
    url=request.form.get("url","").strip()
    try:
        final,title,text=scan_page(url)
        status="OK"
        with db() as c: c.execute("INSERT INTO scans(url,status,title,page_text) VALUES(?,?,?,?) ON CONFLICT(url) DO UPDATE SET status=excluded.status,title=excluded.title,page_text=excluded.page_text",(final,status,title,text))
        flash("Analyse terminée : texte de la page enregistré.")
    except Exception as e:
        with db() as c: c.execute("INSERT INTO scans(url,status,title,page_text) VALUES(?,?,?,?) ON CONFLICT(url) DO UPDATE SET status=excluded.status,title=excluded.title,page_text=excluded.page_text",(url,"Erreur : "+str(e)[:160],"",""))
        flash("Analyse impossible : "+str(e)[:200])
    return redirect(url_for("home"))
@app.route("/export.csv")
@login_required
def export():
    with db() as c: rows=c.execute("SELECT url,title,page_text,status FROM scans ORDER BY id DESC").fetchall()
    out=io.StringIO(); w=csv.writer(out); w.writerow(["url","title","page_text","status"])
    for r in rows: w.writerow([r["url"],r["title"],r["page_text"],r["status"]])
    return Response("\ufeff"+out.getvalue(),mimetype="text/csv",headers={"Content-Disposition":"attachment; filename=linkscope_scans.csv"})
@app.route("/logout")
def logout(): session.clear(); return redirect(url_for("login"))
if __name__=="__main__": app.run(host="0.0.0.0",port=int(os.environ.get("PORT","5000")))
