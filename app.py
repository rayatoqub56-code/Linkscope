import os, csv, io, sqlite3
from functools import wraps
from flask import Flask, request, redirect, url_for, session, render_template_string, flash, Response
from werkzeug.security import generate_password_hash, check_password_hash

app=Flask(__name__)
app.secret_key=os.environ.get("APP_SECRET","change-this-secret-before-deploying")
PASSWORD_HASH=generate_password_hash(os.environ.get("ADMIN_PASSWORD","ChangeMe123!"))
DB=os.environ.get("DB_PATH","contacts.db")

def connect():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c
with connect() as c:
    c.execute("CREATE TABLE IF NOT EXISTS records(id INTEGER PRIMARY KEY AUTOINCREMENT, phone TEXT NOT NULL, text TEXT DEFAULT '', source TEXT DEFAULT '')")

def auth(fn):
    @wraps(fn)
    def inner(*a,**k):
        if not session.get("ok"): return redirect(url_for("login"))
        return fn(*a,**k)
    return inner

LOGIN = r'''<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connexion</title><style>
body{background:#0b0e18;color:white;font:15px system-ui;display:grid;place-items:center;min-height:100vh;margin:0}.box{background:#161e31;padding:28px;border:1px solid #253047;border-radius:16px;width:min(90%,380px)}input,button{width:100%;padding:13px;margin-top:12px;border-radius:8px;border:1px solid #34425d;background:#0f1627;color:white}button{background:#315fc0;cursor:pointer}</style><div class="box"><h2>LinkScope</h2><p>Connexion à l'espace privé</p><form method="post"><input type="password" name="password" placeholder="Mot de passe" required><button>Se connecter</button></form>{% with messages=get_flashed_messages() %}{% for m in messages %}<p>{{m}}</p>{% endfor %}{% endwith %}</div></html>'''

DASH = r'''<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>LinkScope</title><style>
:root{color-scheme:dark;--bg:#0b0e18;--panel:#161e31;--line:#253047;--muted:#9aa8bf;--blue:#4e8cff;--green:#16c79a;--purple:#a477ff}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:#f4f7ff;font:14px Inter,system-ui,Arial}.wrap{max-width:1380px;margin:34px auto;padding:0 24px}.top{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--line);padding-bottom:18px;margin-bottom:20px}.pill{background:#102d2b;color:#19d4a3;padding:10px 14px;border-radius:22px;font-size:12px}.muted{color:var(--muted)}button,.btn{background:#1b263c;color:#eaf0ff;border:1px solid #2c3a55;padding:10px 14px;border-radius:8px;cursor:pointer;text-decoration:none}.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin:20px 0 12px}.card{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:20px;min-height:88px}.label{color:#aab7cb;font-size:12px}.num{font-size:25px;font-weight:750;margin-top:5px}.green{color:var(--green)}.violet{color:var(--purple)}.search{width:100%;padding:14px 16px;background:var(--panel);border:1px solid var(--line);border-radius:11px;color:white;margin:0 0 12px}.panel,.formbox{background:var(--panel);border:1px solid var(--line);border-radius:14px;overflow:hidden}.formbox{padding:16px;margin:14px 0}.formrow{display:grid;grid-template-columns:1fr 1.5fr 1.3fr auto;gap:8px;margin-top:10px}input{min-width:0;background:#0f1627;color:white;border:1px solid #2c3a55;border-radius:8px;padding:11px}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:14px 16px;border-bottom:1px solid var(--line)}th{font-size:12px;color:#aab7cb}td a{color:var(--blue);text-decoration:none}.notice{color:#aab7cb;font-size:12px;line-height:1.5;margin-top:12px}.actions{margin:14px 0}.flash{padding:10px;background:#253047;border-radius:8px;margin:10px 0}@media(max-width:760px){.wrap{padding:0 12px;margin:18px auto}.cards{grid-template-columns:1fr}.formrow{grid-template-columns:1fr}.panel{overflow:auto}table{min-width:680px}.top{align-items:flex-start;gap:12px;flex-direction:column}}</style></head><body><main class="wrap">
<div class="top"><div><div class="pill">● Espace privé · Gestion des contacts</div><div class="muted" style="margin-top:8px">LinkScope / Tableau de bord</div></div><div><a class="btn" href="{{url_for('export_csv')}}">↓ Export CSV</a> <a class="btn" href="{{url_for('logout')}}">Déconnexion</a></div></div>
<div class="cards"><div class="card"><div class="label">Fiches enregistrées</div><div class="num">{{total}}</div></div><div class="card"><div class="label">Sources renseignées</div><div class="num green">{{sources}}</div></div><div class="card"><div class="label">Numéros distincts</div><div class="num violet">{{distinct}}</div></div></div>
<input class="search" id="search" placeholder="Rechercher un numéro, un texte ou une source…" oninput="filterRows()">
<div class="formbox"><b>Ajouter une fiche</b><form class="formrow" method="post" action="{{url_for('add')}}"><input name="phone" placeholder="Numéro professionnel publié" required><input name="text" placeholder="Texte associé"><input name="source" placeholder="URL de la page source"><button>Ajouter</button></form><div class="notice">Ajoute uniquement des coordonnées professionnelles publiées volontairement ou des données pour lesquelles tu as une autorisation. Pas de collecte automatique de numéros depuis des sites tiers.</div></div>
<div class="actions"><form method="post" action="{{url_for('import_csv')}}" enctype="multipart/form-data"><input type="file" name="file" accept=".csv" required> <button>Importer CSV</button></form></div>
<div class="panel"><table id="records"><thead><tr><th>Numéro</th><th>Texte associé</th><th>Lien source</th><th></th></tr></thead><tbody>{% for r in records %}<tr><td>{{r.phone}}</td><td>{{r.text}}</td><td>{% if r.source %}<a href="{{r.source}}" target="_blank" rel="noopener noreferrer">Ouvrir la source</a>{% endif %}</td><td><form method="post" action="{{url_for('delete',rid=r.id)}}" onsubmit="return confirm('Supprimer cette fiche ?')"><button>Supprimer</button></form></td></tr>{% else %}<tr><td colspan="4" class="muted">Aucune fiche pour le moment.</td></tr>{% endfor %}</tbody></table></div>
{% with messages=get_flashed_messages() %}{% for m in messages %}<div class="flash">{{m}}</div>{% endfor %}{% endwith %}</main><script>function filterRows(){let q=document.getElementById('search').value.toLowerCase();document.querySelectorAll('#records tbody tr').forEach(r=>r.style.display=r.innerText.toLowerCase().includes(q)?'':'none')}</script></body></html>'''

@app.route("/login",methods=["GET","POST"])
def login():
    if request.method=="POST":
        if check_password_hash(PASSWORD_HASH,request.form.get("password","")):
            session["ok"]=True; return redirect(url_for("home"))
        flash("Mot de passe incorrect.")
    return render_template_string(LOGIN)

@app.route("/")
@auth
def home():
    with connect() as c:
        rows=c.execute("SELECT * FROM records ORDER BY id DESC").fetchall()
        total=c.execute("SELECT COUNT(*) FROM records").fetchone()[0]
        sources=c.execute("SELECT COUNT(DISTINCT source) FROM records WHERE source<>''").fetchone()[0]
        distinct=c.execute("SELECT COUNT(DISTINCT phone) FROM records").fetchone()[0]
    return render_template_string(DASH,records=rows,total=total,sources=sources,distinct=distinct)

@app.post("/add")
@auth
def add():
    phone=request.form.get("phone","").strip()
    if phone:
        with connect() as c: c.execute("INSERT INTO records(phone,text,source) VALUES(?,?,?)",(phone,request.form.get("text","").strip(),request.form.get("source","").strip()))
        flash("Fiche ajoutée.")
    return redirect(url_for("home"))

@app.post("/delete/<int:rid>")
@auth
def delete(rid):
    with connect() as c: c.execute("DELETE FROM records WHERE id=?",(rid,))
    return redirect(url_for("home"))

@app.post("/import")
@auth
def import_csv():
    f=request.files.get("file")
    if f:
        try:
            reader=csv.DictReader(io.StringIO(f.stream.read().decode("utf-8-sig")))
            with connect() as c:
                for row in reader:
                    phone=(row.get("phone") or row.get("numero") or row.get("Numéro") or "").strip()
                    if phone: c.execute("INSERT INTO records(phone,text,source) VALUES(?,?,?)",(phone,(row.get("text") or row.get("texte") or "").strip(),(row.get("source") or row.get("lien") or "").strip()))
            flash("Import terminé.")
        except Exception: flash("CSV illisible. Colonnes : phone,text,source.")
    return redirect(url_for("home"))

@app.route("/export.csv")
@auth
def export_csv():
    with connect() as c: rows=c.execute("SELECT phone,text,source FROM records ORDER BY id DESC").fetchall()
    out=io.StringIO(); w=csv.writer(out); w.writerow(["phone","text","source"])
    for r in rows: w.writerow([r["phone"],r["text"],r["source"]])
    return Response("\ufeff"+out.getvalue(),mimetype="text/csv",headers={"Content-Disposition":"attachment; filename=contacts.csv"})

@app.route("/logout")
def logout():
    session.clear(); return redirect(url_for("login"))

if __name__=="__main__": app.run(host="0.0.0.0",port=int(os.environ.get("PORT","5000")))
