# LinkScope — dashboard web
Dashboard Flask responsive : connexion, compteurs, recherche, ajout de fiches, import/export CSV, stockage SQLite.

## Lancer
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export ADMIN_PASSWORD='choisis-un-mot-de-passe-long'
export APP_SECRET='remplace-par-une-cle-aleatoire-longue'
python app.py
```
Ouvre http://127.0.0.1:5000

## Héberger
Déployer sur un hébergeur Python compatible Flask. Build : `pip install -r requirements.txt`
Start : `gunicorn app:app`
Configurer `ADMIN_PASSWORD` et `APP_SECRET`, et activer un disque persistant pour `contacts.db`.

CSV : colonnes `phone,text,source` (ou `numero,texte,lien`).
L'application gère les coordonnées professionnelles publiées volontairement ou les données autorisées. Elle ne collecte pas automatiquement des numéros depuis des sites tiers.
