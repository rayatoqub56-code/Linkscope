# LinkScope V2
Dashboard Flask avec analyse du texte HTML visible des pages appartenant à des domaines explicitement autorisés.

Dépendances : `pip install -r requirements.txt`
Render build : `pip install -r requirements.txt`
Render start : `gunicorn app:app`

Variables Render :
- `ADMIN_PASSWORD` : mot de passe de connexion
- `APP_SECRET` : clé secrète longue et aléatoire
- `ALLOWED_HOSTS` : domaines autorisés séparés par des virgules, sans https:// ni chemin
- `DB_PATH` facultatif : chemin vers la base SQLite sur un disque persistant

L'outil bloque les adresses IP privées/locales, ne suit pas les redirections vers des domaines non autorisés, limite la réponse à 1,5 Mo et ne lance pas le JavaScript des pages. Il extrait le texte HTML visible; il ne collecte pas automatiquement des numéros de téléphone personnels. Pour conserver les données sur Render, attacher un disque persistant et définir DB_PATH vers son point de montage, par exemple /var/data/contacts.db.
