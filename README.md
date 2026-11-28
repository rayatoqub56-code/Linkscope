# LinkScope V4

Dashboard Flask pour analyser plusieurs fois un lien de redirection que vous possédez ou êtes explicitement autorisé à tester.

## Nouveautés V4
- De 1 à 10 tentatives indépendantes sur le même lien (5 par défaut).
- Chaque résultat est enregistré séparément, y compris si plusieurs tentatives renvoient le même numéro.
- Conservation de l'historique V2/V3 lors de la migration vers la nouvelle table.
- Export CSV avec le numéro de tentative, l'identifiant du lot et la date.

## Limites et sécurité
- Suit jusqu'à 6 redirections HTTP/HTML et repère les URL WhatsApp click-to-chat explicites (`wa.me`, `api.whatsapp.com/send`, etc.).
- N'exécute pas JavaScript, ne lit pas les conversations WhatsApp et n'envoie aucun message.
- Les numéros et messages extraits sont uniquement ceux explicitement encodés dans l'URL click-to-chat.
- Analyse uniquement les domaines inscrits dans `ALLOWED_HOSTS`. N'y inscrivez que des domaines que vous possédez ou êtes autorisé à tester.
- Les destinations WhatsApp reconnues sont limitées aux domaines officiels connus dans le code. Les IP privées sont bloquées.
- Chaque lot est limité à 10 tentatives pour éviter les requêtes excessives.

## Déploiement Render
- Build command : `pip install -r requirements.txt`
- Start command : `gunicorn app:app`
- Variables : `ADMIN_PASSWORD`, `APP_SECRET`, `ALLOWED_HOSTS` (domaines séparés par des virgules, sans schéma ni chemin), `DB_PATH` facultatif.
- Pour conserver les données, attachez un disque persistant Render et configurez par exemple `DB_PATH=/var/data/contacts.db`.
