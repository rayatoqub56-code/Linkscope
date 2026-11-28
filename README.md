# LinkScope V3

Dashboard Flask qui inspecte un lien autorisé, suit jusqu'à 6 redirections HTTP/HTML et repère les URL WhatsApp click-to-chat explicites (`wa.me`, `api.whatsapp.com/send`, etc.). Il extrait uniquement les champs `phone` et `text` encodés dans ces URL.

## Limites importantes
- Ne lit pas les conversations WhatsApp et ne récupère pas les messages privés.
- N'envoie aucun message.
- N'exécute pas le JavaScript des pages : les redirections uniquement JavaScript ne seront pas suivies.
- N'inspecte que les domaines inscrits dans `ALLOWED_HOSTS`. Ajoute uniquement des domaines que tu possèdes ou que tu as l'autorisation explicite d'analyser.
- Les destinations WhatsApp reconnues sont limitées aux domaines officiels connus dans le code.
- Les protections bloquent les adresses IP privées et les redirections vers des hôtes non autorisés.

## Déploiement Render
- Build command : `pip install -r requirements.txt`
- Start command : `gunicorn app:app`
- Variables d'environnement :
  - `ADMIN_PASSWORD` : mot de passe de connexion que tu choisis.
  - `APP_SECRET` : longue chaîne aléatoire, différente du mot de passe.
  - `ALLOWED_HOSTS` : domaines autorisés séparés par des virgules, sans `https://` ni chemin.
  - `DB_PATH` : facultatif, par exemple `/var/data/contacts.db` si tu attaches un disque persistant Render.

Pour conserver l'historique SQLite sur Render, attache un disque persistant et définis `DB_PATH` vers son point de montage.
