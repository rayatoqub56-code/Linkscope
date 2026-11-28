# LinkScope V6 — Supabase

## Étape 1 — Créer la table
Dans Supabase > SQL Editor > New query, coller `supabase_schema.sql`, puis Run.
Cela crée `public.scan_results` et active RLS sans policy publique.

## Étape 2 — Variables Render
Dans Render > ton service > Environment :
- `SUPABASE_URL` = URL racine du projet `https://<project-ref>.supabase.co`. L'URL Data API terminant par `/rest/v1/` est aussi acceptée.
- `SUPABASE_SERVICE_ROLE_KEY` = clé secrète serveur Supabase `sb_secret_...` (ou ancienne service_role JWT).
Garder `ADMIN_PASSWORD`, `APP_SECRET` et `ALLOWED_HOSTS`. Ne jamais mettre la clé secrète dans GitHub.

## Étape 3 — Déployer
Build: `pip install -r requirements.txt`
Start: `gunicorn app:app`
Remplacer les fichiers de l'application par le contenu de ce dossier et Commit changes.

## Historique V5
Les nouvelles analyses sont enregistrées dans Supabase. Avant le remplacement, exporter le CSV V5 et le conserver. Les données SQLite stockées uniquement sur le disque éphémère Render ne sont pas automatiquement migrées. Une importation CSV vers Supabase devra être faite séparément.

## Test
Après déploiement, faire une analyse de test autorisée, actualiser la page et vérifier que le résultat est toujours présent.
