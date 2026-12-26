# Gardiave

- **But** : veille de vulnérabilités par technologie, avec des alertes rares et justes. Une CVE produit au plus une alerte, et seulement si elle est actionnable (KEV, EPSS, CVSS 10 mûr, advisory éditeur). Application locale, licence MIT (README.md).

- **Où travailler** :
  - `app/pipeline.py` : sélection des CVE candidates, évaluation, regroupement par techno, formats d'alerte.
  - `app/scoring.py` : moteur anti-bruit, P0 / P1 / P2. Règles en tête de fichier, c'est la référence.
  - `app/ingest.py`, `app/osv.py`, `app/advisories.py`, `app/incremental.py` : entrées (KEV, EPSS, flux NVD, CVE v5, OSV, RSS éditeurs).
  - `app/families.py`, `app/categories.py` : regroupement du catalogue CPE en familles lisibles (PHP, Microsoft Office...), puis en catégories. Un éditeur mal rangé s'ajoute à `_VENDORS`, un doublon à `VENDOR_ALIASES`.
  - `app/detect.py` : détection de l'inventaire depuis `requirements.txt`, `package.json`, `composer.json`, `go.mod`, `Gemfile`, CSV.
  - `app/versions.py` : comparaison de la version installée avec les plages affectées.
  - `app/auth.py`, `app/users.py` : sessions, rôles, comptes. `app/sso.py` : connexion Microsoft Entra ID et Google. Un compte `pending` n'a jamais de session. `app/settings.py` : réglages modifiables dans l'interface.
  - `app/api.py` : API FastAPI (inventaire, canaux, alertes, suivi). `app/tracking.py` : états des alertes. `app/admin.py` : tableau de bord et trace des actions d'administration (`audit`).
  - `app/notify/` : `teams.py` (bloc score : images de `assets/score`, dessinées par `tools/score_images.py`), `slack.py`, `discord.py`, `mail.py`. Les phrases communes sont dans `wording.py`.
  - `app/cli.py` : `setup`, `init`, `fetch`, `ingest`, `catalog`, `dry-run`, etc.
  - `app/db.py`, `app/config.py` : schéma SQLite et configuration par variable d'environnement.
  - `ui/src` : interface React/Vite. `parts.tsx` porte les éléments partagés (score, menu, motif), `useTriage.tsx` les actions communes à la liste et au Kanban, `styles.css` les couleurs et les deux thèmes. `ui/dist` est construit dans l'image Docker et reste hors git.
  - `tests/` : pytest, fixtures dans `tests/fixtures/`.
  - `docs/` : captures d'écran et vidéo de démo, pas du code.

- **Commandes utiles** :
  - `.venv/bin/python -m pytest -q` : tests.
  - `.venv/bin/python -m app.cli dry-run --technos teamviewer,php --since 2026-11-01` : passe en simulation, aucun envoi.
  - `.venv/bin/python -m app.cli setup` : base, téléchargements, ingestion et catalogue (README.md).
  - `cd ui && npm run build` ; en développement `npm run dev` (ui/package.json).
  - `sudo docker compose -p gardiave up -d --build` puis `curl http://127.0.0.1:8080/health` (docker-compose.yml, port 8080 lié à localhost).

- **Conventions** :
  - Les seuils viennent de `app/config.py` et du `.env` (`EPSS_P0`, `CVSS_P0`, `CVE_MATURE_HOURS`, `NEW_WINDOW_HOURS`), jamais de constantes recopiées dans le code métier.
  - Vocabulaire du domaine : voir `GLOSSARY.md`. On dit une **alerte**, pas un « signal » ou une « notification ».
  - Couleurs : une carte suit le palier CVSS (`severity()` dans `format.ts`) : rouge dès 9, orange dès 7, jaune dès 4, bleu clair en dessous. Passer par les variables de `styles.css`, qui existent en sombre et en clair. `severity()` de `scoring.py`, `tools/score_images.py` et `notify/wording.py` reprennent les mêmes paliers et couleurs pour les messages : les changer ensemble.
  - Mise en page, règles tirées du skill Impeccable (pbakaus/impeccable) : pas de boîte dans une boîte, pas de bande de couleur au bord d'une carte arrondie, pas de libellé en majuscules, une seule action pleine par écran. Une liste est un tableau aux colonnes alignées ; une boîte se justifie par un geste (glisser une carte du Kanban).
  - Les logos Microsoft et Google de `ui/src/assets` restent dans leurs couleurs, sur bouton blanc : leurs chartes l'imposent.
  - Les commentaires et libellés d'interface sont en français, le README est en anglais.
  - Toute nouvelle règle de scoring se teste dans `tests/test_scoring.py` avant de toucher au pipeline.

- **Ne pas toucher** :
  - `.env` et `data/*.db`, `data/raw` (jamais commités, voir `.gitignore`).
  - La partie générée de `ui/dist`.

- **Pièges connus** :
  - Une source n'écrit que ses colonnes dans `cves` : `db.upsert_cve` ignore les `None`. Ne pas y remettre de valeur par défaut, elle effacerait le KEV ou l'EPSS.
  - Le catalogue ne couvre que 2026 : une techno ancienne sans CVE récentes paraît plus propre qu'elle ne l'est (voir Roadmap dans le README).
  - Une clé de famille (`family:vendor:sap`) est enregistrée dans l'inventaire : la renommer sans passer par `VENDOR_ALIASES` décoche la techno en silence.
  - `app/api.py` a des écritures protégées par une session ou par `ADMIN_PASSWORD` (en-tête `X-Admin-Token`) : ne pas retirer ce contrôle pour aller plus vite.
