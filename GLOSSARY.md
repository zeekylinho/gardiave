# Glossaire Gardiave

Les termes employés dans le code, l'interface et les échanges. Un terme par ligne, définition courte. Si un mot du code diffère, le dire ici.

- **Alerte** : une CVE retenue par le pipeline pour une technologie surveillée, en base et éventuellement poussée vers un canal. Une CVE donne au plus une alerte ; si elle s'aggrave (P1 vers P0), c'est la même alerte qui repart.
- **P0** : alerte immédiate. KEV, ou EPSS >= 0.9, ou CVSS 10 sur une CVE mûre, ou advisory éditeur critique.
- **P1** : récapitulatif. CVSS >= 9 ou EPSS >= 0.5, sans critère P0.
- **P2** : stockée, jamais poussée (le reste).
- **CVE mûre** : publiée depuis au moins `CVE_MATURE_HOURS` (24 h par défaut) et avec des versions affectées documentées.
- **Gate de nouveauté** : fenêtre `NEW_WINDOW_HOURS` (720 h, 30 jours) pendant laquelle une CVE déjà vue ne redéclenche pas d'alerte, et l'état `notified` en base. L'entrée au KEV et le franchissement du seuil EPSS P0 rendent une CVE à nouveau « nouvelle ».
- **KEV** : Known Exploited Vulnerabilities, la liste CISA des failles activement exploitées.
- **EPSS** : probabilité d'exploitation dans les 30 jours, de 0 à 1.
- **CVSS** : score de gravité, de 0 à 10.
- **CPE** : identifiant `vendor:product` d'une technologie dans le catalogue NVD.
- **Catalogue** : les couples `vendor:product` extraits des CPE (34 226 aujourd'hui).
- **Famille** : regroupement lisible de couples du catalogue, ex. Microsoft Office ≠ Microsoft Windows, PHP.
- **Catégorie** : les 17 grands groupes de familles (réseau, sécurité, virtualisation, extensions WordPress...). Elle sert à ranger l'écran, jamais à décider d'une alerte.
- **Inventaire** : ce que l'utilisateur déclare utiliser : une famille (`family:php`), un éditeur, un couple `vendor:product` ou un paquet (`npm:lodash@4.17.15`), avec une version facultative.
- **Verdict de version** : `touchée`, `non touchée` ou `à vérifier`, quand une version est déclarée. Seul un « non touchée » certain écarte l'alerte.
- **Livraison** : envoi réussi d'une alerte, à une priorité donnée, sur un canal donné (table `deliveries`).
- **Source** : NVD, KEV, EPSS, avis éditeurs, CVE v5, OSV. État : à jour, périmée, en panne, jamais chargée.
- **Canal** : destination de notification (Teams, Slack, Discord, mail, dryrun).
- **Cycle** : une passe du planificateur interne (`SCHEDULE_KEY`), de jour comme de nuit. `SCHEDULE_HOURS` et `SCHEDULE_DAYS` ne retiennent que les messages P1.
- **Dry-run** : cycle en simulation, sans persistance ni envoi.
