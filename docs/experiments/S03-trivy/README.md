# S03 — Dépendance vulnérable et G04, laboratoire local

## 1. Description du risque

Une dépendance inutilisée mais embarquée augmente l'inventaire vulnérable. La présence d'une CVE ne prouve pas l'exploitation du service ; la livraison doit néanmoins respecter G04.

## 2. Outil et configuration

Trivy 0.77.0 et Syft 1.58.0, arbre Maven, scan Maven/JAR/SBOM et contrôles de couverture du projet. Les fichiers `tool-versions.json`, `trivy-{fs,jar,sbom}.json`, `g04.json`, `inventory.json`, `risk-matrix.json` et SBOM avant/après sont conservés sous `~/Bureau/SecureTask-Livrables/scenarios/S03/`. Aucun JAR vulnérable n'est transféré dans le dépôt principal.

## 3. Procédure expérimentale

Ajout de Log4j Core 2.14.1 exclusivement dans le laboratoire, construction du JAR, génération de l'arbre Maven et du SBOM, exécution de `sca.py`. Conservation des JSON avant ; suppression de la dépendance inutile ; reconstruction et nouvelle analyse, conservation des JSON après. Les codes 1 puis 0 sont rapportés par le mainteneur, cohérents avec les statuts G04 ; aucun fichier de codes retour n'est joint aux rapports.

## 4. Résultat observé

Avant : `g04.json` confirme **8 CVE distinctes, 2 CRITICAL, 1 HIGH, 5 MEDIUM**, statut `blocked`, 2 critiques corrigibles. Dépendances Maven 115, bibliothèques embarquées 71, composants SBOM 73. Après : `pass`, 0 CVE détectée, Maven 114, bibliothèques 70, SBOM 72. Les données détaillées ci-dessous sont extraites du rapport JAR et de la matrice conservés.

### Matrice de priorisation issue du rapport réel

Composant commun : `org.apache.logging.log4j:log4j-core:2.14.1`. Les sévérités
sont celles du scanner ; les scores ci-dessous sont **CVSS v3 NVD** du rapport,
sans remplacer les scores GHSA/Red Hat parfois différents. Les versions corrigées
sont des champs historiques du rapport, pas une recommandation de version actuelle.

| CVE | Sévérité Trivy | CVSS v3 NVD | Versions corrigées enregistrées | Impact à examiner | Priorité proposée |
|---|---|---:|---|---|---|
| CVE-2021-44228 | CRITICAL | 10 | 2.15.0, 2.3.1, 2.12.2 | Exécution de code selon les données journalisées et la configuration | P0, bloquant G04 |
| CVE-2021-44832 | MEDIUM | 6.6 | 2.3.2, 2.12.4, 2.17.1 | Exécution de code via JDBC Appender, conditions à qualifier | P2, retrait dans la même correction |
| CVE-2021-45046 | CRITICAL | 9 | 2.16.0, 2.12.2, 2.3.1 | Déni de service ; autres impacts à qualifier selon la configuration | P0, bloquant G04 |
| CVE-2021-45105 | HIGH | 5.9 | 2.12.3, 2.17.0, 2.3.1 | Déni de service par récursion de lookups | P1, traitement prioritaire |
| CVE-2025-68161 | MEDIUM | 4.8 | 2.25.3 | Divulgation par vérification TLS du nom insuffisante | P2, retrait dans la même correction |
| CVE-2026-34477 | MEDIUM | 5.9 | 2.25.4 | Interception réseau par vérification du nom incomplète | P2, retrait dans la même correction |
| CVE-2026-34479 | MEDIUM | 7.5 | 2.25.4 | Déni de service du traitement de logs XML | P2, retrait dans la même correction |
| CVE-2026-34480 | MEDIUM | 7.5 | 2.25.4 | Déni de service par sortie XML invalide | P2, retrait dans la même correction |

### Complément de qualification des huit avis

Les rapports bruts restent inchangés : les champs initialement nuls ne sont pas
remplacés rétroactivement. L'analyse documentaire suivante utilise les arbres
Maven et scans avant/après conservés, les sources actuelles examinées du projet
et du laboratoire, les avis [Apache](https://logging.apache.org/security.html)
et le [catalogue CISA KEV officiel](https://github.com/cisagov/kev-data/blob/main/known_exploited_vulnerabilities.json).
L'instantané KEV consulté porte `catalogVersion=2026.12.30`, publié
`2026-12-30T15:51:05.4745Z`. Les sources et empreintes sont relevées dans
[sources-qualification.json](sources-qualification.json), index documentaire non signé.

**Exposition et utilisation observées :** `dependency-tree.json` avant confirme
Core 2.14.1 en portée compile, Logback 1.6.8, SLF4J 2.0.20 et les composants
`log4j-api`/`log4j-to-slf4j` 2.26.1. Le JAR est effectivement inventorié par Trivy.
Après, Core disparaît ; API et pont demeurent. Cela montre que le retrait porte
sur Core et ne signifie pas que tous les composants nommés Log4j ont disparu.
Les sources examinées utilisent SLF4J dans `GlobalExceptionHandler` ; aucune
configuration JDBC Appender, SocketAppender, lookup JNDI ou layout XML n'a été
retrouvée dans les sources/configurations courantes du projet et du laboratoire.
La base H2/JPA n'est pas une preuve d'usage du JDBC Appender.

La combinaison Logback/pont SLF4J est un indice de backend différent de Core,
**pas une preuve d'absence de chargement** du Core expérimental. Les sources
expérimentales exactes avant ne sont pas archivées avec les rapports. Aucune
trace d'exécution ni analyse de reachability n'est disponible. Exposition
Internet non démontrée ; laboratoire local déclaré par le mainteneur. Les
conditions spécifiques suivantes ne sont donc pas déclarées atteintes.

| CVE | Condition technique de l'avis officiel | Confrontation aux preuves SecureTask | Exploitation connue / CISA KEV |
|---|---|---|---|
| CVE-2021-44228 | Core effectue un lookup JNDI sur des données contrôlées par un tiers | Core présent avant ; chemin de journalisation vulnérable non établi | KEV : oui, ajout 2021-12-10 ; exploitation connue hors SecureTask |
| CVE-2021-45046 | Configuration de contexte non standard et MDC contrôlable | Configuration et entrée MDC concernées non établies | KEV : oui, ajout 2023-05-01 ; exploitation connue hors SecureTask |
| CVE-2021-45105 | Lookups récursifs dans un contexte de journalisation adapté | Configuration de contexte et données récursives non établies | Non inscrit dans l'instantané KEV ; exploitation active non établie ici |
| CVE-2021-44832 | Écriture de configuration et JDBC Appender utilisant JNDI | Aucun appender concerné identifié ; droit d'écriture non établi | Non inscrit ; exploitation active non établie ici |
| CVE-2025-68161 | Socket Appender TLS et interception avec certificat accepté | Appender TLS et scénario d'interception non établis | Non inscrit ; exploitation active non établie ici |
| CVE-2026-34477 | Appender SMTP/Socket/Syslog TLS, attribut Ssl et certificat accepté | Aucun appender/configuration correspondant identifié | Non inscrit ; exploitation active non établie ici |
| CVE-2026-34479 | Pont log4j-1.2-api avec Log4j1XmlLayout et contenu XML invalide | Pont concerné absent de l'arbre et de l'inventaire avant : attribution Trivy à Core à examiner | Non inscrit ; exploitation active non établie ici |
| CVE-2026-34480 | XmlLayout de Core traite des caractères XML interdits | Core présent avant ; usage d'XmlLayout non établi | Non inscrit ; exploitation active non établie ici |

Les conditions sont résumées depuis les [avis de l'éditeur Apache](https://logging.apache.org/security.html).
L'absence dans KEV ne prouve pas l'absence d'exploitation. EPSS n'a pas été
consulté : score et date restent **non renseignés**, sans estimation inventée.
La présence KEV décrit une exploitation connue dans le monde, pas une compromission
de ce laboratoire. Aucun exploit ou essai d'interception n'a été exécuté.

**Impact et attribution affinés :** CVE-2021-45046 peut aussi mener à exécution
de code/divulgation selon l'environnement, pas uniquement au déni de service.
Les avis XML portent notamment sur une perte d'événements et la fiabilité des
journaux ; aucun arrêt de l'API SecureTask n'est démontré. Pour CVE-2026-34479,
l'avis éditeur vise `log4j-1.2-api`, tandis que le scanner attribue le constat à
Core. Cette divergence est une **suspicion d'attribution trop large**, pas un
faux positif définitivement approuvé. Elle reste comptée parmi les huit avis,
sans exclusion ni changement de G04. Les deux critiques suffisent à bloquer
indépendamment de cette ligne.

**Correction et désaccords de sources :** les versions de la première matrice
restent celles des rapports conservés. Pour CVE-2021-44832, l'avis Apache consulté
annonce 2.17.0 pour Java 8+, tandis que Trivy enregistre 2.17.1 ; pour
CVE-2021-45046, la branche Java 7 diffère aussi (2.12.3 dans l'avis, 2.12.2 dans
le rapport). Ces différences ne sont pas corrigées silencieusement dans les
preuves. Ici le retrait complet du Core inutile est la correction effective
pour les huit constats ; aucune recommandation de déployer une ancienne version
minimale n'est faite. La décision et l'impact métier restent ceux décrits ci-dessous.

Les priorités P0/P1/P2 ci-dessus sont une analyse documentaire, pas de nouvelles
règles de gate : G04 reste bloquant sur les critiques selon la politique existante.
Pour chaque CVE, la correction effective est le **retrait complet de la dépendance
inutile** ; cela supprime le composant concerné plutôt que de choisir une version
corrigeant seulement une partie des huit avis. Les risques des autres composants
ne sont pas déclarés nuls par cette décision.


## 5. Analyse de l’impact

Les deux critiques justifient G04 BLOCKED même si l'usage des fonctions vulnérables n'est pas établi. Le CVSS décrit un scénario générique et ne mesure pas l'exposition réelle de cette API. Les différences de score selon les fournisseurs sont conservées dans les rapports sources ; aucune moyenne ni score métier inventé n'est ajouté.

## 6. Correction ou mesure préventive

Retrait de Log4j Core, dépendance sans besoin fonctionnel dans cette application. Aucun filtre de CVE, exclusion, changement de seuil ou changement de code métier.

## 7. Résultat du nouveau test

G04 **PASS**, code 0 rapporté, 0 CVE détectée pour les bases et le périmètre des rapports après. Les effectifs reviennent à **114 dépendances Maven et 72 composants SBOM**. Les scans restent temporels ; zéro CVE connue détectée ne démontre pas zéro vulnérabilité. Expérience locale distincte des checks SCA réussis des runs finaux.
