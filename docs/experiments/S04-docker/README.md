# S04 — Durcissement Docker, expérimentation locale

## 1. Description du risque

Une exécution root dans le conteneur et un JDK complet augmentent les privilèges
et les outils disponibles après une compromission. Cela ne prouve ni une faille
exploitable de l'API, ni un accès root à l'hôte. L'image initiale sert uniquement
de référence locale ; aucune image de cette expérience n'est publiée.

Branche : `feature/docker-security`, base Git `9d34dcb`, modifications de travail
non commitées. Date des mesures : **30 décembre 2026**. Java 21, Spring Boot 4.2.1,
Docker client/serveur 29.8.1, Buildx 0.37.1, Trivy 0.77.0, Gitleaks 8.30.1.

Artefact unique : `target/securetask-0.0.1-SNAPSHOT.jar`, SHA-256 :

```text
d94b4c08bc85c0d152a8d9b5c99d2725c96483e059afd8e80ac5451653ee1d43
```

L'empreinte est vérifiée avant construction et sur le JAR extrait de chaque
image. Les différences observées portent sur la base et le durcissement ; aucun
code métier ou dépendance applicative n'est modifié.

## 2. Outil et configuration

Les versions, bases et empreintes ci-dessus définissent le périmètre local.

## 3. Procédure expérimentale

Exécuter les commandes de [la documentation Docker](../../Docker_et_Container_Security.md#reproduction-locale),
en particulier `container_security.py --compare`, puis `--verify-publishable`.
Le Dockerfile initial est [Dockerfile.initial](Dockerfile.initial), le Dockerfile
final est [à la racine](../../../Dockerfile). Les bases et leurs digests vérifiés
sont enregistrés dans [base-images.json](../../../security/container/base-images.json).

Les JSON complets restent dans `reports/security/container/`, ignorés par Git.
`results.json` conserve les résumés mesurés et les empreintes SHA-256 des rapports
correspondants. Ce fichier est un relevé local, pas une attestation signée.

Les deux images sont scannées avec les mêmes fichiers de bases CVE et Java,
copiés dans un cache privé et contrôlés par SHA-256 avant/après. La base CVE a été
actualisée le **2026-12-30 à 13:14:57 UTC**, la base Java le
**2026-12-29 à 01:01:54 UTC**. Les scans d'images n'effectuent pas de résolution
réseau. Les règles Dockerfile sont celles embarquées dans Trivy 0.77.0.

## 4. Résultat observé

| Mesure | Initiale : JDK Jammy | Finale durcie : JRE Jammy |
|---|---:|---:|
| Taille `docker image inspect`, octets | 775 286 887 | 508 102 592 |
| Même taille, MiB | 739,37 | 484,56 |
| Paquets OS détectés | 149 | 143 |
| Composants Java détectés | 71 | 71 |
| Occurrences OS CRITICAL / HIGH | 0 / 0 | 0 / 0 |
| Occurrences OS MEDIUM / LOW / UNKNOWN | 147 / 26 / 0 | 87 / 26 / 0 |
| Total occurrences OS paquet/CVE | 173 | 113 |
| Avis/CVE distincts OS | 67 | 57 |
| Occurrences applicatives, toutes sévérités | 0 | 0 |
| UID réellement exécuté | 0 | 10001 |
| Configuration Dockerfile | DS-0002 HIGH et DS-0026 LOW | DS-0026 LOW |
| G04 selon la politique existante | PASS | PASS |
| CRUD et contrôles HTTP sous restrictions | Non testés sur la référence initiale | 14 contrôles réussis |

La taille diminue de **34,46 %** selon la même métrique Docker ; elle ne représente
pas le volume transféré compressé ni l'espace disque libéré avec des couches
partagées. Les 71 composants Java correspondent à l'application et à ses 70
bibliothèques embarquées, dont la couverture est vérifiée à partir du JAR/Maven.

Le passage JDK → JRE retire six paquets OS : `binutils`, `binutils-common`,
`binutils-x86-64-linux-gnu`, `libbinutils`, `libctf-nobfd0`, `libctf0`. Aucun paquet
OS n'est ajouté. Cette suppression explique les 60 occurrences MEDIUM en moins.
Les 113 occurrences restantes ne sont pas classées comme faux positifs ; elles
restent visibles et nécessitent suivi, actualisation de la base et analyse des
conditions d'exploitation. Aucune exploitabilité via l'API n'est démontrée.
G04 passe parce qu'aucune critique n'est détectée, pas parce que l'image est sans CVE.

Un candidat **JRE Alpine 3.24.4** a également été réellement construit, scanné et
testé avec ces mêmes bases : 399 136 703 octets (380,65 MiB), 73 paquets OS,
71 composants Java, 54 occurrences OS (19 HIGH, 22 MEDIUM, 13 LOW), 28 avis
distincts, aucune CVE applicative. Les HIGH concernent notamment BusyBox,
OpenSSL et SQLite et disposent de versions corrigées dans les rapports. Ce
candidat n'a pas été retenu malgré sa taille inférieure et son G04 PASS : le
choix final évite ces HIGH sans modifier la politique ou filtrer les constats.
Sa base, ses résultats et les empreintes des rapports figurent dans `results.json` ;
les rapports complets sont conservés localement dans
`/tmp/securetask-phase6-alpine-reports/`.

La commande `./mvnw -B clean verify` donne **BUILD SUCCESS**, 21 tests sans échec,
erreur ou test ignoré. Les **35 tests de sécurité**, dont 11 nouveaux tests Docker,
passent. PyYAML 6.0.1 valide la syntaxe du workflow ; les blocs shell passent
`bash -n`. Gitleaks passe sur le dépôt et sur les rapports à publier, sans détection.

Sur l'image finale, les contrôles réels valident : CRUD, titre vide → 400,
GET/PUT/DELETE sur tâche absente → 404, console H2 → 404, UID 10001, capabilities
effectives nulles, `NoNewPrivs=1`, racine en lecture seule, JAR et `/app` non
inscriptibles, écriture possible dans le tmpfs et port publié sur `127.0.0.1`.
Les conteneurs créés pour ces tests sont supprimés ; aucune image n'est publiée.

## 5. Analyse de l’impact

La correction remplace le JDK Ubuntu par le JRE Ubuntu Jammy officiel fixé par digest,
déclare UID/GID 10001, verrouille `/app` et son JAR, et conserve seulement ce JAR
dans les couches applicatives. Le contexte de construction est limité par liste
d'autorisation. Le runtime impose lecture seule, tmpfs limité, suppression des
capabilities, interdiction d'acquérir de nouveaux privilèges, limites de ressources
et port uniquement sur le loopback hôte.

Le constat LOW `DS-0026` (absence de HEALTHCHECK) du Dockerfile durci est réel,
documenté et conservé. La sonde HTTP externe du script vérifie disponibilité et
fonctionnement sans installer d'outil dans l'image. Ce constat n'est pas un faux
positif ni une exclusion de CVE. G04 applique la politique existante aux CVE OS et
Java : critiques corrigibles bloquées ; critiques non corrigibles en attente de
décision, donc non acceptées automatiquement.

L'évolution des CVE dépend de l'état des bases et des politiques des distributions.
Un nombre réduit de CVE entre Ubuntu et Alpine n'est pas une mesure universelle
de sécurité. Un résultat nul ne garantit pas l'absence de vulnérabilité. Le JRE
et les outils hérités de l'image officielle restent à maintenir ; aucune analyse
de code natif complète, preuve d'exploitabilité ou validation de provenance n'est
revendiquée. Cette API de laboratoire sans authentification reste locale.

## 6. Correction ou mesure préventive

- Les premiers téléchargements de l'image et de la base CVE ont expiré. Ils ont
  été relancés ; le délai de téléchargement Trivy est explicite (12 minutes).
  Aucun échec de téléchargement n'a été assimilé à un scan sans CVE.
- Docker 29 omet `Config.User` pour l'utilisateur root par défaut : l'inspection
  initiale provoquait un `KeyError`. Cette absence est maintenant acceptée pour
  la référence initiale seulement ; la valeur et l'UID 10001 restent obligatoires
  pour l'image durcie. Deux tests protègent ce contrat.
- Docker peut réinitialiser une connexion pendant le démarrage de Java : la
  sonde réessaie cette erreur réseau transitoire dans une attente bornée. Une
  réponse HTTP inattendue reste immédiatement bloquante. Deux tests couvrent
  cette distinction.
- Les bases Trivy volumineuses sont hachées en flux pour limiter l'usage mémoire.

Les tests de scripts couvrent aussi l'absence de scan OS/Java, une archive JAR
manquante, une identité de paquet invalide et les décisions G04 sur les deux
écosystèmes. Les erreurs d'outil ou rapports invalides échouent sans journal brut
dans le message public. Les conteneurs de test sont supprimés par identifiant.

## 7. Résultat du nouveau test

Les 14 contrôles HTTP du conteneur durci passent. Les mesures locales restent
739,37 → 484,56 MiB, 173 → 113 occurrences OS et UID 0 → 10001.
Lors de cette consolidation, les huit empreintes de rapports standards dans
`results.json` ont été comparées aux fichiers conservés dans
`~/Bureau/SecureTask-Livrables/rapports/phase6/local/` : **8/8 identiques**.
Les rapports du candidat Alpine ne sont pas dans cette archive standard et ne
sont pas inclus dans ce contrôle d'intégrité.

La comparaison initiale/finale est locale. La validation distante a ensuite eu
lieu : le check Docker est réussi dans la CI finale
[52847950294](https://github.com/SalahBoudans/securetask-devsecops/actions/runs/52847950294)
et dans le workflow de release
[52847961007](https://github.com/SalahBoudans/securetask-devsecops/actions/runs/52847961007).
Ces conclusions ne transforment pas les mesures comparatives locales en mesures
GitHub. Aucune publication d'image ni aucun déploiement n'est démontré.
