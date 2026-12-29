# Phase 5 — SCA et SBOM du JAR

## Périmètre et versions

Cette intervention sur `feature/sca-sbom` correspond à la phase « SCA et SBOM »
numérotée 4 dans la conception initiale. Elle porte sur le projet Maven et le JAR
exécutable produit par Maven, sans Docker, release ni attestation de provenance.

| Outil | Version | Installation CI et intégrité |
|---|---|---|
| Java / Spring Boot | 21 / 4.2.1 | Configuration applicative existante, inchangée |
| Maven Wrapper | 3.10.2 | Wrapper existant |
| Maven Dependency Plugin | 3.11.0 | Coordonnées Maven complètes dans la commande `tree` |
| Trivy | 0.77.0 | [Release officielle](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0), archive Linux x86_64, SHA-256 `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6` |
| Syft | 1.58.0 | [Release officielle](https://github.com/anchore/syft/releases/tag/v1.58.0), archive Linux amd64, SHA-256 `8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8` |
| jsonschema | 4.26.0 | Venv temporaire, PyPI officiel, validation CycloneDX |
| Gitleaks | 8.30.1 | Installateur existant réutilisé pour contrôler les rapports avant publication |

Les empreintes Trivy/Syft ont été vérifiées depuis les fichiers de checksums des
releases officielles et leurs métadonnées GitHub le 29 décembre 2026. Le script
[`install-tools.sh`](../scripts/security/install-tools.sh) vérifie les archives
avant extraction ; aucun installateur distant n'est exécuté dans un pipe.
Les dépendances Python transitives du validateur ne sont pas toutes verrouillées
par empreinte : ne pas revendiquer une reproductibilité complète de l'environnement.

## Commandes reproductibles

Depuis la racine du dépôt, avec les outils indiqués et Python disposant de
`jsonschema==4.26.0` (un venv est recommandé) :

```bash
./mvnw -B clean verify
mkdir -p reports/security/sca
./mvnw -B org.apache.maven.plugins:maven-dependency-plugin:3.11.0:tree \
  -DoutputType=json -DoutputFile=reports/security/sca/dependency-tree.json
python3 - <<'PYCODE'
from pathlib import Path
import hashlib
jar = Path('target/securetask-0.0.1-SNAPSHOT.jar')
jar.with_suffix('.jar.sha256').write_text(hashlib.sha256(jar.read_bytes()).hexdigest() + '\n')
PYCODE
python3 scripts/security/sca.py
python3 scripts/security/sca.py --verify-publishable
python3 -B -m unittest discover -s scripts/security -p 'test_*.py' -v
```

Le script ne reconstruit jamais le JAR. Il vérifie son SHA-256 contre le fichier
adjacent et, en CI, contre la sortie du job producteur `EXPECTED_JAR_SHA256`.
Il vérifie les versions Trivy/Syft et génère les rapports sous
`reports/security/sca/`, ignoré par Git. Ces rapports locaux doivent être conservés
avec les preuves ; les artefacts CI ont une rétention de 7 jours.

Les commandes natives utilisées sont consultables dans
[`sca.py`](../scripts/security/sca.py), et ont été confrontées aux `--help` des
versions installées et aux documentations officielles
[Trivy SBOM](https://trivy.dev/docs/latest/target/sbom/) et
[Syft](https://oss.anchore.com/docs/guides/sbom/) :

```bash
trivy fs --scanners vuln --pkg-types library --list-all-pkgs \
  --skip-dirs target --skip-dirs .git --format json --output trivy-fs.json .

# Copier exactement le JAR construit dans un répertoire temporaire isolé.
trivy rootfs --scanners vuln --pkg-types library --list-all-pkgs \
  --format json --output trivy-jar.json /chemin/du/repertoire-isole

syft scan file:target/securetask-0.0.1-SNAPSHOT.jar \
  -o cyclonedx-json@1.6=sbom.syft.raw.cdx.json

# Après validation et correction traçable des identifiants du SBOM brut :
trivy sbom --scanners vuln --pkg-types library --list-all-pkgs \
  --format json --output trivy-sbom.json sbom.cdx.json
```

Les noms de sortie ci-dessus illustrent les commandes natives ; le script place
les fichiers dans le dossier de rapports et ajoute explicitement toutes les
gravités, `--ignorefile=`, `--ignore-unfixed=false`, `--exit-code 0` et un timeout.
Trivy conserve ainsi les résultats ; la décision bloquante est prise ensuite
par G04. Les erreurs d'exécution Trivy ne sont jamais neutralisées.

**Ne pas utiliser `trivy fs` sur un dossier contenant seulement le JAR** : le mode
`rootfs --pkg-types library` est utilisé pour les archives Java embarquées.
Un scan vide ou sans type de composant attendu est un échec, pas un résultat sain.

## Dépendances identifiées et périmètres

L'arbre Maven résolu contient **114 dépendances distinctes : 7 directes et
107 transitives**, réparties en 67 `compile`, 11 `runtime` et 36 `test`.
Les 78 dépendances compile/runtime comprennent 4 directes et 74 transitives.

| Dépendance directe | Version | Portée |
|---|---|---|
| spring-boot-starter-data-jpa | 4.2.1 | compile |
| spring-boot-starter-validation | 4.2.1 | compile |
| spring-boot-starter-webmvc | 4.2.1 | compile |
| com.h2database:h2 | 2.5.252 | runtime |
| spring-boot-starter-data-jpa-test | 4.2.1 | test |
| spring-boot-starter-validation-test | 4.2.1 | test |
| spring-boot-starter-webmvc-test | 4.2.1 | test |

Parmi les transitives d'exécution : Spring Framework 7.1.1, Hibernate ORM
7.4.18.Final, Tomcat embarqué 11.0.30, Logback 1.6.8 et HikariCP 7.1.0.
L'inventaire JSON conserve toutes les coordonnées et versions, les portées et
le caractère direct/transitif.

| Analyse | Composants effectivement recensés | Interprétation |
|---|---|---|
| `trivy fs` / POM | 79 | Application + 78 dépendances compile/runtime |
| Archives `BOOT-INF/lib` | 70 JAR | Bibliothèques physiquement embarquées |
| `trivy rootfs` | 71 paquets Java | Application + 70 bibliothèques |
| Syft CycloneDX | 72 composants | 71 composants de type library (application incluse) + 1 de type file |
| `trivy sbom` corrigé | 71 paquets Java | Coordonnées Maven des 71 composants applicatifs |

L'écart entre résolution et contenu n'est pas traité comme une absence de scan :
9 starters Spring Boot présents dans le graphe ne sont pas embarqués comme JAR
utiles par le packaging ; `spring-boot-jarmode-tools:4.2.1` est ajouté au packaging.
L'inventaire rapproche les noms/version des archives réelles et les coordonnées
Maven ; un écart inexpliqué bloque G04. Le groupe Hibernate est réconcilié comme
indiqué ci-dessous.

Le scan POM Trivy de cette version ne restitue pas les dépendances de test : les
36 dépendances `test` sont recensées dans l'arbre, mais ne sont pas couvertes par
cette analyse de vulnérabilités d'exécution. Les dépendances des plugins Maven,
l'OS, le JDK, les images et les outils CI ne font pas partie du SBOM du JAR.

## Qualité du SBOM et corrections observées

Le SBOM natif Syft est conservé dans `sbom.syft.raw.cdx.json`. Le fichier final
`sbom.cdx.json` est validé avec le schéma officiel CycloneDX **1.6**, versionné
avec ses dépendances et sa licence dans `security/sca/schema/`, depuis le tag 1.6,
commit **55343ba19dee1785acf1ce9191540d5fd7b590db** du
[dépôt officiel](https://github.com/CycloneDX/specification/tree/55343ba19dee1785acf1ce9191540d5fd7b590db/schema).
Les empreintes des schémas sont vérifiées ; la résolution distante est désactivée.

Sur ce JAR, Syft fournit plusieurs identifiants impropres ou incomplets :

- namespace de certains modules Boot égal au nom du module, par exemple
  `spring-boot-webmvc` au lieu de `org.springframework.boot` ;
- ancien groupe Hibernate `org.hibernate` au lieu de `org.hibernate.orm` ;
- coordonnées différentes pour AspectJ et JSpecify, et attribut `group` absent
  pour plusieurs bibliothèques.

Le script corrige les identités **uniquement** à partir d'une correspondance
unique artefact/version avec la résolution Maven et l'inventaire des archives.
Le module de packaging Boot est identifié par le manifeste du JAR et son
manifeste embarqué. Toute ambiguïté ou absence de composant attendu bloque.
Les `bom-ref` opaques et le graphe de références Syft sont conservés.

Résultat : **39 composants ont reçu une correction de métadonnées**, dont
**19 PURL modifiés**. Chaque différence est conservée dans
`sbom-corrections.json`. Aucune bibliothèque ni version installée n'a été changée.
Trivy `rootfs` restitue lui aussi l'ancien groupe Hibernate ; le scan du POM et
celui du SBOM corrigé couvrent la coordonnée Maven correcte.

Le SHA-256 du JAR est ajouté à `metadata.component.hashes` du SBOM final et
conservé dans `g04.json`. Pour l'exécution locale de référence :

```text
d94b4c08bc85c0d152a8d9b5c99d2725c96483e059afd8e80ac5451653ee1d43
```

Un premier essai avec jsonschema système 4.10.3 a échoué dans le validateur sur
le schéma officiel ; le venv et la CI utilisent désormais 4.26.0. Les contrôles
n'ont pas été désactivés pour contourner cette erreur.

Trivy émet son avertissement habituel sur la précision d'un SBOM tiers et
recommande son propre générateur. C'est une limite réelle : nous utilisons Syft
comme demandé et croisons le résultat avec le POM et les archives réelles, plutôt
que de présenter un seul scanner comme une preuve exhaustive.

## Résultats CVE et matrice de priorisation

Résultats réellement observés le **29 décembre 2026**, après correction des
identifiants :

| Gravité | POM | JAR / rootfs | SBOM corrigé |
|---|---:|---:|---:|
| CRITICAL | 0 | 0 | 0 |
| HIGH | 0 | 0 | 0 |
| MEDIUM | 0 | 0 | 0 |
| LOW | 0 | 0 | 0 |
| UNKNOWN | 0 | 0 | 0 |

Base CVE Trivy mise à jour le 29 décembre 2026 à 13:11:29 UTC ; base Java mise
à jour le même jour à 01:01:54 UTC. Les métadonnées exactes sont conservées dans
`tool-versions.json`. Les résultats sont liés à ces bases, ces versions d'outils
et ce digest ; ils peuvent changer lors d'une prochaine exécution.

La matrice courante `risk-matrix.json` est une liste vide, car aucune CVE n'a été
signalée. Aucun CVSS, correctif, statut d'exploitation, KEV ou score EPSS n'a été
inventé. KEV/EPSS ne sont pas interrogés en l'absence d'identifiant à enrichir.

| CVE | Composant/version | CVSS | Exposition/utilisation | Conditions | Exploitation connue / KEV / EPSS | Correctif | Impact/priorité | Décision |
|---|---|---|---|---|---|---|---|---|
| Aucune CVE détectée | Sans objet | Sans objet | Sans objet | Sans objet | Sans objet | Sans objet | Sans objet | G04 passe sur cet instantané |

En cas de future détection, le générateur conserve l'identifiant, la version,
la gravité, les données CVSS par source, le correctif et les références. Les
champs contextuels restent explicitement à analyser : disponibilité d'un endpoint,
configuration nécessaire, contrôle attaquant, utilisation effective de l'API
concernée, impact et exposition. Il faudra alors consulter les avis éditeur/CNA,
CISA KEV et FIRST EPSS datés, et documenter la décision humaine. Une bibliothèque
vulnérable présente ne prouve pas à elle seule une exploitation possible.

L'API est locale, H2 en mémoire avec console désactivée, sans endpoint de
commande, de fichier ou de désérialisation arbitraire. Cela décrit son exposition
actuelle ; ce n'est pas une justification automatique d'exception pour une future
CVE. **Aucune mise à jour de dépendance ni exception n'a été appliquée**, faute de
détection ou d'autre justification démontrée.

## Politique G04

La logique se trouve dans [`sca_gate.py`](../scripts/security/sca_gate.py).

- Une critique avec correctif bloque. Aucune exception n'est approuvée dans ce
  projet ; un futur cas exigerait validation du binôme, preuve, justification,
  responsable, date d'expiration et mesure compensatoire.
- Une critique sans correctif retourne `risk-decision-required` et bloque ce
  job par défaut. Elle exige une décision explicite avant livraison ; elle
  n'est jamais considérée automatiquement acceptable.
- Les autres gravités restent dans les rapports et la matrice, sans blocage
  automatique par ce seul critère de gravité.
- Une commande obligatoire en erreur, un mauvais digest, une analyse vide,
  un type de paquet inattendu, un SBOM invalide ou une couverture incomplète
  empêche la validation. L'absence de résultat n'est pas un succès implicite.

Le script retourne 0 si G04 passe, 1 pour une détection bloquante/décision requise,
2 pour une erreur technique ou de validation. Le rapport `g04.json` n'est produit
qu'après validation de l'ensemble des éléments obligatoires. Une analyse en
échec peut conserver des rapports partiels, sans être présentée comme réussie.

Neuf tests ciblés utilisent des enregistrements synthétiques, sans ajouter de
dépendance vulnérable : absence de CVE avec composants présents, critique
corrigible, critique sans correctif, gravité haute conservée, scan vide, mauvais
type de paquet, détection malformée, déduplication et conflit de gravité sans
affaiblissement du blocage.

## Rapports et intégration CI

Le job **SCA and SBOM (G04)** dépend de **Build and test** et réutilise le JAR de
cette même exécution. Le job producteur ajoute l’arbre JSON, le digest et le rapport Maven
`trivy-fs.json` au même artefact CI non approuvé. Ce scan est exécuté après la
résolution Maven, sur le runner qui possède les POM nécessaires ; le consommateur
réutilise et revalide le rapport avec `--reuse-maven-report`. Le téléchargement utilise son nom fourni par le job
producteur, sans token explicite, autre dépôt ou autre run.

Nouvelle action : [actions/download-artifact v8.0.2](https://github.com/actions/download-artifact/releases/tag/v8.0.2),
SHA **9000827ccba6bdab643e8b6fd33ac0654aef8333**, résolu depuis son tag officiel ;
manifest `action.yml` inspecté. `digest-mismatch: error` rend bloquante une
incohérence du digest d'archive, puis le script compare le digest du JAR au
fichier adjacent et à la sortie du job producteur. Cela contrôle le transfert ;
ce n'est pas une attestation d'origine ou une signature indépendante.

Les noms **Build and test**, **SAST (G03)** et **Secret scan (G02)** sont conservés.
Le nouveau job utilise Ubuntu 24.04, un timeout de 25 minutes, les permissions
existantes `contents: read` et `persist-credentials: false`. Il n'exécute jamais
le JAR téléchargé. Aucun secret privilégié, cache partagé, droit d'écriture ou
`pull_request_target` n'est ajouté.

L'artefact `sca-sbom-<run_id>-<run_attempt>` contient les JSON disponibles :

- `dependency-tree.json`, `inventory.json` : résolution Maven et archives réelles ;
- `trivy-fs.json`, `trivy-jar.json`, `trivy-sbom.json` : vulnérabilités et paquets ;
- `sbom.syft.raw.cdx.json`, `sbom.cdx.json`, `sbom-corrections.json` : preuves SBOM ;
- `g04.json`, `risk-matrix.json`, `tool-versions.json` : décision, analyse et bases.

L'archivage est tenté même après une détection si les sorties sont disponibles.
Une étape distincte vérifie le JSON et exécute Gitleaks sur ces fichiers avant
publication ; un échec empêche l'upload. Les logs bruts restent temporaires.
Ce contrôle de secrets reste heuristique ; utiliser uniquement des données de
laboratoire et revoir les métadonnées avant toute publication externe.
Tous ces artefacts, notamment ceux des PR, restent **non approuvés pour livraison**.

## Validation locale et validations restantes

Validation locale terminée :

- `./mvnw -B clean verify` : **BUILD SUCCESS**, 21 tests, 0 échec/erreur/ignoré.
- Arbre Maven résolu, JAR non vide, digest vérifié, couverture POM/JAR/SBOM contrôlée.
- Trois scans Trivy réels, SBOM CycloneDX validé, **G04 pass** et aucune CVE.
- 9 tests G04 et 8 tests préexistants des scripts de sécurité : **17 réussis**.
- Publication des JSON contrôlée ; syntaxe YAML avec PyYAML et scripts Bash validée.

`actionlint`/`yamllint` ne sont pas installés ; un parsing YAML ne remplace pas
l'exécution GitHub Actions. Aucun run distant, changement de protection, commit,
push ou merge n'a été réalisé.

Après un push autorisé : vérifier le job sur push et PR, les téléchargements et
checksums sur runner vierge, le digest du JAR, les comptes de composants, G04 et
l'artefact. Ensuite seulement, avec autorisation, rendre **SCA and SBOM (G04)**
obligatoire dans la protection de `main`. Le scénario S03 sera réalisé sur une
branche `lab/*` distincte lors d'une intervention ultérieure.

## SBOM, rapport de vulnérabilités et provenance

Le **SBOM** inventorie les composants du JAR et leurs versions ; son digest
identifie le fichier analysé. Le **rapport de vulnérabilités** rapproche cet
inventaire d'une base d'avis connue à une date donnée. Une **attestation de
provenance** décrirait et permettrait de vérifier l'origine et le processus de
construction ; elle n'est pas produite dans cette phase. Aucun de ces documents
ne garantit à lui seul l'absence de vulnérabilités.

Le SBOM du JAR satisfait le périmètre minimal demandé et cette phase est complète
localement sans attendre une image Docker. Il ne doit pas être présenté comme
l'inventaire d'une future image ou de son système d'exploitation.

## Correctif de l'échec distant du run 52591016741

Diagnostic du commit `6d4b96f`, job `162732527951` : les logs GitHub ont été lus
avec `gh run view 52591016741 --job 162732527951 --log`. Les rapports téléchargés
contiennent les analyses JAR/SBOM (71 paquets chacune, 0 CVE), les mêmes versions
d'outils et de bases que localement, mais aucun `trivy-fs.json`. Le script avait
capturé l'échec du scan Maven, poursuivi les autres analyses, puis émis une erreur
générique ; les logs natifs temporaires étaient supprimés. Le statut HTTP exact
de la commande distante ne peut donc pas être établi à partir de ces artefacts.

La différence d'environnement a été reproduite sans modifier le cache du poste :
un `settings.xml` global temporaire, sélectionné via `MAVEN_HOME`, pointe vers un
dépôt Maven vide. Avec ce dépôt, la même commande `trivy fs` échoue (code 1) sur
Maven Central : **HTTP 429 Too Many Requests**, résolution du BOM
`org.springframework.data:spring-data-bom:2026.1.1`, `Retry-After: 1800`.
Avec le dépôt alimenté par Maven, elle réussit et recense 79 paquets. Ce 429 est
une observation de la reproduction, pas une ligne récupérée du log distant perdu.
La documentation officielle [Trivy Java](https://trivy.dev/docs/latest/guide/coverage/language/java/)
explique la résolution depuis le dépôt local puis les dépôts distants.

Cause de configuration corrigée : les jobs GitHub ont des systèmes de fichiers
isolés. Le cache POM alimenté par Maven dans **Build and test** n'existait pas dans
**SCA and SBOM (G04)** ; le scan dépendait donc d'une nouvelle résolution distante.
Un succès sur le poste avec cache ne validait pas cette dépendance au réseau.

Correction :

- **Build and test** installe seulement Trivy avec l'empreinte existante, puis
  exécute `python3 scripts/security/sca.py --maven-only` après la résolution Maven.
- Le rapport `trivy-fs.json` est transféré avec le JAR, son digest et l'arbre dans
  l'artefact du même run. Aucun cache Maven complet, paramètre ou secret n'est transféré.
- Le consommateur utilise `--reuse-maven-report` : il valide le schéma et la
  couverture Maven du rapport transféré, sans relancer sa résolution distante.
- La validation finale G04 contrôle toujours les trois rapports, toutes les
  dépendances runtime attendues, le JAR et le SBOM. Aucun critère n'est assoupli.
- Les imports CycloneDX sont différés : le producteur Maven seul ne nécessite
  ni Syft ni dépendance Python supplémentaire.
- Les erreurs indiquent désormais une étape fixe et le code de retour/timeout.
  Le marqueur 429 produit un message fixe de limitation Maven ; aucun contenu de
  log, URL, commande dynamique, extrait ou secret n'est affiché.
  Une commande obligatoire en erreur interrompt la chaîne avec le code 2.

Sept tests de non-régression complètent les 17 tests précédents : réutilisation
sans commande réseau, refus d'un rapport absent ou incomplet, diagnostic de
commande et timeout, raison 429 expurgée, conservation du code 2 en CLI.

Validation du correctif : **24 tests de sécurité réussis** ; YAML et scripts Bash
validés. `./mvnw -B clean verify` : **BUILD SUCCESS, 21 tests sans échec/erreur/ignoré**.
Le scénario réel producteur puis consommateur avec dépôt Maven vide réussit :
**G04 pass**, 114 dépendances Maven, 70 bibliothèques embarquées, 72 composants
SBOM, 0 CVE ; couverture des scans 79/71/71. Le contrôle de publication réussit. La confirmation sur un
nouveau run GitHub nécessite un push autorisé ; aucun run n'a été relancé ici.
