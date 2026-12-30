# Phase 4 — SAST et Secret Scanning

## Périmètre et sources

Cette intervention complète le périmètre SAST/secrets prévu sous « phase 3 » dans
la conception initiale. La phase 4 de la roadmap initiale (SCA/SBOM) reste à faire.
Aucun code métier, test fonctionnel, dépendance Maven, outil SCA ou workflow de
livraison n'est modifié. Les expérimentations S01/S02 restent réservées aux
branches de laboratoire ultérieures.

Outils utilisés sans compte ni token :

| Outil | Version | Source et intégrité de l'installation CI |
|---|---|---|
| Semgrep Community Edition | 1.190.0 | [Métadonnées PyPI officielles](https://pypi.org/pypi/semgrep/1.190.0/json), wheel Linux x86_64 `manylinux_2_34`, SHA-256 `6a93bd55b979c9bbb9297bc30d6df287e38ddb77fc4102ea03247075d751cadb` |
| Gitleaks | 8.30.1 | [Release officielle](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1), archive `gitleaks_8.30.1_linux_x64.tar.gz`, SHA-256 `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb` |

Les empreintes ont été lues le 29 décembre 2026 dans les métadonnées PyPI et le
fichier officiel `gitleaks_8.30.1_checksums.txt` (également cohérent avec le digest
fourni par l'API GitHub de release). Le script
[`install-tools.sh`](../scripts/security/install-tools.sh) télécharge ces artefacts
par HTTPS et vérifie leur SHA-256 **avant installation/extraction**. Il utilise
le Python 3.12 du runner Ubuntu 24.04 x86_64, un venv Semgrep isolé et un répertoire
Gitleaks temporaire ; aucun sudo ni installateur distant exécuté via un pipe.

Les dépendances Python transitives de Semgrep sont résolues depuis PyPI par pip ;
elles ne constituent pas ici un verrouillage complet par empreintes. La version
du scanner et son wheel sont figés, sans revendiquer une reproductibilité binaire
complète de l'environnement. Les versions exécutées sont contrôlées par le
script de scan, qui refuse une autre version.

Commandes d'installation dans les jobs GitHub (variables `RUNNER_TEMP` et
`GITHUB_PATH` fournies par le runner) :

```bash
bash scripts/security/install-tools.sh semgrep
bash scripts/security/install-tools.sh gitleaks
```

Chaque commande est exécutée dans son propre job. Localement, les deux versions
étaient déjà installées ; aucune réinstallation n'a été nécessaire.

## Règles Semgrep et périmètre de G03

24 règles officielles sont copiées sans modification depuis
[semgrep/semgrep-rules au commit bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3](https://github.com/semgrep/semgrep-rules/tree/bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3).
Le [manifeste](../security/semgrep/upstream.json) enregistre chemins d'origine,
identifiants et SHA-256 par fichier. Leur licence amont est conservée dans
`security/semgrep/LICENSE`. Le script contrôle l'inventaire et les empreintes
avant chaque scan. Les règles ne sont ni téléchargées depuis le Registry ni
actualisées implicitement lors de l'analyse.

Cette sélection couvre les risques applicatifs Java/Spring pertinents pour le
support académique : injections, exposition de données, désérialisation,
configuration et usages cryptographiques dangereux. Elle ne prétend pas couvrir
à elle seule toutes les exigences de sécurité, les vulnérabilités de dépendances,
les erreurs d'autorisation ou les règles métier.

| Catégorie | Identifiants des règles officielles |
|---|---|
| SQL/JPA/JDBC/Hibernate/Spring | `jpa-sqli`, `jdbc-sqli`, `hibernate-sqli`, `spring-sqli`, `tainted-sql-string` |
| Commandes système | `command-injection-formatted-runtime-call`, `tainted-system-command` |
| Traversée de chemins | `tainted-file-path` |
| SSRF | `tainted-url-host` |
| XSS | `tainted-html-string` |
| XML/XXE | `documentbuilderfactory-disallow-doctype-decl-missing`, `xmlinputfactory-possible-xxe` |
| Désérialisation Java/Jackson | `object-deserialization`, `jackson-unsafe-deserialization` |
| Usages cryptographiques à risque | `use-of-md5`, `use-of-sha1`, `use-of-aes-ecb`, `weak-random` |
| Validation TLS | `insecure-hostname-verifier`, `insecure-trust-manager` |
| CORS | `permissive-cors` |
| Injection SpEL | `spel-injection` |
| Injection dans les logs | `crlf-injection-logs` |
| Permissions de fichiers | `overly-permissive-file-permission` |

Trois règles propres au projet, dans
[`securetask-config.yaml`](../security/semgrep/securetask-config.yaml), complètent
les règles Java :

- `securetask-h2-console-enabled` : console H2 explicitement activée.
- `securetask-error-details-enabled` : message, stack trace ou erreurs de binding
  exposés via `server.error.include-*` (`always` ou `on_param`/`on-param`).
- `securetask-error-exception-enabled` : exposition du nom de classe d'exception.

Elles analysent les fichiers `application*.properties`. Elles ne couvrent pas
les remplacements par variables d'environnement, arguments de démarrage ou YAML.

**G03 : les 27 règles sont bloquantes**, y compris celles marquées `WARNING` en
amont. Il n'existe pas de liste de dérogations projet. `--error` convertit une
détection en échec ; `--strict`, le contrôle des erreurs JSON, de l'inventaire et
de la couverture des fichiers empêchent de déclarer le scan réussi s'il est
incomplet. `--disable-nosem` empêche les suppressions par commentaire.

L'analyse utilise `semgrep scan --oss-only`, sans moteur Pro, et couvre
`src/main` (Java et propriétés de production). Les tests Java ne sont pas dans
ce périmètre SAST ; ils restent exécutés par Maven. La télémétrie et le contrôle
de mise à jour sont désactivés, les paramètres/logs Semgrep restent temporaires,
et aucun token n'est transmis au scanner.

Les analyses taint CE ont une visibilité limitée, notamment entre fonctions et
fichiers. Certaines règles visent aussi des API servlet historiques ; elles ne
prouvent pas l'absence de vulnérabilité sur toutes les API Jakarta/Spring Boot 4.

## Gitleaks et périmètre de G02

La configuration [`gitleaks.toml`](../security/gitleaks/gitleaks.toml) étend les
règles embarquées de **8.30.1** (`useDefault = true`). Aucun filtre global,
baseline ou désactivation de règle n'est ajouté. Une exception limitée à une
empreinte publique exacte et au chemin exact du document de provenance est
configurée pour `generic-api-key`, avec condition AND ; voir
[le diagnostic et les validations](Correction_G02_Provenance.md). Les autres
exclusions natives des règles amont restent celles de cette version.

Deux scans sont toujours tentés :

1. `gitleaks git . --log-opts="--all --full-history"` : historique accessible
   depuis toutes les références locales, pas seulement le diff du dernier commit.
2. `gitleaks dir .` : fichiers actuels, dont les modifications non commitées et
   nouveaux fichiers présents localement.

Les deux commandes utilisent explicitement la configuration du projet,
`--redact=100`, `--report-format=json`, `--exit-code=1`,
`--ignore-gitleaks-allow` et un fichier d'ignore vide temporaire. Les commentaires
`gitleaks:allow` et un éventuel `.gitleaksignore` du dépôt ne peuvent donc pas
contourner silencieusement le gate. Les variables de configuration Gitleaks
héritées sont retirées de l'environnement du processus.

Le job fait un checkout `fetch-depth: 0`. Le script refuse un dépôt shallow.
La couverture de l'historique reste limitée aux références récupérées : elle ne
comprend pas les commits inaccessibles, références supprimées non récupérées,
secrets externes, archives imbriquées (profondeur native 0) ni Git LFS non récupéré.
Les valeurs encodées et formats non reconnus peuvent aussi échapper au détecteur.

**G02 : toute détection dans l'un des deux périmètres bloque le job**. Une erreur
d'exécution, une mauvaise version, un rapport absent/invalide ou un historique
incomplet bloque également. Aucune suppression n'a été ajoutée pour obtenir un
résultat vert.

## Exécution locale et rapports sans valeurs sensibles

Depuis la racine du dépôt :

```bash
python3 scripts/security/scan.py sast
python3 scripts/security/scan.py secret-scan
python3 scripts/security/scan.py sast --verify-report
python3 scripts/security/scan.py secret-scan --verify-report
python3 -B -m unittest discover -s scripts/security -p 'test_*.py' -v
./mvnw -B clean verify
```

Le [script de scan](../scripts/security/scan.py) utilise les commandes documentées
par [Semgrep](https://docs.semgrep.dev/cli-reference) et le
[README Gitleaks v8.30.1](https://github.com/gitleaks/gitleaks/blob/v8.30.1/README.md),
confrontées aux `--help` des versions installées. Il retourne 0 pour succès,
1 pour détection et 2 pour erreur. Les commandes sont passées comme tableaux
Python, sans interpolation shell de données GitHub.

Les JSON natifs sont générés dans un répertoire temporaire privé puis supprimés.
Gitleaks reçoit déjà `--redact=100`, mais cela ne suffit pas pour autoriser la
publication de champs libres contenant éventuellement du contenu sensible.
Les sorties stdout/stderr des scanners ne sont jamais retransmises aux logs.

Seuls les rapports normalisés suivants peuvent être archivés :

- `reports/security/sast.json` : version, statut, compteurs et nombres de résultats
  par identifiant de règle appartenant à l'inventaire versionné.
- `reports/security/secret-scan.json` : version, statut et compteurs séparés pour
  l'historique et les fichiers. Le champ `scanned` vaut `null`, car le JSON natif
  Gitleaks ne fournit pas un compteur exhaustif de fichiers scannés.

Le schéma refuse tout champ supplémentaire. Les extraits de code, `Secret`,
`Match`, messages, chemins, auteurs, messages de commit et autres métadonnées
libres sont exclus par construction. Les données copiées sont uniquement des
compteurs numériques, valeurs fixes ou identifiants de règles explicitement
connus. Le statut est confronté aux compteurs et codes de retour. Les anciens
rapports sont supprimés au début d'un scan pour éviter un artefact périmé.

Une étape CI distincte `--verify-report` vérifie ce schéma avant chaque upload,
y compris après une détection. Si elle échoue, aucun upload n'est autorisé.
Les rapports sont ignorés par Git ; seuls les rapports normalisés ont vocation
à être archivés, pendant 7 jours. Aucun rapport natif ou log brut n'est publié.

Cette réduction protège les artefacts au prix de détails de triage. En cas de
résultat non nul, le mainteneur doit réexécuter la commande native issue du script
dans son laboratoire autorisé, conserver stdout/stderr et JSON dans un répertoire
privé (`umask 077`, `mktemp -d`), puis examiner localement le contexte sans le
copier dans une PR, un log ou un rapport public. Tout secret réel découvert doit
être révoqué/remplacé avant de traiter son historique ; masquer le rapport ne
révoque pas une clé.

## Résultats locaux observés le 29 décembre 2026

| Vérification | Résultat observé |
|---|---|
| Semgrep CE 1.190.0, 27 règles | 13 fichiers de production couverts : 12 Java et 1 propriétés ; 0 résultat, 0 erreur, code 0 |
| Gitleaks 8.30.1 — historique | Dépôt non shallow, 5 commits accessibles localement ; 0 détection, code 0 |
| Gitleaks 8.30.1 — fichiers | 0 détection, code 0 |
| Vérification des rapports | JSON normalisés conformes au schéma sans champs sensibles |
| Tests du script de sécurité | 8 tests réussis : schéma, refus des champs libres, compteurs, règles inconnues et décisions de gate |
| Maven | `./mvnw -B clean verify` : BUILD SUCCESS, 21 tests, 0 échec, 0 erreur, 0 ignoré |
| Workflow et scripts | YAML parsé avec PyYAML 6.0.1, scripts Bash vérifiés avec `bash -n` |

Interprétation : aucun résultat à qualifier comme vrai/faux positif sur cet
instantané. L'utilisation actuelle de Spring Data JPA, l'absence d'exécution de
commande système et la configuration H2/erreurs désactivée sont cohérentes avec
le résultat SAST. La base H2 locale avec mot de passe vide n'est pas un secret de
production. Aucun faux positif n'a donc été écarté et aucune exception accordée.
Un résultat nul ne prouve ni une sécurité complète ni la capacité de ces règles
à détecter les futurs défauts expérimentaux.

## Intégration GitHub et validations restantes

Les jobs `sast` (**SAST (G03)**) et `secret-scan` (**Secret scan (G02)**) sont
indépendants entre eux et du job existant **Build and test**, dont le nom reste
inchangé. Les déclencheurs push/PR et les permissions `contents: read` sont
conservés, avec `persist-credentials: false`, runner hébergé Ubuntu 24.04 et
timeout de 15 minutes par job. Aucun secret privilégié, `pull_request_target`,
`continue-on-error` ou permission d'écriture n'est ajouté.

Aucune nouvelle GitHub Action n'est introduite. Les SHA des actions réutilisées
ont été revérifiés via l'API de leurs dépôts officiels : checkout v7.0.1
`3d3c42e5aac5ba805825da76410c181273ba90b1` et upload-artifact v7.0.2
`cf430e030ddbb5b0abf93d22962f4752f3646cd9`.

Les artefacts sont `semgrep-report-<run_id>-<run_attempt>` et
`gitleaks-report-<run_id>-<run_attempt>`. Une détection conserve le job et le
workflow en échec malgré l'archivage du rapport. Le JAR existant reste un artefact
non approuvé du job build/test : son éventuel archivage indépendant ne signifie
pas que les scans sont passés, et aucune livraison n'est autorisée par ce workflow.

`actionlint` et `yamllint` ne sont pas disponibles localement. Le parsing YAML
ne remplace pas la validation du schéma et des expressions par GitHub Actions.
Aucun job GitHub ni changement de protection distante n'a été exécuté ici.

Après un push autorisé :

1. Vérifier les trois jobs sur push et PR : installation, versions, couverture,
   codes de retour et présence des deux rapports normalisés.
2. Valider sur branches de laboratoire S01/S02, lors d'une intervention ultérieure,
   détection réelle, job rouge, rapport expurgé archivé, correction puis succès.
   Les tests unitaires du script ne remplacent pas ces expérimentations.
3. Après premiers runs réussis et **autorisation**, ajouter **SAST (G03)** et
   **Secret scan (G02)** aux contrôles obligatoires de `main` en conservant
   **Build and test**. Tant que seul ce dernier est obligatoire, les nouveaux
   jobs peuvent échouer sans garantir à eux seuls le blocage de fusion.
4. Enregistrer les URL des runs et preuves ; exiger une revue des modifications
   aux workflows, scripts et politiques. Un contributeur peut proposer de les
   modifier : les contrôles exécutés depuis une PR ne remplacent pas cette revue.
