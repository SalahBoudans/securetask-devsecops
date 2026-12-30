# SecureTask — DevSecOps

Projet académique de DevSecOps et de sécurisation de la chaîne d'approvisionnement logicielle.
Équipe : Salah Eddine Boudans et Noha.

L'application support est une API REST CRUD de tâches, organisée en couches
controller → service → repository, avec DTO, mapper manuel et validation Jakarta.

## Prérequis et versions

- Java 21
- Spring Boot 4.2.1
- Maven Wrapper 3.10.2 (pas d'installation Maven séparée nécessaire)
- Spring WebMVC, Spring Data JPA, Bean Validation et H2

## Construire et tester

```bash
./mvnw clean verify
```

Cette commande exécute les tests JUnit/MockMvc avec le contexte Spring et une vraie
base H2, puis génère le JAR exécutable :
`target/securetask-0.0.1-SNAPSHOT.jar`.
Les résultats des tests se trouvent dans `target/surefire-reports/`.

## Lancer localement

```bash
java -jar target/securetask-0.0.1-SNAPSHOT.jar
# ou, pendant le développement :
./mvnw spring-boot:run
```

L'API écoute par défaut sur `http://127.0.0.1:8080`. H2 fonctionne en mémoire :
les données disparaissent à l'arrêt, le schéma est recréé au démarrage.
La console H2 est désactivée et aucun serveur H2 TCP n'est lancé.
Le compte H2 local `sa`, sans mot de passe, concerne uniquement cette base embarquée
éphémère de laboratoire. Aucun secret réel n'est nécessaire.

L'API sans authentification est réservée au laboratoire local. Pour un futur
conteneur, l'adresse d'écoute pourra être configurée explicitement avec
`SERVER_ADDRESS=0.0.0.0` dans un environnement isolé.

## Endpoints

| Méthode | Chemin | Succès | Corps |
|---|---|---|---|
| POST | `/api/tasks` | 201 + en-tête Location | title, description facultative |
| GET | `/api/tasks` | 200 | Liste ordonnée par id croissant |
| GET | `/api/tasks/{id}` | 200 | Une tâche |
| PUT | `/api/tasks/{id}` | 200 | title, status, description facultative |
| DELETE | `/api/tasks/{id}` | 204 sans corps | Aucun |

Le titre est obligatoire et non blanc (100 caractères maximum), la description
est limitée à 500 caractères. Le statut initial est `TODO` ; PUT accepte `TODO`,
`IN_PROGRESS` ou `DONE`. PUT remplace les champs modifiables : une description
omise ou nulle efface la description. `id`, `createdAt` et `updatedAt` sont gérés
côté serveur et ne font pas partie des DTO d'entrée.
Un PUT identique conserve `updatedAt` si aucune modification persistante n'a lieu.

Chaque réponse de tâche contient `id`, `title`, `description`, `status`,
`createdAt` et `updatedAt` (dates UTC au format ISO-8601).
La liste vide renvoie `[]`. La liste n'est pas paginée dans ce MVP.

Les entrées invalides (y compris JSON malformé, statut inconnu ou identifiant
non numérique) renvoient 400. Une tâche absente renvoie 404 sur GET, PUT et DELETE.
Les erreurs utilisent `application/problem+json`, avec `status`, `title`, `detail`
et, pour la validation des champs, `errors`. Aucune valeur rejetée, stack trace
ou information interne n'est incluse ; une erreur inattendue renvoie un message
500 générique. Les entités JPA ne sont jamais exposées directement.

## Démonstration avec curl

```bash
# Création (201), relever l'id retourné
curl -i -X POST http://127.0.0.1:8080/api/tasks \
  -H 'Content-Type: application/json' \
  -d '{"title":"Configurer Semgrep","description":"Intégrer SAST dans la CI"}'

# Liste (200)
curl -i http://127.0.0.1:8080/api/tasks

# Remplacer 1 par l'id réellement retourné
curl -i http://127.0.0.1:8080/api/tasks/1
curl -i -X PUT http://127.0.0.1:8080/api/tasks/1 \
  -H 'Content-Type: application/json' \
  -d '{"title":"Configurer Semgrep","description":"Configuration terminée","status":"DONE"}'
curl -i -X DELETE http://127.0.0.1:8080/api/tasks/1
curl -i http://127.0.0.1:8080/api/tasks/1 # 404 après suppression

# Validation (400)
curl -i -X POST http://127.0.0.1:8080/api/tasks \
  -H 'Content-Type: application/json' -d '{"title":""}'
```

## Pipeline CI initial

Le workflow [ci.yml](.github/workflows/ci.yml) s'exécute sur les push de toutes
les branches (développement et laboratoire inclus, hors tags) et sur les Pull
Requests vers `main`. Le job **Build and test** utilise Ubuntu 24.04, Temurin
Java 21 et le Maven Wrapper existant :

```bash
./mvnw -B clean verify
```

Un échec de test fait échouer le workflow. Les rapports Surefire XML et texte
sont archivés même après échec Maven, s'ils existent. Le JAR est archivé
uniquement après succès des étapes précédentes et vérification des sorties.
Dans la page du run GitHub Actions, les artefacts sont :

- `ci-junit-<run_id>-<run_attempt>` : rapports de `target/surefire-reports/`.
- `ci-jar-unapproved-<run_id>-<run_attempt>` : `securetask-0.0.1-SNAPSHOT.jar`.

La rétention demandée est de 7 jours. Tous ces artefacts sont des sorties de CI
non approuvées pour livraison ; ceux d'une PR ne doivent jamais être promus
automatiquement dans un contexte privilégié.

Le workflow utilise uniquement `contents: read`, ne persiste pas les identifiants
Git, référence les actions officielles par SHA complet et n'injecte aucun secret.
Il impose un timeout de 15 minutes et annule les anciennes exécutions du même
groupe branche/PR et type d'événement.

La syntaxe YAML et le build ont été validés localement (21 tests réussis).
Selon le mainteneur, le pipeline initial est opérationnel et `main` est protégée
avec **Build and test** obligatoire. Les nouveaux jobs SAST/secrets restent à
valider sur GitHub après un push autorisé. Voir les [choix de durcissement,
références SHA et étapes de validation](docs/CI_Pipeline_et_Durcissement.md).

## SAST et détection de secrets

La CI exécute deux jobs indépendants supplémentaires : **SAST (G03)** avec
Semgrep CE **1.190.0**, et **Secret scan (G02)** avec Gitleaks **8.30.1**.
Les règles et politiques sont versionnées sous `security/`. Semgrep utilise
24 règles Java/Spring officielles figées et 3 règles locales de configuration ;
Gitleaks analyse les fichiers présents et l'historique Git complet accessible.

```bash
python3 scripts/security/scan.py sast
python3 scripts/security/scan.py secret-scan
```

Une détection ou une erreur d'analyse fait échouer le job. Les rapports JSON
normalisés dans `reports/security/` ne contiennent ni extraits, valeurs sensibles
ni métadonnées Git libres. Après vérification du schéma, ils sont archivés même
en cas de détection, sous `semgrep-report-<run_id>-<run_attempt>` et
`gitleaks-report-<run_id>-<run_attempt>`, pendant 7 jours.

Les scans locaux ne signalent aucune détection. Selon l'état communiqué par le
mainteneur pour la phase Docker, les checks G02/G03 sont opérationnels et
obligatoires sur `main` ; les scénarios de laboratoire restent distincts.
Voir [les règles, commandes, résultats et limites](docs/SAST_et_Secret_Scanning.md).

## SCA et SBOM du JAR

Le job **SCA and SBOM (G04)** récupère le JAR du job **Build and test** de la même
exécution CI et vérifie son SHA-256. Trivy **0.77.0** analyse le projet Maven,
le JAR via `rootfs --pkg-types library`, puis le SBOM CycloneDX produit par
Syft **1.58.0**. Les téléchargements sont contrôlés par SHA-256.

Après le build, générer l'arbre Maven et l'empreinte, puis lancer :

```bash
./mvnw -B org.apache.maven.plugins:maven-dependency-plugin:3.11.0:tree \
  -DoutputType=json -DoutputFile=reports/security/sca/dependency-tree.json
# Créer le fichier SHA-256 adjacent selon la procédure documentée.
python3 scripts/security/sca.py
```

La procédure complète et le prérequis `jsonschema==4.26.0` figurent dans
[la documentation SCA/SBOM](docs/SCA_et_SBOM.md). Les rapports et
`sbom.cdx.json` se trouvent dans `reports/security/sca/`. Les identités Syft
incorrectes sont corrigées à partir de preuves Maven/JAR, avec conservation du
SBOM brut et d'un journal des corrections.

Résultat local : **114 dépendances Maven**, **70 bibliothèques embarquées**,
**72 composants SBOM**, **aucune CVE détectée**, **G04 passe**. Une critique
corrigible bloque ; une critique sans correctif exige une décision explicite.
Toute erreur ou absence de composants attendus bloque également.

Les JSON disponibles et publiables sont archivés même après détection dans
`sca-sbom-<run_id>-<run_attempt>` pendant 7 jours. Ils restent des preuves de CI
non approuvées pour livraison. Selon l'état communiqué par le mainteneur pour la
phase Docker, G04 est opérationnel et obligatoire sur `main`. Aucun paramètre
distant n'a été modifié pendant cette intervention.

## Docker et sécurité des conteneurs

Le Dockerfile runtime utilise Eclipse Temurin Java 21 JRE Ubuntu Jammy, fixé au digest
linux/amd64 vérifié, et copie uniquement le JAR testé. Le processus utilise
`10001:10001`. Le script applique une racine en lecture seule, un `/tmp` tmpfs,
la suppression des capabilities et `no-new-privileges`, avec publication locale
uniquement sur `127.0.0.1`.

```bash
# Après le build et la préparation de l'arbre Maven et du SHA-256 ci-dessus :
python3 -B scripts/security/container_security.py --compare
python3 -B scripts/security/container_security.py --verify-publishable
```

`--compare` construit les images initiale et durcie pour l'expérience locale S04.
Sans cette option, seule l'image durcie est construite. Le job **Docker build and
scan** attend le succès des quatre checks existants, récupère le JAR du même run,
vérifie son empreinte et teste le conteneur. Trivy **0.77.0** analyse OS et Java ;
la politique G04 existante s'applique également à l'image. Les rapports sont
archivés après contrôle de publication sous
`container-security-<run_id>-<run_attempt>` pendant 7 jours. Aucune image n'est publiée.

Voir [les commandes, choix, résultats et limites Docker](docs/Docker_et_Container_Security.md)
et [l'expérience S04](docs/experiments/S04-docker/README.md). Selon l'état communiqué
par le mainteneur en phase 7, les cinq checks sont désormais obligatoires sur main.

## Release, intégrité et provenance

Le workflow manuel `release.yml`, préparé pour `main` et un commit complet attendu,
réexécute les cinq contrôles via la CI réutilisable. Il construit le JAR une seule
fois, lie SBOM et synthèses des contrôles par SHA-256, puis atteste les huit fichiers
avec GitHub Artifact Attestations / OIDC, sans clé permanente.

G05 vérifie chaque fichier avec `gh attestation verify` : dépôt, workflow, SAN,
issuer, prédicat SLSA, référence main, commit exact et runner GitHub hébergé.
Toute absence, incohérence ou erreur bloque. Seul le job d'attestation dispose des
droits OIDC/attestations ; la publication est isolée et désactivée par défaut.
Les artefacts ordinaires de PR restent non approuvés pour livraison.

La CI finale [52847950294](https://github.com/SalahBoudans/securetask-devsecops/actions/runs/52847950294)
et la release [52847961007](https://github.com/SalahBoudans/securetask-devsecops/actions/runs/52847961007)
sont réussies au commit `9caedb22c9cc475d2ac7048cd07dc250341f94db`, conclusions
vérifiées via API. G05 est réussi ; le job de publication v1.0.0 est **skipped**.
Le JAR conserve sa version Maven `0.0.1-SNAPSHOT`. Aucune publication v1.0.0
n'est déclarée réalisée.

Voir [la validation finale et la traçabilité](docs/Validation_Finale.md),
[les règles de release](docs/Release_Integrite_et_Provenance.md) et les six fiches :
[S01](docs/experiments/S01-semgrep/README.md),
[S02](docs/experiments/S02-gitleaks/README.md),
[S03](docs/experiments/S03-trivy/README.md),
[S04](docs/experiments/S04-docker/README.md),
[S05](docs/experiments/S05-maven/README.md),
[S06](docs/experiments/S06-provenance/README.md).
Les résultats négatifs sont des expériences locales, distinctes des runs finaux.
Le rapport avant S01, certaines traces de codes retour, la revue humaine du Threat
Modeling, le rapport académique et la soutenance restent à compléter ou à prouver.

Voir [la conception et le plan d'implémentation](docs/SecureTask_Conception_et_Plan_Implementation.md).

## Modèle de menaces

[Threat_Modeling.md](docs/Threat_Modeling.md) décrit les actifs, les frontières
et les flux de développement, CI, livraison et utilisation locale. Trois DFD
Mermaid et seize menaces couvrent les six catégories STRIDE ; les cotations
initiales/résiduelles sont justifiées, avec correspondance G01–G05 et S01–S06.
Le document distingue contrôles implémentés, déclarations du mainteneur et
recommandations futures. La revue du binôme reste à confirmer.

La [qualification CVE S03](docs/experiments/S03-trivy/README.md) confronte les
avis Apache, le catalogue CISA KEV et les preuves locales. Les champs non
établis restent explicitement inconnus ; aucune détection ni politique de gate
n'est modifiée pour obtenir un résultat favorable.
