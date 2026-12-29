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
Le premier run, les uploads et les règles de protection de `main` restent à
vérifier sur GitHub après un push autorisé. Voir les [choix de durcissement,
références SHA et étapes de validation](docs/CI_Pipeline_et_Durcissement.md).

## Suite du projet

Le pipeline CI initial prépare les futurs contrôles : Semgrep (SAST), Gitleaks
(secrets), Trivy (SCA/conteneurs), Syft (SBOM) et attestations de provenance.
Leur intégration et leur validation relèvent des phases suivantes ; le build
applicatif ne constitue pas une preuve de ces contrôles.

Voir [la conception et le plan d'implémentation](docs/SecureTask_Conception_et_Plan_Implementation.md).
