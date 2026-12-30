# SecureTask — Conception et plan d'implémentation

**Projet de module n° 2 : DevSecOps et sécurisation de la chaîne d'approvisionnement logicielle**

| Information | Valeur |
|---|---|
| Établissement | ENSET Mohammedia — Université Hassan II |
| Module | Sécurité des applications |
| Équipe | Salah Eddine BOUDANS et Noha |
| Référence | Projet2_CCN_SDIA (1).pdf, 17 pages |
| Version | 1.0 — 29 décembre 2026 |
| Objectif interne | MVP conforme, testé et documenté le 30 décembre 2026 au soir |
| Livraison | 31 décembre 2026 |
| État | Phases application, CI, SAST/secrets, SCA/SBOM et Docker intégrées selon le mainteneur ; release/G05 implémentés localement, attestation distante et S06 à exécuter |

> Ce document est le guide de travail commun de l'équipe. Il consolide les choix techniques, les exigences du professeur, la répartition et les critères de validation. Cocher une tâche uniquement après son exécution et la collecte de sa preuve. Les résultats attendus ne sont pas des résultats expérimentaux déjà obtenus.

## Sommaire

1. [Objectif et périmètre](#1-objectif-et-périmètre)
2. [Exigences fonctionnelles et qualité](#2-exigences-fonctionnelles-et-qualité)
3. [Conception de l'application](#3-conception-de-lapplication)
4. [Conception du pipeline DevSecOps](#4-conception-du-pipeline-devsecops)
5. [Threat Modeling](#5-threat-modeling)
6. [Security Gates et politique de sécurité](#6-security-gates-et-politique-de-sécurité)
7. [Scénarios expérimentaux](#7-scénarios-expérimentaux)
8. [Organisation du dépôt et du binôme](#8-organisation-du-dépôt-et-du-binôme)
9. [Roadmap étape par étape](#9-roadmap-étape-par-étape)
10. [Livrables, rapport et soutenance](#10-livrables-rapport-et-soutenance)
11. [Checklist de conformité finale](#11-checklist-de-conformité-finale)

---

## 1. Objectif et périmètre

### 1.1 Problématique

Comment automatiser les contrôles de sécurité du développement à la livraison d'une application, protéger ses dépendances et son pipeline, et vérifier la traçabilité, l'origine et l'intégrité des artefacts produits ?

Le projet traite notamment des défaillances de la chaîne d'approvisionnement logicielle (OWASP A03:2025 — Software Supply Chain Failures, cité par le cahier des charges).

### 1.2 Principe

SecureTask est une petite API REST de gestion de tâches servant de support aux expérimentations. **La vraie valeur du projet est la chaîne DevSecOps**, et non la richesse fonctionnelle de l'application.

```mermaid
flowchart LR
    A["Code source"] --> B["CI : build, tests et scans"]
    B --> C["Release : image, SBOM"]
    C --> D["Security Gates"]
    D -->|Conforme| E["Attestation et vérification"]
    D -->|Non conforme| F["Bloquer et corriger"]
    E -->|Vérifié| G["Livraison approuvée"]
    E -->|Échec| F
```

### 1.3 Priorités

| Niveau | Définition |
|---|---|
| P0 | Exigences obligatoires du professeur, expérimentations et preuves. |
| P1 | Bonnes pratiques essentielles : Clean Code, validation, séparation des responsabilités, sécurité par défaut et documentation. |
| P2 | Améliorations facultatives uniquement après validation du MVP. |

**Dans le périmètre :** API CRUD, H2, Maven, tests automatisés, GitHub Actions, Threat Modeling, SAST, Secret Scanning, SCA, sécurité Docker, SBOM, provenance, Security Gates, rapport et démonstration.

**Hors périmètre du MVP :** frontend React, microservices, Kubernetes, authentification JWT/RBAC, déploiement Cloud public, plateforme DevSecOps maison, abstractions architecturales complexes. L'API sans authentification est réservée à un laboratoire local autorisé.

---

## 2. Exigences fonctionnelles et qualité

### 2.1 Exigences fonctionnelles

Les identifiants ci-dessous servent à la traçabilité des besoins vers les phases et les preuves. Les contraintes additionnelles sont des décisions d'équipe, non des exigences imposées mot à mot par l'enseignant.

| ID | Besoin |
|---|---|
| APP-01 à APP-05 | Créer, lister, consulter par ID, modifier et supprimer une tâche. |
| APP-06 à APP-07 | Valider les entrées ; retourner des erreurs HTTP cohérentes. |
| CI-01 à CI-03 | Déclencher CI sur push et PR ; préparer Java ; compiler avec Maven. |
| CI-04 à CI-06 | Exécuter les tests ; générer un JAR ; construire une image Docker. |
| CI-07 à CI-08 | Archiver les résultats ; ne livrer que des artefacts conformes. |
| SEC-01 | Exécuter une analyse SAST (Semgrep). |
| SEC-02 à SEC-03 | Détecter les secrets du code et de l'historique Git (Gitleaks). |
| SEC-04 à SEC-05 | Analyser les dépendances directes/transitives et les CVE (Trivy). |
| SEC-06 à SEC-07 | Analyser le Dockerfile et les vulnérabilités de l'image Docker (Trivy). |
| SEC-08 | Produire les rapports de sécurité. |
| SC-01 à SC-04 | Générer un SBOM CycloneDX JSON, identifier les composants/versions/dépendances et analyser les vulnérabilités associées. |
| SC-05 à SC-07 | Générer la preuve de provenance, vérifier l'intégrité/origine du JAR et refuser une copie altérée. |
| GATE-01 à GATE-05 | Bloquer lors d'un échec des tests, secret, règle SAST bloquante, vulnérabilité bloquante ou provenance invalide. |
| GATE-06 | Gérer les exceptions justifiées et limitées. |
| AUD-01 à AUD-06 | Examiner les logs, relier artefact et commit, conserver les preuves, comparer avant/après et documenter faux positifs, exceptions et risques résiduels. |

### 2.2 Exigences non fonctionnelles

| Domaine | Critères |
|---|---|
| Sécurité | Least Privilege, validation des entrées, erreurs sans stack trace exposée, secrets externalisés, isolation des PR non fiables, conteneur non-root, intégrité des artefacts. |
| Maintenabilité | Clean Code, SOLID pragmatique, noms explicites, responsabilités distinctes, injection par constructeur, configurations versionnées. |
| Testabilité | Au moins 3 tests automatisés obligatoires ; 5 tests initiaux proposés ; cas positifs et négatifs ; exécution Maven dans CI. |
| Fiabilité | Fail Closed pour les contrôles obligatoires ; pas de succès en cas d'erreur, annulation ou contrôle ignoré. |
| Reproductibilité | Versions précises des dépendances et outils ; actions sensibles référencées par SHA complet ; référence/digest d'image enregistré ; commandes documentées. La reproductibilité binaire exacte n'est pas présumée. |
| Traçabilité | Lier rapport, SBOM et attestation à l'artefact approprié, au commit et au workflow ; journaliser les corrections. |
| Portabilité | Docker et configuration externalisée ; pas de chemins propres à un poste. |
| Performance | Paralléliser les contrôles indépendants ; privilégier une CI raisonnablement rapide. Cibles facultatives : CI < 10 min, réponse API locale < 500 ms, couverture métier ≥ 80 % si cela ne retarde pas le MVP ; ne pas les déclarer atteintes sans mesure. |

### 2.3 Principes et Definition of Done

- **Clean Code / SOLID :** une responsabilité principale par composant, méthodes et noms explicites, dépendances injectées ; pas d'interfaces artificielles.
- **KISS / DRY / YAGNI :** solution simple, éviter duplication et fonctionnalités superflues.
- **Security by Design / Secure by Default :** penser aux risques avant le code, configurations sûres par défaut.
- **Shift Left / Defense in Depth :** contrôles dès la PR et de nouveau sur le commit livré, couches de protection complémentaires.
- **Least Privilege / Fail Closed :** droits minimaux et refus en cas de contrôle obligatoire non conforme.
- **Everything as Code :** versionner les workflows, politiques, règles et configurations non sensibles.
- **Build Once, Verify and Promote :** dans une exécution de release, vérifier et livrer le même JAR, sans reconstruction non contrôlée.

Une tâche est terminée si le besoin est implémenté, le code propre et revu, les tests/contrôles pertinents passent, les preuves sont enregistrées et le README est actualisé. Les branches de laboratoire volontairement non conformes ne sont jamais fusionnées telles quelles dans `main`.

---

## 3. Conception de l'application

### 3.1 Stack et architecture

Java 21, **Spring Boot 4.2.1** (version effective du POM, remplaçant la prévision initiale 3.x), Spring WebMVC, Jakarta Bean Validation, Spring Data JPA, H2, Maven Wrapper 3.10.2, JUnit et MockMvc via les starters de test Spring Boot existants, Docker. Les versions de dépendances sont gérées par le parent Spring Boot ; ne pas utiliser de référence dynamique.

Architecture monolithique en couches, sans frontend ni complexité inutile :

```mermaid
flowchart TD
    C["Client REST : Postman / curl"] --> CT["TaskController : HTTP, DTO, validation"]
    CT --> S["TaskService : règles métier"]
    S --> R["TaskRepository : Spring Data JPA"]
    R --> DB[("H2")]
    S --> M["TaskMapper : conversion de données"]
    CT -. erreurs .-> EH["GlobalExceptionHandler"]
```

| Composant | Responsabilité |
|---|---|
| Controller | Requêtes HTTP, validation, codes HTTP ; pas d'accès direct à la DB. |
| Service | Création, modification, recherche et suppression ; règles métier et erreurs métier. |
| Repository | Persistance JPA, requêtes paramétrées. |
| Entity | État de la tâche et contraintes de persistance. |
| DTO / Mapper | Champs autorisés en entrée, conversion et représentation des réponses ; ne pas exposer directement l'entité. |
| Exception handler | Réponses d'erreur cohérentes sans fuite interne. |

### 3.2 Modèle de données

Une seule entité `Task`.

| Champ | Type Java | Règle |
|---|---|---|
| id | Long | Clé primaire générée |
| title | String | Obligatoire, 1 à 100 caractères non blancs |
| description | String | Facultatif, max. 500 caractères |
| status | TaskStatus | TODO, IN_PROGRESS, DONE ; TODO à la création |
| createdAt | Instant | Généré côté serveur |
| updatedAt | Instant | Géré côté serveur |

Cycle nominal TODO → IN_PROGRESS → DONE ; pas de restrictions supplémentaires de transition pour le MVP. Le statut est stocké sous forme de chaîne (EnumType.STRING). Les dates et l'identifiant ne sont pas modifiables depuis les DTO.

### 3.3 Contrat REST

| Méthode | URI | Succès |
|---|---|---|
| POST | /api/tasks | 201 Created |
| GET | /api/tasks | 200 OK |
| GET | /api/tasks/{id} | 200 OK |
| PUT | /api/tasks/{id} | 200 OK |
| DELETE | /api/tasks/{id} | 204 No Content |

- POST : title, description ; statut TODO par défaut.
- PUT : title, description, status requis selon le contrat DTO ; pas de mise à jour implicite d'id/dates.
- Réponse : id, title, description, status, createdAt, updatedAt.
- 400 : entrée invalide ; 404 : tâche absente sur GET par ID, PUT ou DELETE ; 500 : erreur interne générique.

Exemple de création :

```json
{
  "title": "Configure Semgrep",
  "description": "Integrate SAST into CI"
}
```

### 3.4 Packages

```text
src/main/java/com/securetask/
├── SecureTaskApplication.java
├── controller/TaskController.java
├── service/TaskService.java
├── repository/TaskRepository.java
├── entity/Task.java
├── entity/TaskStatus.java
├── dto/CreateTaskRequest.java
├── dto/UpdateTaskRequest.java
├── dto/TaskResponse.java
├── mapper/TaskMapper.java
├── exception/TaskNotFoundException.java
└── exception/GlobalExceptionHandler.java
```

Utiliser Bean Validation + @Valid, annotations JPA, mapper manuel et injection par constructeur. Console H2 désactivée, données fictives et accès local de laboratoire. Si H2 est en mémoire, documenter que les données disparaissent au redémarrage : cela n'empêche pas la conformité du CRUD minimal.

### 3.5 Cas d'utilisation

| Acteur | Cas |
|---|---|
| Client REST (Postman / curl) | Créer, lister, consulter, modifier, supprimer une tâche. |
| Développeur | Soumettre du code, créer une PR, consulter les rapports, corriger. |
| Mainteneur | Revue de PR, règles de sécurité, exceptions, validation de modification. |
| Automatisation CI/CD | Build, tests, scans, SBOM, attestation, gates, livraison. |
| Vérificateur | Vérifier l'origine, l'intégrité et le résultat de provenance. |

GitHub Actions est un composant du système DevSecOps ; le modéliser comme acteur technique externe seulement si la frontière du diagramme représente le dépôt ou le processus contrôlé, et non l'ensemble de la plateforme.

### 3.6 Tests initiaux

| ID | Test | Attendu |
|---|---|---|
| T01 | Créer une tâche valide | 201 et données correctes |
| T02 | Créer une tâche au titre vide | 400 |
| T03 | Consulter une tâche existante | 200 |
| T04 | Consulter une tâche inexistante | 404 |
| T05 | Supprimer une tâche existante | 204, puis absence |

Si le temps le permet, ajouter tests liste/modification et cas limites. Exécuter avec Maven (par exemple `mvn clean verify` ou le wrapper Maven retenu) et conserver le résumé des tests. Les tests de sécurité sont séparés de ces tests fonctionnels.

---

## 4. Conception du pipeline DevSecOps

### 4.1 Outils retenus

| Contrôle | Outil | Entrée | Sortie |
|---|---|---|---|
| CI/CD | GitHub Actions | Push, Pull Request | Logs, statut des jobs |
| Build et tests | Maven / JUnit | Sources + POM | JAR, résultats tests |
| SAST | Semgrep | Code source + règles | Rapport SAST |
| Secrets | Gitleaks | Code et historique Git selon le scan | Rapport masqué |
| SCA | Trivy | Dépendances résolues / JAR / fichiers analysables | CVE, versions, correctifs |
| Docker | Docker + Trivy | Dockerfile et image construite | Configurations et vulnérabilités |
| SBOM | Syft | Image finale (ou JAR si choix documenté) | CycloneDX JSON |
| Provenance | GitHub Artifact Attestations + GitHub CLI | JAR construit en CI | Attestation, preuve de vérification |
| Alternative | Cosign | Artefact et identité/clé de confiance | Signature et preuve de vérification, si attestations indisponibles |

Vérifier dès la phase 1 la disponibilité réelle de GitHub Artifact Attestations et les versions supportées ; documenter Cosign comme alternative si nécessaire, conformément au §11.2. Une signature Cosign seule prouve une intégrité/identité selon la confiance configurée, pas automatiquement toutes les propriétés d'une attestation de provenance. Ne pas revendiquer un niveau SLSA non démontré.

### 4.2 Workflow ci.yml

Déclenchement : `pull_request` et `push`. Exécution sans secrets privilégiés sur code non approuvé.

```mermaid
flowchart TD
    P["Push / Pull Request"] --> G["secret-scan : Gitleaks"]
    P --> S["sast : Semgrep"]
    P --> B["build-test : Maven verify + JAR"]
    B --> D["sca : Trivy"]
    G --> K["ci-gate : résultats obligatoires"]
    S --> K
    B --> K
    D --> K
    K -->|PASS| R["PR éligible à la revue"]
    K -->|FAIL ou contrôle manquant| F["Blocage + correction"]
```

| Job | Responsabilité |
|---|---|
| secret-scan | Scan Gitleaks ; rapport expurgé et statut bloquant. |
| sast | Analyse Semgrep ; règles/version identifiées ; rapport et statut. |
| build-test | Checkout, setup Java, tests Maven, JAR et rapport JUnit. |
| sca | Scan des dépendances réellement résolues/embarquées (récupérer le JAR du build si nécessaire) ; rapport CVE. |
| ci-gate | Agréger les statuts obligatoires ; échouer aussi si un contrôle obligatoire est annulé/ignoré. |

On peut exécuter les jobs indépendants en parallèle. Sauvegarder les rapports sans secrets même si le contrôle échoue ; archiver un rapport de scan ne doit pas transformer un FAIL en PASS. Un JAR temporaire de CI utilisé comme entrée de scan n'est pas un artefact de livraison approuvé.

### 4.3 Workflow release.yml

Déclenchement : push sur `main` protégée. Rejouer les contrôles sur le commit réellement livré. Le JAR issu de cette exécution doit être l'entrée de la construction Docker et des contrôles ; ne pas le reconstruire après vérification.

```mermaid
flowchart TD
    M["Push sur main"] --> C["Contrôles : tests, SAST, secrets, SCA"]
    C --> J["JAR construit et identifié"]
    J --> I["Image Docker depuis le même JAR"]
    I --> T["Trivy image + Dockerfile"]
    I --> Y["Syft SBOM CycloneDX"]
    Y --> V["Analyse vulnérabilités du SBOM"]
    C --> G["Security Gates"]
    T --> G
    V --> G
    G -->|PASS| A["Générer attestation du JAR"]
    G -->|FAIL| F["Refus de livraison"]
    J --> A
    A --> Q["Vérifier provenance, digest, origine attendue"]
    Q -->|PASS| L["Livrer JAR + SBOM + rapports + preuve"]
    Q -->|FAIL| F
```

Le schéma est logique : le build Maven précède le scan du JAR. Le job de livraison ne doit fonctionner que si tous les jobs obligatoires réussissent. Produire un SBOM de l'image scannée (ou du JAR selon le choix) et tracer explicitement son sujet/digest ; ne pas présenter un SBOM d'image comme un inventaire limité au JAR. L'attestation minimale porte sur un artefact, le JAR. Si l'image est livrée en plus, identifier précisément son digest et ne pas prétendre qu'elle est attestée si seule la provenance du JAR est vérifiée. Déploiement public non requis.

### 4.4 Durcissement GitHub et Docker

- Permissions GitHub par défaut : `contents: read` ; droits supplémentaires strictement localisés au job de provenance (p. ex. droits d'attestation et OIDC selon la configuration réelle).
- Utiliser `pull_request` sans secrets privilégiés ; ne jamais exécuter de contribution non fiable avec ces derniers, notamment via une mauvaise utilisation de `pull_request_target`.
- Vérifier les sources des actions tierces, référencer les actions sensibles par SHA complet, noter versions et références dans le rapport.
- Protection de main : revue de PR, checks obligatoires, limitation push direct si disponibles sur le dépôt/plan. Capturer la configuration ; si une protection est impossible, documenter la limite et la mesure organisationnelle compensatoire.
- Timeouts et contrôle de concurrence raisonnables ; ne pas mettre de secrets dans les commandes, rapports ou logs. Expérimentations avec valeurs factices uniquement.
- Docker : base maintenue et version/digest précis ; runtime Java minimal, utilisateur/groupe non-root, permissions minimales, `.dockerignore`, copier seulement le JAR, aucun secret dans les couches. Le JAR déjà construit et contrôlé par Maven peut justifier un Dockerfile runtime simple plutôt qu'un rebuild multi-stage ; si build multi-étapes retenu, assurer qu'il ne remplace pas le JAR approuvé sans vérification.
- Tester localement le fonctionnement de l'image avant et après durcissement. Scanner la configuration initiale et finale et les composants OS et applicatifs.

### 4.5 Artefacts attendus

| Nom indicatif | Contenu |
|---|---|
| securetask.jar | Application construite |
| junit-results | Résultats de tests |
| semgrep-report.json | SAST |
| gitleaks-report.json | Secrets, valeurs masquées |
| trivy-sca.json | Dépendances et CVE |
| trivy-config.json | Analyse Dockerfile/configuration |
| trivy-image.json | Scan de l'image |
| sbom.cdx.json | Inventaire CycloneDX |
| trivy-sbom.json | Analyse des vulnérabilités liées au SBOM |
| provenance-proof / logs | Génération et vérification du JAR |
| gate-results | Résultats et décisions de sécurité |

Un rapport de vulnérabilités indique des risques connus, un SBOM inventorie les composants, une attestation documente et rend vérifiable la provenance d'un artefact. Une attestation valide ne garantit pas un logiciel sans vulnérabilité.

---

## 5. Threat Modeling

### 5.1 DFD — chaînes de confiance et flux

```mermaid
flowchart TD
    subgraph TB1["TB1 : Poste développeur"]
      D["Salah / Noha"]
    end
    subgraph TB2["TB2 : GitHub"]
      G[("D1 : dépôt Git")]
      S[("D2 : secrets / identités")]
    end
    subgraph TB3["TB3 : environnement de construction"]
      P["P1 : Build et tests"]
      Q["P2 : SAST, secrets, SCA, Docker, SBOM"]
      R["P3 : Gates et provenance"]
    end
    subgraph TB4["TB4 : Sources externes"]
      V["Maven Central / registry d'images / actions tierces"]
    end
    subgraph TB5["TB5 : stockage et distribution"]
      A[("D3 : JAR, SBOM et rapports")]
      T[("D4 : preuves et attestations")]
    end
    D -->|Commit / PR| G
    G -->|Sources et workflows| P
    S -->|Identité limitée au job de confiance| R
    V -->|Dépendances, images, outils| P
    V -->|Données CVE et composants| Q
    P -->|Artefact identifié| Q
    Q -->|Résultats| R
    R -->|Livraison approuvée| A
    R -->|Provenance| T
```

TB3 contient deux niveaux de confiance : PR sans privilège et release sur main avec droits limités nécessaires. Les rapports de laboratoire expurgés peuvent être archivés sans publier l'artefact non conforme.

**Actifs sensibles (10) :** code source (A01), historique Git (A02), secrets et tokens (A03), dépendances Maven (A04), workflows (A05), environnement de build (A06), image Docker (A07), JAR (A08), SBOM/rapports (A09), attestations (A10). Protéger principalement intégrité et authenticité ; confidentialité des secrets, disponibilité du build et traçabilité des preuves.

**Surfaces d'attaque :** PR, POM/dépendances, historique, workflows et actions tierces, runner, Dockerfile/images de base, stockage des artefacts, politique de gates et logs.

### 5.2 STRIDE — matrice des menaces

Échelle initiale P (probabilité) et I (impact) de 1 à 3 ; produit 1–2 faible, 3–4 moyen, 6–9 élevé. Estimations à confirmer, non résultats mesurés.

| ID | Menace / actif | STRIDE | P × I | Niveau initial | Contrôle prioritaire |
|---|---|---|---|---|---|
| M01 | Usurpation contributeur / A01 | S | 2×3 | Élevé | Compte GitHub protégé, 2FA, revue |
| M02 | Code modifié sans autorisation / A01 | T | 2×3 | Élevé | PR, branch protection, Semgrep |
| M03 | Dépendance compromise/vulnérable / A04 | T | 3×3 | Élevé | Trivy, SBOM, mise à jour |
| M04 | Workflow modifié / A05 | T | 2×3 | Élevé | Revue CI, SHA des actions |
| M05 | Absence de traçabilité / A02,A10 | R | 2×2 | Moyen | Logs, commit, provenance |
| M06 | Secret dans code/historique / A03 | I | 3×3 | Élevé | Gitleaks et secret gate |
| M07 | Fuite dans logs / A03,A09 | I | 2×3 | Élevé | Masquage, aucun secret exposé |
| M08 | Saturation CI / A06 | D | 2×2 | Moyen | Timeouts, concurrence |
| M09 | Permissions excessives / A03,A06 | E | 2×3 | Élevé | Least Privilege, isolation PR |
| M10 | Image vulnérable/non fiable / A07 | T/E | 3×3 | Élevé | Trivy et Docker Hardening |
| M11 | Substitution du JAR / A08 | T | 2×3 | Élevé | Attestation, digest, vérification |
| M12 | Contournement des gates / A05,A08 | T/E | 2×3 | Élevé | Checks requis, Fail Closed |

S = Spoofing ; T = Tampering ; R = Repudiation ; I = Information Disclosure ; D = Denial of Service ; E = Elevation of Privilege.

Risques résiduels à documenter : vulnérabilités inconnues, faux négatifs, compromission de compte ou de runner, dépendance malveillante sans CVE, composant signé mais malveillant, fonctionnalité de protection indisponible. Ne pas déclarer les risques éliminés après un scan vert.

---

## 6. Security Gates et politique de sécurité

Le minimum du professeur est de deux Security Gates. Notre cible : cinq contrôles.

| ID | Gate | Critère de refus |
|---|---|---|
| G01 | Tests | Un test échoue. |
| G02 | Secrets | Un secret non autorisé est détecté dans le périmètre du scan. |
| G03 | SAST | Une règle Semgrep explicitement bloquante détecte une violation. |
| G04 | Vulnérabilités | CVE critique avec correctif disponible et sans exception approuvée, détectée dans l'analyse SCA ou de l'image. |
| G05 | Provenance | Absence de preuve obligatoire, digest incohérent, identité/origine attendue non vérifiée, ou erreur de vérification. |

Pour G04, les autres vulnérabilités restent documentées et évaluées ; une critique sans correctif ne doit pas être considérée automatiquement acceptable. Décision de livraison documentée après analyse du risque, avec mesure compensatoire et exception si nécessaire. De même, la présence d'une CVE ne prouve pas automatiquement l'exploitabilité.

**Fail Closed :** contrôle obligatoire en erreur, ignoré, annulé ou rapport requis absent = validation impossible ; ne pas neutraliser un scanner avec un continue-on-error non compensé. Les exit codes et la configuration exacte doivent être vérifiés pour chaque outil installé.

**Exceptions et faux positifs :** référence précise à la règle/CVE, périmètre, justification, preuve, responsable, date d'expiration, mesure compensatoire et approbation du binôme. Éviter les suppressions globales. Ne pas conserver secrètement un vrai secret : si exposition accidentelle, révoquer/faire tourner immédiatement la clé puis traiter l'historique.

### 6.1 Matrice de priorisation des CVE à remplir à partir des scans

```text
CVE | Composant et version | CVSS | Exposition | Utilisation effective
    | Conditions d'exploitation | Exploitation connue (KEV/EPSS si disponible)
    | Version corrigée | Impact | Priorité | Décision et justification | Preuve
```

Analyser les dépendances directes et transitives (arbre Maven), les versions réellement embarquées, les CVE OS et applicatives dans l'image. Consulter les sources CVE et les informations de correction au moment des expérimentations ; KEV et EPSS sont recommandés. Mettre à jour lorsque pertinent, relancer les tests et scans. Ne pas inventer une CVE, un score ou une exploitation.

---

## 7. Scénarios expérimentaux

Le professeur exige au moins cinq scénarios et une comparaison avant/après. Six scénarios proposés ; tous en environnement autorisé et isolé, jamais de déploiement public d'un composant volontairement vulnérable.

| ID | Responsable | Introduction contrôlée | Contrôle / risque | Correction | Résultat attendu |
|---|---|---|---|---|---|
| S01 | Noha | Défaut SAST détectable, par exemple une mauvaise construction de requête dans une branche lab/sast | Semgrep, G03 | Requête paramétrée ou suppression de la mauvaise pratique | Détection puis scan conforme |
| S02 | Noha | Secret fictif correspondant à une règle Gitleaks (lab/secrets) | Gitleaks, G02 | Externaliser et tester depuis une branche corrigée à historique propre | Détection et blocage, puis contrôle conforme |
| S03 | Salah | Ancienne dépendance avec CVE vérifiée (lab/sca) | Trivy SCA, G04 si critères satisfaits | Version corrigée / mesure justifiée, tests | CVE avant, comparaison après |
| S04 | Salah | Dockerfile/image initiale non durcie (ex. root, base moins adaptée) (lab/docker) | Trivy config/image, contrôle non-root | Base fiable, réduction, non-root, reconstruction | Défauts atténués ; image fonctionne |
| S05 | Noha | Échec contrôlé d'un test (lab/gate) | Maven/JUnit, G01 | Corriger le défaut | Pipeline FAIL puis PASS |
| S06 | Salah | Copie de laboratoire modifiée d'un JAR attesté | GitHub CLI/alternative, G05 | Utiliser le JAR original vérifié | Original accepté, copie refusée |

Ne pas modifier l'historique partagé pour effacer une valeur fictive : documenter le comportement du scan historique et repartir d'un historique propre pour le test corrigé. Ne pas fusionner les branches de défauts. Pour les tests G04, choisir une CVE satisfaisant le critère de blocage si l'objectif est de montrer ce gate ; sinon décrire simplement l'analyse et la correction de la CVE.

### 7.1 Fiche obligatoire par scénario

```markdown
# S0X — Titre
- Risque :
- Outil, version et configuration :
- Branche, commit, artefact analysé :
- Procédure expérimentale (reproductible) :
- Résultat observé avant :
- Analyse de l'impact et conditions d'exploitation :
- Correction / mesure préventive :
- Nouveau test et résultat observé après :
- Conclusion, limites, preuves :
```

Conserver rapports expurgés, logs, lien du workflow/commit, captures avant et après, commandes, différences de configuration. Adapter la fiche S06 : original vérifié, copie modifiée refusée, retour à l'original. Comparer les scans avec un périmètre et des configurations explicites ; noter les dates/versions si les bases CVE changent.

Pour la preuve de provenance : identifier le dépôt, le workflow, le commit si présent, l'identité et le digest vérifié. Présenter le rôle de Sigstore, Cosign et SLSA sans revendiquer un niveau non démontré.

---

## 8. Organisation du dépôt et du binôme

### 8.1 Structure

Nom du dépôt proposé : `securetask-devsecops`.

```text
securetask-devsecops/
├── .github/workflows/
│   ├── ci.yml
│   └── release.yml
├── src/main/
├── src/test/
├── security/
│   ├── semgrep/
│   ├── gitleaks/
│   ├── trivy/
│   └── policies/
├── scripts/                     # commandes reproductibles, gates utiles
├── docs/
│   ├── architecture/
│   ├── threat-model/
│   └── experiments/
│       ├── S01-sast/
│       ├── S02-secrets/
│       ├── S03-sca/
│       ├── S04-docker/
│       ├── S05-security-gate/
│       └── S06-provenance/
├── reports/                     # sélection de preuves expurgées, si utile
├── Dockerfile
├── .dockerignore
├── .gitignore
├── pom.xml
└── README.md
```

Ne pas versionner target/, fichiers de configuration contenant de vrais identifiants, valeurs de secrets, rapports non expurgés ou gros binaires inutiles. Les rapports automatiques sont principalement archivés dans Actions. Ajouter ce document à docs/ si le binôme souhaite maintenir une référence commune dans Git.

### 8.2 Répartition

| Noha — Application & CI/CD Security | Salah — Software Supply Chain Security |
|---|---|
| Application Spring Boot et H2 | Trivy SCA et matrice CVE |
| Tests JUnit / MockMvc | Syft, CycloneDX, analyse SBOM |
| CI initiale et durcissement GitHub | Dockerfile, scans et durcissement |
| Semgrep, Gitleaks | Attestations / vérification ou Cosign justifié |
| Gates G01, G02, G03 | Gates G04, G05 |
| Scénarios S01, S02, S05 | Scénarios S03, S04, S06 |

**En commun :** choix des versions, Threat Modeling, ajout des checks de sécurité, intégration de release.yml, revue croisée, rédaction du rapport, démo. Évaluation individuelle : chacun doit maîtriser tous les mécanismes, expliquer et justifier son propre travail et celui du binôme.

### 8.3 Git et coordination

- main : protégée si disponible ; PR, checks obligatoires et revue croisée.
- feature/application, feature/ci-pipeline, feature/sast-secrets : Noha.
- feature/docker-security, feature/sca-sbom, feature/provenance : Salah.
- lab/* : expérimentations isolées sans privilège de release.
- fix/* : corrections.
- Conventional Commits : feat:, fix:, test:, ci:, security:, docs:.
- Définir ensemble le nom exact du JAR et le contrat des artefacts dès la création du POM pour que Docker/SCA puissent avancer sans attendre l'intégration.
- Coordonner les modifications de ci.yml/release.yml pour limiter les conflits. Pendant que l'application est développée, Salah peut préparer Dockerfile, scripts, outils, politique et compte de test ; exécuter les analyses finales uniquement sur le vrai JAR/image.

---

## 9. Roadmap étape par étape

Plan accéléré, à adapter à l'heure réelle, aux ressources CI et à la disponibilité de Noha. Les 8 phases couvrent le cahier des charges. Collecter les preuves au fil du travail, pas le dernier soir.

### Phase 1 — Initialisation (commun, 29 décembre)

- [ ] Créer le dépôt GitHub à accès adapté, inviter Noha, convenir des branches.
- [ ] Vérifier Java 21, Maven, Git, Docker et versions des outils : Semgrep, Gitleaks, Trivy, Syft, GitHub CLI ; noter commandes et versions.
- [ ] Vérifier immédiatement si GitHub Artifact Attestations et protections de branches sont accessibles ; choisir alternative Cosign si nécessaire et documenter.
- [ ] Initialiser Spring Boot avec Web, Data JPA, H2, Validation et tests ; figer les versions.
- [ ] Définir le chemin/nom du JAR, l'architecture Docker, les dossiers security/ et docs/.
- [ ] Reporter le DFD, la matrice STRIDE et les contrôles prioritaires dans docs/threat-model/.

**Validation :** dépôt commun accessible, build initial possible, versions enregistrées, approche provenance choisie ; documentation d'installation amorcée.

### Phase 2 — Application (Noha, 29 décembre)

- [x] Implémenter Task, statut, DTO, repository, service, mapper, controller, exceptions.
- [x] Configurer H2 et validation ; empêcher exposition de détails techniques.
- [x] Vérifier les cinq opérations CRUD avec client REST en local.
- [x] Implémenter au moins trois tests automatisés ; cible cinq dépassée.
- [x] Exécuter Maven, produire le JAR, exécuter l'application et documenter les commandes.

**Validation observée le 29 décembre 2026 sur `feature/application` :**

- `./mvnw clean verify` : **BUILD SUCCESS**, 21 tests, 0 échec, 0 erreur, 0 ignoré.
- Rapports : `target/surefire-reports/` (19 cas CRUD/validation, 1 cas d'erreur interne générique, 1 chargement de contexte).
- JAR exécutable : `target/securetask-0.0.1-SNAPSHOT.jar` ; manifeste Spring Boot 4.2.1, Java 21, classe de démarrage `com.securetask.SecureTaskApplication`.
- Exécution réelle : `java -jar target/securetask-0.0.1-SNAPSHOT.jar --server.port=18080`, écoute locale sur `127.0.0.1`, arrêt après vérification.
- 13 requêtes HTTP vérifiées : liste vide 200, création 201 avec Location, consultation 200, liste 200, modification 200, relecture 200, titre vide 400, suppression 204, consultation/PUT/DELETE de la tâche supprimée 404, liste finale vide 200, console H2 404.
- Horodatages générés côté serveur à la microseconde, cohérents avec la précision H2 ; conservation de `createdAt` et actualisation de `updatedAt` sur modification vérifiées.
- Limites du MVP : H2 éphémère, liste sans pagination, API sans authentification réservée au laboratoire local. Les contrôles DevSecOps et leur preuve CI restent à traiter dans les phases suivantes.

**Validation :** API CRUD fonctionnelle avec DB, tests verts et fichier JAR exécutable.

### Phase 3 — CI, SAST et secrets (Noha, 29 décembre)

- [x] Créer ci.yml pour PR et push, checkout, setup Java, Maven, tests et JAR (fichier validé localement ; exécution GitHub à confirmer).
- [ ] Examiner les logs de chaque étape, archiver les rapports.
- [x] Configurer/exécuter Semgrep CE 1.190.0 localement, versionner et documenter les règles, examiner le résultat nul ; intégrer le job SAST/G03 (validation GitHub restante).
- [x] Configurer/exécuter Gitleaks 8.30.1 sur fichiers et historique, générer/vérifier les rapports normalisés sans champs sensibles ; intégrer le job G02 (validation GitHub restante).
- [x] Configurer le build/test bloquant G01 sans `continue-on-error` ; échec de test en CI à démontrer sur GitHub.
- [ ] Ajouter l’agrégateur ci-gate lorsque les autres contrôles obligatoires seront intégrés.
- [x] Configurer les permissions minimales et les actions officielles par SHA vérifiés ; documenter les risques PR, secrets et limites.
- [ ] Configurer la revue et la protection distante de main après autorisation ; conserver les captures de configuration.

**Mise à jour — intervention appelée « phase 4 SAST/secrets » le 29 décembre 2026 :** les deux outils déjà installés ont été configurés et exécutés localement. Semgrep : 27 règles, 13 fichiers de production, 0 résultat et 0 erreur. Gitleaks : fichiers et historique complet accessible (5 commits), 0 détection. Les gates G02/G03 et l’archivage des JSON normalisés vérifiés sont configurés dans deux jobs indépendants. Huit tests des scripts de sécurité et les 21 tests Maven passent. Voir [la politique, les commandes et les limites](SAST_et_Secret_Scanning.md). Les premiers runs GitHub et les expérimentations S01/S02 restent à effectuer. La phase 4 SCA/SBOM ci-dessous conserve sa numérotation de conception et reste hors périmètre.

**Validation locale observée le 29 décembre 2026 sur `feature/ci-pipeline` :** YAML parsé avec PyYAML 6.0.1, références SHA et entrées vérifiées depuis les dépôts officiels ; `./mvnw -B clean verify` en **BUILD SUCCESS**, 21 tests sans échec/erreur/ignoré ; JAR et 3 rapports JUnit XML présents. Voir [CI et durcissement](CI_Pipeline_et_Durcissement.md) pour les références, limites et validations GitHub restantes. Aucun run GitHub ni paramètre distant modifié.

**Validation globale restant à réaliser :** pipeline déclenché automatiquement, tests et scans, logs et rapports, contrôles non privilégiés sur PR.

### Phase 4 — SCA et SBOM (Salah, 29–30 décembre)

Cette partie correspond à l'intervention appelée « phase 5 SCA/SBOM » dans la demande courante.

- [x] Relever les dépendances Maven directes/transitives et analyser le projet/JAR via Trivy.
- [x] Exécuter Trivy 0.77.0 et Syft 1.58.0 localement, vérifier les composants et examiner les résultats réels : aucune CVE détectée.
- [x] Produire la matrice réelle (vide en l'absence de CVE), documenter exposition et limites ; aucun CVSS/KEV/EPSS inventé.
- [x] Intégrer le job SCA et G04 dans la CI ; prévoir l'archivage des rapports publiables même après détection (validation GitHub restante).
- [x] Générer un SBOM CycloneDX JSON du JAR exact et lui associer son SHA-256.
- [x] Rapprocher les composants de l'arbre Maven et des archives réelles ; corriger les identités Syft erronées avec journal et conservation du brut.
- [x] Valider le schéma CycloneDX et analyser le SBOM corrigé avec Trivy ; configurer son archivage CI.
- [x] Documenter les différences rapport CVE / SBOM / attestation.
- [ ] Vérifier le nouveau job et les artefacts lors d'une exécution GitHub réelle ; conserver les URL et preuves.
- [ ] Ajouter G04 aux checks obligatoires de main après succès et autorisation.

**Validation locale observée le 29 décembre 2026 :** 114 dépendances Maven (7 directes), 78 de portée compile/runtime, 70 bibliothèques embarquées, 72 composants SBOM. Les trois analyses ont effectivement identifié des composants et ne signalent aucune CVE. G04 passe ; 9 tests ciblés G04 et 8 tests des scripts existants passent. `./mvnw -B clean verify` : BUILD SUCCESS, 21 tests sans échec/erreur/ignoré. Aucun changement de dépendance justifié, aucune exception approuvée. Voir [SCA et SBOM](SCA_et_SBOM.md) pour les commandes, bases, digest, matrice et limites.

**Validation :** le SBOM du JAR satisfait le périmètre minimal ; ne pas attendre Docker pour terminer l'analyse locale. L'exécution distante et le scénario S03 restent à réaliser ; ne pas présenter ce SBOM comme un inventaire d'image.

### Phase 5 — Sécurité Docker (Salah, 29–30 décembre)

- [x] Préparer Dockerfile initial, construire avec le JAR testé, exécuter localement le contrôle d'identité (root).
- [x] Scanner configuration et image avant durcissement, examiner OS et dépendances applicatives.
- [x] Identifier risques et corrections ; base maintenue et version/digest, non-root, moins de composants, contrôle de secrets, fichiers/permissions minimaux, choix runtime-only pour conserver le même JAR.
- [x] Reconstruire l'image, tester API et identité non-root dans le conteneur ; scanner après correction.
- [x] Comparer résultats, justifier vulnérabilités restantes et mesures.
- [x] Configurer le job CI Docker build and scan après les quatre contrôles existants, avec le même JAR et G04.
- [ ] Valider réellement le nouveau job et ses artefacts sur GitHub, puis demander l'ajout du check obligatoire.
- [ ] Intégrer build et scan à la future release.

**Intervention appelée « phase 6 Docker » dans le suivi opérationnel, le 30 décembre 2026 sur `feature/docker-security` :**
les deux images utilisent le même JAR vérifié par SHA-256. La base finale est le JRE
officiel Temurin 21 Ubuntu Jammy fixé au digest linux/amd64 vérifié. Taille Docker
739,37 → 484,56 MiB ; paquets OS 149 → 143 ; occurrences paquet/CVE OS 173 → 113
(87 MEDIUM, 26 LOW, aucune HIGH/CRITICAL). Les 71 composants Java sont détectés
dans les deux images, sans CVE applicative. G04 passe sans modification de politique.
Le candidat Alpine, plus petit mais présentant 19 HIGH, a été écarté après mesures.
Les bases Trivy 0.77.0 sont identiques pendant les scans. Maven : BUILD SUCCESS,
21 tests ; scripts : 35 tests ; conteneur final : 14 contrôles HTTP et restrictions
runtime validés. Les conteneurs de l'expérience ont été supprimés. Voir
[Docker et sécurité](Docker_et_Container_Security.md) et [S04](experiments/S04-docker/README.md).
Les quatre checks existants sont annoncés obligatoires par le mainteneur ; aucun
paramètre distant n'a été modifié ou revérifié ici. La numérotation initiale du
plan est conservée ; release/provenance ci-dessous restent hors de cette intervention.

**Validation :** Dockerfile fonctionnel et durci, image testée, rapports avant/après et G04 appliqué selon la politique.

### Phase 6 — Release, provenance et gates (commun, 30 décembre)

- [x] Configurer release.yml manuel avec garde main/commit et appel des cinq contrôles ; exécution distante à valider.
- [x] Configurer le transfert du même JAR depuis le build vers image, scans et attestation, avec vérification SHA-256 ; chaîne distante à valider.
- [x] Intégrer dans le workflow les gates, SBOM, synthèses et publication conditionnelle explicite, désactivée par défaut ; aucune publication effectuée.
- [ ] Générer une attestation sur le JAR via GitHub Actions ; vérifier avec GitHub CLI le dépôt/workflow/identité attendus et le digest ; ou démontrer l'alternative Cosign justifiée si nécessaire.
- [x] Implémenter G05 fail closed et ses tests de politique locaux (voir documentation phase 7).
- [ ] Démontrer le refus cryptographique d’une copie modifiée réellement attestée (S06).
- [x] Décrire les rôles de Sigstore, Cosign et SLSA et les limites de la preuve dans [Release, intégrité et provenance](Release_Integrite_et_Provenance.md).

**Validation attendue, non acquise :** release réussie sur un code conforme, JAR
attesté/vérifié et livraison impossible si contrôle obligatoire non conforme.
La phase opérationnelle 7 implémente ici la phase « Release » du calendrier initial.
Aucun dispatch, tag ou release n'a été créé ; S06 reste non exécuté.

### Phase 7 — Expérimentations et validation (commun, 29–30 décembre)

Chaque membre exécute ses scénarios dès que les outils concernés sont prêts.

- [ ] S01 Semgrep : détecter, examiner faux positifs, corriger, rescanner.
- [ ] S02 Gitleaks : secret fictif, détection, branche corrigée propre, nouvelle occurrence bloquée.
- [ ] S03 Trivy SCA : CVE identifiée, conditions d'exploitation, mise à jour, tests et scans après.
- [x] S04 Docker : scan initial, durcissement, rebuild, exécution, comparaison locale et preuves JSON.
- [ ] S05 Security Gate : échec contrôlé, pipeline bloqué, correction et succès.
- [ ] S06 Provenance : JAR original vérifié, copie modifiée refusée.
- [ ] Compléter les sept éléments de chaque fiche scénario, les preuves, corrections et limites.
- [ ] Vérifier au moins deux Security Gates effectifs (cible cinq) et au moins cinq scénarios complets (cible six).

**Validation :** résultats observés, rapports et comparaisons avant/après reproductibles. Aucun défaut volontaire ni secret réel dans main ou les livrables.

### Phase 8 — MVP, rapport, livraison (commun)

**30 décembre au soir — MVP prêt**

- [ ] Exécuter la CI et la release finales sur main ; relever commit, URL des runs, versions, digests et résultats.
- [ ] Vérifier l'ensemble des exigences officielles (section 11) et les livrables.
- [ ] Corriger en priorité les manques P0 ; compléter les rapports et README, commandes reproductibles et limitations.
- [ ] Finaliser le rapport technique et répéter la démonstration à deux.

**31 décembre — livraison**

- [ ] Relecture et contrôle des liens, droits d'accès au dépôt, artefacts, rapports et fichiers expurgés.
- [ ] Regrouper les livrables demandés, vérifier qu'ils s'ouvrent, livrer.
- [ ] Ajouter des améliorations facultatives seulement si le MVP est validé et le délai le permet.

### Priorités si retard

1. P0 : API + tests + Dockerfile + CI, étapes de sécurité officielles, SBOM, provenance/alternative justifiée.
2. P0 : au moins 2 gates prouvés, ≥ 5 scénarios, preuves avant/après, rapport et démo.
3. P1 : finaliser la qualité, la robustesse, la couverture additionnelle et les cinq gates/six scénarios proposés.
4. P2 : aucune fonctionnalité non demandée avant cela.

Ne pas supprimer une exigence obligatoire sous prétexte de retard ; signaler honnêtement toute limite de réalisation et fournir les preuves réellement disponibles.

---

## 10. Livrables, rapport et soutenance

### 10.1 Livrables attendus (section 14 du cahier des charges)

- [ ] Dépôt : code source, tests, Dockerfile, workflows, configurations des outils, documentation et scripts de reproduction.
- [ ] README clair : prérequis, versions, installation, lancement local/Docker, endpoints, tests, analyses et explication du pipeline.
- [ ] Rapport SAST.
- [ ] Rapport secret scanning sans divulgation des valeurs.
- [ ] Rapport dépendances et matrice de priorisation CVE.
- [x] Rapports Docker locaux (configuration, image, avant/après), empreintes et fiche S04 ; archivage GitHub à confirmer.
- [ ] SBOM CycloneDX et analyse associée.
- [ ] Preuve de génération/vérification de provenance et refus d'une copie modifiée.
- [ ] Résultats Security Gates, preuves avant/après et fiches scénarios.
- [ ] Rapport technique final.
- [ ] Soutenance/démonstration prête pour les deux membres.

### 10.2 Structure exacte du rapport technique

1. Présentation du projet.
2. Architecture de l'application.
3. Architecture du pipeline CI/CD.
4. Modélisation des menaces.
5. Méthodologie de sécurité.
6. Analyse statique du code.
7. Analyse des secrets.
8. Analyse des dépendances.
9. Analyse des images Docker.
10. Génération et analyse du SBOM.
11. Vérification de provenance.
12. Politique de sécurité du pipeline.
13. Scénarios expérimentaux.
14. Corrections appliquées.
15. Résultats avant et après.
16. Limites et risques résiduels.
17. Conclusion.

Noha rédige principalement application, pipeline, SAST, secrets et scénarios correspondants ; Salah SCA, Docker, SBOM, provenance et scénarios associés ; Threat Modeling, politique, résultats globaux et conclusion en commun. Documenter le travail au fur et à mesure, sans inventer de résultats.

### 10.3 Démonstration

Séquence demandée : présenter l'API ; schéma du pipeline ; démontrer un scan ; démontrer un gate en FAIL ; présenter le SBOM ; vérifier la provenance du JAR original et le refus de la copie altérée ; montrer une correction et le retour à PASS.

Préparer liens de runs réussis et échoués, rapports locaux et captures au cas où le réseau ou GitHub Actions soit indisponible. Chacun doit expliquer les résultats, justifier les corrections, distinguer CVE présente et exploitable, inventaire et provenance, ainsi que les limites. L'évaluation est individuelle.

---

## 11. Checklist de conformité finale

Les 17 exigences minimales officielles sont prévues dans la conception. Les cases restent à cocher après preuve réelle.

| Exigence minimale — §13, p. 14 | Phase | Validation |
|---|---|---|
| Application fonctionnelle | 2 | [ ] CRUD testé |
| API REST | 2 | [ ] Endpoints fonctionnels |
| Dépôt GitHub | 1 | [ ] Accessible, code présent |
| Tests automatisés | 2–3 | [ ] ≥ 3 tests et preuve CI |
| Construction Maven | 2–3 | [ ] Build JAR |
| Dockerfile | 5 | [ ] Image construite et exécutable |
| Modélisation des menaces | 1 | [ ] DFD, actifs, frontières, surfaces, matrice, contrôles |
| CI/CD GitHub Actions | 3,6 | [ ] Logs, workflows et durcissement |
| SAST Semgrep | 3,7 | [ ] Scan et correction |
| Secrets Gitleaks | 3,7 | [ ] Historique, secret fictif et correction |
| SCA Trivy | 4,7 | [ ] CVE et matrice de priorisation |
| Scan image Docker | 5,7 | [ ] OS et dépendances, avant/après |
| SBOM CycloneDX | 4–6 | [ ] Syft, analyse, archivage |
| Provenance d'au moins un artefact | 6,7 | [ ] Attestation/vérification ou alternative justifiée |
| Au moins deux Security Gates | 3–7 | [ ] Blocage réel et retour à PASS |
| Au moins cinq scénarios | 7 | [ ] Fiches et preuves |
| Comparaison avant/après | 7 | [ ] Résultats réels documentés |

### Détails complémentaires à ne pas oublier

- [ ] §3 (p.3–4) : installation documentée, compilation et exécution vérifiées.
- [ ] §4 (p.4–5) : les huit composants de la chaîne sont couverts par le Threat Modeling.
- [ ] §5 (p.5–7) : permissions token, événements PR, origine/référence des actions, protection des branches, logs.
- [ ] §6–7 (p.7–8) : installation locale des outils, faux positifs, scans, branche de lab, correction et nouvelle détection.
- [ ] §8 (p.8–9) : dépendances directes/transitives, conditions d'exploitation, classification, mise à jour et nouveaux tests.
- [ ] §9 (p.10) : Syft, CycloneDX, vulnérabilités du SBOM, archivage et distinction des trois types de preuves.
- [ ] §10 (p.10–11) : configurations Docker et scans avant/après, non-root, fonctionnement et identification des versions/images.
- [ ] §11 (p.11–12) : attestation GitHub et CLI, dépôt/workflow/identité, copie altérée, rôles Sigstore/Cosign/SLSA ; alternative justifiée si indisponible.
- [ ] §12 (p.13–14) : politique explicite, gates, exceptions, faux positifs et sept éléments par scénario.
- [ ] §14 (p.15–16) : dépôt, artefacts, rapport technique en 17 sections et démonstration.
- [ ] §15 (p.17) : experiments autorisés uniquement, secrets fictifs, aucun logiciel volontairement vulnérable exposé publiquement, moindre privilège.

**Critère de clôture :** exigences obligatoires vérifiées et preuves disponibles, application et livraison conformes fonctionnelles, limites documentées, résultat prêt à être expliqué par chacun. Ne pas confondre conception terminée avec implémentation validée.
