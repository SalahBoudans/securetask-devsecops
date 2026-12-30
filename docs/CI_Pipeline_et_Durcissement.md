# Pipeline CI initial et durcissement

## Périmètre et fonctionnement

Le workflow [ci.yml](../.github/workflows/ci.yml) implémente le build et les tests
applicatifs de la phase 3, complétés par les jobs SAST/secrets de la phase 4
(voir [la politique et les résultats](SAST_et_Secret_Scanning.md)), puis par
[SCA/SBOM et G04](SCA_et_SBOM.md), puis par [Docker build and scan](Docker_et_Container_Security.md).
Ce dernier attend les quatre checks précédents, utilise le JAR du même run avec
vérification SHA-256, teste le runtime durci et applique G04 aux composants OS et
Java. Le workflow expose également `workflow_call` et les sorties JAR/SHA-256
pour le [workflow de release manuel](Release_Integrite_et_Provenance.md).
Les déclencheurs push/PR et les cinq noms de checks sont conservés. Aucun
déploiement n'est effectué.

- `push` sur toutes les branches (`'**'`), dont `main`, `feature/*`, `fix/*` et
  `lab/*`. Les tags ne déclenchent pas ce workflow.
- `pull_request` vers `main` : événements GitHub par défaut `opened`,
  `synchronize` et `reopened`. Le checkout par défaut teste le commit de fusion
  de la PR fourni par GitHub, sans forcer la branche du contributeur.
- Le job `build-test`, nommé **Build and test**, sur un runner GitHub hébergé
  `ubuntu-24.04`, prépare Temurin Java 21 puis exécute `./mvnw -B clean verify`.
- Le wrapper existant fixe Maven 3.10.2. Le POM conserve Spring Boot 4.2.1.
- Le job vérifie ensuite la présence du JAR non vide et d'au moins un rapport
  JUnit XML. Une sortie attendue absente fait échouer le job.

## Artefacts et comportement en cas d'échec

| Artefact | Fichiers | Condition | Rétention demandée |
|---|---|---|---|
| `ci-junit-<run_id>-<run_attempt>` | `target/surefire-reports/TEST-*.xml` et `*.txt` | Rapports XML présents, même après échec Maven | 7 jours |
| `ci-jar-unapproved-<run_id>-<run_attempt>` | `target/securetask-0.0.1-SNAPSHOT.jar`, son SHA-256 et l’arbre Maven JSON | Succès de toutes les étapes précédentes | 7 jours |

Les artefacts sont consultables dans la page du run, sous **Artifacts**. Le job
**SCA and SBOM (G04)** consomme le JAR, son SHA-256 et l’arbre Maven issus de ce
même run ; son artefact `sca-sbom-<run_id>-<run_attempt>` contient les rapports et
le SBOM publiables, pendant 7 jours.
Le job **Docker build and scan** réutilise ce même artefact producteur, uniquement
après succès des quatre contrôles. Il archive les JSON publiables dans
`container-security-<run_id>-<run_attempt>` pendant 7 jours, même après détection
si leur vérification réussit. Aucune image initiale n'est construite en CI et
aucune image n'est publiée. Son timeout est de 40 minutes.
`always()` permet de tenter l'archivage des rapports après un échec ; le test
`hashFiles(...)` évite une tentative si aucun rapport n'existe. Un échec de
compilation peut donc ne produire aucun rapport. Une annulation forcée, un
arrêt du runner ou une panne du service peut empêcher cet archivage.

Aucun `continue-on-error` ne masque un échec Maven. L'archivage des rapports ne
transforme pas un échec de tests en succès. Les deux uploads utilisent
`if-no-files-found: error`. L'upload du JAR est placé après celui des rapports :
un échec de l'archivage des rapports empêche aussi celui du JAR.

**Tous ces artefacts sont des sorties temporaires de CI non approuvées pour
livraison**, y compris ceux construits sur `main` lors des push/PR. Seul l'appel
réutilisable du workflow de release manuel autorisé sur main prépare ses propres
artefacts du même run, après les cinq contrôles puis G05. Les artefacts de PR et de
laboratoire restent non fiables : ne pas les exécuter dans un job privilégié,
les déployer ou les promouvoir automatiquement. Les rapports et logs peuvent
aussi contenir du contenu contrôlé par un contributeur ; utiliser uniquement
des données fictives et ne pas y journaliser de secret.

## Actions officielles et références immuables

Références obtenues le 29 décembre 2026 par lecture HTTPS de l'API GitHub des
dépôts officiels `actions/*` : `/repos/actions/<nom>/releases/latest`, puis
`/repos/actions/<nom>/git/ref/tags/<tag>`. Les références ont été résolues jusqu'à
leur objet `commit`. Les fichiers `action.yml` et `README.md` ont ensuite été lus
à ces SHA pour vérifier les entrées utilisées et le runtime.

| Action | Version vérifiée | SHA complet utilisé |
|---|---|---|
| [actions/checkout](https://github.com/actions/checkout/releases/tag/v7.0.1) | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| [actions/setup-java](https://github.com/actions/setup-java/releases/tag/v6.3.0) | v6.3.0 | `d1374f8ac74474200d16ef8ecee22c7ae7a51880` |
| [actions/upload-artifact](https://github.com/actions/upload-artifact/releases/tag/v7.0.2) | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |

Les trois manifestes déclarent `node24`. Les documentations checkout et
setup-java indiquent un runner Actions au minimum `v2.327.1` pour ce runtime.
Le workflow cible les runners GitHub hébergés Ubuntu 24.04 maintenus, sans runner
auto-hébergé. La compatibilité effective sera confirmée lors du premier run.
Cette configuration vise GitHub.com ; upload-artifact v4+ n'est pas pris en
charge sur GitHub Enterprise Server selon sa documentation officielle.

Les commentaires du workflow enregistrent les tags correspondants. Le SHA
immobilise le code de l'action ; une mise à jour nécessite une nouvelle
vérification officielle et une revue. L'image Ubuntu et la version corrective
Java 21 peuvent évoluer : la reproductibilité binaire exacte n'est pas garantie.

## Mesures de sécurité

- **Least Privilege :** `permissions: contents: read` au niveau du workflow ;
  les autres permissions du `GITHUB_TOKEN` ne sont pas accordées. Aucun droit
  d'écriture, jeton personnel, secret applicatif ou environnement privilégié.
  L'upload d'artefacts utilise le service d'artefacts du run, sans demander
  `contents: write` ni `actions: write`.
- **Identifiants Git :** `persist-credentials: false` empêche de conserver le
  jeton du checkout dans la configuration Git pour les étapes de build.
- **Code non approuvé :** utilisation de `pull_request`, aucun
  `pull_request_target` ou workflow privilégié consommant ces artefacts. Le code
  Maven, les tests et le wrapper d'une contribution restent du code exécutable :
  leur revue est nécessaire, y compris pour les PR internes.
- **Secrets :** aucun contexte `secrets.*`, aucune transmission du jeton au
  processus Maven. Ne pas activer l'envoi de secrets ou de jetons en écriture
  aux workflows de forks dans les paramètres distants.
- **Isolation et simplicité :** runner hébergé, aucun cache Maven partagé entre
  runs, aucune récupération d'artefact provenant d'un autre workflow.
- **Injections :** les scripts shell sont statiques. Les titres de PR, noms de
  branches, auteurs et autres champs d'événements ne sont jamais interpolés dans
  un bloc `run`. Les expressions de contexte servent seulement à la concurrence
  et aux noms d'artefacts avec identifiants de run.
- **Ressources :** timeout du job de 15 minutes, annulation des anciens runs
  pour le même workflow, type d'événement et branche/numéro de PR. Les événements
  `push` et `pull_request` ont des groupes distincts ; une PR ne supprime donc
  pas le contrôle de push sur `main`. Un push sur une branche ayant une PR ouverte
  peut produire deux runs, couvrant respectivement le commit et sa fusion.
- **Fail Closed :** échec Maven, sortie attendue absente ou échec d'upload
  obligatoire font échouer le job ; le JAR n'est archivé qu'après succès.

## Protection de main — mises à jour distantes à autoriser

Selon l'état communiqué par le mainteneur pour la phase Docker, `main` est protégée
avec quatre checks obligatoires : **Build and test**, **SAST (G03)**,
**Secret scan (G02)** et **SCA and SBOM (G04)**. Cet état n'a été ni modifié ni
revérifié à distance pendant cette intervention. **Docker build and scan** devra
être ajouté après sa première validation réelle et autorisation.

Aucun paramètre GitHub n'a été modifié. Après les premiers runs, un mainteneur
pourra, avec autorisation et selon les possibilités du dépôt/plan :

1. Activer une règle de protection ou un ruleset exigeant une PR, une revue et
   le contrôle **Build and test** réellement affiché par GitHub avant fusion.
2. Exiger une branche à jour ou une stratégie équivalente ; empêcher les push
   directs, force-push et suppressions, et limiter les possibilités de bypass.
3. Exiger une revue attentive des workflows, du POM et du wrapper ; envisager
   des propriétaires de code pour ces fichiers selon l'organisation du binôme.
4. Vérifier que les permissions par défaut restent en lecture et que les forks
   ne reçoivent ni secrets ni jetons en écriture ; conserver l'approbation
   manuelle des contributions externes lorsque GitHub l'exige.
5. Conserver les preuves de configuration et documenter toute restriction du
   plan GitHub avec une mesure organisationnelle compensatoire.

Le fichier versionné ne suffit pas à protéger `main` : un contributeur peut
proposer de modifier le workflow ou les tests. La revue et les règles distantes
complètent les contrôles techniques du job.

## Validation locale et validations GitHub restantes

Validation locale réalisée le 29 décembre 2026 sur `feature/ci-pipeline` :

- YAML parsé avec **PyYAML 6.0.1** (`BaseLoader` pour conserver la clé `on`, que
  YAML 1.1 interprète autrement comme booléen). Déclencheurs, permissions, SHA
  et noms des entrées confrontés aux manifestes officiels.
- `actionlint` et `yamllint` indisponibles localement ; aucune validation complète
  du schéma et des expressions GitHub Actions n'est revendiquée.
- `./mvnw -B clean verify` : **BUILD SUCCESS**, 21 tests, 0 échec, 0 erreur,
  0 ignoré. Rapports XML vérifiés : 3 fichiers `target/surefire-reports/TEST-*.xml`.
- JAR non vide vérifié : `target/securetask-0.0.1-SNAPSHOT.jar`.
- `git diff --check` sans erreur. Aucun code métier, test ou POM modifié.

Après un push autorisé, vérifier dans GitHub Actions :

1. Le déclenchement sur `feature/ci-pipeline`, puis sur PR vers `main`, et les
   versions réellement utilisées de Java, Maven et du runner.
2. Le succès du job et la disponibilité des deux artefacts avec les chemins
   attendus et la rétention configurée.
3. Dans une branche `lab/*` isolée, un échec contrôlé de test : workflow rouge,
   rapports archivés si présents, aucun JAR archivé ; corriger et vérifier le
   retour au succès. Cette expérimentation n'a pas été exécutée ici.
4. Sur deux push rapprochés d'une même branche, le comportement de concurrence.
5. Enregistrer les URL des runs et les preuves ; configurer ensuite la protection
   de `main` uniquement après autorisation.

Aucun run GitHub Actions, archivage distant ou contrôle de protection de branche
n'a été exécuté pendant cette intervention. Le statut CI réel reste à confirmer.
