# Validation finale technique — SecureTask

## Périmètre et statut des preuves

Consolidation sur `docs/final-validation`. Le mainteneur déclare les phases 0 à 8
terminées techniquement. Cette fiche précise les éléments effectivement vérifiés,
les déclarations et les preuves encore absentes ; elle ne vaut pas validation du
rapport académique, de la revue humaine du Threat Modeling ou de la soutenance.

Les métadonnées et listes de jobs ont été relues via l'API GitHub :

| Exécution réelle GitHub Actions | Événement | Commit complet | Conclusion |
|---|---|---|---|
| [CI 52847950294](https://github.com/SalahBoudans/securetask-devsecops/actions/runs/52847950294) | push | `9caedb22c9cc475d2ac7048cd07dc250341f94db` | success, cinq checks réussis |
| [Release 52847961007](https://github.com/SalahBoudans/securetask-devsecops/actions/runs/52847961007) | workflow_dispatch | `9caedb22c9cc475d2ac7048cd07dc250341f94db` | success, G05 réussi ; publication skipped |

Le workflow de release a rejoué les cinq contrôles, préparé et attesté son payload,
puis exécuté G05. Le nom du workflow « release » n'est pas une preuve de publication
GitHub Release. Le job `Publish explicitly authorized v1.0.0` est **skipped**.
La validation du commit `9caedb2` ne couvre pas automatiquement les modifications
documentaires non commitées de cette branche.

## Matrice de traçabilité des exigences

Les identifiants suivent le §2 de la [conception](SecureTask_Conception_et_Plan_Implementation.md).
Les groupes sont conservés lorsque le cahier les définit ainsi.

| Exigence | État réel | Preuve et limite |
|---|---|---|
| APP-01 à APP-05 : CRUD | Implémenté, testé | Tests JUnit archivés : 21 tests après S05 ; Build and test réussi sur les deux runs finaux |
| APP-06 à APP-07 : validation/erreurs | Implémenté, testé | Tests applicatifs et 14 contrôles HTTP Docker ; pas d'audit fonctionnel exhaustif supplémentaire ici |
| CI-01 à CI-03 : événements, Java, Maven | Implémenté, CI push vérifiée | ci.yml Java 21/Maven Wrapper ; push final réussi ; déclencheur PR configuré, aucun nouveau run PR vérifié dans cette consolidation |
| CI-04 à CI-06 : tests, JAR, image | Validé techniquement | Build and test et Docker build and scan success ; S04 et Surefire locaux |
| CI-07 : archivage | Implémenté ; archives locales consultées | Rapports phases 3 à 6, XML et JSON ; rétention GitHub de sept jours, conservation durable à organiser |
| CI-08 : livraison conforme | Chaîne préparée et G05 validé | Publication conditionnée aux gates ; publication réelle v1.0.0 non démontrée |
| SEC-01 : SAST | Configuré, check final réussi | S01 après corroboré ; rapport initial de l'expérience manquant |
| SEC-02 à SEC-03 : secrets fichiers/historique | Validé | S02 before/after normalisés ; G02 final success ; aucune valeur publiée |
| SEC-04 à SEC-05 : SCA | Validé sur inventaire connu | S03, Trivy Maven/JAR/SBOM ; 8 CVE avant, zéro après dans les rapports conservés |
| SEC-06 à SEC-07 : Dockerfile/image | Validé | S04, huit rapports intègres ; check Docker final success ; LOW HEALTHCHECK conservé |
| SEC-08 : rapports | Disponibles, consolidation effectuée | Index d'empreintes des preuves sélectionnées ; journaux sensibles exclus |
| SC-01 à SC-04 : SBOM/composants/analyse | Validé | CycloneDX avant/après ; 73 → 72 composants ; scans SBOM et G04 |
| SC-05 à SC-07 : provenance/intégrité/refus | Validé | Véritable bundle du run 52824585290, S06, G05 final success |
| GATE-01 à GATE-05 | Succès finaux et refus locaux observés | Tableau G01–G05 ci-dessous ; pas de cinq runs distants négatifs revendiqués |
| GATE-06 : exceptions limitées | Mécanisme et justification documentés | Correction G02 limitée à une empreinte publique et un chemin exacts ; revue du binôme à confirmer |
| AUD-01 à AUD-06 : audit/preuves/comparaison | Consolidé avec réserves | Six fiches à sept sections, S03 enrichie, index SHA-256 ; preuve S01 avant et codes retour bruts de certains scénarios manquants |
| Threat Modeling | Document technique finalisé, revue humaine à confirmer | [Threat_Modeling.md](Threat_Modeling.md) : DFD, 12 actifs, 16 menaces STRIDE, cotations justifiées, contre-mesures et résiduel ; pas d’acceptation du binôme supposée |
| Rapport final et soutenance | Non démontrés terminés | Aucun rapport final ou support de présentation trouvé dans les répertoires consultés |

## Comparaison des six scénarios

Toutes les expériences négatives ci-dessous sont **locales**, isolées du dépôt
principal. Les deux runs finaux sont des validations distantes positives distinctes.

| Scénario | Avant / refus | Correction | Après | Force de la preuve |
|---|---|---|---|---|
| [S01 Semgrep](experiments/S01-semgrep/README.md) | MD5 : 1 détection/code 1 déclaré | SHA-256 | 0/code 0 | Rapport après présent ; rapport avant manquant |
| [S02 Gitleaks](experiments/S02-gitleaks/README.md) | Après suppression : fichiers 0, historique 1/code 1 | Historique accessible propre, laboratoire seul | Fichiers et historique 0/code 0 | Deux JSON normalisés consultés ; commandes exactes de nettoyage non conservées |
| [S03 Trivy](experiments/S03-trivy/README.md) | 8 CVE, G04 blocked/code 1 déclaré ; Maven 115, SBOM 73 | Retrait de Log4j Core 2.14.1 inutile | 0 CVE ; G04 pass/code 0 déclaré ; Maven 114, SBOM 72 | JSON avant/après concordants ; code OS non enregistré séparément |
| [S04 Docker](experiments/S04-docker/README.md) | 739,37 MiB, 173 occurrences OS, UID 0 | JRE et durcissement | 484,56 MiB, 113 occurrences OS, UID 10001, 14 HTTP OK | Huit rapports locaux vérifiés par SHA-256 ; comparaison locale |
| [S05 Maven](experiments/S05-maven/README.md) | 22 tests, 1 échec ; BUILD FAILURE/code 1 déclaré | Suppression du test expérimental | 21 tests réussis ; BUILD SUCCESS/code 0 déclaré | XML avant/après vérifiés ; logs Maven de ce scénario absents |
| [S06 Provenance](experiments/S06-provenance/README.md) | Original 0 ; copie altérée 1 ; mauvais commit 1 | Original inchangé et politique G05 conservée | Original à nouveau 0 | Véritables vérifications cryptographiques, bundle/API et empreintes |

Les CVSS et versions corrigées S03 proviennent des rapports. L’analyse complémentaire
confronte les conditions Apache à l’inventaire réel et au code observé ; KEV
recense CVE-2021-44228 et CVE-2021-45046 dans l’instantané du 30 décembre 2026.
L’utilisation effective des fonctions vulnérables et l’exploitabilité de SecureTask
restent non démontrées ; EPSS non consulté. L’attribution de CVE-2026-34479
à Core est signalée comme divergence à examiner, sans retrait du constat. Aucune vulnérabilité n'a été exclue
pour améliorer les chiffres. La matrice ne modifie pas les règles G04.

## Résultats des Security Gates

| Gate | Refus démontré | État positif final GitHub |
|---|---|---|
| G01 tests | S05, 1 test volontairement en échec ; compteurs Surefire vérifiés | Build and test success dans CI et release |
| G02 secrets | S02, historique contenant une valeur fictive détecté, code 1 | Secret scan (G02) success dans CI et release |
| G03 SAST | S01, détection/code 1 déclarés, rapport initial à joindre | SAST (G03) success dans CI et release |
| G04 CVE | S03, deux critiques corrigibles, JSON blocked | SCA and SBOM (G04) et Docker success dans CI et release |
| G05 provenance | S06, copie altérée et mauvais commit refusés réellement | Provenance verification (G05) success dans la release |

La conclusion success du workflow ne remplace pas les preuves détaillées de
chaque propriété ; les compteurs expérimentaux proviennent des archives locales,
pas d'une extraction supposée des logs finaux.

## Index et conservation des preuves

[index-preuves.json](experiments/index-preuves.json) enregistre des références,
tailles et SHA-256 de fichiers sélectionnés après consultation, ainsi que les
métadonnées minimales des runs finaux. Ce fichier est un index local non signé,
pas une attestation ou une archive des originaux. Il ne contient aucun secret,
JAR vulnérable, certificat ou journal brut.

Répertoires consultés :

- `~/Bureau/SecureTask-Livrables/` : rapports phases 3 à 6, scénarios S02/S03/S05 ;
  dossiers captures et présentation sans fichier retrouvé.
- `~/Bureau/SecureTask-Lab/securetask/` : rapport SAST après correction et état du
  laboratoire ; aucune modification ni remise à zéro effectuée ici.
- `/tmp/securetask-g05-debug/` : payload, véritable bundle, résultats G05 et copies
  altérées conservées uniquement hors dépôt.

Les chemins locaux ne sont pas des liens portables pour les évaluateurs. Regrouper
les preuves expurgées dans le dossier de remise autorisé et organiser leur accès
avant évaluation. `/tmp` et les artefacts GitHub peuvent disparaître. Les originaux
ne sont pas recopiés automatiquement dans le dépôt principal.

## Limites, risques résiduels et livrables manquants

- Joindre le rapport avant S01 ; conserver les codes de sortie/journaux expurgés
  de S03 et S05 si disponibles, et les commandes exactes du nettoyage S02.
- Faire relire et approuver le [Threat Modeling finalisé](Threat_Modeling.md) par
  le binôme ; consigner la décision sur les risques résiduels. Le document technique
  est rédigé, l’approbation humaine et l’acceptation ne sont pas présumées.
- Finaliser le rapport académique et la soutenance à deux, non démontrés prêts.
- Confirmer la revue du binôme sur les exceptions et le dossier de remise complet.
- La publication v1.0.0 reste distincte de l'attestation : le job final est skipped ;
  aucun tag ou GitHub Release créé n'est attesté par les preuves consultées.
- Les 113 occurrences CVE OS restantes et le constat Docker LOW restent visibles.
  Les bases doivent évoluer par revue ; un digest immuable ne corrige pas les CVE.
- Le scan CE, l'inventaire SBOM et les tests ne constituent pas un audit complet,
  une démonstration d'absence de faille ou une preuve d'exploitabilité.
- L'API locale sans authentification n'est pas validée pour exposition Internet.
  H2 en mémoire, absence de livraison d'image et absence de déploiement restent
  des limites volontaires du périmètre académique.
- La provenance dépend de GitHub, Sigstore, de main et de la revue du workflow.
  Aucun niveau SLSA n'est revendiqué. Aucun changement de politique n'est apporté.

Cette intervention modifie uniquement la documentation. Aucun nouveau workflow,
fonctionnalité, commit, push, merge ou publication n'est effectué.

## Vérifications de cette consolidation

- API GitHub : conclusions et jobs des deux runs finaux lus, branche `main` et
  commit complet identiques confirmés ; aucune nouvelle exécution déclenchée.
- 46 fichiers sélectionnés indexés et leurs empreintes recalculées ; huit rapports
  Docker comparés au relevé S04 versionné, huit correspondances.
- Les six fiches ont chacune les sept sections numérotées ; les liens locaux du
  README, de la synthèse et des fiches ont été vérifiés.
- Gitleaks 8.30.1 via `scan.py secret-scan` : fichiers et historique PASS,
  zéro détection ; schéma du rapport normalisé vérifié.
- Vérification réelle de l'original S06 contre le bundle : code 0, une attestation
  acceptée. `git diff --check` passe.
- Aucun build Maven ni scan CVE supplémentaire n'est annoncé : les changements
  sont documentaires et les chiffres consolidés proviennent des preuves identifiées.

## Complément : modèle de menaces et qualification S03

Le [modèle de menaces](Threat_Modeling.md) couvre les huit composants obligatoires,
les six catégories STRIDE et les liens menaces/gates/scénarios. Les cotations
P×I sont des évaluations qualitatives, distinctes du CVSS. Les contrôles observés,
les déclarations de configuration distante et les recommandations futures sont
séparés. Aucun changement de politique ou de workflow n'en résulte.

La [matrice S03](experiments/S03-trivy/README.md) conserve les résultats bruts et
complète les conditions, indices d'usage, exposition et exploitation connue à
partir des sources officielles Apache/CISA. L'instantané des sources est indexé
séparément dans `sources-qualification.json` ; l'index initial des 46 preuves reste
inchangé. La divergence de composant CVE-2026-34479 et les versions corrigées
contradictoires de certaines sources sont conservées explicitement.

Contrôles du complément Threat Modeling : neuf rubriques, trois blocs Mermaid
vérifiés structurellement, seize menaces, liens locaux valides et empreintes des
deux sources externes cohérentes avec le relevé. Le rendu Mermaid reste à relire
dans le visualiseur Markdown : `mmdc` indisponible, aucun outil ajouté. G02 reste
PASS sans détection et son schéma est validé ; `git diff --check` passe.
