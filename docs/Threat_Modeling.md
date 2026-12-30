# Threat Modeling — SecureTask

## 1. Périmètre, méthode et processus

Ce modèle couvre la partie 2 du cahier des charges, du poste développeur à
l'utilisateur qui vérifie le JAR. Il décrit l'état du dépôt sur
`docs/final-validation`, incluant les changements documentaires en cours.
Il complète le §5 de la [conception](SecureTask_Conception_et_Plan_Implementation.md).
La finalisation de ce document ne constitue pas une approbation du binôme, un
pentest, une certification ou une acceptation des risques résiduels.

Éléments examinés : sources Java et propriétés Spring, POM, Maven Wrapper,
[CI](../.github/workflows/ci.yml), [release](../.github/workflows/release.yml),
[Dockerfile](../Dockerfile), `.dockerignore`, scripts et configurations dans
`scripts/security/` et `security/`, documentations
[CI](CI_Pipeline_et_Durcissement.md), [SAST/secrets](SAST_et_Secret_Scanning.md),
[SCA/SBOM](SCA_et_SBOM.md), [conteneurs](Docker_et_Container_Security.md),
[provenance](Release_Integrite_et_Provenance.md) et [validation finale](Validation_Finale.md).

Le support est un monolithe Java 21/Spring Boot 4.2.1 : contrôleur REST → DTO
validés → service transactionnel → repository JPA → H2 en mémoire. Le poste
local écoute `127.0.0.1`. En conteneur, Java écoute `0.0.0.0` et les commandes
documentées publient uniquement le loopback hôte. Ni authentification ni
séparation des tâches par propriétaire n'est implémentée. Données fictives de
laboratoire uniquement ; aucune exposition Internet ou base durable n'est validée.

Le développement passe par Git et les PR. La CI s'exécute sur push de toutes
branches et PR vers main, sur Ubuntu 24.04 hébergé. Les tests et Maven peuvent
exécuter le code du contributeur : « scanner » ne veut pas dire « isoler du code
malveillant ». La CI conserve des permissions `contents: read`, sans OIDC ni
publication. SAST/secrets sont indépendants, SCA suit le build, Docker suit les
quatre contrôles. Les rapports sont contrôlés avant archivage ; le JAR ordinaire
de CI est non approuvé pour livraison.

La release exige un dispatch sur main dans le dépôt attendu et un SHA complet
fourni indépendamment du payload. Elle réexécute les cinq checks du même commit,
construit le JAR une fois, le réutilise pour scans et image, lie SBOM/rapports par
empreintes et prépare huit fichiers. L'attestation signe ces fichiers après
vérification. G05 vérifie identité, commit, origine et intégrité avant toute
publication optionnelle. Les comptes rendus de succès finaux figurent dans
Validation_Finale.md ; le job de publication v1.0.0 est skipped.

Légende d'état utilisée : **I** = implémenté et vérifiable dans les fichiers ;
**V** = résultat observé référencé ; **D** = déclaration du mainteneur, non auditée
à distance ici ; **F** = recommandation future, non configurée par ce travail.
La protection de main avec cinq checks requis est **D** ; les succès des runs
CI `52847950294` et release/G05 `52847961007` sont **V**. 2FA, CODEOWNERS,
restrictions de bypass et approbation d'environnement ne sont pas supposés actifs.

## 2. Inventaire des actifs

Les actifs publics requièrent surtout intégrité, authenticité et disponibilité ;
« sensible » ne signifie pas nécessairement confidentiel.

| ID | Actif et localisation | Besoin de sécurité / détenteur |
|---|---|---|
| A01 | Sources, tests, POM, wrapper, configs ; Git/poste | Intégrité et revue ; développeurs/mainteneurs |
| A02 | Historique, branches, PR, décisions ; GitHub/clones | Traçabilité, accès ; métadonnées personnelles à limiter |
| A03 | Identifiants GitHub locaux, GITHUB_TOKEN, jetons OIDC temporaires | Confidentialité et moindre privilège ; compte humain/plateforme ; aucune valeur documentée |
| A04 | Dépendances Maven, plugins, JDK, outils et transitives Python ; dépôts externes/caches | Intégrité, versions, disponibilité ; fournisseurs et mainteneurs |
| A05 | Workflows et scripts de gates ; même Git que le code | Intégrité critique ; peuvent décider ce qui est attesté |
| A06 | Runners, espace de travail, cache Maven, daemon Docker, poste laboratoire | Isolation, intégrité et quotas ; GitHub/opérateur local |
| A07 | Base Temurin et image construite, Dockerfile, options runtime | Authenticité, intégrité, privilèges minimaux ; fournisseur/opérateur |
| A08 | JAR et SHA256SUMS ; service d'artefacts puis payload | Liaison aux octets testés, intégrité ; workflow de release |
| A09 | SBOM, rapports, logs, XML, index de preuves | Couverture, intégrité, conservation et expurgation ; ne pas publier de secrets |
| A10 | Attestations, certificats publics, racines Sigstore, politique G05 | Authenticité et identité attendue ; GitHub/Sigstore/vérificateur |
| A11 | Tâches et disponibilité API, H2 volatile | Intégrité et accès local ; utilisateur de laboratoire |
| A12 | Commit attendu et décision de confiance du consommateur | Authenticité indépendante du téléchargement ; utilisateur final |

## 3. DFD, flux et frontières de confiance

Les rectangles E sont des entités externes, P des processus et les cylindres D
des stockages. Les sous-graphes TB délimitent des niveaux de confiance, pas une
promesse de cloisonnement réseau. Les flèches sont des données ou des décisions,
jamais une garantie que leur contenu est fiable.

```mermaid
flowchart TB
  E1["E1 Développeur / contributeur"]
  E2["E2 Mainteneur"]
  E3["E3 Sources externes : Maven, Actions, PyPI, images, bases CVE"]
  subgraph TB1["TB1 Poste et laboratoire locaux"]
    D1[("D1 Clone et configuration locale")]
  end
  subgraph TB2["TB2 GitHub : contrôle du dépôt"]
    D2[("D2 Git, PR, workflows, main")]
    P1["P1 Déclenchement CI ou dispatch autorisé"]
  end
  subgraph TB3["TB3 Runners de checks : code potentiellement non approuvé"]
    P2["P2 Maven et tests G01"]
    P3["P3 SAST G03 et secrets G02"]
    P4["P4 SCA / SBOM et Docker G04"]
    D3[("D3 Workspaces et caches par runner")]
  end
  subgraph TB4["TB4 Service d'artefacts GitHub"]
    D4[("D4 JAR, arbre Maven, rapports du run")]
  end
  E1 -->|F1 modifications locales| D1
  D1 -->|F2 commit / PR| D2
  E2 -->|F3 dispatch main et SHA attendu| P1
  D2 -->|F4 événement, sources et workflow| P1
  P1 -->|F5 checkout du commit| P2
  P1 -->|F5 checkout du commit| P3
  E3 -->|F6 outils et dépendances HTTPS| P2
  E3 -->|F6 outils, images et données de scan| P4
  E3 -->|F6 installation du scanner| P3
  P2 -->|F7 JAR testé et SHA producteur| D4
  P2 -->|F29 fichiers de travail et cache Maven| D3
  D3 -->|F30 dépendances résolues et sorties locales| P2
  P3 -->|F8 rapports normalisés| D4
  D4 -->|F9 JAR identique et arbre| P4
  P4 -->|F8 SBOM et rapports contrôlés| D4
```

```mermaid
flowchart TB
  E2["E2 Mainteneur : commit attendu revu"]
  subgraph TB4["TB4 Service d'artefacts GitHub"]
    D4[("D4 Résultats du même run, tous checks réussis")]
    D5[("D5 Payload de huit fichiers et SHA256SUMS")]
    D6[("D6 Bundle / attestations et preuves")]
  end
  subgraph TB5["TB5 Jobs de release isolés"]
    P5["P5 Préparer et vérifier les empreintes"]
    P6["P6 Attester : seul job OIDC et attestations write"]
    P7["P7 Vérifier G05 : permissions de lecture"]
    P8["P8 Publier : contents write si autorisé"]
  end
  E4["E4 GitHub OIDC et service d'attestation / Sigstore"]
  E5["E5 Utilisateur final / vérificateur"]
  D7[("D7 GitHub Release optionnelle, non publiée dans les preuves")]
  E2 -->|F10 SHA indépendant et décision publish| P5
  D4 -->|F11 artefacts de cette tentative uniquement| P5
  P5 -->|F12 payload lié au JAR validé| D5
  D5 -->|F13 fichiers et manifeste attendu| P6
  E4 -->|F14 identité OIDC, certificat et signature keyless| P6
  P6 -->|F15 preuve de provenance des huit sujets| D6
  D5 -->|F16 fichiers à vérifier| P7
  D6 -->|F16 attestations API et confiance Sigstore| P7
  P7 -->|F17 succès G05 obligatoire| P8
  D5 -->|F18 mêmes octets, nouvelle vérification SHA| P8
  P8 -.->|F19 seulement publish true| D7
  D5 -->|F20 téléchargement manuel pour vérification| E5
  D7 -.->|F20 assets si publication future| E5
  D6 -->|F21 preuve pour gh attestation verify| E5
  E2 -->|F22 origine et commit attendus hors artefact| E5
```

Le deuxième DFD détaille la seule promotion autorisée : main, dispatch et même
run. Aucun artefact de PR n'entre automatiquement dans TB5. Les droits OIDC et
d'écriture sont propres aux jobs P6 et P8, pas hérités par les checks réutilisés.
Les sorties de jobs, GitHub et les scripts revus constituent la confiance de ce
laboratoire ; un attaquant qui contrôle main peut aussi modifier les vérifications.

```mermaid
flowchart LR
  E5["E5 Utilisateur local"]
  subgraph TB6["TB6 Hôte de laboratoire"]
    P9["P9 Vérifier provenance avant exécution"]
    subgraph TB7["TB7 Conteneur sans privilèges applicatifs"]
      P10["P10 REST, DTO, service, JPA"]
      D8[("D8 H2 mémoire : tâches")]
      P10 -->|F24 requêtes JPA| D8
      D8 -->|F25 résultats| P10
    end
    D9[("D9 Logs hôte / Docker")]
    P10 -->|F26 erreurs serveur internes| D9
  end
  E5 -->|F23 JAR et identité attendue| P9
  P9 -->|F23 binaire vérifié, lancement par opérateur| P10
  E5 -->|F27 HTTP CRUD via loopback hôte| P10
  P10 -->|F28 DTO / erreurs HTTP génériques| E5
```

H2 n'expose pas ici un serveur réseau distinct. TB7 ne contient pas le daemon
Docker hôte ; ses privilèges restent un risque de TB6. Sans les options runtime
du script, le seul Dockerfile n'impose ni lecture seule, ni quotas, ni loopback.

## 4. Surfaces d'attaque et hypothèses

| Surface | Entrée / capacité de l'adversaire | Frontière et contrôle réel |
|---|---|---|
| Git/PR | Modifier Java, tests, POM, wrapper, scripts, workflow | F2/F5 ; revue nécessaire, SHA d'Actions I ; protection main D |
| Sources externes | Paquet, plugin, outil, transitive ou image malveillante | F6 ; HTTPS, empreintes outils et images I ; CVE ≠ intégrité de tout l'écosystème |
| Runner/build | Maven/plugins et tests exécutent du code, téléchargements réseau | TB3 ; lecture seule du dépôt distant et jobs hébergés I, aucune enclave prouvée |
| Rapport/log | Texte contrôlé par un fichier, dépendance ou exception | F8/F26 ; schémas, expurgation, Gitleaks des JSON I ; logs serveur internes restent à protéger |
| Artefacts/SBOM | Remplacer un JAR, inventaire incomplet, rejouer un vieux payload | F9/F11/F16 ; SHA producteur, couverture, inventaire exact, G05 I |
| Identités privilégiées | Token humain volé, permission job, détournement d'OIDC | F3/F14 ; jobs séparés, SAN exact, SHA attendu I ; 2FA non vérifiée |
| Docker | Image piégée, root, socket hôte, kernel partagé | F6/TB7 ; digest, JRE, UID, runtime durci I/V ; daemon hôte privilégié |
| Utilisateur final | Télécharger sans vérifier ou accepter une identité fournie par l'attaquant | F20–F23 ; procédure G05 I/V, exécution réelle de cette procédure par chacun non imposable |
| API | Création, lecture, modification, suppression et surcharge | F27 ; DTO/JPA/erreurs génériques I, mais aucune authentification ni quota applicatif |

Adversaires considérés : contributeur malveillant, compte mainteneur compromis,
fournisseur ou package compromis, utilisateur local non autorisé, attaquant
capable de substituer un téléchargement, et erreur humaine d'exploitation.
On ne suppose pas que les données de PR deviennent fiables après un scan vert.
On suppose GitHub, les racines Sigstore, l'hôte et la procédure de revue suffisamment
fiables pour évaluer les contrôles ; leur compromission reste dans les risques.

## 5. STRIDE et méthode de cotation

S : usurpation ; T : altération ; R : répudiation ; I : divulgation ; D : déni de
service ; E : élévation de privilèges. Les six catégories s'appliquent à la chaîne
complète, pas seulement à l'API. Les identifiants M01–M12 du modèle initial sont
conservés et étendus pour la consommation du livrable et l'exploitation locale.

Probabilité P : 1 = préconditions fortes ou exposition locale limitée ; 2 = voie
plausible via une contribution, une erreur ou un compte compromis ; 3 = exposition
fréquente et préconditions faibles. Impact I : 1 = effet limité et facilement
récupérable ; 2 = perte de disponibilité/preuves ou données de laboratoire ;
3 = exécution arbitraire, fuite d'identifiants ou compromission de la livraison.
P×I : 1–2 faible, 3–4 moyen, 6–9 élevé. Il n'y a pas de score 5, 7 ou 8 possible.
Ces scores sont des jugements qualitatifs argumentés, pas des fréquences mesurées,
des CVSS ni une preuve d'acceptation du risque. Le résiduel n'applique que les
contrôles I/V, jamais les recommandations F. Les mesures distantes D ne justifient
pas seules une baisse de score.

## 6. Matrice des menaces et risques

| ID / STRIDE | Menace, actifs et flux | P×I initial | Contre-mesures réelles I/V | P×I résiduel et justification |
|---|---|---|---|---|
| M01 S | Compte contributeur/mainteneur usurpé ; A01–A03, F2/F3 | 2×3=6 élevé | Garde dépôt/main/commit, droits par job ; checkouts sans persistance | 2×3=6 élevé : main et dispatch contrôlés par le compte compromis ; 2FA/revue indépendante non prouvées |
| M02 T | Code malveillant ou régression intégrée ; A01, F5 | 2×3=6 élevé | Tests G01, SAST G03, DTO/JPA, scans I/V | 2×3=6 élevé : tests incomplets et défaut logique peuvent passer ; revue humaine indispensable |
| M03 T | Dépendance/plugin ou source externe compromise ; A04, F6 | 3×3=9 élevé | Versions, Trivy, SBOM, empreintes outils, SHA Actions I/V | 2×3=6 élevé : package malveillant sans CVE et transitives Python non intégralement verrouillées |
| M04 T/E | Workflow/script de gate modifié ; A05, F4/F14 | 2×3=6 élevé | Workflows et scripts versionnés, séparation permissions, SHA Actions | 2×3=6 élevé : même dépôt contrôle code et vérificateur ; pas de builder indépendant |
| M05 R | Contestation d'origine ou perte de preuves ; A02/A09/A10, F8/F15 | 2×2=4 moyen | Commit/run et provenance vérifiables, index de preuves I/V | 1×2=2 faible : liens d'origine conservés, mais rétention courte et index local non signé |
| M06 I | Secret commité, conservé dans l'historique ; A03, F2 | 3×3=9 élevé | G02 fichiers/historique, rapports sans valeurs, exception précise I/V | 2×3=6 élevé : secret déjà exposé avant scan, faux négatifs ; révocation reste nécessaire |
| M07 I | Valeur sensible dans logs/JSON ; A03/A09, F8/F26 | 2×3=6 élevé | JSON normalisés, vérification avant upload, réponses HTTP génériques | 1×3=3 moyen : erreurs serveur internes peuvent contenir des détails ; flux de logs hors schémas |
| M08 D | Multiplication des runs ou épuisement CPU/réseau ; A06, F5/F6 | 3×2=6 élevé | Timeouts CI, concurrence, annulation des runs redondants ; release sérialisée | 2×2=4 moyen : ni quotas par contributeur ni disponibilité fournisseurs garantis |
| M09 E | Code de PR obtient des privilèges de publication ; A03/A06, TB3/TB5 | 2×3=6 élevé | Pas de pull_request_target, contents read, pas d'OIDC en CI ; aucun artefact PR promu | 1×3=3 moyen : séparation réduit les chemins directs, plateforme et revue de main restent critiques |
| M10 T/E | Image vulnérable/root, compromission du runtime ; A07, TB7 | 3×3=9 élevé | Base par digest, JRE, G04 OS/Java, UID 10001, cap-drop, readonly/tmpfs I/V | 2×3=6 élevé : CVE restantes, kernel partagé et daemon hôte privilégié ; aucune garantie anti-évasion |
| M11 T | Substitution/rejeu du JAR ou SBOM ; A08–A10, F9/F16 | 2×3=6 élevé | Même run, SHA producteur, inventaire/couverture, huit sujets attestés, G05 I/V | 1×3=3 moyen : substitution rejetée sous hypothèse de plateforme et commit attendus fiables |
| M12 T/E | Gate ignoré, rapport vide assimilé à succès ; A05/A08/A09 | 2×3=6 élevé | needs, échecs obligatoires, validation des rapports/couverture, G05 avant publish | 1×3=3 moyen : erreurs connues fermées ; administrateur peut changer le code ou les règles distantes |
| M13 S/T | Consommateur accepte une autre identité ou commit ; A10/A12, F21/F22 | 2×3=6 élevé | SAN exact, issuer, source/signataire attendus, ref main, runner GitHub I/V | 1×3=3 moyen si procédure appliquée ; sinon 2×3=6, le nom du JAR ne suffit pas |
| M14 S/T/I | Utilisateur local agit sur les tâches d'autrui ; A11, F27 | 2×2=4 moyen | Écoute loopback, données fictives, validation ; pas de contrôle d'accès | 2×2=4 moyen : toute personne pouvant atteindre le port peut lire et modifier les tâches |
| M15 D | API/H2 saturée, liste non bornée, perte au redémarrage ; A11, F27 | 2×2=4 moyen | Limites ressources conteneur et durée des sondes ; H2 mémoire intentionnel | 2×2=4 moyen : pas de pagination, rate limit ou sauvegarde ; quotas ne préservent pas le service |
| M16 R/I | Trace insuffisante d'une opération utilisateur ; A11/A09, F26 | 2×2=4 moyen | Logs d'erreur internes ; traçabilité des builds | 2×2=4 moyen : aucune identité utilisateur ni journal métier d'audit, les builds signés ne couvrent pas les opérations CRUD |

Les scores élevés de M01/M02/M04 restent élevés précisément parce que le modèle
ne crédite pas des protections organisationnelles non démontrées. M03/M06/M10
restent élevés après réduction de P car l'impact d'une compromission est inchangé.
Pour une exposition publique, M14/M15 changeraient de contexte (P et I plus élevés)
et exigeraient une nouvelle évaluation avant tout déploiement.

## 7. Contrôles prioritaires et état

Les priorités suivantes organisent les actions à préserver ou discuter ; elles
n'ajoutent ni seuil ni politique de gate.

| Priorité | Contrôle | État / action |
|---|---|---|
| P0 | Empêcher la promotion de PR et l'exécution de Maven avec OIDC/contents write | I/V : préserver les frontières des jobs, relire toute modification CI/release |
| P0 | G01–G05 fail closed, JAR unique, inventaire et empreintes liés | I/V : tests et scénarios décrits ci-dessous ; aucune exception de critique approuvée |
| P0 | Protéger comptes/main/scripts et décisions de publication | D/F : cinq checks requis déclarés ; faire confirmer par revue 2FA, règles de bypass et revue indépendante, sans les changer ici |
| P0 | Ne pas exposer cette API sans contrôle d'accès | I : périmètre local ; F : concevoir authentification/autorisation et TLS avant éventuel usage réseau ; pas de framework ajouté |
| P1 | Maintenir dépendances, JDK/images et outils par revue des versions/digests | I pour les références fixes ; F pour un calendrier de renouvellement et verrouillage complet des transitives/outils |
| P1 | Préserver confidentialité des logs et réponse aux fuites | I pour JSON/HTTP ; F pour revue régulière des logs, procédure de révocation et accès minimaux aux preuves |
| P1 | Dossier durable de preuves et revue du risque résiduel | I pour index ; F pour archivage expurgé pérenne, approbation du binôme et responsable des risques |
| P2 | Builder indépendant, politique protégée séparément, isolation réseau plus stricte | F : améliorations hors périmètre ; aucun niveau SLSA ni herméticité revendiqué |
| P2 | Disponibilité/usage multiutilisateur et audit métier | F : pagination, quotas applicatifs, stockage durable et journal d'audit à étudier si le périmètre évolue |

## 8. Menaces, gates et scénarios expérimentaux

| Contrôle | Menaces concernées | Preuve ou scénario | Limite de couverture |
|---|---|---|---|
| G01 tests Maven | M02/M12/M15 | S05 : 22 tests/1 échec, puis 21/0 ; Build and test final success | Ne prouve ni sécurité complète ni résistance à la charge |
| G02 Gitleaks | M06/M07 | S02 : détection persistante dans l'historique, puis fichiers/historique propres ; faux positif G02 précisément traité | Un secret réel doit être révoqué, pas simplement retiré ; logs arbitraires pas tous couverts |
| G03 Semgrep CE | M02/M12 | S01 : MD5 détecté selon compte rendu, rapport après présent ; check final success | Rapport avant manquant, visibilité CE limitée et absence d'analyse logique exhaustive |
| G04 Trivy Maven/JAR/SBOM et image | M03/M10/M12 | S03 : 8 CVE dont 2 critiques, blocked puis pass ; S04 : OS 173→113, runtime durci ; checks finaux success | CVE connues seulement ; HIGH/MEDIUM/LOW ne deviennent pas bloquantes par ce document ; runtime est vérifié séparément |
| G05 provenance | M05/M11/M12/M13 | S06 : original vérifié, copie et mauvais commit refusés, original revérifié ; G05 final success | Ne protège pas d'un mainteneur signant volontairement un binaire malveillant au commit autorisé |
| Mesures hors gates | M01/M04/M08/M09/M14/M16 | Permissions/timeouts I, protection main D, loopback/runtime I/V | Aucun des cinq gates ne prouve 2FA, revue humaine, autorisation API ou audit métier |

Liens vers [S01](experiments/S01-semgrep/README.md), [S02](experiments/S02-gitleaks/README.md),
[S03 et sa matrice CVE](experiments/S03-trivy/README.md),
[S04](experiments/S04-docker/README.md), [S05](experiments/S05-maven/README.md),
[S06](experiments/S06-provenance/README.md). Les expériences négatives restent
locales. Les runs finaux success au commit `9caedb2` n'établissent pas l'exécution
distante de chaque scénario négatif.

## 9. Limites, validation et revue

Le code et les règles de vérification résident dans le même dépôt : l'intégrité
SHA/SAN n'est utile qu'avec un commit attendu et un workflow jugés fiables hors
payload. Une attestation n'est ni une preuve d'innocuité, ni une preuve de
reproductibilité ; compilation non hermétique, runner/JDK et certaines transitives
peuvent évoluer. Le SBOM couvre le JAR, pas un inventaire attesté de toute l'image.
L'image est scannée mais non publiée ; les fichiers du payload sont attestés.

La limitation loopback protège de connexions distantes directes, pas des autres
processus locaux ou d'une mauvaise publication Docker. Les restrictions runtime
sont appliquées par les commandes et scripts, pas intégralement par le Dockerfile.
H2 utilise `sa` sans mot de passe uniquement dans cette base mémoire non exposée ;
ce n'est pas une configuration de production. Aucun secret réel ne doit être
utilisé dans les expériences. Les logs internes peuvent contenir des détails
techniques même lorsque les réponses HTTP n'en contiennent pas.

Aucun test d'intrusion, exploit CVE, audit de kernel ou changement distant n'a été
réalisé pour ce document. Les cotations nécessitent revue par le binôme et
réévaluation lors de changement de source externe, permission, workflow, digest,
API exposée ou périmètre de livraison. La publication v1.0.0 reste non démontrée ;
rapport académique, soutenance et approbation du modèle restent distincts.

Sources de méthode : [OWASP Threat Modeling](https://owasp.org/www-community/Threat_Modeling)
et [Microsoft STRIDE](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats).
La conformité documentaire est étayée par ce modèle ; une validation pédagogique
ou une acceptation humaine ne peut être déclarée à la place de l'équipe.

### Vérifications documentaires effectuées

Les neuf rubriques, trois blocs Mermaid, seize lignes de menaces et les liens
locaux ont été contrôlés. Les sous-graphes Mermaid sont équilibrés ; ce contrôle
structurel ne remplace pas un rendu graphique. `mmdc` n'étant pas disponible,
aucun rendu n'est déclaré effectué et aucun outil n'a été installé. G02 fichiers
et historique passe sans détection et son rapport normalisé est validé ;
`git diff --check` passe. Aucun build, scan CVE, test d'intrusion ou changement de
politique n'est nécessaire pour cette rédaction documentaire et n'est revendiqué.
