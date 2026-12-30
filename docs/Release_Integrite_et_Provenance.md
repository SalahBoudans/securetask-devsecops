# Release, intégrité et provenance — phase 7

## Chaîne de confiance

Le workflow [release.yml](../.github/workflows/release.yml) accepte uniquement un
`workflow_dispatch` sur `refs/heads/main`, dans `SalahBoudans/securetask-devsecops`.
Le mainteneur fournit le commit complet attendu, vérifié contre `github.sha`.
Cette valeur doit être choisie après revue, indépendamment des fichiers téléchargés.
Une exécution sur une autre branche ne passe pas le contrôle source.

Le workflow appelle [ci.yml](../.github/workflows/ci.yml) par référence locale :
GitHub utilise le workflow du même commit. Ses cinq jobs restent inchangés dans
leur nom et leur politique : Build and test, SAST (G03), Secret scan (G02),
SCA and SBOM (G04), Docker build and scan. Le succès de l'appel exige leur succès.
Ils s'exécutent de nouveau pour ce run de release ; aucun résultat historique ni
artefact de PR n'est promu. Maven construit une seule fois le JAR. SCA, SBOM et
Docker consomment ce même JAR, lié par le SHA-256 du producteur.

`prepare` récupère uniquement les artefacts nommés de ce run et de sa tentative.
Il vérifie les gates, le succès du runtime, les liens SHA-256 JAR/SBOM/rapports,
puis prépare huit fichiers :

- `securetask-0.0.1-SNAPSHOT.jar` : binaire validé, sans reconstruction ni renommage.
- `sbom.cdx.json`, `g04.json`, `container.json`, `sast.json`, `secret-scan.json` :
  SBOM et synthèses des contrôles ; les rapports détaillés et JUnit restent dans
  les artefacts de CI du même run, conservés sept jours.
- `release.json` : version académique `v1.0.0`, dépôt, commit, référence, workflow,
  run, tentative et empreinte du JAR.
- `SHA256SUMS` : empreintes de chacun des sept autres fichiers.

Le SHA-256 de `SHA256SUMS` passe par une sortie du job producteur. Chaque job
consommateur vérifie cette empreinte, l'inventaire exact et les empreintes des
fichiers. Doublons, liens symboliques, traversées de chemins, fichiers manquants
ou supplémentaires bloquent. Les rapports sélectionnés ont déjà passé les
contrôles de publication des jobs de CI. Les identifiants de run et les champs
ajoutés sont contraints ; aucune sortie brute d'un outil n'est incluse.

Le POM conserve `0.0.1-SNAPSHOT` : `v1.0.0` désigne ici la livraison académique,
pas une nouvelle version Maven. Modifier ultérieurement la version Maven exigera
un nouveau build et toutes les validations, avant attestation.

## Attestation et permissions

Seul le job `attest` reçoit `contents: read`, `id-token: write` et
`attestations: write`. Il vérifie les empreintes avant et après signature et
atteste les huit fichiers, y compris le manifeste. Aucun Maven, JAR ou conteneur
n'est exécuté dans ce job. Les checks tournent sur des runners séparés sans ces
permissions. Les checkouts de release ciblent explicitement `github.sha` et
désactivent la persistance des identifiants.

L'action officielle [actions/attest v4.2.2](https://github.com/actions/attest/releases/tag/v4.2.2)
est fixée à `1e69f48acb82d1966a394da916b4c1698aa569d6`. Le 30 décembre 2026,
`releases/latest`, puis `git/ref/tags/v4.2.2` de l'API officielle ont été consultés :
le tag pointe directement sur ce commit. Son manifeste `action.yml`, également
lu au SHA, déclare Node 24 et les entrées utilisées. Les autres Actions reprennent
les SHA déjà vérifiés de CI. La référence locale du workflow réutilisable est
résolue par GitHub au commit de l'appelant.

L'action génère son prédicat SLSA Build Provenance par défaut, sans prédicat
personnalisé ni découverte implicite de fichiers. Aucun registre n'est utilisé.
Le bundle est conservé dans `release-attestation-<run_id>-<run_attempt>` sept jours.
L'attestation est également enregistrée auprès de GitHub. **Même avec
`publish=false`, un déclenchement crée des attestations et des artefacts distants** :
il nécessite donc une autorisation préalable et n'a pas été exécuté ici.

SHA-256 détecte une modification relativement à une empreinte de confiance ;
un fichier et son checksum remplacés ensemble ne prouvent aucune origine.
La signature lie les octets à une identité vérifiée. L'attestation ajoute une
déclaration de provenance à ces octets. OIDC fournit une identité de workflow à
courte durée de vie ; l'infrastructure Sigstore permet la signature keyless,
les certificats et la vérification des preuves de transparence. Aucun PAT ni clé
privée permanente n'est ajouté. Cosign est un autre client de l'écosystème Sigstore ;
il n'est pas requis ici, GitHub CLI vérifie les attestations. SLSA définit le format
et des exigences de chaîne de construction. **Aucun niveau SLSA n'est revendiqué** :
les scripts et le workflow sont maintenus dans le même dépôt que l'application,
et la provenance n'est pas une preuve indépendante de l'absence de vulnérabilité.

Sources officielles : [GitHub Artifact Attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations),
[options de vérification GitHub CLI](https://cli.github.com/manual/gh_attestation_verify),
[manifeste immuable de l'action](https://github.com/actions/attest/blob/1e69f48acb82d1966a394da916b4c1698aa569d6/action.yml).

## Politique G05

[scripts/security/release.py](../scripts/security/release.py) délègue la validation
cryptographique à `gh attestation verify`. Il impose pour chaque fichier :

| Propriété | Valeur exigée indépendamment de l'artefact |
|---|---|
| Dépôt source et signataire | `SalahBoudans/securetask-devsecops` |
| Workflow signataire | `SalahBoudans/securetask-devsecops/.github/workflows/release.yml` |
| SAN exact | `https://github.com/SalahBoudans/securetask-devsecops/.github/workflows/release.yml@refs/heads/main` |
| Issuer OIDC | `https://token.actions.githubusercontent.com` |
| Prédicat | `https://slsa.dev/provenance/v1` |
| Référence source | `refs/heads/main` |
| Source et workflow signataire | Commit complet attendu fourni par le mainteneur |
| Runner | GitHub hébergé (`--deny-self-hosted-runners`) |
| Sujet | SHA-256 réel du fichier, contrôlé avant et après vérification |

La recherche utilise l'API GitHub, sans `--bundle`, pour rattacher aussi le nom
actuel du dépôt aux attestations. Le bundle reste une preuve conservée, pas un
remplacement silencieux de cette politique. Le résultat doit être un JSON non
vide contenant un sujet et un prédicat cohérents ; un simple code zéro ne suffit
pas. Aucune identité n'est extraite du prédicat pour devenir une valeur attendue.

Absence de preuve, refus cryptographique, identité incorrecte, commande absente,
option non supportée, timeout ou JSON invalide bloquent avec un code 2. Les
messages indiquent le mode et, lorsque possible, une cause fixe ; aucune sortie
brute de CLI/certificat ni exception détaillée n'est journalisée.
Le job G05 a seulement `contents: read` et `attestations: read`. Son token éphémère
est passé à la seule étape de vérification. La CLI incluse dans le runner est
utilisée, sa version est journalisée ; ses options sont fail closed. Localement,
les options ont été vérifiées avec **gh 2.108.0**. La version du runner reste à
relever au premier run et n'est pas figée par ce projet.

## Déclenchement et publication après autorisation

Après revue, autorisation de commit/push/merge et présence du workflow sur main,
choisir le SHA complet du commit main approuvé et le conserver hors des artefacts :

```bash
EXPECTED_COMMIT='<SHA complet de main approuvé>'
gh workflow run release.yml --repo SalahBoudans/securetask-devsecops \
  --ref main -f expected_commit="$EXPECTED_COMMIT" -F publish=false
gh run list --repo SalahBoudans/securetask-devsecops --workflow release.yml
```

Ce premier run crée les attestations sans tag ni GitHub Release. Examiner le
succès des cinq contrôles, les empreintes, le bundle et G05. Télécharger le payload
attesté, avec l'identifiant et la tentative de ce run :

```bash
gh run download <RUN_ID> --repo SalahBoudans/securetask-devsecops \
  --name release-payload-<RUN_ID>-<ATTEMPT> --dir /tmp/securetask-release-verified
python3 -B scripts/security/release.py verify \
  --directory /tmp/securetask-release-verified --expected-commit "$EXPECTED_COMMIT" \
  --expected-manifest '<SHA256SUMS SHA-256 relevé dans la sortie prepare>'
```

Pour un JAR seul, la politique complète reste appliquée :

```bash
python3 -B scripts/security/release.py verify-file \
  --file /tmp/securetask-release-verified/securetask-0.0.1-SNAPSHOT.jar \
  --expected-commit "$EXPECTED_COMMIT"
```

**Après autorisation explicite de publication seulement**, relancer le workflow
avec `-F publish=true` et le commit main attendu. Cette nouvelle exécution refait
les cinq contrôles, construit son propre JAR une seule fois, l'atteste et applique
G05. Elle ne promeut pas le payload d'un ancien run. Le seul job `publish`, après
succès de G05, reçoit `contents: write`, vérifie de nouveau les empreintes et crée
`v1.0.0` au commit attendu avec les huit fichiers. Un tag existant ou une erreur de
lecture de tag bloque ; aucune option d'écrasement d'assets n'est employée.
Aucun droit OIDC n'est accordé à ce job. La concurrence sérialise les releases
sans annuler un run en cours. Les notes préparées sont dans
[release-v1.0.0.md](release-v1.0.0.md).

## Validation locale et limites

Les tests de politique simulent les réponses CLI pour tester les refus ; ils ne
constituent pas une vérification cryptographique réelle. Les résultats de la
validation locale sont consignés ci-dessous après exécution. L'expérience
[S06](experiments/S06-provenance/README.md) reste à exécuter sur un JAR effectivement
attesté. Aucun workflow distant, aucune attestation, aucun tag ni aucune release
n'a été créé pendant cette intervention.

La protection de main, la revue des workflows/scripts, les accès mainteneur et
les politiques GitHub restent des racines de confiance. Les cinq checks existants
sont conservés ; aucun paramètre distant n'est modifié. Les checks réutilisés dans
un run de release apparaîtront sous le préfixe de l'appelant : vérifier leurs noms
réels sans modifier les cinq noms de la CI habituelle. Ne pas rendre le workflow
manuel obligatoire sur toutes les PR. Le premier run doit confirmer les permissions,
l'identité du certificat, les transferts et la disponibilité du service Sigstore.

### Résultats observés le 30 décembre 2026

- `./mvnw -B clean verify` : **BUILD SUCCESS**, 21 tests, aucun échec/erreur,
  aucun test ignoré. Premier essai bloqué par le bac à sable sur les verrous
  `~/.m2`, puis relance avec accès au cache Maven réussie.
- JAR généré : `target/securetask-0.0.1-SNAPSHOT.jar`, SHA-256
  `d94b4c08bc85c0d152a8d9b5c99d2725c96483e059afd8e80ac5451653ee1d43`.
- `python3 -B -m unittest discover -s scripts/security -p 'test_*.py'` :
  **55 tests réussis**, dont 20 nouveaux tests release/G05. Identités indépendantes,
  commit, garde main/dispatch, preuves manquantes, SBOM divergent, mutation,
  manifeste, inventaire, timeout et réponses CLI invalides sont couverts.
- `python3 -B scripts/security/scan.py sast` : PASS, zéro constat.
- `python3 -B scripts/security/scan.py secret-scan` : PASS, zéro constat,
  fichiers et historique. Les rapports restent locaux et ignorés par Git.
- Les deux YAML sont analysés avec PyYAML 6.0.1 ; la syntaxe Python est analysée
  avec `ast.parse`. `git diff --check` passe.
- `actionlint 1.7.12 .github/workflows/ci.yml .github/workflows/release.yml` :
  code 0, aucun diagnostic. L'exécutable temporaire provient de la
  [release officielle](https://github.com/rhysd/actionlint/releases/tag/v1.7.12) ;
  Empreinte SHA-256 publique de l'archive linux/amd64, vérifiée dans les métadonnées officielles :
  `8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8`.
  Deux téléchargements partiels ont expiré ; la reprise a terminé et aucune
  archive incomplète n'a été exécutée. Aucun outil n'est ajouté au dépôt.
- Un appel local de `guard` avec la référence feature et un commit complet valide
  est refusé avec code 2 et `unauthorized source reference`.

Les scans SCA et Docker n'ont pas été rejoués localement dans cette phase : ni les
sources métier, ni le POM, ni le Dockerfile n'ont changé. Ils restent obligatoires
et seront rejoués dans chaque run de release. Les tests de G05 n'ont ni produit ni
vérifié de signature distante ; le résultat réel d'attestation reste **à établir**.
Un rerun partiel peut manquer d'artefacts portant la même tentative : dans ce cas
le workflow bloque ; relancer un run complet, sans contourner les contrôles.

### Actions restantes

- [ ] Revue et autorisation avant commit, push et intégration sur main.
- [ ] Autorisation de déclenchement puis premier run manuel `publish=false`.
- [ ] Confirmer les cinq contrôles, les permissions, les empreintes et le SAN réel.
- [ ] Vérifier le payload téléchargé avec G05 et exécuter S06 ; consigner les preuves.
- [ ] Autorisation distincte de publication, puis run `publish=true` au commit main approuvé.
- [ ] Vérifier le tag v1.0.0, les assets et leur provenance après publication réelle.

## Correctif G05 après la première attestation réelle

Le run `52824585290` a produit une attestation, mais la vérification a échoué
avant traitement cryptographique : le script cumulait des options d'identité
mutuellement exclusives de GitHub CLI. Le correctif conserve le SAN exact via
`--cert-identity` (dépôt, workflow et référence du signataire) avec `--repo`,
les deux commits attendus, l'issuer, le prédicat et le refus des runners
self-hosted. Il retire les seules options redondantes `--signer-repo` et
`--signer-workflow`. Aucun contrôle d'identité n'est supprimé.
Voir [le diagnostic G05 et les résultats cryptographiques réels](Correction_G05_Provenance.md).
Les mentions « non exécuté » plus haut décrivent la validation initiale ; elles
ne remplacent pas les résultats de cette intervention ultérieure.
