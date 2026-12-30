# Correction de la vérification G05

## Incident et cause racine

Run : `52824585290`, job : `163520496448`, commit source attendu fourni par le
mainteneur : `22da18776f3ba97ebf3cbdec6142f6c0028a8873`.
Le travail local est effectué sur la branche déjà active
`fix/g05-provenance-verification`, sans changement de branche ni opération Git
écrivant l'historique. Les métadonnées API confirment le commit et l'échec de
l'étape `Verify every subject against independent provenance policy`.

La commande originale de `release.py` cumulait `--cert-identity`, `--signer-repo`
et `--signer-workflow`. Reproduction exacte avec GitHub CLI local **2.108.0** :
code 1, tant en mode API qu'en ajoutant le bundle. Le message réel est :

```text
if any flags in the group [cert-identity cert-identity-regex signer-repo signer-workflow] are set none of the others can be; [cert-identity signer-repo signer-workflow] were all set
```

La validation des arguments échoue avant toute vérification cryptographique.
Le script remplaçait cette erreur par un message trop général. Les tests
simulaient la CLI et exigeaient à tort toutes ces options simultanément.

Ce n'est pas une incompatibilité entre la version runner **2.106.0** et la version
locale **2.108.0** : les sources officielles des deux versions déclarent
`MarkFlagsMutuallyExclusive` pour ces quatre options :
[2.106.0](https://github.com/cli/cli/blob/v2.106.0/pkg/cmd/attestation/verify/verify.go#L238),
[2.108.0](https://github.com/cli/cli/blob/v2.108.0/pkg/cmd/attestation/verify/verify.go#L238).
Le binaire 2.106.0 n'a pas été exécuté localement.

## Empreintes et commande corrigée

Les huit fichiers attendus sont présents, sans fichier supplémentaire ni symlink.
Les sept empreintes du manifeste correspondent aux fichiers. Empreintes relevées :

- JAR : `d94b4c08bc85c0d152a8d9b5c99d2725c96483e059afd8e80ac5451653ee1d43`.
- Manifeste : `0205edf4e0e3f4c2ee7c18105e56c0fc8de6fbb526273ed829be145a7438be58`.

Le digest du manifeste a d'abord été calculé sur le payload fourni : cela seul
ne démontre pas l'authenticité. Sa vérification cryptographique comme sujet de
l'attestation apporte ensuite cette liaison. La récupération des logs complets
avec `gh run view --log` a échoué sur l'accès au stockage Azure des logs ; aucune
comparaison avec une sortie producteur absente n'est revendiquée.

La correction minimale retire les seules options redondantes `--signer-repo` et
`--signer-workflow`. Le SAN exact conserve le dépôt, le workflow et la référence
signataires. Tous les autres contrôles restent explicites et indépendants du
payload :

```bash
EXPECTED_COMMIT=22da18776f3ba97ebf3cbdec6142f6c0028a8873
gh attestation verify \
  /tmp/securetask-g05-debug/payload/securetask-0.0.1-SNAPSHOT.jar \
  --hostname github.com --repo SalahBoudans/securetask-devsecops \
  --cert-identity 'https://github.com/SalahBoudans/securetask-devsecops/.github/workflows/release.yml@refs/heads/main' \
  --cert-oidc-issuer https://token.actions.githubusercontent.com \
  --predicate-type https://slsa.dev/provenance/v1 \
  --source-ref refs/heads/main --source-digest "$EXPECTED_COMMIT" \
  --signer-digest "$EXPECTED_COMMIT" --deny-self-hosted-runners \
  --digest-alg sha256 --format json
```

Pour le diagnostic via bundle, la même commande a été exécutée avec :

```bash
--bundle /tmp/securetask-g05-debug/attestation/attestation.json
```

Le workflow conserve la vérification API ; aucun fallback automatique vers le
bundle n'est ajouté. La vérification par bundle seule ne démontre pas l'identité
actuelle du dépôt après un éventuel renommage. Aucun custom trust root ni
contournement du contrôle des certificats n'est employé.

## Diagnostic sécurisé et tests

`release.py` classe les erreurs connues avec des messages fixes : options
incompatibles, option absente de la version CLI, initialisation Sigstore,
authentification/permissions API, absence d'attestation. Les autres refus restent
bloquants et invitent à examiner la CLI en privé. Une CLI manquante et un timeout
ont aussi des messages explicites. Aucune chaîne brute issue de stderr, aucun
certificat arbitraire ni exception contenant des données n'est recopié dans CI.

Les nouveaux tests vérifient l'exclusivité des options d'identité, les diagnostics
et l'absence de fuite de texte arbitraire, ainsi que le cas d'une CLI manquante.
La commande corrigée a également été exécutée contre les attestations réelles,
en dehors des tests simulés. Le contrôle de timeout est adapté
au diagnostic explicite. Les contrôles préexistants de commit, SAN exact,
issuer, prédicat, source main, runner, sujet et intégrité restent testés.

## Résultats réellement observés

Les premières tentatives dans le bac à sable réseau ont échoué sur l'initialisation
des vérificateurs Sigstore. Elles ont été répétées avec accès réseau et au cache
de confiance standard autorisé. Cette limite locale est distincte de la cause
racine distante ; aucune erreur n'a été ignorée pour déclarer un succès.

Avec accès réseau, le JAR réel a été vérifié cryptographiquement via API **et**
bundle : code 0 dans les deux cas, une attestation vérifiée. Le certificat
vérifié contient :

| Propriété | Valeur vérifiée |
|---|---|
| SAN | URL exacte de `release.yml@refs/heads/main` du dépôt attendu |
| Issuer | `https://token.actions.githubusercontent.com` |
| Source et signataire | `22da18776f3ba97ebf3cbdec6142f6c0028a8873` |
| Référence source | `refs/heads/main` |
| Runner | `github-hosted` |
| Déclenchement | `workflow_dispatch` |
| Invocation | Run `52824585290`, tentative 1 |
| Prédicat | `https://slsa.dev/provenance/v1` |
| Sujets de la déclaration vérifiée | Huit |

Les résultats JSON et diagnostics locaux sont conservés dans
`/tmp/securetask-g05-debug/`, hors Git. La simple lecture du bundle n'a pas été
présentée comme une validation cryptographique.

Tests et contrôles locaux : **58 tests Python réussis**, actionlint **1.7.12**
sans diagnostic sur les deux workflows, `git diff --check` réussi. Aucun workflow
n'a été modifié. Maven n'a pas été relancé : le correctif concerne le vérificateur
Python et ses tests, sans modification applicative ni dépendance.

Aucun nouveau run GitHub, commit, push, merge, tag ou publication n'a été effectué.
Après revue et autorisation d'intégration, un nouveau run complet sur main doit
confirmer le correctif avec la CLI du runner. Le run historique reste en échec.

### Vérification complète des artefacts et refus réels

`release.gate` corrigé a vérifié les huit fichiers via API : **PASS**, sans erreur.
Chaque fichier a ensuite été vérifié contre le bundle fourni : **8/8 PASS**,
code 0 pour chaque commande. L'inventaire et les checksums sont vérifiés avant
et après G05. Le manifeste est donc lui-même un sujet cryptographiquement vérifié.

Deux essais négatifs ont été exécutés contre le bundle réel, avec la politique
complète conservée :

- Copie du JAR sous `/tmp/securetask-g05-debug/modified-local.jar`, altérée par
  ajout d'octets : code 1, aucun résultat de vérification accepté.
- JAR original avec commit source/signataire attendu incorrect : code 1,
  divergence du `BuildSignerDigest` explicitement signalée par CLI.

Le SHA-256 du JAR original reste identique après ces essais. Aucune copie altérée
n'a été publiée. G02 a été relancé : fichiers et historique PASS, zéro détection,
rapport normalisé validé. Les fixtures des tests unitaires restent simulées ;
les résultats cryptographiques ci-dessus proviennent des commandes CLI réelles.


État ultérieur : la [validation finale](Validation_Finale.md) confirme le succès
réel du run corrigé `52847961007` sur main au commit `9caedb2`, avec publication
skipped. Le diagnostic ci-dessus conserve les résultats de l'incident historique.
