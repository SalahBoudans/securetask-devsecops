# S06 — Provenance réelle, original et copie altérée

## 1. Description du risque

Un artefact remplacé après validation peut conserver un nom légitime. Un checksum fourni avec lui ne suffit pas si l'ensemble est substitué. Une provenance valide lie des octets à une identité et un commit attendus ; elle ne garantit pas l'absence de défaut applicatif.

## 2. Outil et configuration

GitHub CLI 2.108.0, véritable bundle `/tmp/securetask-g05-debug/attestation/attestation.json` du run **52824585290**, payload sous `payload/`, commit attendu **22da18776f3ba97ebf3cbdec6142f6c0028a8873**. Politique G05 : dépôt fixe, SAN exact de release.yml sur main, issuer GitHub, prédicat SLSA v1, source et signataire au commit attendu, runner GitHub hébergé. Voir [le correctif G05](../../Correction_G05_Provenance.md). Aucun niveau SLSA revendiqué.

## 3. Procédure expérimentale

Contrôler l'inventaire et SHA256SUMS ; vérifier le JAR original par la commande G05 corrigée via API et bundle ; copier le JAR hors payload et ajouter des octets à la copie seulement ; vérifier la copie avec la même politique ; revérifier l'original. Tester également un commit attendu incorrect. La commande complète figure dans le diagnostic G05 ; ajouter `--bundle` seulement pour le diagnostic local, sans fallback automatique dans CI.

## 4. Résultat observé

Vérifications précédemment exécutées lors du diagnostic : API et bundle, huit fichiers PASS, code 0. Copie `modified-local.jar` : refus Sigstore, code 1 ; commit attendu incorrect : refus, code 1, divergence BuildSignerDigest. Les sorties `api-fixed.stdout`, `bundle-fixed.stdout`, `bundle-*.stdout`, `modified.stderr` et `wrong-commit.stderr` ont été consultées. Une nouvelle vérification de l'original est effectuée pendant la consolidation et consignée ci-dessous.

| Fichier | SHA-256 recalculé |
|---|---|
| Original | `d94b4c08bc85c0d152a8d9b5c99d2725c96483e059afd8e80ac5451653ee1d43` |
| Copie `modified-local.jar` | `34e015249a57c60d8c308dc2d76200f2863f43a8be492e728f0816f5f5d62693` |
| SHA256SUMS | `0205edf4e0e3f4c2ee7c18105e56c0fc8de6fbb526273ed829be145a7438be58` |

Une autre copie `s06-modified.jar` existe avec une empreinte différente ; elle n'est pas confondue avec celle du diagnostic. Aucun binaire altéré n'est versionné ou publié.

## 5. Analyse de l’impact

La signature est valide pour les octets originaux et les identités imposées ; l'altération change le digest et n'est pas acceptée. Le refus du mauvais commit prouve aussi le contrôle d'origine attendu, au-delà de la seule intégrité. Le refus de la copie n'est pas assimilé à un simple problème réseau : les vérifications positives entourent l'essai négatif.

## 6. Correction ou mesure préventive

Conserver la vérification fail closed avant publication, les identités indépendantes et le transfert du même JAR. L'incident initial provenait d'options CLI mutuellement exclusives ; le SAN exact est conservé après retrait des options redondantes. Aucun contournement de certificat, de runner ou de commit n'est utilisé.

## 7. Résultat du nouveau test

Original avant : **PASS/code 0** ; copie : **FAIL/code 1** ; commit incorrect : **FAIL/code 1** ; original après : résultat de la revérification ci-dessous. La vérification locale du bundle du run 52824585290 reste distincte de l'exécution distante corrigée : [release 52847961007](https://github.com/SalahBoudans/securetask-devsecops/actions/runs/52847961007), G05 success au commit `9caedb2`, publication skipped. Le run historique 52824585290 reste en échec malgré son attestation valide.


Revérification finale réelle pendant cette consolidation : **code 0**, une
attestation vérifiée via le bundle, avec toute la politique G05. La sortie JSON
est conservée dans `/tmp/securetask-g05-debug/final-original-recheck.stdout` et
indexée par empreinte. La séquence original PASS → copie FAIL → original PASS
est donc constatée ; aucun JAR n'a été publié.
