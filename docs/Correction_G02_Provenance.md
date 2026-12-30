# Correction du faux positif G02 sur la documentation de provenance

## Constat et qualification

Run distant concerné : `52821771629`, job `163509050370` sur
`feature/release-provenance`. Le rapport normalisé indique une détection dans
les fichiers et une dans l'historique, sans erreur d'outil.

La reproduction locale utilise Gitleaks **8.30.1**, la configuration du projet,
`--redact=100`, `--ignore-gitleaks-allow` et un fichier d'ignore vide. Les sorties
brutes des commandes sont retenues ; seules les métadonnées nécessaires ont été
extraites des rapports masqués.

| Champ | Identification |
|---|---|
| Fichier | `docs/Release_Integrite_et_Provenance.md` |
| Emplacement initial | Lignes 194–195 ; début colonne 77, fin colonne 69 |
| Règle | `generic-api-key` |
| Commit historique | `a8a2ce06382835f18514a5afcbcc438d6901bb1e` |
| Nombre de valeurs distinctes | Une : le passage courant et le passage historique sont identiques |
| Qualification | Faux positif confirmé, empreinte SHA-256 publique d'une archive actionlint |

La règle générique rapproche le mot « API », le séparateur deux-points et une
chaîne hexadécimale de forte entropie sur la ligne suivante. Cette chaîne est
l'empreinte de `actionlint_1.7.12_linux_amd64.tar.gz`, pas une clé d'accès ni une
donnée fictive de test. Elle correspond au SHA-256 recalculé de l'archive locale
et au champ `digest` des métadonnées officielles de release conservées lors de
l'installation. Sa valeur n'est pas reproduite dans ce diagnostic.

Sources : [release officielle actionlint](https://github.com/rhysd/actionlint/releases/tag/v1.7.12),
[règle Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks/blob/v8.30.1/config/gitleaks.toml),
[extension des règles et exceptions avec condition AND](https://github.com/gitleaks/gitleaks/blob/v8.30.1/README.md#configuration).

## Correction minimale

1. Reformuler le libellé documentaire pour préciser qu'il s'agit d'une empreinte
   publique issue des métadonnées officielles, sans la présentation ambiguë.
2. Étendre seulement `generic-api-key` dans
   [gitleaks.toml](../security/gitleaks/gitleaks.toml), en héritant de sa détection
   native, avec une exception combinant **AND** : chemin exact du document et
   valeur exacte de cette empreinte, regex ancrées. Le ciblage `secret` porte
   uniquement sur la valeur extraite. Les autres règles restent inchangées.

La reformulation seule ne corrigerait pas l'historique. L'exception précise
s'applique aussi lors de son analyse complète, sans ignorer le commit ni le
fichier entier. Il n'y a ni exclusion globale, ni règle désactivée, ni baseline,
ni suppression par commentaire. Le gate continue de bloquer les autres détections
et les erreurs. Aucun autre contrôle, workflow ou code métier n'est modifié.

**Aucune réécriture d'historique n'est nécessaire pour cette empreinte publique.**
Si un véritable secret est découvert ultérieurement, il faudra d'abord le révoquer
ou le renouveler, puis proposer un nettoyage coordonné de l'historique ; aucune
réécriture ni force-push ne devra être exécutée sans autorisation explicite.

Responsable proposé pour la revue : mainteneur `SalahBoudans`, avec revue du
binôme avant intégration. Cette revue n'est pas déclarée effectuée. Réexaminer
l'exception au plus tard le 31 janvier 2027 et à toute modification de la version,
de l'empreinte ou du chemin documentaire. Cette échéance est documentaire, sans
expiration automatique ajoutée au scanner. Retirer l'exception si elle devient
inutile pour les références historiques analysées.

## Résultats réellement observés

| Validation | Avant | Après correction |
|---|---|---|
| Fichiers, Gitleaks | 1 détection, code 1 | 0 détection, 0 erreur, code 0 |
| Historique `--all --full-history` | 1 détection, code 1 | 0 détection, 0 erreur, code 0 |
| G02 normalisé | findings, code 1 | pass, code 0 |
| Schéma du rapport normalisé | — | Vérification réussie, code 0 |
| Tests existants des scripts | — | 55 tests réussis |

Quatre contrôles supplémentaires ont été exécutés avec le vrai scanner sur des
fichiers temporaires hors dépôt contenant uniquement des empreintes publiques :

- Configuration amont seule et ancien passage : une détection, code 1.
- Configuration corrigée, empreinte et chemin exacts : aucune détection, code 0.
- Même empreinte sous un autre chemin : une détection, code 1.
- Autre empreinte dans le même document : une détection, code 1.

Les quatre résultats attendus sont obtenus. Aucun secret réel ou fictif n'a été
ajouté à la branche. Les fixtures temporaires ne sont pas versionnées.

Commandes de validation exécutées :

```bash
python3 -B scripts/security/scan.py secret-scan
python3 -B scripts/security/scan.py secret-scan --verify-report
python3 -B -m unittest discover -s scripts/security -p 'test_*.py'
git diff --check
```

Le rapport normalisé est `reports/security/secret-scan.json`, ignoré par Git.
Les rapports diagnostiques masqués et le script temporaire des quatre contrôles
sont dans `/tmp/securetask-g02-debug/` ; ne pas publier de rapport brut sans revue.
Maven n'a pas été relancé : seules la documentation et la configuration Gitleaks
ont changé. Les résultats distants restent ceux du run échoué jusqu'à un nouveau
push/run autorisé. Aucun commit, push, merge ou changement distant n'est effectué.
