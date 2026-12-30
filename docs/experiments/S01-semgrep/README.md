# S01 — Semgrep, expérimentation locale

## 1. Description du risque

Un algorithme de hachage inadapté dans du code de sécurité peut compromettre les garanties attendues. Ce scénario teste la détection statique d'un usage MD5 dans une classe expérimentale ; il ne recherche ni collision ni contournement cryptographique.

## 2. Outil et configuration

Semgrep CE 1.190.0, configuration versionnée du laboratoire, règle `use-of-md5`, `--error`, `--strict`, `--disable-nosem`, métriques désactivées. Voir [la configuration SAST](../../SAST_et_Secret_Scanning.md).

## 3. Procédure expérimentale

Dans le dépôt isolé `~/Bureau/SecureTask-Lab/securetask/`, le mainteneur a introduit MD5 dans une classe expérimentale, exécuté `python3 -B scripts/security/scan.py sast`, remplacé MD5 par SHA-256 puis relancé le scan. Aucun code expérimental n'est ajouté au dépôt principal pendant cette consolidation.

## 4. Résultat observé

Avant : **1 détection, code 1**, selon le compte rendu fourni par le mainteneur. Le rapport initial n'a pas été retrouvé dans les répertoires de preuves consultés : son RuleID et sa localisation ne sont pas certifiés par un rapport avant conservé. Après : le rapport local `reports/security/sast.json` du laboratoire est vérifié : `pass`, 14 fichiers analysés, 0 détection, 0 erreur, code de scan 0. Il ne s'agit pas d'un run GitHub de ce scénario.

## 5. Analyse de l’impact

La règle signale une pratique dangereuse, pas une preuve d'exploitation. Le résultat nul après correction ne garantit pas l'absence d'autres défauts. SHA-256 n'est pas à lui seul une fonction de stockage de mots de passe.

## 6. Correction ou mesure préventive

Remplacer l'usage expérimental MD5 par SHA-256 et conserver les règles bloquantes. Aucun assouplissement de G03.

## 7. Résultat du nouveau test

**0 détection, code 0**, confirmé par le rapport après correction. La séquence avant/après est déclarée réalisée par le mainteneur, mais la preuve initiale reste à joindre. La CI finale [52847950294](https://github.com/SalahBoudans/securetask-devsecops/actions/runs/52847950294) confirme séparément le succès du check SAST sur le code intégré.
