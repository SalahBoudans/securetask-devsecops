# S02 — Gitleaks, fichiers et historique locaux

## 1. Description du risque

Une valeur sensible retirée d'un fichier peut rester récupérable dans Git. Le scénario utilise exclusivement une valeur entièrement fictive, sans reproduire celle-ci dans la documentation.

## 2. Outil et configuration

Gitleaks 8.30.1 ; scans `dir` et `git --log-opts='--all --full-history'`, `--redact=100`, configuration versionnée, fichier d'ignore vide, commentaires d'exclusion ignorés. G02 bloque les détections et les erreurs.

## 3. Procédure expérimentale

Le mainteneur a introduit un secret fictif dans le laboratoire puis supprimé le fichier. Un scan fichiers/historique a été enregistré. Le laboratoire seul a ensuite été ramené à un historique accessible propre, puis rescanné. Les commandes exactes de remise à zéro et les anciens commits ne figurent pas dans les preuves disponibles ; aucune procédure destructive n'est rejouée ici et aucun historique du dépôt principal n'est réécrit.

## 4. Résultat observé

`~/Bureau/SecureTask-Livrables/scenarios/S02/before.json` : fichiers 0 détection/code 0 ; historique 1 détection/code 1, aucune erreur ; statut global `findings`. `after.json` : fichiers et historique 0 détection/code 0, statut `pass`. Ces deux JSON normalisés ont été lus sans exposer de valeur. Aucun secret réel ni valeur fictive n'est publié dans les fiches.

## 5. Analyse de l’impact

La suppression du fichier ne suffit pas. Un scan de l'historique accessible ne garantit pas l'effacement des copies, reflogs ou clones externes. En cas de véritable secret, révocation/rotation prioritaire, puis traitement coordonné de l'historique après autorisation.

## 6. Correction ou mesure préventive

Retour à un historique accessible propre uniquement dans le laboratoire. Conserver les deux scans et le comportement fail closed. Ne pas employer cette expérience comme preuve de nettoyage de toutes les copies d'un dépôt.

## 7. Résultat du nouveau test

Après correction : **0 détection fichiers et historique, code 0**, attesté par `after.json`. La séquence est locale ; aucun run GitHub négatif de ce scénario n'est identifié. Le check G02 final est réussi sur GitHub.
