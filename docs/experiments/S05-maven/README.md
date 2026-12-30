# S05 — Maven et échec contrôlé des tests

## 1. Description du risque

Livrer malgré des tests en échec peut diffuser une régression. G01 doit refuser le build lorsque le test expérimental échoue.

## 2. Outil et configuration

Java 21, Maven Wrapper 3.10.2, Spring Boot 4.2.1, Surefire. Commande expérimentale : `./mvnw -B clean verify`. Aucun `continue-on-error` dans le build obligatoire.

## 3. Procédure expérimentale

Dans le laboratoire isolé, ajout d'un test `com.securetask.LabFailureTest` provoquant un échec, build, conservation des XML Surefire ; suppression du test expérimental, nouveau build et conservation des XML après. Aucun test volontairement défaillant n'est copié dans le dépôt principal.

## 4. Résultat observé

Les XML `~/Bureau/SecureTask-Livrables/scenarios/S05/before/TEST-*.xml` totalisent **22 tests, 1 échec, 0 erreur, 0 ignoré**. Après : **21 tests, 0 échec, 0 erreur, 0 ignoré**. `BUILD FAILURE`/code 1 puis `BUILD SUCCESS`/code 0 sont rapportés par le mainteneur ; les journaux Maven et fichiers de codes retour de ce scénario ne sont pas présents dans ces dossiers. Les XML corroborent les compteurs et le test en échec.

## 5. Analyse de l’impact

Le test prouve le refus d'un échec JUnit dans le laboratoire. Il ne démontre pas à lui seul le comportement distant de tous les gates ou la couverture exhaustive des exigences fonctionnelles.

## 6. Correction ou mesure préventive

Suppression du seul test expérimental ; conservation des tests applicatifs et du blocage Maven. Aucun contournement de G01.

## 7. Résultat du nouveau test

**21 tests réussis**, corroborés par les XML après correction ; BUILD SUCCESS/code 0 selon le compte rendu. Le succès distant de Build and test est confirmé séparément par les deux runs finaux au commit `9caedb2`.
