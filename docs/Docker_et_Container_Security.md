# Docker et sécurité des conteneurs — phase 6

## Architecture et chaîne de confiance

Le Dockerfile runtime copie uniquement le JAR produit et testé par Maven. Il ne
recompile rien : le SHA-256 du JAR est vérifié avant construction, après extraction
de chaque image et à la fin de l'expérience. En CI, l'empreinte de référence et
l'artefact viennent du job `Build and test` du même run. Une empreinte assure
l'intégrité de ce transfert, sans constituer une attestation de provenance.

Les deux bases proviennent de l'[image officielle Eclipse Temurin](https://hub.docker.com/_/eclipse-temurin),
maintenue par Adoptium. Les manifests ont été interrogés avec
`docker buildx imagetools inspect` le 30 décembre 2026. Les références complètes
sont enregistrées dans [base-images.json](../security/container/base-images.json).
Le Dockerfile utilise le digest du manifest **linux/amd64** effectivement vérifié,
distinct de celui de l'index multiarchitecture. Aucun support ARM n'est revendiqué.

| Usage | Base | Digest du manifest linux/amd64 |
|---|---|---|
| S04 initial, local seulement | `eclipse-temurin:21-jdk-jammy` | `sha256:e9208fed15b4bf24c2d8d074c3bc2441b58e9804aaf9ba96e09899d0d3081bb4` |
| Runtime durci | `eclipse-temurin:21-jre-jammy` | `sha256:48841ca9a17ccf207f8dcdb68fb35032e1994620c3a2458868ffbcd5afe9c3ba` |

Le JRE retire le compilateur et les outils du JDK sans changer de distribution.
Un candidat JRE Alpine a été construit, scanné et testé : son rapport contient
54 occurrences paquet/CVE OS, dont 19 HIGH, contre aucune HIGH dans la référence
Ubuntu. Ce candidat plus petit n'a pas été retenu. Les mesures sont conservées
dans la fiche S04 ; aucune vulnérabilité n'a été filtrée pour ce choix.
Les bases restent à mettre à jour régulièrement par changement explicite du
digest, revue et nouvelles analyses ; un digest fixe n'assure pas l'absence de CVE.

## Durcissement

- UID/GID numériques `10001:10001`, sans création de compte ni paquet ajouté.
- `/app` appartient à root et est en mode `0555` ; le JAR est en mode `0444`.
- `.dockerignore` fonctionne en liste d'autorisation. Ni sources, historique Git,
  rapports, configuration locale, ni autres fichiers de `target/` ne sont copiés.
- `ENTRYPOINT` en forme exec : Java est PID 1 et reçoit les signaux d'arrêt.
- `SERVER_ADDRESS=0.0.0.0` permet le routage dans le conteneur. Le port publié
  localement est exclusivement `127.0.0.1`. H2 demeure en mémoire, console désactivée.
- Racine en lecture seule, `/tmp` tmpfs limité à 64 MiB, `noexec,nosuid,nodev`,
  accessible au seul UID 10001 ; capabilities supprimées, `no-new-privileges`.
- Limites runtime : 512 MiB, un CPU et 128 processus. Aucun montage du socket Docker
  dans l'application, aucun mode privilégié, aucun secret transmis.

Ces restrictions sont des options d'exécution ; le Dockerfile seul ne les impose
pas. Le script les applique et vérifie l'inspection du conteneur et `/proc/1/status`.
Voir la [documentation Docker des options runtime](https://docs.docker.com/engine/containers/run/).

## Reproduction locale

Prérequis : Java 21, Docker avec daemon accessible, Python 3.11+, Trivy 0.77.0 et
Gitleaks 8.30.1. Le script existant `scripts/security/install-tools.sh` installe les
versions vérifiées de Trivy et Gitleaks. Les scripts Python n'ajoutent aucune dépendance.

```bash
./mvnw -B clean verify
./mvnw -B org.apache.maven.plugins:maven-dependency-plugin:3.11.0:tree \
  -DoutputType=json -DoutputFile=reports/security/sca/dependency-tree.json
sha256sum target/securetask-0.0.1-SNAPSHOT.jar | cut -d ' ' -f 1 \
  > target/securetask-0.0.1-SNAPSHOT.jar.sha256
python3 -B -m unittest discover -s scripts/security -p 'test_*.py'
python3 -B scripts/security/container_security.py --compare
python3 -B scripts/security/container_security.py --verify-publishable
```

`--compare` est réservé à S04 local. Sans cette option, seule l'image durcie est
construite. Le script crée des tags locaux `securetask-s04-{initial,hardened}:<id>` ;
il ne publie jamais d'image et ne supprime aucun conteneur préexistant. Les
conteneurs créés sont supprimés par identifiant dans des blocs `finally` ; après
une interruption forcée, contrôler les conteneurs de cette expérience avant un
nettoyage ciblé. Aucun `docker system prune` n'est utilisé.

Pour lancer manuellement l'image durcie avec les mêmes restrictions :

```bash
docker build --platform linux/amd64 --pull -t securetask:local .
docker run --rm --name securetask-local --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m,uid=10001,gid=10001,mode=0700 \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  --pids-limit=128 --memory=512m --cpus=1 \
  -p 127.0.0.1:8080:8080 securetask:local
```

Dans un autre terminal : `curl --fail http://127.0.0.1:8080/api/tasks`.
Arrêter ce conteneur avec `docker stop securetask-local`.

## Analyses, couverture et G04

Trivy est exécuté avec `--scanners vuln --pkg-types os,library`, toutes les
sévérités, y compris les vulnérabilités sans correctif. Les bases CVE et Java sont
copiées dans un cache privé puis mises à jour une seule fois. Les deux scans
utilisent `--skip-db-update --skip-java-db-update --offline-scan` et les empreintes
des bases sont vérifiées après chaque scan. Cette utilisation est documentée dans
la [gestion officielle des bases Trivy](https://trivy.dev/docs/latest/configuration/db/).
L'identification Java se fait avec les archives locales et la base Java, sans
résolution réseau de dépendances pendant les scans.

Un rapport doit contenir des paquets OS et Java, et toutes les archives
`BOOT-INF/lib/` attendues selon l'arbre Maven et le JAR. Leur absence n'est jamais
interprétée comme « zéro vulnérabilité ». Onze tests automatisés vérifient la
couverture, l'application de G04 aux deux écosystèmes et la sonde de démarrage.

Le décideur G04 existant est réutilisé : critique corrigible = blocage ; critique
sans correctif = décision de risque nécessaire, donc échec tant qu'elle n'est pas
accordée. Les autres sévérités sont conservées dans les rapports. Une erreur
d'outil, d'intégrité ou de validation renvoie 2 ; un refus G04 renvoie 1.
Le rapport initial S04 est une mesure expérimentale, jamais une livraison.

`trivy config` analyse aussi chaque Dockerfile avec les règles embarquées dans
Trivy 0.77.0 (`--skip-check-update` et cache privé sans bundle externe), identiques
pour les deux fichiers. Les constats de configuration
sont conservés et interprétés séparément : G04 porte sur les CVE, et les propriétés
runtime obligatoires font l'objet de contrôles explicites. L'absence de HEALTHCHECK
embarqué est documentée : la disponibilité est contrôlée depuis l'extérieur via
l'API ; aucun client HTTP ni paquet n'est ajouté à l'image pour ce contrôle.

## Preuves et résultats

Les rapports générés sont dans `reports/security/container/` (ignoré par Git) :
`databases.json`, `{initial,hardened}-trivy.json`, `{initial,hardened}-config.json`,
`{initial,hardened}-summary.json` et `comparison.json`. Les résumés comprennent
l'identifiant de l'image, sa taille selon `docker image inspect` (champ `Size`), l'UID réel, le SHA du
JAR, la base, les composants, les CVE par sévérité et les contrôles runtime.

Les résultats observés et preuves conservées de S04 sont décrits dans
[la fiche expérimentale](experiments/S04-docker/README.md).
Le 30 décembre 2026 : taille 739,37 → 484,56 MiB, paquets OS 149 → 143,
occurrences paquet/CVE OS 173 → 113 (87 MEDIUM, 26 LOW restantes), aucune HIGH
ou CRITICAL et aucune CVE Java détectée ; G04 PASS. Les 21 tests Maven, 35 tests
des scripts et 14 contrôles HTTP du conteneur final passent. Les bases sont
restées identiques pendant la comparaison et les rapports sont publiables selon
le contrôle JSON/Gitleaks. Le workflow est validé localement, pas exécuté sur GitHub.
Un résultat sans CVE signifie uniquement qu'aucune vulnérabilité connue de ces
bases et de cette couverture n'a été détectée. Il ne démontre pas l'absence de
vulnérabilité, son exploitabilité ou la sécurité d'un déploiement Internet.

## Intégration GitHub Actions et limites

`Docker build and scan` attend le succès des quatre jobs existants : `Build and
test`, `SAST (G03)`, `Secret scan (G02)` et `SCA and SBOM (G04)`. Il télécharge
l'artefact du même run, contrôle le SHA-256 fourni par le producteur, construit
uniquement le Dockerfile final et exécute les scans et tests runtime. Timeout :
40 minutes. Les Actions déjà référencées par SHA sont réutilisées ; permissions
`contents: read`, checkout sans identifiants persistants, aucun secret privilégié.

Les rapports JSON disponibles sont vérifiés et analysés par Gitleaks avant leur
archivage, y compris après un refus de gate. Échec du contrôle de publication =
aucun upload. Les journaux bruts des outils restent privés et temporaires ; aucune
sortie arbitraire n'est copiée dans le message d'erreur. L'artefact
`container-security-<run_id>-<run_attempt>` est conservé 7 jours, non approuvé pour
livraison. Aucune image n'est exportée ou publiée dans un registre.

Les contributions exécutent du code non approuvé sur un runner éphémère sans
privilèges distants. Ni les scripts ni les rapports d'une PR ne constituent une
racine de confiance : leur revue reste nécessaire. Le daemon Docker de l'hôte
demeure privilégié ; ces tests sont réservés au poste de laboratoire ou au runner
éphémère, jamais à un hôte de production partagé.

Après autorisation de commit/push et première exécution GitHub :

- Vérifier les cinq checks, notamment le nom exact `Docker build and scan`.
- Vérifier les empreintes, les rapports OS/Java et les tests runtime dans l'artefact.
- Vérifier le comportement sur PR et les scénarios de refus G04 sur une branche de laboratoire.
- Demander l'autorisation avant d'ajouter le nouveau check à la protection de main.
- Prévoir séparément release, publication et provenance ; aucune n'est implémentée ici.
