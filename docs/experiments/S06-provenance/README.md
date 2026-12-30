# S06 — Original attesté, copie altérée, original inchangé

État : **préparé, non exécuté**. Aucun JAR attesté par le nouveau workflow n'a été
produit pendant cette intervention. Les tests unitaires ne remplacent pas cette
expérience distante. Ne jamais publier la copie modifiée.

## Préparation

Après autorisation et premier run `release.yml` sur main avec `publish=false`,
relever son URL, commit, run ID, tentative, version de `gh` et empreinte du manifeste
produite par `prepare`. Télécharger `release-payload-<RUN_ID>-<ATTEMPT>` dans un
nouveau répertoire temporaire, comme décrit dans
[la procédure de release](../../Release_Integrite_et_Provenance.md).
Choisir le commit attendu depuis la revue de main, sans le lire depuis le payload.
Exécuter d'abord `release.py verify` sur le payload complet avec ces valeurs.

## Expérience locale, aucune publication

Dans le dépôt de confiance contenant le script revu, adapter les deux valeurs :

```bash
EXPECTED_COMMIT='<SHA complet main approuvé>'
ORIGINAL='/tmp/securetask-release-verified/securetask-0.0.1-SNAPSHOT.jar'
S06_DIR=$(mktemp -d /tmp/securetask-s06.XXXXXX)
sha256sum "$ORIGINAL" > "$S06_DIR/original-before.sha256"

python3 -B scripts/security/release.py verify-file \
  --expected-commit "$EXPECTED_COMMIT" --file "$ORIGINAL" \
  > "$S06_DIR/01-original.log" 2>&1
# Continuer uniquement si le code retour est 0.

cp -- "$ORIGINAL" "$S06_DIR/modified.jar"
python3 - "$S06_DIR/modified.jar" <<'PY'
from pathlib import Path
import sys
with Path(sys.argv[1]).open('ab') as stream:
    stream.write(b'\nS06-local-mutation\n')
PY

if python3 -B scripts/security/release.py verify-file \
  --expected-commit "$EXPECTED_COMMIT" --file "$S06_DIR/modified.jar" \
  > "$S06_DIR/02-modified.log" 2>&1; then
  echo 'S06 ECHEC : copie modifiée acceptée'
  exit 1
fi

python3 -B scripts/security/release.py verify-file \
  --expected-commit "$EXPECTED_COMMIT" --file "$ORIGINAL" \
  > "$S06_DIR/03-original.log" 2>&1
# Continuer uniquement si le code retour est 0.
sha256sum --check "$S06_DIR/original-before.sha256"
sha256sum "$S06_DIR/modified.jar" > "$S06_DIR/modified.sha256"
```

Exécuter ces commandes dans un shell avec `set -euo pipefail` pour arrêter au
premier échec inattendu. Le rejet de la copie doit être interprété : une panne
réseau ou un problème d'authentification n'est pas une démonstration suffisante
d'altération détectée. Les deux vérifications positives de l'original et les
empreintes distinctes sont nécessaires ; si un outil rencontre une erreur,
répéter lorsque le service fonctionne et conserver les résultats réels.

## Preuves à compléter après exécution

| Mesure | Résultat actuel |
|---|---|
| URL du run et commit approuvé | À relever |
| SHA-256 du JAR original et du manifeste | À relever |
| Vérification originale avant | Non exécutée |
| SHA-256 de la copie altérée | À relever, doit différer |
| Vérification de la copie | Non exécutée, refus attendu |
| Vérification originale après | Non exécutée |
| Original inchangé | À vérifier par `sha256sum --check` |

Conserver les codes retour, versions, dates, politique appliquée et journaux
expurgés. Ne pas joindre le JAR modifié à une release ni le copier dans le payload.
