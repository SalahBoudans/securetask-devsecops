#!/usr/bin/env bash
# Ubuntu 24.04 x86_64, Python 3.12. Install only the requested scanner.
set -euo pipefail
umask 077
: "${RUNNER_TEMP:?Set RUNNER_TEMP to a temporary installation directory}"
: "${GITHUB_PATH:?Set GITHUB_PATH to the file receiving executable paths}"

case "${1:-}" in
  semgrep)
    wheel='semgrep-1.190.0-cp310.cp311.cp312.cp313.cp314.cp315.py310.py311.py312.py313.py314.py315-none-manylinux_2_34_x86_64.whl'
    curl --fail --silent --show-error --location --retry 3 \
      "https://files.pythonhosted.org/packages/3f/42/7f8434f18c4a915ef59b444d074ad8a57cbec65d45df284f21654f94789d/$wheel" \
      --output "$RUNNER_TEMP/$wheel"
    printf '%s  %s\n' '6a93bd55b979c9bbb9297bc30d6df287e38ddb77fc4102ea03247075d751cadb' "$RUNNER_TEMP/$wheel" | sha256sum --check --status
    python3 -m venv "$RUNNER_TEMP/semgrep-venv"
    "$RUNNER_TEMP/semgrep-venv/bin/python" -m pip --disable-pip-version-check install \
      --index-url https://pypi.org/simple "$RUNNER_TEMP/$wheel"
    echo "$RUNNER_TEMP/semgrep-venv/bin" >> "$GITHUB_PATH"
    ;;
  gitleaks)
    archive="$RUNNER_TEMP/gitleaks_8.30.1_linux_x64.tar.gz"
    curl --fail --silent --show-error --location --retry 3 \
      https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
      --output "$archive"
    printf '%s  %s\n' '551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb' "$archive" | sha256sum --check --status
    mkdir -p "$RUNNER_TEMP/gitleaks-bin"
    tar -xzf "$archive" -C "$RUNNER_TEMP/gitleaks-bin" gitleaks
    echo "$RUNNER_TEMP/gitleaks-bin" >> "$GITHUB_PATH"
    ;;
  *) echo 'Usage: bash scripts/security/install-tools.sh semgrep|gitleaks' >&2; exit 2 ;;
esac
