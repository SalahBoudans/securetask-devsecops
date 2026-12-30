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
  trivy)
    mkdir -p "$RUNNER_TEMP/sca-bin"
    curl --fail --silent --show-error --location --retry 3 \
      https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz \
      --output "$RUNNER_TEMP/trivy.tar.gz"
    printf '%s  %s\n' 'c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6' "$RUNNER_TEMP/trivy.tar.gz" | sha256sum --check --status
    tar -xzf "$RUNNER_TEMP/trivy.tar.gz" -C "$RUNNER_TEMP/sca-bin" trivy
    echo "$RUNNER_TEMP/sca-bin" >> "$GITHUB_PATH"
    ;;
  sca)
    bash "${BASH_SOURCE[0]}" trivy
    curl --fail --silent --show-error --location --retry 3 \
      https://github.com/anchore/syft/releases/download/v1.58.0/syft_1.58.0_linux_amd64.tar.gz \
      --output "$RUNNER_TEMP/syft.tar.gz"
    printf '%s  %s\n' '8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8' "$RUNNER_TEMP/syft.tar.gz" | sha256sum --check --status
    tar -xzf "$RUNNER_TEMP/syft.tar.gz" -C "$RUNNER_TEMP/sca-bin" syft
    python3 -m venv "$RUNNER_TEMP/sca-python"
    "$RUNNER_TEMP/sca-python/bin/python" -m pip --disable-pip-version-check install \
      --index-url https://pypi.org/simple 'jsonschema==4.26.0'
    echo "$RUNNER_TEMP/sca-bin" >> "$GITHUB_PATH"
    echo "$RUNNER_TEMP/sca-python/bin" >> "$GITHUB_PATH"
    ;;
  *) echo 'Usage: bash scripts/security/install-tools.sh semgrep|gitleaks|trivy|sca'  >&2; exit 2 ;;
esac
