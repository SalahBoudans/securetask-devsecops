#!/usr/bin/env python3
"""Prepare a fixed release payload and enforce G05 through GitHub CLI verification."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

REPOSITORY = "SalahBoudans/securetask-devsecops"
WORKFLOW = REPOSITORY + "/.github/workflows/release.yml"
SOURCE_REF = "refs/heads/main"
PREDICATE = "https://slsa.dev/provenance/v1"
ISSUER = "https://token.actions.githubusercontent.com"
VERSION = "v1.0.0"
JAR = "securetask-0.0.1-SNAPSHOT.jar"
INPUTS = {
    JAR: "target/" + JAR,
    "sbom.cdx.json": "reports/security/sca/sbom.cdx.json",
    "g04.json": "reports/security/sca/g04.json",
    "container.json": "reports/security/container/hardened-summary.json",
    "sast.json": "reports/security/sast.json",
    "secret-scan.json": "reports/security/secret-scan.json",
}
PAYLOAD = set(INPUTS) | {"release.json", "SHA256SUMS"}


class ReleaseError(ValueError):
    """A fixed diagnostic controlled by this script, never by tool output."""


def require(condition, message):
    if not condition:
        raise ReleaseError(message)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path):
    return json.loads(path.read_text())


def commit(value):
    require(re.fullmatch(r"[0-9a-f]{40}", value) is not None, "invalid expected commit")
    return value


def guard(expected):
    commit(expected)
    require(os.environ.get("GITHUB_REPOSITORY") == REPOSITORY, "unauthorized repository")
    require(os.environ.get("GITHUB_REF") == SOURCE_REF, "unauthorized source reference")
    require(os.environ.get("GITHUB_SHA") == expected, "unexpected source commit")
    require(os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch", "manual dispatch required")


def integrity(directory, expected_manifest):
    require(re.fullmatch(r"[0-9a-f]{64}", expected_manifest) is not None,
            "invalid expected manifest digest")
    require(set(p.name for p in directory.iterdir()) == PAYLOAD, "unexpected payload inventory")
    require(all(p.is_file() and not p.is_symlink() for p in directory.iterdir()),
            "payload must contain regular files")
    require(sha256(directory / "SHA256SUMS") == expected_manifest, "manifest digest mismatch")
    entries = {}
    for line in (directory / "SHA256SUMS").read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_.-]+)", line)
        require(match is not None, "invalid manifest entry")
        digest, name = match.groups()
        require(name not in entries, "duplicate manifest entry")
        entries[name] = digest
    require(set(entries) == PAYLOAD - {"SHA256SUMS"}, "incomplete manifest")
    for name, digest in entries.items():
        require(sha256(directory / name) == digest, "payload digest mismatch")


def prepare(root, directory, expected, jar_digest):
    guard(expected)
    require(re.fullmatch(r"[0-9a-f]{64}", jar_digest) is not None, "invalid JAR digest")
    require(sha256(root / INPUTS[JAR]) == jar_digest, "build JAR digest mismatch")
    from scan import validate_report
    for tool in ("sast", "secret-scan"):
        report = read(root / INPUTS[tool + ".json"])
        validate_report(report, tool)
        require(report["status"] == "pass", "G02 or G03 refused")
    g04 = read(root / INPUTS["g04.json"])
    container = read(root / INPUTS["container.json"])
    require(g04["status"] == "pass" and container["g04"]["status"] == "pass",
            "G04 refused")
    require(g04["jar_sha256"] == container["jar_sha256"] == jar_digest,
            "security evidence refers to another JAR")
    require(container["runtime"]["status"] == "pass", "container runtime refused")
    sbom = read(root / INPUTS["sbom.cdx.json"])
    require(sbom["metadata"]["component"]["hashes"] ==
            [{"alg": "SHA-256", "content": jar_digest}], "SBOM subject mismatch")
    run_id, attempt = os.environ.get("GITHUB_RUN_ID", ""), os.environ.get("GITHUB_RUN_ATTEMPT", "")
    require(run_id.isdecimal() and attempt.isdecimal(), "invalid workflow run identity")
    directory.mkdir(parents=True, exist_ok=False)
    for name, source in INPUTS.items():
        require(not (root / source).is_symlink(), "symlink input refused")
        shutil.copyfile(root / source, directory / name)
    metadata = {"version": VERSION, "repository": REPOSITORY, "source_ref": SOURCE_REF,
                "source_commit": expected, "workflow": WORKFLOW, "run_id": run_id,
                "run_attempt": attempt, "jar_sha256": jar_digest}
    (directory / "release.json").write_text(json.dumps(metadata, indent=2) + "\n")
    (directory / "SHA256SUMS").write_text("".join(
        f"{sha256(directory / name)}  {name}\n" for name in sorted(PAYLOAD - {"SHA256SUMS"})))
    digest = sha256(directory / "SHA256SUMS")
    integrity(directory, digest)
    return digest


def verification_command(path, expected):
    commit(expected)
    # Exact SAN already binds signer repository/workflow/ref; gh forbids combining
    # this flag with --signer-repo or --signer-workflow.
    return ["gh", "attestation", "verify", str(path), "--hostname", "github.com",
            "--repo", REPOSITORY, "--cert-identity",
            "https://github.com/" + WORKFLOW + "@" + SOURCE_REF,
            "--cert-oidc-issuer", ISSUER, "--predicate-type", PREDICATE,
            "--source-ref", SOURCE_REF, "--source-digest", expected,
            "--signer-digest", expected, "--deny-self-hosted-runners",
            "--digest-alg", "sha256", "--format", "json"]


def verification_failure(stderr):
    """Map known CLI failures to fixed diagnostics; never echo arbitrary stderr."""
    text = stderr.lower()
    if "flags in the group" in text and "none of the others can be" in text:
        return "G05: incompatible CLI identity options"
    if "unknown flag" in text:
        return "G05: CLI version does not support required policy options"
    if "no valid sigstore verifiers" in text:
        return "G05: Sigstore trust initialization failed; check network and trust cache"
    if "http 401" in text or "http 403" in text:
        return "G05: attestation API authentication or permission denied"
    if "no attestations" in text or "http 404" in text:
        return "G05: attestation not found for the required repository and digest"
    return "G05: cryptographic or provenance policy verification refused; inspect CLI privately"


def verify_file(path, expected):
    before = sha256(path)
    try:
        result = subprocess.run(verification_command(path, expected), capture_output=True,
                                text=True, timeout=180, check=False)
    except FileNotFoundError as error:
        raise ReleaseError("G05: GitHub CLI executable unavailable") from error
    except subprocess.TimeoutExpired as error:
        raise ReleaseError("G05: GitHub CLI verification timed out") from error
    require(result.returncode == 0, verification_failure(result.stderr))
    results = json.loads(result.stdout)
    require(isinstance(results, list) and bool(results), "G05: empty verification result")
    statements = [item["verificationResult"]["statement"] for item in results]
    require(any(statement["predicateType"] == PREDICATE and
                any(subject.get("digest", {}).get("sha256") == before
                    for subject in statement["subject"]) for statement in statements),
            "G05: verified subject mismatch")
    require(sha256(path) == before, "G05: file changed during verification")


def gate(directory, expected, expected_manifest):
    integrity(directory, expected_manifest)
    metadata = read(directory / "release.json")
    require(metadata["source_commit"] == commit(expected) and
            metadata["source_ref"] == SOURCE_REF and metadata["repository"] == REPOSITORY and
            metadata["workflow"] == WORKFLOW and metadata["version"] == VERSION,
            "G05: release metadata mismatch")
    for name in sorted(PAYLOAD):
        verify_file(directory / name, expected)
    integrity(directory, expected_manifest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("guard", "prepare", "integrity", "verify", "verify-file"))
    parser.add_argument("--expected-commit", required=True, type=commit)
    parser.add_argument("--directory", type=Path, default=Path("dist"))
    parser.add_argument("--expected-manifest", default="")
    parser.add_argument("--expected-jar", default="")
    parser.add_argument("--file", type=Path)
    args = parser.parse_args()
    try:
        if args.mode == "guard":
            guard(args.expected_commit)
        elif args.mode == "prepare":
            digest = prepare(Path.cwd(), args.directory, args.expected_commit, args.expected_jar)
            print("manifest_sha256=" + digest)
            if os.environ.get("GITHUB_OUTPUT"):
                with open(os.environ["GITHUB_OUTPUT"], "a") as output:
                    output.write("manifest_sha256=" + digest + "\n")
        elif args.mode == "integrity":
            integrity(args.directory, args.expected_manifest)
        elif args.mode == "verify-file":
            require(args.file is not None, "file required")
            verify_file(args.file, args.expected_commit)
        else:
            gate(args.directory, args.expected_commit, args.expected_manifest)
        print("Release control: PASS (" + args.mode + ")")
        return 0
    except ReleaseError as error:
        print("Release control: BLOCKED at " + args.mode + "; " + str(error))
        return 2
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        # CLI output, certificate content and exception messages never enter CI logs.
        print("Release control: BLOCKED at " + args.mode +
              "; integrity, policy, attestation or tool validation failed.")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
