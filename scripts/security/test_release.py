"""G05 policy and payload regression tests; CLI cryptography is never mocked as evidence."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import release

COMMIT = "a" * 40


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.directory = self.root / "dist"
        self.env = {"GITHUB_REPOSITORY": release.REPOSITORY,
                    "GITHUB_REF": release.SOURCE_REF, "GITHUB_SHA": COMMIT,
                    "GITHUB_EVENT_NAME": "workflow_dispatch",
                    "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1"}
        self.environment = patch.dict(os.environ, self.env, clear=True)
        self.environment.start()
        self.addCleanup(self.environment.stop)
        for source in release.INPUTS.values():
            path = self.root / source
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("{}")
        (self.root / release.INPUTS[release.JAR]).write_bytes(b"unit-test payload")
        self.jar_digest = release.sha256(self.root / release.INPUTS[release.JAR])
        self.write("g04.json", {"status": "pass", "jar_sha256": self.jar_digest})
        self.write("container.json", {"jar_sha256": self.jar_digest,
                   "g04": {"status": "pass"}, "runtime": {"status": "pass"}})
        self.write("sbom.cdx.json", {"metadata": {"component": {"hashes": [
            {"alg": "SHA-256", "content": self.jar_digest}]}}})
        for tool, scopes in (("sast", ["java"]), ("secret-scan", ["history", "files"])):
            self.write(tool + ".json", {"tool": tool,
                "version": "1.190.0" if tool == "sast" else "8.30.1", "status": "pass",
                "scans": {scope: {"exit_code": 0, "findings": 0, "errors": 0,
                          "scanned": 1 if tool == "sast" else None, "rules": {}}
                          for scope in scopes}})

    def write(self, name, data):
        (self.root / release.INPUTS[name]).write_text(json.dumps(data))

    def prepare(self):
        return release.prepare(self.root, self.directory, COMMIT, self.jar_digest)

    def successful_verification(self, command, **kwargs):
        digest = release.sha256(Path(command[3]))
        statement = {"predicateType": release.PREDICATE, "subject": [{"digest": {"sha256": digest}}]}
        return subprocess.CompletedProcess(command, 0, json.dumps([
            {"verificationResult": {"statement": statement}}]), "")

    def test_prepare_and_verify_entire_payload(self):
        digest = self.prepare()
        with patch("release.subprocess.run", side_effect=self.successful_verification) as runner:
            release.gate(self.directory, COMMIT, digest)
        self.assertEqual(len(release.PAYLOAD), runner.call_count)

    def test_manual_main_only(self):
        for key, value in (("GITHUB_REF", "refs/heads/feature/test"),
                           ("GITHUB_REPOSITORY", "attacker/fork"),
                           ("GITHUB_EVENT_NAME", "pull_request"),
                           ("GITHUB_SHA", "b" * 40)):
            with self.subTest(key=key), patch.dict(os.environ, {key: value}):
                with self.assertRaises(ValueError):
                    release.guard(COMMIT)

    def test_full_commit_required(self):
        for value in ("main", "aaaaaaa", "A" * 40, "a" * 40 + "\n"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                release.commit(value)

    def test_mismatched_build_digest_blocks(self):
        with self.assertRaises(ValueError):
            release.prepare(self.root, self.directory, COMMIT, "0" * 64)

    def test_mismatched_security_subject_blocks(self):
        self.write("g04.json", {"status": "pass", "jar_sha256": "0" * 64})
        with self.assertRaises(ValueError):
            self.prepare()

    def test_refused_gate_blocks(self):
        self.write("g04.json", {"status": "block", "jar_sha256": self.jar_digest})
        with self.assertRaises(ValueError):
            self.prepare()

    def test_sbom_subject_must_match(self):
        self.write("sbom.cdx.json", {"metadata": {"component": {"hashes": []}}})
        with self.assertRaises(ValueError):
            self.prepare()

    def test_mutated_copy_fails_integrity_original_unchanged(self):
        digest = self.prepare()
        original = (self.directory / release.JAR).read_bytes()
        (self.directory / release.JAR).write_bytes(original + b"mutation")
        with self.assertRaises(ValueError):
            release.integrity(self.directory, digest)
        (self.directory / release.JAR).write_bytes(original)
        release.integrity(self.directory, digest)

    def test_unexpected_file_blocks(self):
        digest = self.prepare()
        (self.directory / "extra").write_text("extra")
        with self.assertRaises(ValueError):
            release.integrity(self.directory, digest)

    def test_symlink_blocks(self):
        digest = self.prepare()
        (self.directory / release.JAR).unlink()
        (self.directory / release.JAR).symlink_to(self.root / release.INPUTS[release.JAR])
        with self.assertRaises(ValueError):
            release.integrity(self.directory, digest)

    def test_untrusted_manifest_cannot_replace_expected_digest(self):
        self.prepare()
        with self.assertRaises(ValueError):
            release.integrity(self.directory, "0" * 64)

    def test_duplicate_and_traversal_manifest_entries_block(self):
        self.prepare()
        manifest = self.directory / "SHA256SUMS"
        original = manifest.read_text()
        for text in (original + original.splitlines()[0] + "\n",
                     original.replace("g04.json", "../g04.json")):
            manifest.write_text(text)
            with self.assertRaises(ValueError):
                release.integrity(self.directory, release.sha256(manifest))

    def test_exact_independent_cli_policy(self):
        args = release.verification_command(Path("example.jar"), COMMIT)
        for flag, expected in {"--repo": release.REPOSITORY,
                              "--cert-identity": "https://github.com/" + release.WORKFLOW + "@refs/heads/main",
                              "--source-ref": "refs/heads/main", "--source-digest": COMMIT,
                              "--signer-digest": COMMIT, "--cert-oidc-issuer": release.ISSUER,
                              "--predicate-type": release.PREDICATE}.items():
            self.assertEqual(expected, args[args.index(flag) + 1])
        self.assertIn("--deny-self-hosted-runners", args)

    def test_invalid_missing_empty_or_failed_attestation_blocks(self):
        self.prepare()
        for code, output in ((1, "private output"), (2, ""), (0, "[]"), (0, "{}"),
                             (0, "invalid JSON"), (0, '[{"verificationResult": {"statement": {"predicateType": "wrong", "subject": []}}}]')):
            with self.subTest(code=code, output=output), patch("release.subprocess.run",
                    return_value=subprocess.CompletedProcess([], code, output, "secret output")):
                with self.assertRaises((ValueError, KeyError, TypeError)):
                    release.verify_file(self.directory / release.JAR, COMMIT)

    def test_wrong_verified_subject_blocks_even_with_cli_success(self):
        self.prepare()
        statement = {"predicateType": release.PREDICATE,
                     "subject": [{"digest": {"sha256": "0" * 64}}]}
        output = json.dumps([{"verificationResult": {"statement": statement}}])
        with patch("release.subprocess.run", return_value=subprocess.CompletedProcess([], 0, output, "")):
            with self.assertRaises(ValueError):
                release.verify_file(self.directory / release.JAR, COMMIT)

    def test_file_changed_during_cli_verification_blocks(self):
        self.prepare()
        def mutate(command, **kwargs):
            result = self.successful_verification(command, **kwargs)
            with Path(command[3]).open("ab") as stream:
                stream.write(b"mutation")
            return result
        with patch("release.subprocess.run", side_effect=mutate):
            with self.assertRaises(ValueError):
                release.verify_file(self.directory / release.JAR, COMMIT)

    def test_missing_security_evidence_blocks(self):
        (self.root / release.INPUTS["g04.json"]).unlink()
        with self.assertRaises(OSError):
            self.prepare()

    def test_identity_flags_are_mutually_exclusive(self):
        args = release.verification_command(Path("example.jar"), COMMIT)
        identity_flags = {"--cert-identity", "--cert-identity-regex",
                          "--signer-repo", "--signer-workflow"}
        self.assertEqual({"--cert-identity"}, identity_flags.intersection(args))

    def test_missing_cli_is_an_explicit_fail_closed_error(self):
        self.prepare()
        with patch("release.subprocess.run", side_effect=FileNotFoundError("private path")):
            with self.assertRaisesRegex(release.ReleaseError, "executable unavailable"):
                release.verify_file(self.directory / release.JAR, COMMIT)

    def test_cli_failure_diagnostics_are_fixed_and_redacted(self):
        cases = [
            ("flags in the group [cert-identity signer-repo] none of the others can be", "incompatible CLI"),
            ("unknown flag: --source-digest", "CLI version"),
            ("no valid Sigstore verifiers could be initialized", "trust initialization"),
            ("HTTP 403", "permission denied"),
            ("no attestations found", "not found"),
            ("untrusted arbitrary output", "policy verification refused"),
        ]
        for text, expected in cases:
            with self.subTest(expected=expected):
                message = release.verification_failure(text + " PRIVATE_SENTINEL")
                self.assertIn(expected, message)
                self.assertNotIn("PRIVATE_SENTINEL", message)

    def test_wrong_commit_metadata_blocks(self):
        digest = self.prepare()
        with self.assertRaises(ValueError):
            release.gate(self.directory, "b" * 40, digest)

    def test_tool_timeout_blocks(self):
        self.prepare()
        with patch("release.subprocess.run", side_effect=subprocess.TimeoutExpired("gh", 180)):
            with self.assertRaisesRegex(release.ReleaseError, "timed out"):
                release.verify_file(self.directory / release.JAR, COMMIT)

    def test_cli_error_never_prints_tool_output(self):
        self.prepare()
        with patch("sys.argv", ["release.py", "verify-file", "--expected-commit", COMMIT,
                               "--file", str(self.directory / release.JAR)]), \
                patch("release.subprocess.run", return_value=subprocess.CompletedProcess([], 1, "sensitive", "sensitive")), \
                contextlib.redirect_stdout(io.StringIO()) as captured:
            self.assertEqual(2, release.main())
        self.assertNotIn("sensitive", captured.getvalue())


if __name__ == "__main__":
    unittest.main()
