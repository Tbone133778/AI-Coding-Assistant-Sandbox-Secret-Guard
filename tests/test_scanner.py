import contextlib
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sandbox.runner import run_command, validate_command
from secret_guard.entropy import find_high_entropy_tokens, shannon_entropy
from secret_guard.scanner import scan_file, scan_text


class ScannerTests(unittest.TestCase):
    def test_detects_configured_secret_patterns(self) -> None:
        text = "\n".join(
            (
                "key=sk-fake1234567890abcdefghij",
                "token=ghp_abcdefghijklmnopqrstuvwxyz",
                "access=AKIA123456789012ABCD",
                "-----BEGIN PRIVATE KEY-----",
                "postgres://demo:fakepass@localhost/example",
            )
        )

        findings = scan_text(text, enable_entropy=False)

        self.assertEqual(
            [finding.rule_name for finding in findings],
            [
                "OPENAI_STYLE_KEY",
                "GITHUB_TOKEN",
                "AWS_ACCESS_KEY_ID",
                "PRIVATE_KEY_BLOCK",
                "DATABASE_URI_WITH_CREDENTIALS",
            ],
        )

    def test_detects_high_entropy_token(self) -> None:
        token = "Ab3dEf5gHi7jKl9mNp2qRs4tUv6wX8y"

        self.assertGreaterEqual(shannon_entropy(token), 4.3)
        self.assertEqual(
            find_high_entropy_tokens(f"value: {token}"),
            [(token, 7, 7 + len(token))],
        )
        self.assertEqual(scan_text(token)[0].rule_name, "HIGH_ENTROPY_TOKEN")

    def test_skips_slash_containing_non_encoded_candidates(self) -> None:
        token = "Ab3dEf5gHi7jKl9mNp2qRs4tUv6wX8y"

        self.assertEqual(find_high_entropy_tokens(f"folder/{token}"), [])

    def test_allowlist_skips_entire_line(self) -> None:
        findings = scan_text(
            "sk-fake1234567890abcdefghij YOUR_API_KEY",
            enable_entropy=False,
        )

        self.assertEqual(findings, [])

    def test_scan_file_reads_utf8_text(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            file_path = Path(temporary_directory) / "sample.txt"
            file_path.write_text("sk-fake1234567890abcdefghij", encoding="utf-8")

            findings = scan_file(file_path)

        self.assertEqual(findings[0].line_number, 1)
        self.assertEqual(findings[0].rule_name, "OPENAI_STYLE_KEY")

    def test_blocks_dangerous_commands_and_workspace_escape(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            workspace = Path(temporary_directory)
            dangerous_commands = (
                ["sudo", "ls"],
                ["rm", "-rf", "/"],
                ["mkfs.ext4", "/dev/fake"],
                ["dd", "if=/dev/zero", "of=output"],
                ["touch", "../outside.txt"],
                ["python", "-c", "open('nested/../../outside.txt', 'w')"],
            )

            for command in dangerous_commands:
                with self.subTest(command=command):
                    with self.assertRaises(ValueError):
                        validate_command(command, workspace)

    def test_runner_strips_secrets_and_redacts_process_output(self) -> None:
        fake_key = "sk-fake1234567890abcdefghij"
        result = subprocess.CompletedProcess(
            args=["python"],
            returncode=0,
            stdout=f"output: {fake_key}\n",
            stderr=f"error: {fake_key}\n",
        )
        captured_stdout = io.StringIO()
        captured_stderr = io.StringIO()

        with tempfile.TemporaryDirectory() as temporary_directory:
            with patch.dict(os.environ, {"OPENAI_API_KEY": "dummy-value"}):
                with patch("sandbox.runner.subprocess.run", return_value=result) as run:
                    with contextlib.redirect_stdout(captured_stdout):
                        with contextlib.redirect_stderr(captured_stderr):
                            exit_code = run_command(
                                temporary_directory,
                                ["python", "-c", "pass"],
                            )

        self.assertEqual(exit_code, 0)
        self.assertNotIn(fake_key, captured_stdout.getvalue())
        self.assertNotIn(fake_key, captured_stderr.getvalue())
        self.assertNotIn("OPENAI_API_KEY", run.call_args.kwargs["env"])


if __name__ == "__main__":
    unittest.main()