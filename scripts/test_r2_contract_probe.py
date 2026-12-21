"""Offline argument checks. The placeholder input cannot authorize R2 operations."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class ReportPathTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.source = self.folder / "input.json"
        self.source.write_text("{}")

    def run_probe(self, report):
        result = subprocess.run(
            [
                sys.executable, str(Path(__file__).with_name("r2_contract_probe.py")),
                "--account-id", "0" * 32, "--bucket", "offline-test",
                "--credentials-file", str(self.source), "--report-file", str(report),
                "--allow-test-writes",
            ],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.source.read_text(), "{}")
        return result.stderr

    def test_missing_write_consent_stops_before_reading_input(self):
        result = subprocess.run(
            [
                sys.executable, str(Path(__file__).with_name("r2_contract_probe.py")),
                "--account-id", "0" * 32, "--bucket", "offline-test",
                "--credentials-file", str(self.folder / "missing.json"),
            ],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("required: --allow-test-writes", result.stderr)

    def test_abbreviated_write_consent_is_not_enough(self):
        result = subprocess.run(
            [
                sys.executable, str(Path(__file__).with_name("r2_contract_probe.py")),
                "--account-id", "0" * 32, "--bucket", "offline-test",
                "--credentials-file", str(self.folder / "missing.json"), "--allow",
            ],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("required: --allow-test-writes", result.stderr)

    def test_same_path(self):
        self.assertIn("must be different", self.run_probe(self.source))

    def test_symbolic_link(self):
        alias = self.folder / "alias"
        alias.symlink_to(self.source)
        self.assertIn("must be different", self.run_probe(alias))

    def test_hard_link(self):
        alias = self.folder / "alias"
        os.link(self.source, alias)
        self.assertIn("must be different", self.run_probe(alias))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires named pipes")
    def test_named_pipe_cannot_block_report_cleanup(self):
        pipe = self.folder / "report.pipe"
        os.mkfifo(pipe)
        self.assertIn("regular file", self.run_probe(pipe))

    def test_dangling_report_link(self):
        alias = self.folder / "report.json"
        alias.symlink_to(self.folder / "missing" / "target")
        self.assertIn("regular file", self.run_probe(alias))

    def test_directory(self):
        self.assertIn("must name a file", self.run_probe(self.folder))

    def test_report_directory_syntax_is_rejected_before_input_read(self):
        report = self.folder / "previous.json"
        report.write_text("previous report")
        for suffix in ("", ".", ".."):
            with self.subTest(suffix=suffix):
                stderr = self.run_probe(str(report) + os.sep + suffix)
                self.assertIn("--report-file must name a file, not a directory", stderr)
                self.assertEqual(report.read_text(), "previous report")

    def test_missing_parent(self):
        self.assertIn("existing directory", self.run_probe(self.folder / "absent" / "report"))

    def test_existing_distinct_report_is_not_overwritten_on_input_error(self):
        path = self.folder / "report.json"
        path.write_text("previous report")
        self.assertIn("Provide JSON", self.run_probe(path))
        self.assertEqual(path.read_text(), "previous report")

    def test_separate_path_reaches_input_validation(self):
        path = self.folder / "report.json"
        self.assertIn("Provide JSON", self.run_probe(path))
        self.assertFalse(path.exists())

    def test_non_utf8_credentials_file_fails_cleanly_without_traceback(self):
        self.source.write_bytes(b"\xff\xfe\x00\x01")
        result = subprocess.run(
            [
                sys.executable, str(Path(__file__).with_name("r2_contract_probe.py")),
                "--account-id", "0" * 32, "--bucket", "offline-test",
                "--credentials-file", str(self.source),
                "--allow-test-writes",
            ],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("UTF-8", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_blank_secret_access_key_fails_before_remote_calls(self):
        for payload in (
            '{"accessKeyId": "' + ("1" * 32) + '", "secretAccessKey": "   "}',
            '{"accessKeyID": null, "accessKeyId": "' + ("1" * 32) + '", "secretAccessKey": ""}',
        ):
            self.source.write_text(payload)
            result = subprocess.run(
                [
                    sys.executable, str(Path(__file__).with_name("r2_contract_probe.py")),
                    "--account-id", "0" * 32, "--bucket", "offline-test",
                    "--credentials-file", str(self.source),
                    "--allow-test-writes",
                ],
                capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("secretAccessKey must be non-empty", result.stderr)
            self.assertNotIn("1" * 32, result.stderr)

    def test_bucket_rejects_consecutive_dots_and_ip_address_syntax(self):
        for bucket in ("my..bucket", "a...b", "192.168.1.1", "10.0.0.1"):
            with self.subTest(bucket=bucket):
                result = subprocess.run(
                    [
                        sys.executable, str(Path(__file__).with_name("r2_contract_probe.py")),
                        "--account-id", "0" * 32, "--bucket", bucket,
                        "--credentials-file", str(self.folder / "missing.json"),
                        "--allow-test-writes",
                    ],
                    capture_output=True, text=True, timeout=5,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("Invalid bucket format", result.stderr)

        valid = subprocess.run(
            [
                sys.executable, str(Path(__file__).with_name("r2_contract_probe.py")),
                "--account-id", "0" * 32, "--bucket", "my.test-bucket",
                "--credentials-file", str(self.folder / "missing.json"),
                "--allow-test-writes",
            ],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(valid.returncode, 2)
        self.assertIn("--credentials-file must name an existing file", valid.stderr)

    def test_malformed_secret_access_key_fails_before_remote_calls(self):
        for secret in (
            "secret-part-1\\nsecret-part-2",
            "secret-part-1\\rsecret-part-2",
            "secret-trailing-newline\\n",
            "secret with space",
            "secret\\twith-tab",
            "secret-非ASCII",
        ):
            with self.subTest(secret=secret):
                self.source.write_text(
                    '{"accessKeyId": "' + ("1" * 32) + '", "secretAccessKey": "' + secret + '"}'
                )
                result = subprocess.run(
                    [
                        sys.executable, str(Path(__file__).with_name("r2_contract_probe.py")),
                        "--account-id", "0" * 32, "--bucket", "offline-test",
                        "--credentials-file", str(self.source),
                        "--allow-test-writes",
                    ],
                    capture_output=True, text=True, timeout=5,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("printable non-whitespace ASCII", result.stderr)
                self.assertNotIn("secret-", result.stderr)
                self.assertNotIn("1" * 32, result.stderr)

    def test_conflicting_access_key_fields_fail_before_remote_calls(self):
        for payload in (
            '{"accessKeyID": "' + ("1" * 32) + '", "accessKeyId": "' + ("2" * 32) + '", "secretAccessKey": "validsecret"}',
            '{"accessKeyID": "' + ("1" * 32) + '", "accessKeyId": 123, "secretAccessKey": "validsecret"}',
        ):
            with self.subTest(payload=payload):
                self.source.write_text(payload)
                result = subprocess.run(
                    [
                        sys.executable, str(Path(__file__).with_name("r2_contract_probe.py")),
                        "--account-id", "0" * 32, "--bucket", "offline-test",
                        "--credentials-file", str(self.source),
                        "--allow-test-writes",
                    ],
                    capture_output=True, text=True, timeout=5,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("Conflicting accessKeyID and accessKeyId", result.stderr)
                self.assertNotIn("1" * 32, result.stderr)
                self.assertNotIn("2" * 32, result.stderr)

    def test_access_key_id_with_newline_fails_before_remote_calls(self):
        for payload in (
            '{"accessKeyId": "' + ("1" * 32) + '\\n", "secretAccessKey": "validsecret"}',
            '{"accessKeyID": "' + ("1" * 32) + '", "accessKeyId": "' + ("1" * 32) + '\\n", "secretAccessKey": "validsecret"}',
        ):
            with self.subTest(payload=payload):
                self.source.write_text(payload)
                result = subprocess.run(
                    [
                        sys.executable, str(Path(__file__).with_name("r2_contract_probe.py")),
                        "--account-id", "0" * 32, "--bucket", "offline-test",
                        "--credentials-file", str(self.source),
                        "--allow-test-writes",
                    ],
                    capture_output=True, text=True, timeout=5,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("distinct S3 Access Key ID", result.stderr)
                self.assertNotIn("1" * 32, result.stderr)


if __name__ == "__main__":
    unittest.main()
