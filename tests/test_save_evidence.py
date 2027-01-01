# Each test runs the script as a separate process on files in a temporary folder
# and checks the evidence files it writes and its exit code.
"""Tests for scripts/save_evidence.py."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/save_evidence.py"
# Made-up tokens in JWT form, one per test account.
JWT_A = "eyJhbGciOiJIUzI1NiJ9.accountA.signatureA"
JWT_B = "eyJhbGciOiJIUzI1NiJ9.accountB.signatureB"
# A session value that does not look like a JWT, so only its header gives it away.
OPAQUE = "0paque-session-value-123456"


# Covers token replacement, redaction, step numbering and error handling.
class SaveEvidence(unittest.TestCase):
    # Fresh temporary folder; self.out is the evidence folder.
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.out = self.dir / "H-001"

    # Write an input file as bytes, so line endings stay exactly as given.
    def file(self, name, text):
        path = self.dir / name
        path.write_bytes(text.encode())
        return str(path)

    # Run save_evidence.py and return the finished process.
    def save(self, *args):
        return subprocess.run([sys.executable, str(SCRIPT), str(self.out), *args],
                              capture_output=True, text=True)

    def saved(self, message, *args, kind="request"):
        """Save one message successfully and return the evidence text."""
        r = self.save(f"--{kind}", self.file("raw.tmp", message), *args)
        self.assertEqual(r.returncode, 0, r.stderr)
        return sorted(self.out.glob(f"*-{kind}.txt"))[-1].read_bytes().decode()

    # Tokens are replaced in the URL, headers, cookies and body; the unrelated cookie
    # is redacted.
    def test_tokens_become_placeholders(self):
        text = self.saved(
            f"GET /?t={JWT_B} HTTP/1.1\r\nAuthorization: Bearer {JWT_A}\r\n"
            f"Cookie: token={JWT_A}; lang={OPAQUE}\r\n\r\n{{\"t\":\"{JWT_A}\"}}",
            "--token-a-file", self.file("a", f"Bearer {JWT_A}\n"),
            "--token-b-file", self.file("b", JWT_B))
        self.assertEqual(text,
            "GET /?t=<TOKEN_B> HTTP/1.1\r\nAuthorization: Bearer <TOKEN_A>\r\n"
            "Cookie: token=<TOKEN_A>; <REDACTED>\r\n\r\n{\"t\":\"<TOKEN_A>\"}")

    # A leftover JWT means exit 3, no files, and no token in the error message.
    def test_unreplaced_jwt_saves_nothing(self):
        for message in (f"GET / HTTP/1.1\r\nAuthorization: Bearer {JWT_A}\r\n\r\n",
                        f"GET / HTTP/1.1\r\n\r\n{{\"t\":\"{JWT_A}\"}}"):
            with self.subTest(message=message):
                r = self.save("--request", self.file("raw.tmp", message))
                self.assertEqual(r.returncode, 3)
                self.assertNotIn(JWT_A, r.stderr)
                self.assertFalse(self.out.exists())

    # Credential headers are redacted for every kind of line ending.
    def test_secret_headers_redacted_without_token_files(self):
        for name in ("Cookie", "cookie", "Set-Cookie", "Authorization", "Proxy-Authorization",
                     "X-Api-Key", "apikey", "X-Auth-Token", "X-Session-Id"):
            for end in ("\r\n", "\n", "\\r\\n"):
                with self.subTest(name=name, end=end):
                    text = self.saved(end.join(
                        ["GET / HTTP/1.1", "Host: app.lab", f"{name}: a={OPAQUE}; b={OPAQUE}",
                         "Accept: */*", "", "body"]))
                    self.assertNotIn(OPAQUE, text)
                    self.assertIn(f"{name}: <REDACTED>\r\nAccept: */*\r\n\r\nbody", text)

    # After leading blank lines, after a "100 Continue" response, and in a folded
    # header.
    def test_secret_headers_in_unusual_places(self):
        for message in (f"\r\n\r\nGET / HTTP/1.1\r\nCookie: a={OPAQUE}\r\n\r\n",
                        f"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nSet-Cookie: a={OPAQUE}\r\n\r\n",
                        f"GET / HTTP/1.1\r\nCookie: a=1;\r\n b={OPAQUE}\r\n\r\n"):
            with self.subTest(message=message):
                self.assertNotIn(OPAQUE, self.saved(message))

    # A value that is only partly a known token is redacted completely.
    def test_placeholder_does_not_hide_other_secrets(self):
        text = self.saved(f"GET / HTTP/1.1\r\nAuthorization: Bearer {JWT_A}{OPAQUE}\r\n\r\n",
                          "--token-a-file", self.file("a", JWT_A))
        self.assertNotIn(OPAQUE, text)

    # Repetitive input that makes careless regexes very slow.
    def test_redacting_large_input_is_fast(self):
        raw = self.file("raw.tmp", "HTTP/1.1 200 OK\r\n\r\n" + "token" * 20000)
        subprocess.run([sys.executable, str(SCRIPT), str(self.out), "--response", raw],
                       capture_output=True, check=True, timeout=10)

    # A message without secrets is saved unchanged.
    def test_ordinary_headers_and_body_kept(self):
        message = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\": 1}"
        self.assertEqual(self.saved(message, kind="response"), message)

    # Steps count up, and an existing step is replaced only with --force.
    def test_step_numbers_and_overwrite(self):
        raw = self.file("raw.tmp", "GET / HTTP/1.1\r\n\r\n")
        for _ in range(2):
            self.assertEqual(self.save("--request", raw).returncode, 0)
        self.assertEqual(sorted(p.name for p in self.out.iterdir()),
                         ["01-request.txt", "02-request.txt"])
        self.assertEqual(self.save("--request", raw, "--step", "1").returncode, 1)
        self.assertEqual(self.save("--request", raw, "--step", "1", "--force").returncode, 0)

    # A failed save keeps the input files; a successful one deletes them.
    def test_remove_inputs_only_after_success(self):
        raw = self.file("raw.tmp", f"GET / HTTP/1.1\r\nAuthorization: Bearer {JWT_A}\r\n\r\n")
        self.assertEqual(self.save("--request", raw, "--remove-inputs").returncode, 3)
        self.assertTrue(Path(raw).exists())
        tok = self.file("a", JWT_A)
        r = self.save("--request", raw, "--token-a-file", tok, "--remove-inputs")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(Path(raw).exists() or Path(tok).exists())

    # No input, a missing file, a short token, and the same token for A and B.
    def test_bad_usage(self):
        raw = self.file("raw.tmp", "GET / HTTP/1.1\r\n\r\n")
        tok = self.file("a", JWT_A)
        for args in ([], ["--request", str(self.dir / "missing")],
                     ["--request", raw, "--token-a-file", self.file("short", "abc")],
                     ["--request", raw, "--token-a-file", tok, "--token-b-file", tok]):
            with self.subTest(args=args):
                self.assertEqual(self.save(*args).returncode, 1)


if __name__ == "__main__":
    unittest.main()
