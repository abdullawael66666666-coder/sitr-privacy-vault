import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from sitr.detectors import detect
from sitr.engine import analyze, restore, sanitize
from sitr.files import FileError_, read_text, sanitize_docx
from sitr.local_ai import _parse
from sitr.vault import Vault, VaultError, decrypt, encrypt

SAMPLE = ("Contact Dr. Sara Ahmed at sara.ahmed@example.com or +20 100 123 4567. "
          "Card 4242 4242 4242 4242, IBAN GB29 NWBK 6016 1331 9268 19, "
          "national id 29901011234567, api_key = sk-1234567890abcdefghij1234567890.")


class DetectorTests(unittest.TestCase):
    def types(self, text, **kw):
        return {f.type for f in detect(text, **kw)}

    def test_sample(self):
        found = self.types(SAMPLE)
        for expected in ("EMAIL", "PHONE", "CREDIT_CARD", "IBAN", "NATIONAL_ID", "API_KEY"):
            self.assertIn(expected, found)

    def test_invalid_card_not_flagged(self):
        self.assertNotIn("CREDIT_CARD", self.types("number 4242 4242 4242 4241 here"))

    def test_invalid_iban_not_flagged(self):
        self.assertNotIn("IBAN", self.types("IBAN GB00 NWBK 6016 1331 9268 19"))

    def test_invalid_egyptian_id_not_flagged(self):
        self.assertNotIn("NATIONAL_ID", self.types("id 29913011234567"))  # month 13

    def test_ordinary_numbers_survive(self):
        text = "The dose is 500 mg twice daily for 14 days, page 1234."
        self.assertEqual(detect(text), [])

    def test_jwt_and_password(self):
        text = "password: hunter2 token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123456789"
        found = self.types(text)
        self.assertIn("PASSWORD", found)
        self.assertIn("JWT", found)

    def test_custom_and_allowlist(self):
        text = "Project Falcon and Project Falcon, mail a@b.com"
        findings = detect(text, custom_terms=["Project Falcon"], allowlist=["a@b.com"])
        self.assertEqual([f.type for f in findings], ["CUSTOM", "CUSTOM"])

    def test_arabic_titled_name(self):
        self.assertIn("PERSON", self.types("راجع الدكتور أحمد سامي الحالة"))

    def test_public_finding_hides_value(self):
        finding = detect("mail a@b.com")[0].public()
        self.assertNotIn("value", finding)
        self.assertNotIn("a@b.com", finding["preview"])


class EngineTests(unittest.TestCase):
    def test_pseudonymize_and_restore_round_trip(self):
        result = sanitize(SAMPLE)
        self.assertNotIn("sara.ahmed@example.com", result["sanitized"])
        self.assertEqual(restore(result["sanitized"], result["mappings"]), SAMPLE)

    def test_same_value_same_token(self):
        result = sanitize("a@b.com and a@b.com")
        self.assertEqual(result["sanitized"], "[EMAIL_1] and [EMAIL_1]")
        self.assertEqual(len(result["mappings"]), 1)

    def test_redact_mask_hash(self):
        self.assertIn("[EMAIL_REDACTED]", sanitize("a@b.com", "redact")["sanitized"])
        self.assertTrue(sanitize("a@b.com", "mask")["sanitized"].endswith(".com"))
        hashed = sanitize("a@b.com", "hash")["sanitized"]
        self.assertRegex(hashed, r"\[EMAIL_[0-9a-f]{12}\]")

    def test_category_filter(self):
        result = sanitize(SAMPLE, categories=["contact"])
        self.assertIn("4242", result["sanitized"])  # financial untouched

    def test_unknown_mode_rejected(self):
        with self.assertRaises(ValueError):
            sanitize("x", "destroy")

    def test_analyze_counts(self):
        result = analyze("a@b.com c@d.com")
        self.assertEqual(result["counts"], {"EMAIL": 2})


class VaultTests(unittest.TestCase):
    def test_encrypt_decrypt_and_tamper(self):
        key = bytes(range(64))
        blob = encrypt(key, b"secret value")
        self.assertEqual(decrypt(key, blob), b"secret value")
        with self.assertRaises(VaultError):
            decrypt(key, blob[:-1] + bytes([blob[-1] ^ 1]))

    def test_vault_round_trip_and_wrong_passphrase(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vault.db"
            with Vault(path, "correct horse") as vault:
                sid = vault.create_session("test")
                vault.put(sid, "[EMAIL_1]", "EMAIL", "a@b.com")
                self.assertEqual(vault.mappings(sid), {"[EMAIL_1]": "a@b.com"})
                self.assertEqual(len(vault.list_sessions()), 1)
            with self.assertRaises(VaultError):
                Vault(path, "wrong passphrase")
            # Original must not sit in plaintext in the file.
            self.assertNotIn(b"a@b.com", path.read_bytes())

    def test_unknown_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            with Vault(Path(tmp) / "v.db", "pw") as vault:
                with self.assertRaises(VaultError):
                    vault.mappings("nope")


class FileTests(unittest.TestCase):
    def _docx(self, text):
        xml = ('<?xml version="1.0"?><w:document xmlns:w='
               '"http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
               f"<w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("word/document.xml", xml)
            z.writestr("[Content_Types].xml", "<Types/>")
        return buf.getvalue()

    def test_docx_sanitize_preserves_package(self):
        data = sanitize_docx(self._docx("mail a@b.com"), lambda t: sanitize(t)["sanitized"])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "out.docx"
            path.write_bytes(data)
            text = read_text(path)
        self.assertNotIn("a@b.com", text)
        self.assertIn("[EMAIL_1]", text)

    def test_unsupported_type(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.xyz"
            path.write_text("hi")
            with self.assertRaises(FileError_):
                read_text(path)


class LocalAITests(unittest.TestCase):
    def test_parse_keeps_only_real_spans(self):
        content = json.dumps([
            {"text": "Sara Ahmed", "type": "PERSON", "reason": "name"},
            {"text": "Invented Person", "type": "PERSON", "reason": "hallucinated"},
        ])
        parsed = _parse(content, "Sara Ahmed attended.")
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["text"], "Sara Ahmed")

    def test_parse_garbage(self):
        self.assertEqual(_parse("no json here", "text"), [])


if __name__ == "__main__":
    unittest.main()
