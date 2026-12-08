"""At-rest credential encryption (secure_store)."""
import os
import tempfile
import unittest
from pathlib import Path

from app import secure_store


class SecureStoreTest(unittest.TestCase):
    def setUp(self):
        self._saved_env = os.environ.pop("SENTRY_MASTER_KEY", None)
        self._saved_fernet = secure_store._fernet
        self._saved_keyfile = secure_store._KEY_FILE
        secure_store._fernet = None

    def tearDown(self):
        secure_store._fernet = self._saved_fernet
        secure_store._KEY_FILE = self._saved_keyfile
        if self._saved_env is not None:
            os.environ["SENTRY_MASTER_KEY"] = self._saved_env

    def test_roundtrip_with_env_key(self):
        os.environ["SENTRY_MASTER_KEY"] = "test-passphrase"
        ct = secure_store.encrypt("hunter2")
        self.assertTrue(ct.startswith("enc:v1:"))
        self.assertNotIn("hunter2", ct)
        self.assertEqual(secure_store.decrypt(ct), "hunter2")

    def test_deterministic_key_derivation(self):
        os.environ["SENTRY_MASTER_KEY"] = "same-pass"
        k1 = secure_store._key_from_passphrase("same-pass")
        secure_store._fernet = None
        k2 = secure_store._key_from_passphrase("same-pass")
        self.assertEqual(k1, k2)
        ct = secure_store.encrypt("abc")
        self.assertEqual(secure_store.decrypt(ct), "abc")

    def test_legacy_plaintext_passthrough(self):
        os.environ["SENTRY_MASTER_KEY"] = "x"
        legacy = '{"password":"old"}'
        self.assertEqual(secure_store.decrypt(legacy), legacy)

    def test_empty_passthrough(self):
        self.assertEqual(secure_store.encrypt(""), "")
        self.assertEqual(secure_store.decrypt(""), "")

    def test_wrong_key_raises_valueerror(self):
        os.environ["SENTRY_MASTER_KEY"] = "key-a"
        ct = secure_store.encrypt("secret")
        os.environ["SENTRY_MASTER_KEY"] = "key-b"
        secure_store._fernet = None
        with self.assertRaises(ValueError):
            secure_store.decrypt(ct)

    def test_keyfile_fallback_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            secure_store._KEY_FILE = Path(td) / ".master_key"
            ct = secure_store.encrypt("filekey-secret")
            self.assertEqual(secure_store.decrypt(ct), "filekey-secret")
            self.assertTrue(secure_store._KEY_FILE.exists())


if __name__ == "__main__":
    unittest.main()