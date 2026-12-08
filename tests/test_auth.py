"""Unit tests for user access (app/auth.py + db user/engine methods)."""
import os
import tempfile
import unittest

from app import auth
from app.db import DB


def _mkdb(path):
    return DB(path)


class PasswordTests(unittest.TestCase):
    def test_hash_verify_roundtrip(self):
        h = auth.hash_password("correct-horse-battery")
        self.assertTrue(h.startswith("pbkdf2$"))
        self.assertTrue(auth.verify_password("correct-horse-battery", h))
        self.assertFalse(auth.verify_password("wrong", h))
        self.assertFalse(auth.verify_password("correct-horse-battery", "garbage"))
        self.assertFalse(auth.verify_password("", ""))


class SessionTests(unittest.TestCase):
    def test_sign_verify_and_rejections(self):
        secret = b"0" * 32
        tok = auth.make_session("admin", "admin", secret)
        payload = auth.read_session(tok, secret)
        self.assertIsNotNone(payload)
        self.assertEqual(payload["u"], "admin")
        self.assertEqual(payload["r"], "admin")
        # wrong key / tampered / expired / malformed
        self.assertIsNone(auth.read_session(tok, b"1" * 32))
        self.assertIsNone(auth.read_session(tok[:-3] + "abc", secret))
        self.assertIsNone(auth.read_session(
            auth.make_session("admin", "admin", secret, ttl=-10), secret))
        self.assertIsNone(auth.read_session(None, secret))
        self.assertIsNone(auth.read_session("no-dot-here", secret))


class UserDbTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db = _mkdb(os.path.join(self._tmp.name, "t.db"))

    def tearDown(self):
        self._tmp.cleanup()

    def test_user_crud(self):
        self.db.user_add("alice", auth.hash_password("pw12345678"), "user")
        u = self.db.user_get("alice")
        self.assertEqual(u["role"], "user")
        self.assertEqual(len(self.db.users_list()), 1)
        self.db.user_set_pw("alice", auth.hash_password("newpw12345"))
        row = self.db.user_get("alice")
        self.assertTrue(auth.verify_password("newpw12345", row["pw"]))
        self.assertEqual(row["must_change"], 0)
        self.db.user_touch_login("alice")
        self.assertGreater(self.db.user_get("alice")["last_login"], 0)
        self.db.user_delete("alice")
        self.assertIsNone(self.db.user_get("alice"))

    def test_bootstrap_first_user(self):
        name = auth.ensure_first_user(self.db)
        self.assertEqual(name, "admin")
        u = self.db.user_get("admin")
        self.assertEqual(u["role"], "admin")
        self.assertEqual(u["must_change"], 1)
        # default credentials admin/admin, forced change on first use
        self.assertTrue(u["pw"].startswith("pbkdf2$"))
        self.assertTrue(auth.verify_password("admin", u["pw"]))
        # second start: existing users -> no bootstrap
        self.assertIsNone(auth.ensure_first_user(self.db))

    def test_bootstrap_env_password(self):
        name = auth.ensure_first_user(self.db, "owner-chosen-pw")
        self.assertEqual(name, "admin")
        self.assertEqual(self.db.user_get("admin")["must_change"], 0)

    def test_llm_engine_registry(self):
        self.db.llm_engine_upsert("eng1", {"id": "eng1", "host": "x"}, 1)
        rows = self.db.llm_engines_list()
        self.assertEqual(rows[0]["id"], "eng1")
        self.assertEqual(rows[0]["cfg"]["host"], "x")
        self.db.llm_engine_upsert("eng1", {"id": "eng1", "host": "y"}, 0)
        row = self.db.llm_engines_list()[0]
        self.assertEqual(row["enabled"], 0)
        self.assertEqual(row["cfg"]["host"], "y")
        self.db.llm_engine_delete("eng1")
        self.assertEqual(self.db.llm_engines_list(), [])


if __name__ == "__main__":
    unittest.main()