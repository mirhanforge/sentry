"""Regression tests: server-side enforcement of the forced first-login
password change (must_change=1) — the M1 fix in AuthMiddleware (app/main.py).

Covers the three states the review asked for: blocked-before (403 on normal
API routes while must_change=1), allowed-on-the-change-route, and
open-after (full access once the password is changed).
"""
import atexit
import os
import shutil
import tempfile
import unittest

# Hermetic data dir: app.main resolves DATA_DIR at import time, so point it
# at a throwaway directory BEFORE the import (SENTRY_DATA_DIR override).
_TMPDIR = tempfile.mkdtemp(prefix="sentry-m1-test-")
os.environ["SENTRY_DATA_DIR"] = _TMPDIR
atexit.register(shutil.rmtree, _TMPDIR, ignore_errors=True)

from fastapi.testclient import TestClient

from app import auth
from app.main import SESSION_SECRET, app, db


class MustChangeTests(unittest.TestCase):
    def setUp(self):
        # start every test from an empty user table and a fresh client
        # (a fresh cookie jar — sessions must not leak between tests)
        for row in list(db.users_list()):
            db.user_delete(row["username"])
        self.client = TestClient(app)

    def _session(self, username, role="admin", must_change=1,
                 pw="bootstrap-pw"):
        db.user_add(username, auth.hash_password(pw), role, must_change)
        self.client.cookies.set(auth.SESSION_COOKIE,
                                auth.make_session(username, role,
                                                  SESSION_SECRET))

    def test_must_change_blocks_normal_routes_and_opens_after(self):
        self._session("admin")
        # normal API routes: 403 until the password is changed
        for path in ("/api/scans", "/api/credentials", "/api/systems",
                     "/api/overview", "/api/llm/engines"):
            r = self.client.get(path)
            self.assertEqual(r.status_code, 403, path)
            self.assertEqual(r.json(), {"error": "password change required"})
        # the remediation surface stays reachable
        r = self.client.get("/api/me")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["must_change"])
        r = self.client.get("/")          # SPA shell (forced-change UI)
        self.assertEqual(r.status_code, 200)
        r = self.client.get("/api/users")  # users view (admin)
        self.assertEqual(r.status_code, 200)
        # changing the password clears the flag...
        r = self.client.post("/api/users/admin/password",
                             json={"pw": "newpw12345"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(db.user_get("admin")["must_change"], 0)
        # ...and full access follows
        r = self.client.get("/api/scans")
        self.assertEqual(r.status_code, 200)
        r = self.client.get("/api/me")
        self.assertFalse(r.json()["must_change"])

    def test_only_the_own_change_route_is_allowed(self):
        self._session("admin")
        db.user_add("bob", auth.hash_password("pw12345678"), "user", 0)
        # another user's password route: blocked by the middleware allowlist
        r = self.client.post("/api/users/bob/password",
                             json={"pw": "whatever123"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json(), {"error": "password change required"})

    def test_login_mints_a_session_under_the_same_restriction(self):
        db.user_add("admin", auth.hash_password("admin"), "admin", 1)
        r = self.client.post("/login", json={"username": "admin",
                                             "pw": "admin"})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["must_change"])
        # the cookie the login minted (now in the client jar) is subject to
        # the same restriction
        r = self.client.get("/api/scans")
        self.assertEqual(r.status_code, 403)
        r = self.client.post("/api/users/admin/password",
                             json={"pw": "changed123"})
        self.assertEqual(r.status_code, 200)
        r = self.client.get("/api/scans")
        self.assertEqual(r.status_code, 200)

    def test_normal_user_unaffected(self):
        self._session("alice", role="user", must_change=0)
        r = self.client.get("/api/scans")
        self.assertEqual(r.status_code, 200)
        r = self.client.get("/api/users")
        self.assertEqual(r.status_code, 403)  # admin-only route, unchanged

    def test_unauthenticated_behaviour_unchanged(self):
        r = self.client.get("/api/scans")
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json(), {"error": "auth required"})
        r = self.client.get("/api/health")
        self.assertEqual(r.status_code, 200)


if __name__ == "__main__":
    unittest.main()