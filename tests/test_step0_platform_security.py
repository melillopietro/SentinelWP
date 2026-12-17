"""
Step 0 (P0) regression tests:
- no hardcoded fallback passwords in login
- whole-database export/import restricted to platform admins
- tenant offboarding (UI + API) restricted to platform admins
- no public default secret key outside production
"""
from tenant_reset import recreate_tenant
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import app
from config import DEFAULT_INSECURE_SECRET, get_validated_secret_key
from core import repository
from core.api_auth import generate_api_key
from core.auth import hash_password
from core.auth.login import authenticate_login_user
from core.models import Tenant, User, UserRole, UserStatus

PLATFORM = "default-tenant"
OTHER = "tenant-b"
VICTIM = "tenant-c"
BACKDOOR_PASSWORDS = ("admin", "admin123", "admin123!", "SentinelWP2026!")


class _Base(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        app.config["WTF_CSRF_ENABLED"] = False
        self.client = app.test_client()
        repository.init_db(force=True)
        # init_db(force=True) keeps tenants: recreate them active on every test.
        for tid, slug in ((PLATFORM, "default"), (OTHER, "tenant-b"), (VICTIM, "tenant-c")):
            recreate_tenant(Tenant(id=tid, name=tid, slug=slug, status="active"))

    def _login(self, tenant_id, role="admin", user_id="u-1"):
        with self.client.session_transaction() as sess:
            sess["user_id"] = user_id
            sess["username"] = "someone"
            sess["role"] = role
            sess["tenant_id"] = tenant_id


class TestNoBackdoorPasswords(_Base):
    def setUp(self):
        super().setUp()
        repository.save_user(User(
            id="adm-b", tenant_id=OTHER, username="admin",
            password_hash=hash_password("a-real-long-password-123"),
            role=UserRole.ADMIN, status=UserStatus.ACTIVE,
        ))

    def test_former_backdoor_passwords_are_rejected(self):
        for pwd in BACKDOOR_PASSWORDS:
            with self.subTest(password=pwd):
                self.assertIsNone(authenticate_login_user("admin", pwd, tenant_slug="tenant-b"))
                self.assertIsNone(authenticate_login_user("admin", pwd))

    def test_real_password_still_works(self):
        user = authenticate_login_user("admin", "a-real-long-password-123", tenant_slug="tenant-b")
        self.assertIsNotNone(user)
        self.assertEqual(user.id, "adm-b")

    def test_empty_hash_never_authenticates(self):
        repository.save_user(User(
            id="adm-empty", tenant_id=VICTIM, username="admin", password_hash="",
            role=UserRole.ADMIN, status=UserStatus.ACTIVE,
        ))
        self.assertIsNone(authenticate_login_user("admin", "", tenant_slug="tenant-c"))
        self.assertIsNone(authenticate_login_user("admin", "admin123", tenant_slug="tenant-c"))


class TestWholeDatabaseOperations(_Base):
    def test_tenant_admin_cannot_export_database(self):
        self._login(OTHER)
        self.assertEqual(self.client.get("/admin/database/export").status_code, 403)

    def test_tenant_admin_cannot_import_database(self):
        self._login(OTHER)
        resp = self.client.post("/admin/database/import", data={"confirm_replace": "1"})
        self.assertEqual(resp.status_code, 403)

    @pytest.mark.real_session_validation
    def test_session_without_tenant_is_not_platform_admin(self):
        with self.client.session_transaction() as sess:
            sess["user_id"] = "u-x"
            sess["role"] = "admin"
        # Rejected by session revalidation (no tenant) before reaching the route.
        self.assertIn(self.client.get("/admin/database/export").status_code, (302, 403))

    def test_platform_admin_can_export_database(self):
        self._login(PLATFORM)
        resp = self.client.get("/admin/database/export")
        self.assertNotEqual(resp.status_code, 403)

    def test_settings_hides_snapshot_controls_for_tenant_admin(self):
        self._login(OTHER)
        resp = self.client.get("/settings?tab=database")
        if resp.status_code == 200:
            self.assertNotIn(b"/admin/database/export", resp.data)
            self.assertNotIn(b"/admin/database/import", resp.data)


class TestTenantOffboarding(_Base):
    def test_tenant_admin_cannot_offboard_other_tenant_via_ui(self):
        self._login(OTHER)
        resp = self.client.post(f"/tenants/{VICTIM}/offboard", data={"action": "soft"})
        self.assertEqual(resp.status_code, 403)
        self.assertNotEqual(repository.get_tenant_by_id(VICTIM).status, "disabled")

    def test_tenant_admin_cannot_delete_other_tenant_via_api_key(self):
        key, raw = generate_api_key("b-admin", OTHER, ["admin"])
        repository.create_api_key(key)
        resp = self.client.delete(
            f"/api/v1/tenants/{VICTIM}?hard=true",
            headers={"X-API-Key": raw, "X-Confirmation": VICTIM},
        )
        self.assertEqual(resp.status_code, 403)
        self.assertIsNotNone(repository.get_tenant_by_id(VICTIM))

    def test_platform_analyst_session_cannot_delete_tenant_via_api(self):
        self._login(PLATFORM, role="analyst")
        resp = self.client.delete(f"/api/v1/tenants/{VICTIM}")
        self.assertEqual(resp.status_code, 403)
        self.assertNotEqual(repository.get_tenant_by_id(VICTIM).status, "disabled")

    def test_platform_admin_can_soft_delete_tenant_via_api(self):
        key, raw = generate_api_key("platform-admin", PLATFORM, ["admin"])
        repository.create_api_key(key)
        resp = self.client.delete(f"/api/v1/tenants/{VICTIM}", headers={"X-API-Key": raw})
        self.assertEqual(resp.status_code, 200, resp.data)
        self.assertEqual(repository.get_tenant_by_id(VICTIM).status, "disabled")

    def test_platform_tenant_itself_is_protected(self):
        from core.tenant_lifecycle import hard_delete_tenant, soft_delete_tenant

        with patch("config.PLATFORM_TENANT_ID", OTHER):
            with self.assertRaises(ValueError):
                soft_delete_tenant(OTHER, actor_id="x")
            with self.assertRaises(ValueError):
                hard_delete_tenant(OTHER, actor_id="x", confirmation=OTHER)


class TestSecretKeyFallback(unittest.TestCase):
    def _resolve(self, key_file, env_key=""):
        env = {"ENVIRONMENT": "development", "WSA_SECRET_KEY": env_key, "WSA_SECRET_KEY_FILE": str(key_file)}
        with patch.dict(os.environ, env):
            return get_validated_secret_key()

    def test_missing_key_never_uses_public_default(self):
        with tempfile.TemporaryDirectory() as d:
            key = self._resolve(Path(d) / ".secret_key")
            self.assertNotEqual(key, DEFAULT_INSECURE_SECRET)
            self.assertGreaterEqual(len(key), 64)

    def test_weak_explicit_key_is_replaced_in_development(self):
        with tempfile.TemporaryDirectory() as d:
            key = self._resolve(Path(d) / ".secret_key", env_key="secret")
            self.assertNotEqual(key, "secret")

    def test_generated_key_is_persisted_and_reused(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / ".secret_key"
            first = self._resolve(path)
            second = self._resolve(path)
            self.assertEqual(first, second)
            self.assertEqual(path.read_text().strip(), first)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_strong_explicit_key_is_used_as_is(self):
        strong = "k" * 20 + "9f3a1c7e5b2d4f6a8c0e1b3d5f7a9c2e"
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(self._resolve(Path(d) / ".secret_key", env_key=strong), strong)


if __name__ == "__main__":
    unittest.main()
