"""
Step 1 (authentication / authorization) regression tests:
- OIDC: ID token validation, identity keyed on issuer+subject, strict tenant resolution
- API: viewers cannot write through role-named scopes
- Sessions: revalidated against the database on every request
- Findings: RISK_ACCEPTED only through the approval workflow
- Access requests: filed and handled per tenant
"""
from tenant_reset import recreate_tenant
import base64
import json
import os
import sys
import time
import unittest
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import app
from core import repository
from core.api_auth import generate_api_key
from core.auth import hash_password
from core.auth.oidc import OIDCClient, OIDCConfig, OIDCValidationError
from core.models import (
    Finding, ScanResult, ScanStatus, Severity, Tenant, User, UserRole, UserStatus,
)

ISSUER = "https://idp.example.test"
CLIENT_ID = "sentinelwp"
OIDC_ENV = {
    "OIDC_ENABLED": "true",
    "OIDC_ISSUER_URL": ISSUER,
    "OIDC_CLIENT_ID": CLIENT_ID,
    "OIDC_CLIENT_SECRET": "s3cret",
    "OIDC_TENANT_CLAIM": "tenant_id",
    "OIDC_DEFAULT_TENANT_ID": "",
}


def _b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def _id_token(**overrides) -> str:
    claims = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": "idp-user-1",
        "exp": time.time() + 300,
        "iat": time.time(),
        "nonce": "nonce-1",
        "name": "Mallory",
        "email": "mallory@example.test",
        "groups": ["viewers"],
        "tenant_id": "tenant-b",
    }
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return f"{_b64({'alg': 'RS256'})}.{_b64(claims)}.sig"


def _reset_tenants():
    for tid, slug in (("default-tenant", "default"), ("tenant-b", "tenant-b"), ("tenant-c", "tenant-c")):
        recreate_tenant(Tenant(id=tid, name=tid, slug=slug, status="active"))


class _AppCase(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        app.config["WTF_CSRF_ENABLED"] = False
        self.client = app.test_client()
        repository.init_db(force=True)
        _reset_tenants()

    def _session(self, user_id, tenant_id, role):
        with self.client.session_transaction() as sess:
            sess["user_id"] = user_id
            sess["username"] = user_id
            sess["role"] = role
            sess["tenant_id"] = tenant_id


# --------------------------------------------------------------------------- OIDC unit


class TestIdTokenValidation(unittest.TestCase):
    def setUp(self):
        self.client = OIDCClient(OIDCConfig(enabled=True, issuer_url=ISSUER, client_id=CLIENT_ID))
        self.now = time.time()

    def _claims(self, **overrides):
        token = _id_token(**overrides)
        return self.client.decode_token_unverified(token)

    def test_valid_token_passes(self):
        self.client.validate_id_token_claims(self._claims(), "nonce-1", now=self.now)

    def test_rejections(self):
        cases = {
            "issuer": (self._claims(iss="https://evil.test"), "nonce-1"),
            "audience": (self._claims(aud="other-client"), "nonce-1"),
            "azp": (self._claims(aud=[CLIENT_ID, "other"]), "nonce-1"),
            "expired": (self._claims(exp=self.now - 3600), "nonce-1"),
            "future iat": (self._claims(iat=self.now + 3600), "nonce-1"),
            "nonce mismatch": (self._claims(nonce="other"), "nonce-1"),
            "no expected nonce": (self._claims(), None),
            "no nonce in token": (self._claims(nonce=None), "nonce-1"),
            "no subject": (self._claims(sub=""), "nonce-1"),
        }
        for name, (claims, nonce) in cases.items():
            with self.subTest(name):
                with self.assertRaises(OIDCValidationError):
                    self.client.validate_id_token_claims(claims, nonce, now=self.now)

    def test_multi_audience_with_azp_passes(self):
        claims = self._claims(aud=[CLIENT_ID, "other"], azp=CLIENT_ID)
        self.client.validate_id_token_claims(claims, "nonce-1", now=self.now)

    def test_stable_user_id_depends_on_issuer_and_subject_only(self):
        a = OIDCClient.stable_user_id({"iss": ISSUER, "sub": "x", "name": "admin"})
        b = OIDCClient.stable_user_id({"iss": ISSUER + "/", "sub": "x", "name": "someone"})
        c = OIDCClient.stable_user_id({"iss": "https://other.test", "sub": "x"})
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertTrue(a.startswith("oidc-"))

    def test_tenant_comes_only_from_configured_claim(self):
        self.assertIsNone(self.client.resolve_tenant({"org": "tenant-c"}, default_tenant=None))
        self.assertEqual(self.client.resolve_tenant({"tenant_id": "tenant-b"}, default_tenant=None), "tenant-b")

    def test_token_endpoint_must_be_https(self):
        client = OIDCClient(OIDCConfig(enabled=True, issuer_url="http://idp.example.test", client_id=CLIENT_ID))
        with self.assertRaises(OIDCValidationError):
            client.exchange_code_for_tokens("code")


# --------------------------------------------------------------------------- OIDC flow


class TestOidcCallback(_AppCase):
    def setUp(self):
        super().setUp()
        self.local_admin = User(
            id="local-admin-b", tenant_id="tenant-b", username="admin",
            password_hash=hash_password("local-admin-password-1"),
            role=UserRole.ADMIN, status=UserStatus.ACTIVE,
        )
        repository.save_user(self.local_admin)
        # init_db(force=True) keeps users: drop SSO accounts left by earlier tests.
        repository._get_conn().execute("DELETE FROM users WHERE id LIKE 'oidc-%'")
        repository._get_conn().commit()
        self.env = patch.dict(os.environ, OIDC_ENV)
        self.env.start()

    def tearDown(self):
        self.env.stop()

    def _callback(self, token, nonce="nonce-1", state="state-1"):
        with self.client.session_transaction() as sess:
            sess["oidc_state"] = state
            sess["oidc_nonce"] = nonce
        with patch.object(OIDCClient, "exchange_code_for_tokens", return_value={"id_token": token}):
            resp = self.client.get(f"/auth/oidc/callback?code=abc&state={state}")
        with self.client.session_transaction() as sess:
            return resp, dict(sess)

    def test_display_name_admin_does_not_take_over_local_admin(self):
        resp, sess = self._callback(_id_token(name="admin", groups=["admins"]))
        self.assertEqual(resp.status_code, 302)
        self.assertNotEqual(sess.get("user_id"), self.local_admin.id)
        self.assertTrue(sess.get("user_id", "").startswith("oidc-"))
        local = repository.get_user_by_id(self.local_admin.id)
        self.assertEqual(local.role, UserRole.ADMIN)
        self.assertEqual(local.tenant_id, "tenant-b")
        self.assertNotEqual(repository.get_user_by_id(sess["user_id"]).username, "admin")

    def test_sso_account_cannot_log_in_with_password(self):
        _, sess = self._callback(_id_token())
        sso_user = repository.get_user_by_id(sess["user_id"])
        from core.auth.login import authenticate_login_user
        self.assertIsNone(authenticate_login_user(sso_user.username, "!sso-only", tenant_slug="tenant-b"))

    def test_nonce_mismatch_is_rejected(self):
        _, sess = self._callback(_id_token(nonce="attacker"))
        self.assertNotIn("user_id", sess)

    def test_wrong_issuer_is_rejected(self):
        _, sess = self._callback(_id_token(iss="https://evil.test"))
        self.assertNotIn("user_id", sess)

    def test_missing_tenant_claim_is_denied_without_explicit_default(self):
        _, sess = self._callback(_id_token(tenant_id=None, org="tenant-c"))
        self.assertNotIn("user_id", sess)

    def test_unknown_tenant_is_denied(self):
        _, sess = self._callback(_id_token(tenant_id="no-such-tenant"))
        self.assertNotIn("user_id", sess)

    def test_explicit_default_tenant_is_used(self):
        with patch.dict(os.environ, {"OIDC_DEFAULT_TENANT_ID": "tenant-c"}):
            _, sess = self._callback(_id_token(tenant_id=None))
        self.assertEqual(sess.get("tenant_id"), "tenant-c")

    def test_existing_sso_user_is_not_moved_to_another_tenant(self):
        _, first = self._callback(_id_token())
        self.assertEqual(first.get("tenant_id"), "tenant-b")
        self.client = app.test_client()
        _, second = self._callback(_id_token(tenant_id="tenant-c"))
        self.assertNotIn("user_id", second)
        self.assertEqual(repository.get_user_by_id(first["user_id"]).tenant_id, "tenant-b")

    def test_role_follows_idp_and_unknown_roles_become_viewer(self):
        _, sess = self._callback(_id_token(groups=["sentinelwp-auditors"]))
        self.assertEqual(sess.get("role"), "viewer")
        self.client = app.test_client()
        _, sess = self._callback(_id_token(groups=["sentinelwp-analysts"]))
        self.assertEqual(sess.get("role"), "analyst")

    def test_disabled_sso_user_is_denied(self):
        _, sess = self._callback(_id_token())
        user = repository.get_user_by_id(sess["user_id"])
        user.status = UserStatus.DISABLED
        repository.save_user(user)
        self.client = app.test_client()
        _, sess = self._callback(_id_token())
        self.assertNotIn("user_id", sess)

    def test_state_is_single_use(self):
        self._callback(_id_token())
        with self.client.session_transaction() as sess:
            self.assertNotIn("oidc_state", sess)
            self.assertNotIn("oidc_nonce", sess)


# --------------------------------------------------------------------------- API scopes


class TestViewerCannotWriteViaApi(_AppCase):
    def test_viewer_session_blocked_on_write_endpoints(self):
        self._session("viewer-b", "tenant-b", "viewer")
        cases = [
            ("/api/v1/discovery/candidates/x/promote", {}),
            ("/api/v1/discovery/scopes", {"name": "n", "root_domain": "example.test"}),
            ("/api/v1/business-units", {"name": "n", "code": "c"}),
        ]
        for url, body in cases:
            with self.subTest(url):
                self.assertEqual(self.client.post(url, json=body).status_code, 403)

    def test_viewer_session_can_still_read(self):
        self._session("viewer-b", "tenant-b", "viewer")
        self.assertEqual(self.client.get("/api/v1/business-units").status_code, 200)

    def test_analyst_session_can_create_business_unit(self):
        self._session("analyst-b", "tenant-b", "analyst")
        resp = self.client.post("/api/v1/business-units", json={"name": "Ops", "code": "ops"})
        self.assertEqual(resp.status_code, 201)

    def test_api_key_needs_write_scope_for_post(self):
        read_key, read_raw = generate_api_key("ro", "tenant-b", ["viewer"])
        repository.create_api_key(read_key)
        resp = self.client.post("/api/v1/business-units", json={"name": "n", "code": "c"},
                                headers={"X-API-Key": read_raw})
        self.assertEqual(resp.status_code, 403)

        write_key, write_raw = generate_api_key("rw", "tenant-b", ["viewer", "assets:write"])
        repository.create_api_key(write_key)
        resp = self.client.post("/api/v1/business-units", json={"name": "n2", "code": "c2"},
                                headers={"X-API-Key": write_raw})
        self.assertEqual(resp.status_code, 201)


# --------------------------------------------------------------------------- sessions


@pytest.mark.real_session_validation
class TestSessionRevalidation(_AppCase):
    PASSWORD = "Correct-Horse-Battery-9"

    def setUp(self):
        super().setUp()
        self.user = User(
            id="reval-admin", tenant_id="tenant-b", username="reval_admin",
            password_hash=hash_password(self.PASSWORD),
            role=UserRole.ADMIN, status=UserStatus.ACTIVE,
        )
        repository.save_user(self.user)
        self.limiter = patch("core.rate_limiter.rate_limiter.is_allowed", return_value=(True, 0))
        self.limiter.start()
        resp = self.client.post("/login", data={
            "username": "reval_admin", "password": self.PASSWORD, "tenant_slug": "tenant-b",
        })
        self.assertEqual(resp.status_code, 302)

    def tearDown(self):
        self.limiter.stop()

    def _logged_in(self):
        with self.client.session_transaction() as sess:
            return "user_id" in sess

    def test_valid_session_keeps_working(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertTrue(self._logged_in())

    def test_deleted_user_loses_session(self):
        repository._get_conn().execute("DELETE FROM users WHERE id = ?", (self.user.id,))
        repository._get_conn().commit()
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers["Location"])
        self.assertFalse(self._logged_in())

    def test_disabled_user_loses_session(self):
        self.user.status = UserStatus.DISABLED
        repository.save_user(self.user)
        self.assertEqual(self.client.get("/").status_code, 302)
        self.assertFalse(self._logged_in())

    def test_demoted_user_loses_admin_rights_immediately(self):
        self.user.role = UserRole.VIEWER
        repository.save_user(self.user)
        self.assertEqual(self.client.get("/users").status_code, 403)

    def test_password_change_elsewhere_invalidates_session(self):
        repository.update_user(self.user.id, tenant_id="tenant-b",
                               password_hash=hash_password("Another-Strong-Pass-7"))
        self.assertEqual(self.client.get("/").status_code, 302)
        self.assertFalse(self._logged_in())

    def test_own_password_change_keeps_current_session(self):
        resp = self.client.post("/settings", data={
            "action": "change_password",
            "old_password": self.PASSWORD,
            "new_password": "Brand-New-Strong-Pass-3",
            "confirm_password": "Brand-New-Strong-Pass-3",
        })
        self.assertIn(resp.status_code, (200, 302))
        self.assertEqual(self.client.get("/").status_code, 200)
        stored = repository.get_user_by_id(self.user.id)
        self.assertNotEqual(stored.password_hash, self.user.password_hash)

    def test_weak_new_password_is_rejected(self):
        self.client.post("/settings", data={
            "action": "change_password",
            "old_password": self.PASSWORD,
            "new_password": "short",
            "confirm_password": "short",
        })
        stored = repository.get_user_by_id(self.user.id)
        self.assertEqual(stored.password_hash, self.user.password_hash)

    def test_stale_session_on_api_gets_401(self):
        self.user.status = UserStatus.DISABLED
        repository.save_user(self.user)
        self.assertEqual(self.client.get("/api/v1/business-units").status_code, 401)

    def test_forged_session_for_unknown_user_is_rejected(self):
        client = app.test_client()
        with client.session_transaction() as sess:
            sess["user_id"] = "ghost"
            sess["role"] = "admin"
            sess["tenant_id"] = "tenant-b"
        self.assertEqual(client.get("/users").status_code, 302)


# --------------------------------------------------------------------------- risk acceptance


class TestRiskAcceptanceRequiresWorkflow(_AppCase):
    def setUp(self):
        super().setUp()
        scan = ScanResult(tenant_id="tenant-b", target_url="https://ra.example.test",
                          status=ScanStatus.COMPLETED)
        repository.save_scan(scan)
        self.finding = Finding(
            scan_id=scan.id, tenant_id="tenant-b", category="headers", title="RA test",
            description="d", severity=Severity.HIGH, confidence=0.9, status="OPEN",
        )
        repository.save_finding(self.finding)

    def _status(self):
        return repository.get_finding(self.finding.id, tenant_id="tenant-b").status

    def test_ui_status_endpoint_refuses_risk_accepted(self):
        self._session("analyst-b", "tenant-b", "analyst")
        resp = self.client.post(f"/finding/{self.finding.id}/status", data={"new_status": "RISK_ACCEPTED"})
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(self._status(), "OPEN")

    def test_api_status_endpoint_refuses_risk_accepted(self):
        self._session("analyst-b", "tenant-b", "analyst")
        resp = self.client.post(f"/api/v1/findings/{self.finding.id}/status", json={"status": "risk_accepted"})
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(self._status(), "OPEN")

    def test_other_transitions_still_work(self):
        self._session("analyst-b", "tenant-b", "analyst")
        resp = self.client.post(f"/api/v1/findings/{self.finding.id}/status", json={"status": "ACKNOWLEDGED"})
        self.assertEqual(resp.status_code, 200, resp.data)
        self.assertEqual(self._status(), "ACKNOWLEDGED")


# --------------------------------------------------------------------------- access requests


class TestAccessRequestsArePerTenant(_AppCase):
    def _pending(self, tenant_id):
        return repository.list_pending_access_requests(tenant_id=tenant_id, limit=50)

    def test_request_with_slug_is_filed_under_that_tenant(self):
        self.client.post("/request-access", data={
            "username": "newbie", "email": "n@example.test", "justification": "x", "tenant_slug": "tenant-b",
        })
        self.assertTrue(any(r.get("username") == "newbie" for r in self._pending("tenant-b")))
        self.assertFalse(any(r.get("username") == "newbie" for r in self._pending("tenant-c")))

    def test_unknown_slug_goes_to_platform_tenant(self):
        self.client.post("/request-access", data={
            "username": "lost", "email": "l@example.test", "justification": "x", "tenant_slug": "nope",
        })
        self.assertTrue(any(r.get("username") == "lost" for r in self._pending("default-tenant")))

    def test_password_reset_goes_to_the_users_tenant(self):
        repository.save_user(User(id="u-reset", tenant_id="tenant-c", username="reset_me_unique",
                                  password_hash="x", role=UserRole.VIEWER, status=UserStatus.ACTIVE))
        self.client.post("/forgot-password", data={"username": "reset_me_unique"})
        self.assertTrue(any(r.get("username") == "reset_me_unique" for r in self._pending("tenant-c")))

    def test_admin_cannot_handle_another_tenants_request(self):
        self.client.post("/request-access", data={
            "username": "victim_req", "email": "v@example.test", "justification": "x", "tenant_slug": "tenant-b",
        })
        req = next(r for r in self._pending("tenant-b") if r.get("username") == "victim_req")
        self._session("admin-c", "tenant-c", "admin")
        self.client.post(f"/admin/access-request/{req['id']}/handle")
        self.assertTrue(any(r.get("id") == req["id"] for r in self._pending("tenant-b")))


if __name__ == "__main__":
    unittest.main()
