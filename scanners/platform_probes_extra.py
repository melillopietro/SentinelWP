"""Safe-active checks for Drupal, Ghost, PrestaShop and Shopify (mixin of
PlatformProbeScanner, which decides the platform from the homepage).

Every request is a GET of a public URL; every finding needs proof in the
answer's content, not just HTTP 200; secrets, emails and catalog data are
never stored (findings name keys, count items, list public slugs).

Drupal       version from CHANGELOG.txt (7) or core/CHANGELOG.txt (8, 9);
             contributed modules and themes from the homepage, with the
             version of their .info.yml / .info file; users from JSON:API
             and /user/N redirects; a reachable installer.
Ghost        version from /ghost/api/admin/site/; staff from
             /sitemap-authors.xml; the admin login.
PrestaShop   version from docs/CHANGELOG.txt; modules from the homepage with
             the version of their config.xml; a leftover /install/;
             parameters / settings backups; a guessable back-office path.
Shopify      a SaaS: no core version or server files. Theme and installed
             apps from the homepage, public catalog JSON.

Brute force of logins or admin paths beyond a short list is not done.
"""
from __future__ import annotations

import json
import re
from typing import Optional

from core.models import Severity

DRUPAL = "Drupal"
GHOST = "Ghost"
PRESTASHOP = "PrestaShop"
SHOPIFY = "Shopify"

MAX_MANIFESTS = 6
DRUPAL_USER_IDS = 5
PRESTASHOP_ADMIN_PATHS = ("/admin/", "/admin123/", "/backoffice/", "/adminps/", "/administration/")
PRESTASHOP_CONFIG_BACKUPS = (
    "/app/config/parameters.php.bak", "/app/config/parameters.php~", "/app/config/parameters.yml",
    "/app/config/parameters.yml.bak", "/config/settings.inc.php.bak", "/config/settings.inc.php~",
)
DRUPAL_CORE_THEMES = {"bartik", "olivero", "claro", "seven", "stark", "garland", "classy", "stable", "stable9",
                      "starterkit_theme", "umami"}
PRESTASHOP_CORE_THEMES = {"classic", "default-bootstrap", "hummingbird"}


def _body(resp) -> str:
    return (getattr(resp, "text", "") or "")[:500_000] if resp is not None else ""


def _ok(resp) -> bool:
    return resp is not None and getattr(resp, "status_code", 0) == 200


def _json(resp):
    try:
        return json.loads(_body(resp))
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Pure parsers
# ---------------------------------------------------------------------------

def drupal_version_from_changelog(body: str) -> Optional[str]:
    m = re.search(r"^Drupal (\d+\.\d+(?:\.\d+)?),? \d{4}-\d{2}-\d{2}", body or "", re.M)
    return m.group(1) if m else None


def drupal_extensions_from_html(html: str) -> list:
    """Contributed modules and themes (custom code and core left out)."""
    found = {}
    for m in re.finditer(r"/(?:sites/[a-z0-9_.\-]+/)?modules/(?:contrib/)?([a-z0-9_]+)/", html or "", re.I):
        path = m.group(0).lower()
        if "/custom/" in path or path.startswith("/core/") or m.group(1).lower() in ("contrib", "custom"):
            continue
        found[("module", m.group(1).lower())] = None
    for m in re.finditer(r"/(?:sites/[a-z0-9_.\-]+/)?themes/(?:contrib/)?([a-z0-9_]+)/", html or "", re.I):
        name = m.group(1).lower()
        if name not in DRUPAL_CORE_THEMES and name not in ("contrib", "custom"):
            found[("theme", name)] = None
    # /core/modules/... is core: the first regex also matches it, drop those.
    core = {m.group(1).lower() for m in re.finditer(r"/core/(?:modules|themes)/([a-z0-9_]+)/", html or "", re.I)}
    return [{"type": t, "name": n} for t, n in found if n not in core]


def drupal_extension_version(body: str) -> Optional[str]:
    """version: '8.x-3.4' / version = "7.x-1.5" / version: 2.1.3 -> 3.4 / 1.5 / 2.1.3."""
    m = re.search(r"^version\s*[:=]\s*['\"]?(?:\d+\.x-)?(\d+\.\d+(?:\.\d+)?(?:-[a-z]+\d*)?)", body or "", re.M)
    if not m or not re.search(r"^(name|core|type)\s*[:=]", body or "", re.M):
        return None
    return m.group(1)


def ghost_staff_from_sitemap(body: str) -> list:
    if "<urlset" not in (body or ""):
        return []
    return list(dict.fromkeys(re.findall(r"<loc>\s*[^<]*/author/([^/<?#]+)/?\s*</loc>", body)))


def prestashop_version_from_changelog(body: str) -> Optional[str]:
    if not re.search(r"prestashop", body or "", re.I):
        return None
    m = re.search(r"^#*\s*v?(1\.[5-7]\.\d+(?:\.\d+)?|[89]\.\d+\.\d+)\s*-\s*\(?\d{4}", body or "", re.M)
    return m.group(1) if m else None


def prestashop_extensions_from_html(html: str) -> list:
    found = {}
    for m in re.finditer(r"/modules/([a-z0-9_]+)/", html or "", re.I):
        found[("module", m.group(1).lower())] = None
    for m in re.finditer(r"/themes/([a-z0-9_\-]+)/(?:assets|css|js)/", html or "", re.I):
        if m.group(1).lower() not in PRESTASHOP_CORE_THEMES:
            found[("theme", m.group(1).lower())] = None
    return [{"type": t, "name": n} for t, n in found]


def prestashop_module_version(body: str) -> Optional[str]:
    if "<module" not in (body or ""):
        return None
    m = re.search(r"<version>\s*(?:<!\[CDATA\[)?\s*(\d+(?:\.\d+)+)", body)
    return m.group(1) if m else None


def shopify_extensions_from_html(html: str) -> list:
    """Theme (Shopify.theme) and apps (scripts asyncLoad() injects)."""
    found = {}
    m = re.search(r"Shopify\.theme\s*=\s*\{[^}]*?\"name\"\s*:\s*\"([^\"]{1,80})\"", html or "")
    if m:
        found[("theme", m.group(1))] = None
    block = re.search(r"function asyncLoad\(\)\s*\{.*?var urls\s*=\s*\[(.*?)\]", html or "", re.S)
    if block:
        for url in re.findall(r"\"(https?:[^\"]+)\"", block.group(1).replace("\\/", "/")):
            host = re.sub(r"^https?://", "", url).split("/")[0].lower()
            if host and not host.endswith(("shopify.com", "shopifycdn.com", "myshopify.com")):
                found[("app", host)] = None
    return [{"type": t, "name": n} for t, n in found]


def exposed_prestashop_keys(body: str) -> list:
    keys = set()
    for key, pattern in (("database_password", r"database_password|_DB_PASSWD_"),
                         ("database_user", r"database_user|_DB_USER_"),
                         ("database_host", r"database_host|_DB_SERVER_"),
                         ("secret", r"\bsecret\b|_COOKIE_KEY_|cookie_key"),
                         ("mailer_password", r"mailer_password")):
        if re.search(pattern, body):
            keys.add(key)
    return sorted(keys)


# ---------------------------------------------------------------------------
# Probes (mixed into PlatformProbeScanner: _fetch, _add_finding, _version_finding,
# _secret_exposure, _login_page, _listings, _extensions_finding)
# ---------------------------------------------------------------------------

class ExtraPlatformProbes:

    # ------------------------------------------------------------------ Drupal
    def _drupal(self) -> None:
        for path in ("/CHANGELOG.txt", "/core/CHANGELOG.txt"):
            resp = self._fetch(path)
            version = drupal_version_from_changelog(_body(resp)) if _ok(resp) else None
            if version:
                self._version_finding(DRUPAL, version, path, exact=version.count(".") >= 1)
                break

        for path in ("/core/install.php", "/install.php"):
            resp = self._fetch(path)
            body = _body(resp)
            if _ok(resp) and re.search(r"Drupal", body) and re.search(r"Choose language|Select an installation "
                                                                       r"profile|install_select", body) \
                    and not re.search(r"already installed", body, re.I):
                self._add_finding(
                    category="exposure",
                    title=f"Drupal Installer Exposed ({path})",
                    description=(f"{self.base + path} runs the Drupal installer: the site is not installed, so "
                                 "anyone can install it with their own database and administrator."),
                    severity=Severity.CRITICAL,
                    confidence=0.9,
                    remediation="Finish the installation now, or take the files off the public web root until "
                                "it is done.",
                    raw_data={"url": self.base + path, "vulnerability_id": "exposure:drupal-install"},
                )
                break

        self._drupal_users()
        extensions = drupal_extensions_from_html(self.home_html)
        for ext in extensions[:MAX_MANIFESTS]:
            name = ext["name"]
            kind = "modules" if ext["type"] == "module" else "themes"
            for path in (f"/{kind}/contrib/{name}/{name}.info.yml", f"/{kind}/{name}/{name}.info.yml",
                         f"/sites/all/{kind}/{name}/{name}.info", f"/sites/all/{kind}/contrib/{name}/{name}.info"):
                resp = self._fetch(path)
                version = drupal_extension_version(_body(resp)) if _ok(resp) else None
                if version:
                    ext.update(version=version, source=path)
                    break
        for ext in extensions:
            ext.setdefault("version", None)
            ext.setdefault("source", "homepage")
            ext["platform"] = DRUPAL
        self._extensions_finding(DRUPAL, "Modules and Themes", extensions, "the homepage")

    def _drupal_users(self) -> None:
        names, sources = [], []
        resp = self._fetch("/jsonapi/user/user")
        data = _json(resp) if _ok(resp) else None
        if isinstance(data, dict) and isinstance(data.get("data"), list):
            for u in data["data"]:
                attrs = u.get("attributes") if isinstance(u, dict) else None
                name = attrs.get("name") or attrs.get("display_name") if isinstance(attrs, dict) else None
                if name and name not in names and str(name).lower() != "anonymous":
                    names.append(str(name)[:64])
            if names:
                sources.append("/jsonapi/user/user")
        for uid in range(1, DRUPAL_USER_IDS + 1):
            resp = self._get(f"{self.base}/user/{uid}", allow_redirects=False)
            if resp is None or resp.status_code not in (301, 302):
                continue
            m = re.search(r"/users?/([^/?#]+)/?$", resp.headers.get("Location", ""))
            if m and not m.group(1).isdigit() and m.group(1) not in names:
                names.append(m.group(1)[:64])
                if "/user/N" not in sources:
                    sources.append("/user/N")
        if not names:
            return
        self._add_finding(
            category="enumeration",
            title="Drupal User Enumeration",
            description=(f"{', '.join(sources)} disclose {len(names)} account name(s): {', '.join(names[:10])}. "
                         "Known usernames make password guessing against /user/login much easier."),
            severity=Severity.MEDIUM,
            confidence=0.9,
            remediation="Remove 'View user information' from the anonymous role, disable or restrict the "
                        "JSON:API module (read-only, authenticated users), and do not alias /user/N to names.",
            raw_data={"usernames": names[:50], "sources": sources, "vulnerability_id": "drupal-user-enumeration"},
        )

    # ------------------------------------------------------------------ Ghost
    def _ghost(self) -> None:
        resp = self._fetch("/ghost/api/admin/site/")
        data = _json(resp) if _ok(resp) else None
        site = data.get("site") if isinstance(data, dict) else None
        version = str(site.get("version") or "") if isinstance(site, dict) else ""
        if re.match(r"^\d+\.\d+", version):
            # Ghost publishes major.minor only: not exact enough for a CVE match.
            self._version_finding(GHOST, version, "/ghost/api/admin/site/", exact=version.count(".") >= 2)

        resp = self._fetch("/sitemap-authors.xml")
        staff = ghost_staff_from_sitemap(_body(resp)) if _ok(resp) else []
        if staff:
            self._add_finding(
                category="enumeration",
                title="Ghost Staff Listed in Author Sitemap",
                description=(f"/sitemap-authors.xml lists {len(staff)} staff profile(s): {', '.join(staff[:10])}. "
                             "Ghost signs staff in by email, so these slugs are not logins, but they name the "
                             "people to target with phishing and password guessing."),
                severity=Severity.LOW,
                confidence=0.9,
                remediation="Keep staff accounts on two-factor authentication (Ghost staff device "
                            "verification) and use author profiles that do not reveal admin staff.",
                raw_data={"usernames": staff[:50], "vulnerability_id": "ghost-author-sitemap"},
            )

        resp = self._fetch("/ghost/")
        if _ok(resp) and re.search(r"ghost-admin|<title>\s*Ghost Admin", _body(resp), re.I):
            self._login_page(GHOST, "/ghost/")

    # ------------------------------------------------------------------ PrestaShop
    def _prestashop(self) -> None:
        for path in ("/docs/CHANGELOG.txt", "/CHANGELOG.txt"):
            resp = self._fetch(path)
            version = prestashop_version_from_changelog(_body(resp)) if _ok(resp) else None
            if version:
                self._version_finding(PRESTASHOP, version, path, exact=True)
                break

        resp = self._fetch("/install/index.php")
        body = _body(resp)
        if _ok(resp) and re.search(r"PrestaShop", body) and re.search(r"Installation Assistant|install_form|"
                                                                     r"Choose your language", body, re.I):
            self._add_finding(
                category="exposure",
                title="PrestaShop Installer Present (/install/)",
                description=(f"The PrestaShop installation assistant answers at {self.base}/install/. PrestaShop "
                             "requires this folder to be deleted: a reachable installer can reinstall the shop "
                             "or point it to another database."),
                severity=Severity.CRITICAL,
                confidence=0.9,
                remediation="Delete the /install/ directory (PrestaShop renames it during setup; remove any copy).",
                raw_data={"url": self.base + "/install/", "vulnerability_id": "exposure:prestashop-install"},
            )

        for path in PRESTASHOP_CONFIG_BACKUPS:
            resp = self._fetch(path)
            body = _body(resp)
            if _ok(resp) and re.search(r"database_password|_DB_PASSWD_", body) \
                    and not re.search(r"<html", body[:500], re.I):
                self._secret_exposure(
                    title="PrestaShop Configuration File Exposed",
                    path=path, keys=exposed_prestashop_keys(body),
                    remediation=f"Delete {path} or deny access to app/config and config/, then change the "
                                f"database password and the cookie key.",
                )
                break

        for path in PRESTASHOP_ADMIN_PATHS:
            resp = self._fetch(path)
            body = _body(resp)
            if _ok(resp) and re.search(r'id="login_form"|name="passwd"', body) and re.search(r"prestashop", body, re.I):
                self._login_page(PRESTASHOP, path)
                break

        extensions = prestashop_extensions_from_html(self.home_html)
        for ext in [e for e in extensions if e["type"] == "module"][:MAX_MANIFESTS]:
            for path in (f"/modules/{ext['name']}/config.xml", f"/modules/{ext['name']}/config_en.xml"):
                resp = self._fetch(path)
                version = prestashop_module_version(_body(resp)) if _ok(resp) else None
                if version:
                    ext.update(version=version, source=path)
                    break
        for ext in extensions:
            ext.setdefault("version", None)
            ext.setdefault("source", "homepage")
            ext["platform"] = PRESTASHOP
        self._extensions_finding(PRESTASHOP, "Modules and Themes", extensions, "the homepage")

    # ------------------------------------------------------------------ Shopify
    def _shopify(self) -> None:
        resp = self._fetch("/products.json?limit=1")
        data = _json(resp) if _ok(resp) else None
        if isinstance(data, dict) and isinstance(data.get("products"), list):
            self._add_finding(
                category="information_disclosure",
                title="Shopify Product Catalog JSON Public",
                description=("/products.json returns the catalog (products, variants, prices, SKUs, vendors) "
                             "as JSON to anyone. It is Shopify's default; competitors and scrapers use it to "
                             "copy the catalog and track prices and stock."),
                severity=Severity.INFO,
                confidence=0.95,
                remediation="Accept it as a Shopify default, or hide unpublished data (vendors, SKUs) and add bot "
                            "protection in front of the store if scraping is a concern.",
                raw_data={"url": self.base + "/products.json", "vulnerability_id": "shopify-products-json"},
            )
        extensions = [dict(e, version=None, source="homepage", platform=SHOPIFY)
                      for e in shopify_extensions_from_html(self.home_html)]
        self._extensions_finding(SHOPIFY, "Theme and Apps", extensions, "the homepage")
