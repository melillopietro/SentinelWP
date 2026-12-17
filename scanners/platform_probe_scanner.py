"""Safe-active checks for Joomla and Magento (Drupal, Ghost, PrestaShop and
Shopify: see platform_probes_extra): exact version and critical exposures.

Runs only in safe-active / full scans and only when the homepage identifies
the platform (same fingerprint as TechnologyScanner, on the shared homepage:
no extra request to decide). Every request is a GET of a public URL; nothing
is written, no credential is tried.

Version (feeds the NVD core CVE match, see nvd_cpe_client)
    Joomla: /administrator/manifests/files/joomla.xml, then the en-GB
    language manifest (Joomla 3: en-GB.xml, 4+: langmetadata.xml).
    Magento 1: RELEASE_NOTES.txt (first release header).
    Magento 2: /magento_version ("Magento/2.4 (Community)": branch only, not
    exact, so it does not drive a CVE match).

Exposures (each needs content proof, not just HTTP 200)
    Joomla: CVE-2023-23752 (the REST API returns the site configuration,
    database credentials included, to anyone), configuration.php backups,
    the administrator login.
    Magento: app/etc/local.xml (M1) and env.php backups readable, the
    Magento Connect Manager (/downloader/), the admin login.

Enumeration (what a Joomla / Magento pentest maps first)
    Joomla: third-party components, modules, plugins and the template named
    by the homepage, with the version from their XML manifest; the user list
    the CVE-2023-23752 API returns; open self-registration; a leftover
    /installation/ directory or Akeeba Kickstart restore script; directory
    listing of the extension, cache, log and tmp folders.
    Magento: modules and themes named by the homepage's static paths; the
    exact version from a readable composer.json / composer.lock; the setup
    tool (/setup/: installer when the store is not installed); log files under
    var/log; directory listing of var/, media and app/etc; Web API anonymous
    access; GraphQL introspection.

Not done on purpose: login brute force, password-reset abuse, and exploits
(Shoplift, CosmicSting...): those are matched from the version (NVD), not tried.

Secrets are never stored: findings name the exposed keys, never their values;
log files and listings are reported by URL, never copied.
"""
from __future__ import annotations

import re
from typing import Optional

from core.models import Severity
from scanners.base import BaseScanner
from core.joomla_core import (
    JOOMLA_CORE_COMPONENTS, JOOMLA_CORE_MODULES, JOOMLA_CORE_PLUGINS, JOOMLA_CORE_TEMPLATES,
)
from scanners.platform_probes_extra import (
    DRUPAL, GHOST, PRESTASHOP, SHOPIFY, ExtraPlatformProbes, _body, _json, _ok,
    drupal_extensions_from_html, prestashop_extensions_from_html, shopify_extensions_from_html,
)
from scanners.technology_fingerprint import Page, identify, platform

JOOMLA = "Joomla"
MAGENTO = "Magento"

JOOMLA_VERSION_FILES = (
    "/administrator/manifests/files/joomla.xml",
    "/language/en-GB/en-GB.xml",
    "/language/en-GB/langmetadata.xml",
)
JOOMLA_CONFIG_BACKUPS = (
    "/configuration.php.bak", "/configuration.php~", "/configuration.php.old",
    "/configuration.php.save", "/configuration.php.txt", "/configuration.php.orig",
)
JOOMLA_API_CONFIG = "/api/index.php/v1/config/application?public=true"

MAGENTO_CONFIG_FILES = (
    "/app/etc/local.xml",
    "/app/etc/local.xml.bak",
    "/app/etc/env.php.bak",
    "/app/etc/env.php~",
    "/app/etc/env.php.old",
)

JOOMLA_LISTING_DIRS = (
    "/administrator/components/", "/components/", "/modules/", "/plugins/",
    "/cache/", "/logs/", "/administrator/logs/", "/tmp/", "/images/",
)
MAX_EXTENSION_MANIFESTS = 6

MAGENTO_LOG_FILES = ("/var/log/system.log", "/var/log/exception.log", "/var/log/debug.log")
MAGENTO_LISTING_DIRS = (
    "/var/", "/var/backups/", "/var/export/", "/var/report/", "/app/etc/",
    "/media/downloadable/", "/pub/media/", "/media/",
)
# A listing of these holds secrets, backups or paid downloads, not just files.
MAGENTO_SENSITIVE_DIRS = {"/var/backups/", "/var/export/", "/app/etc/", "/media/downloadable/"}
MAGENTO_COMPOSER_FILES = ("/composer.lock", "/composer.json", "/vendor/composer/installed.json")
MAGENTO_CORE_THEMES = {"Magento/luma", "Magento/blank", "Magento/backend", "base/default", "default/default",
                       "rwd/default", "default/modern", "default/iphone", "default/blank"}

_LISTING = re.compile(r"<title>\s*Index of /|<h1>\s*Index of /|Parent Directory</a>", re.I)
_VERSION_TAG = re.compile(r"<version>\s*(\d+\.\d+(?:\.\d+)*)\s*</version>", re.I)


def joomla_version_from_manifest(body: str) -> Optional[str]:
    """Version of a Joomla core or en-GB language manifest (XML with an
    <extension>/<metafile> root naming Joomla or the English language)."""
    if not re.search(r"<(extension|metafile)\b", body, re.I):
        return None
    if not re.search(r"joomla|english \(en-gb\)|en-GB", body, re.I):
        return None
    m = _VERSION_TAG.search(body)
    return m.group(1) if m else None


def magento1_version_from_release_notes(body: str) -> Optional[str]:
    m = re.search(r"^\s*=+\s*(1\.\d+\.\d+\.\d+)\s*=+", body, re.M)
    if m and re.search(r"magento", body, re.I):
        return m.group(1)
    return None


def magento2_branch(body: str) -> Optional[str]:
    m = re.match(r"\s*Magento/(2\.\d+)\s*\((Community|Enterprise|Commerce)\)", body or "")
    return m.group(1) if m else None


def is_directory_listing(body: str) -> bool:
    return bool(_LISTING.search(body or ""))


def joomla_extensions_from_html(html: str) -> list:
    """Third-party Joomla extensions the page loads or links to:
    [{"type": "component"|"module"|"plugin"|"template", "name"}] (core ones left out)."""
    found = {}
    for m in re.finditer(r"(?:option=|/components/)(com_[a-z0-9_]+)", html, re.I):
        name = m.group(1).lower()
        if name not in JOOMLA_CORE_COMPONENTS:
            found[("component", name)] = None
    for m in re.finditer(r"/modules/(mod_[a-z0-9_]+)/", html, re.I):
        name = m.group(1).lower()
        if not JOOMLA_CORE_MODULES.match(name):
            found[("module", name)] = None
    for m in re.finditer(r"/plugins/([a-z0-9_]+)/([a-z0-9_]+)/", html, re.I):
        name = f"{m.group(1).lower()}/{m.group(2).lower()}"
        if name not in JOOMLA_CORE_PLUGINS:
            found[("plugin", name)] = None
    for m in re.finditer(r"/templates/([a-z0-9_\-]+)/", html, re.I):
        name = m.group(1).lower()
        if name not in JOOMLA_CORE_TEMPLATES:
            found[("template", name)] = None
    return [{"type": t, "name": n} for t, n in found]


def joomla_extension_manifest_paths(ext: dict) -> tuple:
    name = ext["name"]
    if ext["type"] == "component":
        short = name[4:]
        return (f"/administrator/components/{name}/{short}.xml", f"/components/{name}/{short}.xml")
    if ext["type"] == "module":
        return (f"/modules/{name}/{name}.xml",)
    if ext["type"] == "plugin":
        group, short = name.split("/", 1)
        return (f"/plugins/{group}/{short}/{short}.xml",)
    return (f"/templates/{name}/templateDetails.xml",)


def extension_version_from_manifest(body: str) -> Optional[str]:
    if not re.search(r"<(extension|install|mosinstall)\b", body, re.I):
        return None
    m = _VERSION_TAG.search(body)
    return m.group(1) if m else None


def magento_extensions_from_html(html: str) -> list:
    """Third-party Magento modules and themes named by static asset paths.
    M2: /static/[version123/]frontend/<Vendor>/<theme>/<locale>/<Vendor_Module>/...
    M1: /skin/frontend/<package>/<theme>/ and /js/<vendor>/."""
    found = {}
    for m in re.finditer(r"/static/(?:version\d+/)?frontend/([A-Za-z0-9]+/[A-Za-z0-9_\-]+)/[a-z]{2}_[A-Z]{2}/"
                         r"(?:([A-Z][A-Za-z0-9]*_[A-Za-z0-9]+)/)?", html):
        theme, module = m.group(1), m.group(2)
        if theme not in MAGENTO_CORE_THEMES:
            found[("theme", theme)] = None
        if module and not module.startswith("Magento_"):
            found[("module", module)] = None
    for m in re.finditer(r"/skin/frontend/([a-z0-9_\-]+/[a-z0-9_\-]+)/", html, re.I):
        if m.group(1).lower() not in MAGENTO_CORE_THEMES:
            found[("theme", m.group(1).lower())] = None
    return [{"type": t, "name": n} for t, n in found]


def magento_version_from_composer(body: str) -> Optional[str]:
    """Exact Magento 2 version from composer.lock / installed.json (the
    product package entry) or composer.json (its requirement)."""
    m = re.search(r'"name"\s*:\s*"magento/product-(?:community|enterprise)-edition"\s*,\s*"version"\s*:\s*"v?'
                  r'(2\.\d+\.\d+(?:-p\d+)?)"', body)
    if m:
        return m.group(1)
    m = re.search(r'"magento/product-(?:community|enterprise)-edition"\s*:\s*"[=^~]?(2\.\d+\.\d+(?:-p\d+)?)"', body)
    return m.group(1) if m else None


def is_magento_log(body: str) -> bool:
    head = (body or "")[:5000]
    m2 = r"^\[\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}[^\]]*\] \w+\.(INFO|ERROR|CRITICAL|DEBUG|WARNING|NOTICE)"
    return bool(re.search(m2, head, re.M)
                or re.search(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+\-]\d{2}:\d{2} (ERR|DEBUG|CRIT|WARN|INFO)",
                             head, re.M))


def joomla_api_usernames(body: str) -> list:
    """Usernames in a Joomla 4 /api/index.php/v1/users response (emails not kept)."""
    import json

    try:
        data = json.loads(body)
    except ValueError:
        return []
    users = data.get("data") if isinstance(data, dict) else None
    names = []
    for u in users if isinstance(users, list) else []:
        attrs = u.get("attributes") if isinstance(u, dict) else None
        if isinstance(attrs, dict) and attrs.get("username"):
            names.append(str(attrs["username"])[:64])
    return names


def platform_extensions(findings) -> list:
    """Joomla extensions / Magento modules and themes of a scan, one per name:
    [{"platform", "type", "name", "version", "source"}]. TechnologyScanner lists
    them from the homepage (passive); PlatformProbeScanner adds manifest versions."""
    merged: dict = {}
    for f in findings or []:
        raw = getattr(f, "raw_data", None) if not isinstance(f, dict) else f.get("raw_data")
        if not isinstance(raw, dict) or not isinstance(raw.get("extensions"), list):
            continue
        for e in raw["extensions"]:
            if not isinstance(e, dict) or not e.get("name"):
                continue
            plat = e.get("platform") or raw.get("platform")
            if not isinstance(plat, str) or not plat:
                continue
            key = (plat, e.get("type"), e["name"])
            item = dict(e, platform=plat)
            if key not in merged or (item.get("version") and not merged[key].get("version")):
                merged[key] = item
    return list(merged.values())


def extensions_on_homepage(platform_name: str, html: str) -> list:
    if platform_name == JOOMLA:
        found = joomla_extensions_from_html(html)
    elif platform_name == MAGENTO:
        found = magento_extensions_from_html(html)
    elif platform_name == DRUPAL:
        found = drupal_extensions_from_html(html)
    elif platform_name == PRESTASHOP:
        found = prestashop_extensions_from_html(html)
    elif platform_name == SHOPIFY:
        found = shopify_extensions_from_html(html)
    else:
        return []
    return [dict(e, platform=platform_name, version=None, source="homepage") for e in found]


def exposed_joomla_config_keys(body: str) -> list:
    """Keys of a leaked Joomla configuration (API JSON or configuration.php)."""
    keys = set()
    for key in ("password", "user", "host", "db", "dbprefix", "secret", "smtppass", "smtpuser"):
        if re.search(rf'["\$]{key}["\s]*[:=]', body):
            keys.add(key)
    return sorted(keys)


def exposed_magento_config_keys(body: str) -> list:
    keys = set()
    for key in ("password", "username", "host", "dbname", "key", "crypt"):
        if re.search(rf"<{key}>|'{key}'\s*=>", body, re.I):
            keys.add(key)
    return sorted(keys)


class PlatformProbeScanner(ExtraPlatformProbes, BaseScanner):

    def scan(self) -> list:
        home = self._get(self.target_url)
        if not _ok(home):
            return self.findings
        cookies = [getattr(c, "name", "") for c in (getattr(home, "cookies", None) or [])]
        main = platform(identify(Page.build(dict(getattr(home, "headers", {}) or {}), cookies, _body(home))))
        if not main:
            return self.findings
        self.base = self.target_url.rstrip("/")
        self.home_html = _body(home)
        if main["name"] == JOOMLA:
            self._joomla()
        elif main["name"] == MAGENTO:
            self._magento(main.get("version"))
        elif main["name"] == DRUPAL:
            self._drupal()
        elif main["name"] == GHOST:
            self._ghost()
        elif main["name"] == PRESTASHOP:
            self._prestashop()
        elif main["name"] == SHOPIFY:
            self._shopify()
        return self.findings

    # ------------------------------------------------------------------ helpers
    def _fetch(self, path: str):
        return self._get(self.base + path)

    def _version_finding(self, name: str, version: str, source: str, exact: bool) -> None:
        self._add_finding(
            category="information_disclosure",
            title=f"{name} Version Identified: {version}",
            description=(
                f"{source} discloses the installed {name} version ({version}). "
                + ("Known core vulnerabilities of this version are listed separately (NVD)."
                   if exact else "Only the release branch is published, not the exact release.")
            ),
            severity=Severity.INFO,
            confidence=0.9 if exact else 0.7,
            remediation=f"Block public access to {source}; it gives attackers the exact version to target.",
            raw_data={"platform": name, "platform_version": version, "version_source": source,
                      "exact_version": exact, "url": self.base + source},
        )

    def _secret_exposure(self, *, title: str, path: str, keys: list, cve: str = "", extra: str = "",
                         remediation: str) -> None:
        self._add_finding(
            category="exposure",
            title=title,
            description=(
                f"{self.base + path} is publicly readable and contains the site's configuration"
                + (f" ({', '.join(keys)})" if keys else "")
                + ". Database credentials and secret keys in it let an attacker take over the site. "
                + extra
                + "The values were not stored by the scanner."
            ),
            severity=Severity.CRITICAL,
            confidence=0.95,
            remediation=remediation,
            # reports_cve: this finding proves the CVE, so the version match from
            # NVD does not report it a second time (see scan_pipeline).
            raw_data={"url": self.base + path, "exposed_keys": keys, "cve": cve or None,
                      "reports_cve": bool(cve), "vulnerability_id": f"exposure:{path}"},
            cve_id=cve or None,
        )

    def _login_page(self, name: str, path: str) -> None:
        self._add_finding(
            category="exposure",
            title=f"{name} Admin Login Publicly Accessible",
            description=f"The {name} administrator login at {self.base + path} is reachable from the internet.",
            severity=Severity.LOW,
            confidence=0.8,
            remediation=("Restrict the admin area by IP or VPN, enable two-factor authentication, "
                         "and rate-limit login attempts."),
            raw_data={"url": self.base + path, "vulnerability_id": f"admin-login:{name.lower()}"},
        )

    def _listings(self, name: str, dirs: tuple, sensitive: frozenset = frozenset()) -> None:
        """One finding for every folder that lists its files."""
        listed = []
        for path in dirs:
            resp = self._fetch(path)
            if _ok(resp) and is_directory_listing(_body(resp)):
                listed.append(path)
        if not listed:
            return
        worst = [p for p in listed if p in sensitive]
        self._add_finding(
            category="exposure",
            title=f"{name} Directory Listing Enabled",
            description=(f"The web server lists the files of {', '.join(listed)}. Attackers browse these "
                         f"listings for backups, logs, installed extensions and their versions."
                         + (f" {', '.join(worst)} hold configuration, backups or paid downloads." if worst else "")),
            severity=Severity.HIGH if worst else Severity.MEDIUM,
            confidence=0.95,
            remediation="Disable directory indexes (Apache: Options -Indexes; nginx: autoindex off) "
                        "and deny web access to folders that are not meant to be served.",
            raw_data={"urls": [self.base + p for p in listed], "platform": name,
                      "vulnerability_id": f"listing:{name.lower()}"},
        )

    def _extensions_finding(self, name: str, kind: str, extensions: list, source: str) -> None:
        if not extensions:
            return
        shown = ", ".join(e["name"] + (f" {e['version']}" if e.get("version") else "") for e in extensions[:15])
        more = f" (+{len(extensions) - 15} more)" if len(extensions) > 15 else ""
        self._add_finding(
            category="information_disclosure",
            title=f"{name} {kind} Identified ({len(extensions)})",
            description=(f"Third-party {kind.lower()} named by {source}: {shown}{more}. Each one is code "
                         f"that must be kept updated; versions shown come from the extension's public "
                         f"manifest and are matched against the extension CVEs from NVD."),
            severity=Severity.INFO,
            confidence=0.85,
            remediation=f"Keep every {name} extension updated and remove the ones not in use; block "
                        f"public access to extension manifests (*.xml, *.info.yml) so their versions are "
                        f"not published.",
            raw_data={"platform": name, "extensions": extensions,
                      "vulnerability_id": f"extensions:{name.lower()}"},
        )

    # ------------------------------------------------------------------ Joomla
    def _joomla(self) -> None:
        version = None
        for path in JOOMLA_VERSION_FILES:
            resp = self._fetch(path)
            if _ok(resp):
                version = joomla_version_from_manifest(_body(resp))
                if version:
                    self._version_finding(JOOMLA, version, path, exact=True)
                    break

        if version is None:
            resp = self._fetch("/README.txt")
            m = re.search(r"Joomla!? (?:installation/upgrade package to version|version)\s*(\d+\.\d+(?:\.\d+)?)",
                          _body(resp)) if _ok(resp) else None
            if m:
                self._version_finding(JOOMLA, m.group(1), "/README.txt", exact=m.group(1).count(".") == 2)

        # CVE-2023-23752 affects 4.0.0-4.2.7: probe only when the version may be in range.
        if version is None or re.match(r"^4\.([01]\.|2\.[0-7]$)", version):
            resp = self._fetch(JOOMLA_API_CONFIG)
            body = _body(resp)
            if _ok(resp) and '"attributes"' in body:
                keys = exposed_joomla_config_keys(body)
                if "password" in keys or "user" in keys:
                    self._secret_exposure(
                        title="Joomla API Exposes Site Configuration (CVE-2023-23752)",
                        path=JOOMLA_API_CONFIG, keys=keys, cve="CVE-2023-23752",
                        extra="This is CVE-2023-23752 (improper access check in the REST API, "
                              "Joomla 4.0.0-4.2.7), listed in CISA KEV. ",
                        remediation="Update Joomla to 4.2.8 or later, then change the database "
                                    "password and every secret in configuration.php.",
                    )

            resp = self._fetch("/api/index.php/v1/users?public=true")
            names = joomla_api_usernames(_body(resp)) if _ok(resp) else []
            if names:
                self._add_finding(
                    category="enumeration",
                    title="Joomla API Exposes User Accounts (CVE-2023-23752)",
                    description=(f"/api/index.php/v1/users?public=true lists {len(names)} account(s) to anyone, "
                                 f"including {', '.join(names[:10])}. Known usernames make password guessing "
                                 f"against /administrator/ much easier. The email addresses it also returns "
                                 f"were not stored."),
                    severity=Severity.HIGH,
                    confidence=0.95,
                    remediation="Update Joomla to 4.2.8 or later; enable two-factor authentication for "
                                "every administrator.",
                    raw_data={"usernames": names[:50], "count": len(names), "cve": "CVE-2023-23752",
                              "reports_cve": True, "vulnerability_id": "joomla-api-users"},
                    cve_id="CVE-2023-23752",
                )

        for path in JOOMLA_CONFIG_BACKUPS:
            resp = self._fetch(path)
            body = _body(resp)
            if _ok(resp) and re.search(r"class\s+JConfig\b", body):
                self._secret_exposure(
                    title="Joomla Configuration Backup Exposed",
                    path=path, keys=exposed_joomla_config_keys(body),
                    remediation=f"Delete {path} from the web root, then change the database password "
                                f"and the secret in configuration.php.",
                )
                break

        resp = self._fetch("/administrator/")
        body = _body(resp)
        if _ok(resp) and re.search(r'name="username"|mod-login', body) and re.search(r"joomla", body, re.I):
            self._login_page(JOOMLA, "/administrator/")

        self._joomla_leftovers()
        self._joomla_registration()
        self._joomla_extensions()
        self._listings(JOOMLA, JOOMLA_LISTING_DIRS,
                       frozenset({"/logs/", "/administrator/logs/", "/tmp/", "/cache/"}))

    def _joomla_leftovers(self) -> None:
        resp = self._fetch("/installation/index.php")
        body = _body(resp)
        if _ok(resp) and re.search(r"Joomla!? (Web )?Install", body, re.I) and re.search(r"<form", body, re.I):
            self._add_finding(
                category="exposure",
                title="Joomla Installation Directory Present (/installation/)",
                description=(f"The Joomla web installer answers at {self.base}/installation/. Joomla requires "
                             "this folder to be deleted after setup: a reachable installer can be used to "
                             "point the site to an attacker's database or to reinstall it."),
                severity=Severity.CRITICAL,
                confidence=0.9,
                remediation="Delete the /installation/ directory from the web root.",
                raw_data={"url": self.base + "/installation/", "vulnerability_id": "exposure:/installation/"},
            )
        resp = self._fetch("/kickstart.php")
        body = _body(resp)
        if _ok(resp) and re.search(r"Akeeba Kickstart|akeeba", body, re.I):
            self._add_finding(
                category="exposure",
                title="Akeeba Kickstart Restore Script Exposed (/kickstart.php)",
                description=(f"{self.base}/kickstart.php, the Akeeba backup restore script, is reachable. "
                             "Anyone can use it to extract an archive over the site or overwrite its "
                             "configuration."),
                severity=Severity.CRITICAL,
                confidence=0.9,
                remediation="Delete kickstart.php and any .jpa / .jps archive from the web root.",
                raw_data={"url": self.base + "/kickstart.php", "vulnerability_id": "exposure:/kickstart.php"},
            )

    def _joomla_registration(self) -> None:
        path = "/index.php?option=com_users&view=registration"
        resp = self._fetch(path)
        body = _body(resp)
        if _ok(resp) and re.search(r'id="member-registration"|name="jform\[email1\]"|name="jform\[email\]"', body):
            self._add_finding(
                category="authentication",
                title="Joomla User Registration Open",
                description=(f"Anyone can create an account at {self.base + path}. Open registration is "
                             "abused for spam accounts and gives attackers the authenticated access several "
                             "Joomla and extension vulnerabilities need."),
                severity=Severity.LOW,
                confidence=0.85,
                remediation="If visitors do not need accounts, set Users > Options > Allow User Registration "
                            "to No; otherwise require email activation and a CAPTCHA.",
                raw_data={"url": self.base + path, "vulnerability_id": "joomla-registration"},
            )

    def _joomla_extensions(self) -> None:
        extensions = joomla_extensions_from_html(self.home_html)
        for ext in extensions[:MAX_EXTENSION_MANIFESTS]:
            for path in joomla_extension_manifest_paths(ext):
                resp = self._fetch(path)
                version = extension_version_from_manifest(_body(resp)) if _ok(resp) else None
                if version:
                    ext.update(version=version, source=path)
                    break
        for ext in extensions:
            ext.setdefault("version", None)
            ext.setdefault("source", "homepage")
            ext["platform"] = JOOMLA
        self._extensions_finding(JOOMLA, "Extensions", extensions, "the homepage")

    # ------------------------------------------------------------------ Magento
    def _magento(self, branch: Optional[str]) -> None:
        exact = None
        if branch != "1.x":
            for path in MAGENTO_COMPOSER_FILES:
                resp = self._fetch(path)
                exact = magento_version_from_composer(_body(resp)) if _ok(resp) else None
                if exact:
                    self._version_finding(MAGENTO, exact, path, exact=True)
                    break
        if branch != "2.x" and not exact:
            resp = self._fetch("/RELEASE_NOTES.txt")
            version = magento1_version_from_release_notes(_body(resp)) if _ok(resp) else None
            if version:
                # 1.10+ is Enterprise Edition, numbered apart from Community: the
                # NVD records kept are Community / Open Source, so no CVE match.
                enterprise = int(version.split(".")[1]) >= 10
                self._version_finding(MAGENTO, version, "/RELEASE_NOTES.txt", exact=not enterprise)
        if branch != "1.x" and not exact:
            resp = self._fetch("/magento_version")
            m2 = magento2_branch(_body(resp)) if _ok(resp) else None
            if m2:
                self._version_finding(MAGENTO, m2, "/magento_version", exact=False)

        for path in MAGENTO_CONFIG_FILES:
            resp = self._fetch(path)
            body = _body(resp)
            if not _ok(resp):
                continue
            m1 = "<config" in body and re.search(r"<connection>|<crypt>", body)
            m2 = re.search(r"'db'\s*=>", body) and re.search(r"'connection'\s*=>|'crypt'\s*=>", body)
            if m1 or m2:
                self._secret_exposure(
                    title="Magento Configuration File Exposed",
                    path=path, keys=exposed_magento_config_keys(body),
                    remediation=f"Deny web access to {path} (app/etc must never be served), then change "
                                f"the database password and the encryption key.",
                )
                break

        resp = self._fetch("/downloader/")
        body = _body(resp)
        if _ok(resp) and re.search(r"Magento Connect Manager|Magento Downloader", body, re.I):
            self._add_finding(
                category="exposure",
                title="Magento Connect Manager Exposed (/downloader/)",
                description=(f"The Magento 1 Connect Manager at {self.base}/downloader/ is reachable. "
                             "It installs extensions with admin credentials and has been the target of "
                             "brute-force and remote code execution attacks."),
                severity=Severity.HIGH,
                confidence=0.9,
                remediation="Remove the /downloader/ directory or restrict it by IP.",
                raw_data={"url": self.base + "/downloader/", "vulnerability_id": "exposure:/downloader/"},
            )

        for path in ("/admin/", "/index.php/admin/"):
            resp = self._fetch(path)
            body = _body(resp)
            if _ok(resp) and re.search(r'name="login\[username\]"', body):
                self._login_page(MAGENTO, path)
                break

        if branch != "1.x":
            self._magento_setup()
            self._magento_web_api()
        self._magento_logs()
        self._listings(MAGENTO, MAGENTO_LISTING_DIRS, frozenset(MAGENTO_SENSITIVE_DIRS))
        extensions = [dict(e, version=None, source="homepage static files", platform=MAGENTO)
                      for e in magento_extensions_from_html(self.home_html)]
        known = {e["name"] for e in extensions}
        for e in self._magento_requirejs_modules():
            if e["name"] not in known:
                extensions.append(e)
                known.add(e["name"])
        self._extensions_finding(MAGENTO, "Modules and Themes", extensions, "the homepage's static files")

    def _magento_setup(self) -> None:
        resp = self._fetch("/setup/")
        body = _body(resp)
        if not (_ok(resp) and re.search(r'ng-app="magento"|Magento Setup|magentoSetup', body, re.I)):
            return
        installer = bool(re.search(r"Agree and Set ?up Magento|Setup Magento|Installation Guide", body, re.I)) \
            and not re.search(r"already installed|Sign in", body, re.I)
        self._add_finding(
            category="exposure",
            title="Magento Installer Exposed (/setup/)" if installer else "Magento Setup Tool Reachable (/setup/)",
            description=(
                (f"The Magento web installer at {self.base}/setup/ is open: anyone can complete the "
                 "installation with their own database and admin account and take the site over.")
                if installer else
                (f"The Magento setup application answers at {self.base}/setup/. It is not needed on a "
                 "running store, discloses the Magento build and has been the entry point of "
                 "misconfiguration takeovers.")),
            severity=Severity.CRITICAL if installer else Severity.MEDIUM,
            confidence=0.85,
            remediation="Deny web access to /setup/ (and /update/) in the web server configuration; "
                        "run setup from the command line (bin/magento).",
            raw_data={"url": self.base + "/setup/", "installer": installer, "vulnerability_id": "exposure:/setup/"},
        )

    def _magento_requirejs_modules(self) -> list:
        """Every front-end module of a Magento 2 theme, from its requirejs-config.js."""
        m = re.search(r"(/static/(?:version\d+/)?frontend/[A-Za-z0-9]+/[A-Za-z0-9_\-]+/[a-z]{2}_[A-Z]{2})/",
                      self.home_html)
        if not m:
            return []
        path = m.group(1) + "/requirejs-config.js"
        resp = self._fetch(path)
        body = _body(resp)
        if not (_ok(resp) and "require.config" in body):
            return []
        names = dict.fromkeys(n for n in re.findall(r"\b([A-Z][A-Za-z0-9]+_[A-Z][A-Za-z0-9]+)/", body)
                              if not n.startswith("Magento_"))
        return [{"type": "module", "name": n, "version": None, "source": path, "platform": MAGENTO}
                for n in list(names)[:200]]

    def _magento_web_api(self) -> None:
        resp = self._fetch("/rest/default/schema")
        data = _json(resp) if _ok(resp) else None
        if isinstance(data, dict) and (data.get("swagger") or data.get("openapi")) and data.get("paths"):
            self._add_finding(
                category="information_disclosure",
                title="Magento REST API Schema Public",
                description=(f"{self.base}/rest/default/schema returns the Swagger description of "
                             f"{len(data['paths'])} REST endpoints, custom and third-party modules included: "
                             "a map of the API for an attacker."),
                severity=Severity.LOW,
                confidence=0.9,
                remediation="Deny anonymous access to /rest/*/schema at the web server or WAF.",
                raw_data={"url": self.base + "/rest/default/schema", "endpoint_count": len(data["paths"]),
                          "vulnerability_id": "magento-rest-schema"},
            )
        path = "/rest/V1/products?searchCriteria[pageSize]=1"
        resp = self._fetch(path)
        if _ok(resp) and re.search(r'"items"\s*:\s*\[', _body(resp)) and '"total_count"' in _body(resp):
            self._add_finding(
                category="rest_api",
                title="Magento Web API Allows Anonymous Access",
                description=(f"{self.base + path} returns catalog data without a token: anonymous access to "
                             "the Web API is enabled. Since Magento 2.2 it is off by default, because it "
                             "exposes catalog, CMS and configuration endpoints to automated scraping and "
                             "reconnaissance."),
                severity=Severity.MEDIUM,
                confidence=0.9,
                remediation="Stores > Configuration > Services > Magento Web API > Web API Security: "
                            "set Allow Anonymous Guest Access to No.",
                raw_data={"url": self.base + path, "vulnerability_id": "magento-webapi-anonymous"},
            )
        path = "/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D"
        resp = self._fetch(path)
        if _ok(resp) and re.search(r'"__schema"\s*:\s*\{\s*"queryType"', _body(resp)):
            self._add_finding(
                category="information_disclosure",
                title="Magento GraphQL Introspection Enabled",
                description=(f"{self.base}/graphql answers introspection queries, so anyone can download the "
                             "complete API schema, including custom and third-party module endpoints."),
                severity=Severity.LOW,
                confidence=0.9,
                remediation="Disable GraphQL introspection in production (graphql/validation/"
                            "disable_introspection in env.php, Magento 2.4.7+), or filter it at the WAF.",
                raw_data={"url": self.base + "/graphql", "vulnerability_id": "magento-graphql-introspection"},
            )

    def _magento_logs(self) -> None:
        exposed = []
        for path in MAGENTO_LOG_FILES:
            resp = self._fetch(path)
            if _ok(resp) and is_magento_log(_body(resp)):
                exposed.append(path)
        if exposed:
            self._add_finding(
                category="exposure",
                title="Magento Log Files Exposed",
                description=(f"{', '.join(self.base + p for p in exposed)} can be downloaded. Magento logs "
                             "contain file paths, SQL errors, customer emails and sometimes tokens or "
                             "payment debug data. Their content was not stored by the scanner."),
                severity=Severity.HIGH,
                confidence=0.95,
                remediation="Deny web access to var/ (Magento 2 serves only pub/: point the document root "
                            "to pub/), then rotate any credential the logs may contain.",
                raw_data={"urls": [self.base + p for p in exposed], "vulnerability_id": "exposure:magento-logs"},
            )
