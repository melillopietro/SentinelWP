"""
WordPress User Enumeration Scanner
- REST API user listing (/wp-json/wp/v2/users), and when it is blocked the
  usual bypasses: ?rest_route= (root and index.php), a case-changed route,
  the single-user route /users/1, and post authors embedded with ?_embed
- Author archive enumeration (?author=N), with /index.php?author=N and a
  leading dummy parameter when a WAF blocks "?author="
- Users sitemaps: core /wp-sitemap-users-1.xml (WordPress 5.5+), Yoast and
  Rank Math /author-sitemap.xml
- Login error message oracle (one login with a made-up username)
- oembed author leakage

Not done on purpose: the lost-password form also tells whether a username
exists, but submitting it emails a reset link to that real user.
"""
import re
import json
import hashlib
from scanners.base import BaseScanner
from core.models import Severity

# CSS utility tokens often prefixed with author- (not usernames)
_EXCLUDED_AUTHOR_CSS_TOKENS = frozenset({
    "bio", "box", "card", "avatar", "description", "name", "info",
    "wrapper", "header", "title", "meta", "author", "link", "links",
    "content", "entry", "post", "vcard", "details", "byline", "thumb",
    "image", "photo", "pic", "url", "email", "date", "time", "label",
})


_OWASP_ACCOUNT_ENUM_REF = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/03-Identity_Management_Testing/04-Testing_for_Account_Enumeration_and_Guessable_User_Account"
)
_LOGIN_ORACLE_MARKERS = (
    "unknown username",
    "invalid username",
    "is not registered on this site",
)
_BODY_CLASS_RE = re.compile(r"<body\b[^>]*?\bclass\s*=\s*([\"'])(.*?)\1", re.IGNORECASE | re.DOTALL)
_REGISTER_FORM_RE = re.compile(r"(?:id|name)\s*=\s*[\"']registerform[\"']")
_USER_LOGIN_FIELD_RE = re.compile(r"name\s*=\s*[\"']user_login[\"']")


class EnumerationScanner(BaseScanner):
    # Probes WordPress paths: runs against the install root (subdirectory aware).
    USES_WP_BASE_URL = True
    MAX_AUTHORS = 20

    # REST bypasses tried, in order, when /wp-json/wp/v2/users is not readable.
    REST_BYPASSES = (
        ("index.php?rest_route=", "/index.php?rest_route=/wp/v2/users"),
        ("case-changed route", "/wp-json/wp/v2/Users"),
        ("single-user route", "/wp-json/wp/v2/users/1"),
        ("post authors via ?_embed", "/wp-json/wp/v2/posts?_embed=author&per_page=20"),
    )
    SITEMAPS = (
        ("WordPress core users sitemap", "/wp-sitemap-users-1.xml"),
        ("SEO plugin author sitemap (Yoast / Rank Math)", "/author-sitemap.xml"),
    )
    AUTHOR_URL_FORMS = (
        ("?author=", "/?author={id}"),
        ("/index.php?author=", "/index.php?author={id}"),
        ("dummy parameter before author=", "/?s3n=1&author={id}"),
    )

    def scan(self) -> list:
        self._check_open_registration()
        self._check_rest_api_users()
        self._check_author_archives()
        self._check_sitemap_users()
        self._check_login_oracle()
        self._check_oembed_author()
        return self.findings

    @classmethod
    def _rest_user_labels(cls, data) -> list:
        """Usernames from a REST answer: a user list, one user, or posts with
        _embedded.author (the ?_embed bypass)."""
        users = []
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return []
        for item in data:
            if not isinstance(item, dict):
                continue
            embedded = (item.get("_embedded") or {}).get("author")
            candidates = embedded if isinstance(embedded, list) else [item]
            for user in candidates:
                if not isinstance(user, dict) or not (user.get("slug") or user.get("name")):
                    continue
                if "slug" not in user and "link" not in user:
                    continue  # not a user object
                label = cls._user_label(user)
                if label and label != "unknown" and label not in users:
                    users.append(label)
        return users

    @staticmethod
    def _hashes(names) -> list:
        return [hashlib.sha256(str(u).encode("utf-8")).hexdigest()[:12] for u in names]

    @staticmethod
    def _user_label(user_obj_or_slug) -> str:
        if isinstance(user_obj_or_slug, dict):
            return str(
                user_obj_or_slug.get("slug")
                or user_obj_or_slug.get("name")
                or user_obj_or_slug.get("nicename")
                or "unknown"
            )
        return str(user_obj_or_slug or "unknown")

    @staticmethod
    def _body_class_author_slugs(html: str) -> list:
        """Return the author-{slug} tokens of the <body> class attribute, in order.

        WordPress emits class="archive author author-{nicename} author-{id}".
        Every token is read, so neither the numeric id nor CSS helpers such
        as author-bio can hide the nicename.
        """
        m = _BODY_CLASS_RE.search(html or "")
        if not m:
            return []
        slugs = []
        for token in m.group(2).split():
            if token.lower().startswith("author-"):
                slug = token[len("author-"):]
                if slug and slug not in slugs:
                    slugs.append(slug)
        return slugs

    @staticmethod
    def _is_valid_author_slug(slug: str) -> bool:
        if not slug:
            return False
        s = slug.strip()
        if not s or s.isdigit():
            return False
        if s.lower() in _EXCLUDED_AUTHOR_CSS_TOKENS:
            return False
        if len(s) < 2 or len(s) > 60:
            return False
        return bool(re.fullmatch(r"[a-zA-Z0-9_-]+", s))

    def _check_open_registration(self):
        """Check if public user registration is enabled (users_can_register)"""
        reg_url = f"{self.target_url}/wp-login.php?action=register"
        resp = self._get(reg_url)
        if not resp or resp.status_code != 200:
            return

        if "registration=disabled" in getattr(resp, "url", "").lower():
            return

        text_lower = resp.text.lower()
        if "registration is currently not allowed" in text_lower or "user registration is currently not allowed" in text_lower:
            return

        # The core form is <form name="registerform" id="registerform"> with a
        # user_login field. A login page that merely mentions "register"
        # (theme links, plugin text) is not evidence.
        has_register_form = bool(_REGISTER_FORM_RE.search(text_lower))
        has_login_field = bool(_USER_LOGIN_FIELD_RE.search(text_lower))
        if has_register_form and has_login_field:
            self._add_finding(
                category="configuration",
                title="Open User Registration Enabled",
                description="Public user registration is enabled on this WordPress site (users_can_register is active). "
                            "Unauthenticated visitors can freely register accounts. "
                            "This increases the attack surface for subscriber-to-admin privilege escalation exploits. "
                            "Verify whether registration is an intended business feature.",
                severity=Severity.MEDIUM,
                confidence=0.9,
                remediation="If public user accounts are not needed, disable 'Anyone can register' in WordPress Settings -> General. "
                            "If registration is required, enforce CAPTCHA, email verification, and strict role permissions.",
                reference="https://developer.wordpress.org/advanced-administration/security/hardening/",
                raw_data={"url": reg_url}
            )

    def _check_rest_api_users(self):
        """Check if /wp-json/wp/v2/users endpoint or ?rest_route= bypass exposes user data"""
        url = f"{self.target_url}/wp-json/wp/v2/users"
        resp = self._get(url)
        primary_exposed = False

        if resp and resp.status_code == 200:
            try:
                users = resp.json()
                if isinstance(users, list) and len(users) > 0:
                    primary_exposed = True
                    usernames = [self._user_label(u) for u in users[:50]]
                    usernames = [u for u in usernames if u and u != "unknown"]
                    user_hashes = [
                        hashlib.sha256(u.encode("utf-8")).hexdigest()[:12]
                        for u in usernames
                    ]
                    names_preview = ", ".join(usernames[:20])
                    more = f" (+{len(usernames) - 20} more)" if len(usernames) > 20 else ""
                    self._add_finding(
                        category="enumeration",
                        title="REST API User Enumeration",
                        description=(
                            f"The WordPress REST API exposes user profile information publicly. "
                            f"Detected {len(users)} public user account(s): {names_preview}{more}."
                        ),
                        severity=Severity.MEDIUM,
                        confidence=0.95,
                        remediation="Disable the /wp/v2/users endpoint for unauthenticated requests. "
                                    "Use a security plugin or add a filter: "
                                    "add_filter('rest_endpoints', function($endpoints) { "
                                    "unset($endpoints['/wp/v2/users']); return $endpoints; });",
                        reference="https://developer.wordpress.org/rest-api/reference/users/",
                        raw_data={
                            "exposure_detected": True,
                            "user_count": len(users),
                            "usernames": usernames,
                            "pseudonymized_user_hashes": user_hashes,
                            "endpoint": url
                        }
                    )
            except (json.JSONDecodeError, ValueError):
                pass
        elif resp is not None and resp.status_code in (401, 403):
            self._add_finding(
                category="enumeration",
                title=f"REST API Users Endpoint Protected ({resp.status_code})",
                description=f"The /wp-json/wp/v2/users endpoint returns {resp.status_code}, indicating authentication is required or access is blocked.",
                severity=Severity.INFO,
                confidence=0.8,
                remediation="No action needed - endpoint is protected.",
            )

        # Query parameter rewrite bypass check: ?rest_route=/wp/v2/users
        bypass_url = f"{self.target_url}/?rest_route=/wp/v2/users"
        bypass_resp = self._get(bypass_url)
        if bypass_resp and bypass_resp.status_code == 200:
            try:
                bypass_users = bypass_resp.json()
                if isinstance(bypass_users, list) and len(bypass_users) > 0:
                    usernames = [self._user_label(u) for u in bypass_users[:50]]
                    usernames = [u for u in usernames if u and u != "unknown"]
                    bypass_user_hashes = [
                        hashlib.sha256(u.encode("utf-8")).hexdigest()[:12]
                        for u in usernames
                    ]
                    if not primary_exposed:
                        names_preview = ", ".join(usernames[:20])
                        more = f" (+{len(usernames) - 20} more)" if len(usernames) > 20 else ""
                        self._add_finding(
                            category="enumeration",
                            title="REST API WAF/Rewrite Bypass for User Enumeration (?rest_route=/wp/v2/users)",
                            description=(
                                "Path-based blocking on /wp-json/wp/v2/users was bypassed using the query parameter "
                                f"?rest_route=/wp/v2/users. Disclosed {len(bypass_users)} user account(s): "
                                f"{names_preview}{more}."
                            ),
                            severity=Severity.MEDIUM,
                            confidence=0.95,
                            remediation="Ensure WAF and rewrite rules inspect both URL paths and query parameters (?rest_route=). "
                                        "Disable the endpoint at application level using the rest_endpoints filter.",
                            reference="https://developer.wordpress.org/rest-api/extending-the-rest-api/routes-and-endpoints/",
                            raw_data={
                                "exposure_detected": True,
                                "user_count": len(bypass_users),
                                "usernames": usernames,
                                "pseudonymized_user_hashes": bypass_user_hashes,
                                "bypass_url": bypass_url
                            }
                        )
                    if not primary_exposed:
                        return
            except (json.JSONDecodeError, ValueError):
                pass
        if not primary_exposed:
            self._check_rest_bypasses()

    def _check_rest_bypasses(self):
        """Other ways to the same users when /wp/v2/users and ?rest_route= are blocked."""
        for technique, path in self.REST_BYPASSES:
            url = f"{self.target_url}{path}"
            resp = self._get(url)
            if not resp or resp.status_code != 200:
                continue
            try:
                usernames = self._rest_user_labels(resp.json())
            except (json.JSONDecodeError, ValueError):
                continue
            if not usernames:
                continue
            names_preview = ", ".join(usernames[:20])
            self._add_finding(
                category="enumeration",
                title=f"REST API User Enumeration Bypass: {technique}",
                description=(
                    "The REST users endpoint is blocked, but the same accounts are readable through "
                    f"{path} ({technique}). Disclosed {len(usernames)} user account(s): {names_preview}."
                ),
                severity=Severity.MEDIUM,
                confidence=0.95,
                remediation="Remove the users endpoint for unauthenticated requests in WordPress itself "
                            "(rest_endpoints filter) instead of blocking one URL form at the WAF: the REST API "
                            "answers the same route through ?rest_route=, any letter case and ?_embed.",
                reference="https://developer.wordpress.org/rest-api/reference/users/",
                raw_data={
                    "exposure_detected": True,
                    "user_count": len(usernames),
                    "usernames": usernames,
                    "pseudonymized_user_hashes": self._hashes(usernames),
                    "bypass_url": url,
                    "method": f"rest_bypass:{technique}",
                    "vulnerability_id": "rest-api-user-enumeration-bypass",
                },
            )
            return

    def _check_sitemap_users(self):
        """Author slugs listed in the users sitemaps (core 5.5+, Yoast, Rank Math)."""
        found, sources = [], []
        for label, path in self.SITEMAPS:
            url = f"{self.target_url}{path}"
            resp = self._get(url)
            if not resp or resp.status_code != 200:
                continue
            body = resp.text or ""
            if "<urlset" not in body:
                continue  # a soft-404 page, not a sitemap
            slugs = [s for s in re.findall(r"<loc>\s*[^<]*/author/([^/<?#]+)/?\s*</loc>", body)
                     if self._is_valid_author_slug(s)]
            new = [s for s in slugs if s not in found]
            if new:
                found.extend(new)
                sources.append(url)
        if not found:
            return
        names_preview = ", ".join(found[:20])
        more = f" (+{len(found) - 20} more)" if len(found) > 20 else ""
        self._add_finding(
            category="enumeration",
            title="Sitemap User Enumeration",
            description=(
                f"The users sitemap lists the author archive of every author: {len(found)} login slug(s) "
                f"({names_preview}{more}) from {', '.join(sources)}. Author slugs are the login names "
                "unless they were changed."
            ),
            severity=Severity.MEDIUM,
            confidence=0.9,
            remediation="Remove the users sitemap: add_filter('wp_sitemaps_add_provider', fn($p, $n) => "
                        "$n === 'users' ? false : $p, 10, 2); and disable author sitemaps in the SEO plugin.",
            reference=_OWASP_ACCOUNT_ENUM_REF,
            raw_data={
                "exposure_detected": True,
                "user_count": len(found),
                "usernames": found,
                "pseudonymized_user_hashes": self._hashes(found),
                "sitemaps": sources,
                "method": "sitemap",
                "vulnerability_id": "sitemap-user-enumeration",
            },
        )

    def _author_url_form(self):
        """(label, template) of the author URL form this site answers: the
        plain ?author= first, then the forms that slip past a WAF rule on it."""
        for label, template in self.AUTHOR_URL_FORMS:
            resp = self._get(f"{self.target_url}{template.format(id=1)}", allow_redirects=False)
            if resp is None and label == "?author=":
                # A network error is not a block: keep the plain form for the other ids.
                return label, template, None
            if resp is not None and resp.status_code not in (403, 406, 429, 501, 503):
                return label, template, resp
        return None, None, None

    def _check_author_archives(self):
        """Enumerate users via ?author=N parameter and RSS feed leakage"""
        found_users = []
        form_label, template, first = self._author_url_form()
        for i in range(1, self.MAX_AUTHORS + 1 if template else 1):
            url = f"{self.target_url}{template.format(id=i)}"
            resp = first if i == 1 else self._get(url, allow_redirects=False)
            if not resp:
                continue
            # WordPress redirects to /author/slug/ on valid authors
            if resp.status_code in (301, 302):
                location = resp.headers.get("Location", "")
                slug_match = re.search(r"/author/([^/?#]+)/?", location)
                if slug_match:
                    slug = slug_match.group(1)
                    if self._is_valid_author_slug(slug) and slug not in found_users:
                        found_users.append(slug)
            elif resp.status_code == 200:
                # Prefer body class author-{slug} (WP core), not generic author-bio CSS
                for slug in self._body_class_author_slugs(resp.text or ""):
                    if self._is_valid_author_slug(slug) and slug not in found_users:
                        found_users.append(slug)
                # rel="author" links
                for slug in re.findall(
                    r'rel=["\']author["\'][^>]*href=["\'][^"\']*/author/([^/"\'?#]+)',
                    resp.text or "",
                    re.IGNORECASE,
                ):
                    if self._is_valid_author_slug(slug) and slug not in found_users:
                        found_users.append(slug)

        # RSS dc:creator carries the author's *display name*, not a login
        # name: it is reported separately and at low severity.
        display_names = []
        feed_url = f"{self.target_url}/feed/"
        feed_resp = self._get(feed_url)
        if feed_resp is not None and feed_resp.status_code == 200:
            creators = re.findall(r"<dc:creator><!\[CDATA\[([^\]]+)\]\]></dc:creator>", feed_resp.text)
            creators.extend(re.findall(r"<dc:creator>([^<]+)</dc:creator>", feed_resp.text))
            for creator in creators:
                creator = creator.strip()
                if creator and creator not in display_names and len(creator) <= 80:
                    display_names.append(creator)

        if display_names and not found_users:
            self._add_finding(
                category="enumeration",
                title="Author Display Names Disclosed in RSS Feed",
                description=(
                    "The RSS feed publishes author display names "
                    f"({', '.join(display_names[:20])}). Display names are not login names, "
                    "but they can help guess usernames."
                ),
                severity=Severity.LOW,
                confidence=0.7,
                remediation="Set a display name that differs from the login name for every author account.",
                reference=_OWASP_ACCOUNT_ENUM_REF,
                raw_data={
                    "exposure_detected": True,
                    "display_names": display_names,
                    "method": "rss_dc_creator",
                },
            )

        if found_users:
            found_hashes = [
                hashlib.sha256(str(u).encode("utf-8")).hexdigest()[:12]
                for u in found_users
            ]
            names_preview = ", ".join(found_users[:20])
            more = f" (+{len(found_users) - 20} more)" if len(found_users) > 20 else ""
            bypass = form_label != "?author="
            self._add_finding(
                category="enumeration",
                title="Author Archive User Enumeration",
                description=(
                    f"User enumeration via author archives is possible. "
                    f"Identified {len(found_users)} author login slug(s): {names_preview}{more}."
                    + (f" A block on ?author= was bypassed with {form_label} "
                       f"({template.format(id='N')})." if bypass else "")
                ),
                severity=Severity.MEDIUM,
                confidence=0.9,
                remediation="Disable author archives or redirect them. Add to .htaccess: "
                            "RewriteCond %{QUERY_STRING} ^author= [NC] "
                            "RewriteRule .* - [F,L]. "
                            "Alternatively use a plugin to disable author enumeration.",
                reference=_OWASP_ACCOUNT_ENUM_REF,
                raw_data={
                    "exposure_detected": True,
                    "user_count": len(found_users),
                    "usernames": found_users,
                    "pseudonymized_user_hashes": found_hashes,
                    "display_names": display_names,
                    "method": "author_archive",
                    "url_form": template.format(id="N"),
                    "waf_bypass": bypass,
                }
            )

    def _check_login_oracle(self):
        """Check if wp-login.php reveals valid/invalid usernames via error messages"""
        url = f"{self.target_url}/wp-login.php"
        # Try a known-invalid user
        data = {"log": "wsa_nonexistent_user_probe_xz99", "pwd": "wrongpass", "wp-submit": "Log In"}
        try:
            resp = self._post(url, data=data, allow_redirects=True)
        except Exception:
            return
        if not resp or resp.status_code != 200:
            return
        body = resp.text.lower()
        # WordPress < 5.5: "Unknown username" / "Invalid username";
        # WordPress >= 5.5: "The username X is not registered on this site."
        if any(marker in body for marker in _LOGIN_ORACLE_MARKERS):
            self._add_finding(
                category="enumeration",
                title="Login Form Username Oracle",
                description="The login page reveals whether a username exists via distinct error messages. "
                            "An attacker can enumerate valid usernames by observing response differences.",
                severity=Severity.MEDIUM,
                confidence=0.85,
                remediation="Use a plugin or custom filter to return a generic error message for login failures. "
                            "add_filter('login_errors', function() { return 'Invalid credentials.'; });",
                reference=_OWASP_ACCOUNT_ENUM_REF,
                raw_data={"method": "login_error_oracle"}
            )

    def _check_oembed_author(self):
        """Check if oembed endpoint leaks author info"""
        url = f"{self.target_url}/wp-json/oembed/1.0/embed?url={self.target_url}"
        resp = self._get(url)
        if not resp or resp.status_code != 200:
            return
        try:
            data = resp.json()
            author = data.get("author_name")
            if author:
                author_hash = hashlib.sha256(str(author).encode("utf-8")).hexdigest()[:12]
                self._add_finding(
                    category="enumeration",
                    title="oEmbed Author Information Leakage",
                    description=(
                        f"The oEmbed endpoint exposes author identity information publicly: '{author}'."
                    ),
                    severity=Severity.LOW,
                    confidence=0.8,
                    remediation="Disable oEmbed or filter out author data from the response.",
                    raw_data={
                        "exposure_detected": True,
                        "usernames": [str(author)],
                        "pseudonymized_author_hash": author_hash,
                        "endpoint": url
                    }
                )
        except (json.JSONDecodeError, ValueError):
            pass
