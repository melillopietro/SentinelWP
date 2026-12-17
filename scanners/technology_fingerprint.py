"""Identify the software behind a site from its homepage (headers, cookies, HTML).

Pure functions, no network: TechnologyScanner feeds them the homepage the
other scanners already fetched.

A technology is reported only when its evidence adds up to at least 1.0:
a strong marker (a path or global only that product uses, a generator tag, a
product header) weighs 1.0, a weak one (a session-cookie name, a generic
path) 0.5. A bare substring is never enough ("mage/" is also in "image/").

End of life
    For the platforms, CMS and languages with a published support end, a
    detected branch past that date is reported (see END_OF_LIFE): no
    security fixes are released for it any more.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from typing import Callable, Dict, Iterable, List, Optional, Tuple

CMS = "cms"
ECOMMERCE = "ecommerce"
SITE_BUILDER = "site_builder"
SERVER = "web_server"
LANGUAGE = "language"
CDN = "cdn"
FRAMEWORK = "js_framework"

# Categories that say what the site *is*: the first one found is its platform.
PLATFORM_CATEGORIES = (CMS, ECOMMERCE, SITE_BUILDER)

CATEGORY_LABELS = {
    CMS: "CMS",
    ECOMMERCE: "E-commerce",
    SITE_BUILDER: "Site builder",
    SERVER: "Web server",
    LANGUAGE: "Language",
    CDN: "CDN",
    FRAMEWORK: "JavaScript framework",
}


@dataclass
class Page:
    headers: Dict[str, str]          # lower-case names
    cookies: List[str]               # lower-case cookie names
    html: str
    generator: List[str] = field(default_factory=list)

    @classmethod
    def build(cls, headers, cookie_names: Iterable[str], html: str) -> "Page":
        hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        text = html or ""
        gens = [m.strip() for m in re.findall(
            r'<meta[^>]+name=["\']generator["\'][^>]*content=["\']([^"\']+)', text, re.I)]
        gens += [m.strip() for m in re.findall(
            r'<meta[^>]+content=["\']([^"\']+)["\'][^>]*name=["\']generator["\']', text, re.I)]
        if hdrs.get("x-generator"):
            gens.append(hdrs["x-generator"])
        return cls(headers=hdrs, cookies=[str(c).lower() for c in cookie_names or []], html=text, generator=gens)


@dataclass
class Rule:
    weight: float
    label: str
    test: Callable[[Page], Optional[str]]   # returns the matched text, or None


def _html(pattern: str, weight: float = 1.0, label: str = "") -> Rule:
    rx = re.compile(pattern, re.I)

    def test(page: Page):
        m = rx.search(page.html)
        return m.group(0)[:80] if m else None
    return Rule(weight, label or "page HTML", test)


def _gen(pattern: str, weight: float = 1.0) -> Rule:
    rx = re.compile(pattern, re.I)

    def test(page: Page):
        for g in page.generator:
            if rx.search(g):
                return g[:80]
        return None
    return Rule(weight, "generator tag", test)


def _header(name: str, pattern: str = "", weight: float = 1.0) -> Rule:
    rx = re.compile(pattern, re.I) if pattern else None

    def test(page: Page):
        value = page.headers.get(name)
        if value is None:
            return None
        if rx is None or rx.search(value):
            return f"{name}: {value}"[:80]
        return None
    return Rule(weight, f"{name} header", test)


def _cookie(prefix: str, weight: float = 0.5) -> Rule:
    p = prefix.lower()

    def test(page: Page):
        for c in page.cookies:
            if c.startswith(p):
                return f"cookie {c}"
        return None
    return Rule(weight, "cookie", test)


@dataclass
class Signature:
    name: str
    category: str
    rules: List[Rule]
    version: Optional[Callable[[Page], Optional[str]]] = None


def _first(page: Page, patterns: Iterable[Tuple[str, str]]) -> Optional[str]:
    """Version from the first (source, regex) that matches: source is
    'gen', 'html' or a header name; the regex's group 1 is the version."""
    for source, pattern in patterns:
        if source == "gen":
            texts = page.generator
        elif source == "html":
            texts = [page.html]
        else:
            texts = [page.headers.get(source, "")]
        for text in texts:
            m = re.search(pattern, text or "", re.I)
            if m:
                return m.group(1)
    return None


def _joomla_version(page: Page) -> Optional[str]:
    v = _first(page, [("gen", r"joomla!?\s*(\d+(?:\.\d+)*)")])
    if v:
        return v
    # Joomla 3 loads its bundled libraries from /media/jui/; Joomla 4 and 5
    # moved them to /media/vendor/ and /media/templates/.
    html = page.html
    if re.search(r"/media/jui/", html, re.I) and not re.search(r"/media/(vendor|templates)/", html, re.I):
        return "3.x"
    if re.search(r"/media/(vendor|templates/site)/", html, re.I):
        return "4.x+"
    return None


def _drupal_version(page: Page) -> Optional[str]:
    return _first(page, [("gen", r"drupal\s*(\d+)"), ("x-generator", r"drupal\s*(\d+)")])


def _magento_version(page: Page) -> Optional[str]:
    html = page.html
    if re.search(r"/skin/frontend/|Mage\.Cookies|/js/varien/", html, re.I):
        return "1.x"
    if re.search(r"/static/(version\d+/)?frontend/|x-magento-init|data-mage-init", html, re.I):
        return "2.x"
    return None


SIGNATURES: List[Signature] = [
    # --- CMS -----------------------------------------------------------------
    Signature("WordPress", CMS, [
        _gen(r"^wordpress"), _html(r"/wp-content/(themes|plugins)/"), _html(r"/wp-includes/"),
    ], version=lambda p: _first(p, [("gen", r"wordpress\s*(\d+(?:\.\d+)*)")])),
    Signature("Joomla", CMS, [
        _gen(r"joomla"), _html(r"/media/jui/(js|css)/"), _html(r"joomla-script-options"),
        _html(r"/media/system/(js|css)/", 0.5), _html(r"/components/com_[a-z0-9_]+/", 0.5),
        _html(r"/modules/mod_[a-z0-9_]+/", 0.5), _header("x-content-encoded-by", r"joomla"),
    ], version=_joomla_version),
    Signature("Drupal", CMS, [
        _gen(r"drupal"), _header("x-drupal-cache"), _header("x-drupal-dynamic-cache"),
        _html(r"drupal-settings-json|Drupal\.settings|data-drupal-"), _html(r"/sites/(default|all)/(files|themes|modules)/", 0.5),
        _header("x-generator", r"drupal"), _html(r"/(core/)?misc/drupal\.js"),
        # Dries Buytaert's birthday: Drupal's default Expires header.
        _header("expires", r"19 Nov 1978"),
    ], version=_drupal_version),
    Signature("TYPO3", CMS, [
        _gen(r"typo3"), _html(r"/typo3(conf|temp)/"),
    ], version=lambda p: _first(p, [("gen", r"typo3\s*(?:cms\s*)?(\d+(?:\.\d+)*)")])),
    Signature("Ghost", CMS, [
        _gen(r"^ghost"), _html(r"/ghost/api/|ghost-(portal|search)"), _header("x-ghost-cache-status"),
        _html(r"/public/(cards|ghost-sdk)\.min\.js"), _html(r"/assets/built/[^\"']+\.(css|js)", 0.5),
        _html(r"/content/images/", 0.5),
    ], version=lambda p: _first(p, [("gen", r"ghost\s*(\d+(?:\.\d+)*)")])),
    Signature("HubSpot CMS", CMS, [
        _gen(r"hubspot"), _html(r"\.hubspotusercontent|hs-scripts\.com", 0.5),
    ]),
    # --- E-commerce ----------------------------------------------------------
    Signature("Magento", ECOMMERCE, [
        _html(r"/skin/frontend/[^\"'/]+/"), _html(r"Mage\.Cookies"), _html(r"/js/varien/"),
        _html(r"/static/(version\d+/)?frontend/[^\"'/]+/"), _html(r"x-magento-init|data-mage-init"),
        _cookie("frontend_cid", 0.5), _header("x-magento-tags"), _header("x-magento-cache-debug"),
        _header("x-magento-vary"), _cookie("mage-cache-sessid", 0.5), _cookie("x-magento-vary", 0.5),
    ], version=_magento_version),
    Signature("PrestaShop", ECOMMERCE, [
        _gen(r"prestashop"), _html(r"var\s+prestashop\s*="), _html(r"/modules/ps_[a-z0-9_]+/", 0.5),
        _cookie("prestashop-", 0.5), _header("powered-by", r"prestashop"),
    ], version=lambda p: _first(p, [("gen", r"prestashop\s*(\d+(?:\.\d+)*)")])),
    Signature("Shopify", ECOMMERCE, [
        _html(r"cdn\.shopify\.com"), _html(r"Shopify\.theme"), _header("x-shopify-stage"), _header("x-shopid"),
        _header("x-shardid"), _header("x-sorting-hat-podid"), _header("powered-by", r"shopify"),
        _cookie("_shopify_", 0.5),
    ]),
    Signature("WooCommerce", ECOMMERCE, [
        _html(r"/wp-content/plugins/woocommerce/"), _html(r"woocommerce-(no-)?js"),
    ]),
    Signature("OpenCart", ECOMMERCE, [
        _html(r"catalog/view/(theme|javascript)/"), _html(r"route=common/home", 0.5), _cookie("ocsessid", 0.5),
    ]),
    Signature("Odoo", ECOMMERCE, [
        _gen(r"^odoo"), _html(r"/web/assets/[^\"']*/web\.assets_"), _html(r"data-oe-model", 0.5),
    ]),
    # --- Site builders -------------------------------------------------------
    Signature("Wix", SITE_BUILDER, [
        _gen(r"wix\.com"), _html(r"static\.wixstatic\.com|static\.parastorage\.com"), _header("x-wix-request-id"),
    ]),
    Signature("Squarespace", SITE_BUILDER, [
        _html(r"static1\.squarespace\.com|Static\.SQUARESPACE_CONTEXT"), _header("server", r"squarespace"),
    ]),
    Signature("Webflow", SITE_BUILDER, [
        _gen(r"webflow"), _html(r"data-wf-(page|site)="),
    ]),
    Signature("Jimdo", SITE_BUILDER, [
        _html(r"assets\.jimstatic\.com|jimdo(site)?\.com/"), _header("x-jimdo-instance"),
    ]),
    # --- JavaScript frameworks -----------------------------------------------
    Signature("Next.js", FRAMEWORK, [
        _html(r"/_next/static/"), _header("x-powered-by", r"next\.js"),
    ]),
    Signature("Nuxt", FRAMEWORK, [
        _html(r"/_nuxt/"), _html(r"window\.__NUXT__"),
    ]),
    # --- Languages -----------------------------------------------------------
    Signature("PHP", LANGUAGE, [
        _header("x-powered-by", r"php"), _cookie("phpsessid"), _html(r"\.php(\?|\"|')", 0.5),
    ], version=lambda p: _first(p, [("x-powered-by", r"php/(\d+(?:\.\d+)*)"), ("server", r"php/(\d+(?:\.\d+)*)")])),
    Signature("ASP.NET", LANGUAGE, [
        _header("x-aspnet-version"), _header("x-powered-by", r"asp\.net"), _cookie("asp.net_sessionid", 1.0),
        _html(r"__VIEWSTATE"),
    ], version=lambda p: _first(p, [("x-aspnet-version", r"(\d+(?:\.\d+)*)")])),
    Signature("Java", LANGUAGE, [
        _cookie("jsessionid", 1.0), _header("x-powered-by", r"servlet|jsp"),
    ]),
    # --- Web servers ---------------------------------------------------------
    Signature("Apache", SERVER, [_header("server", r"apache")],
              version=lambda p: _first(p, [("server", r"apache/(\d+(?:\.\d+)*)")])),
    Signature("nginx", SERVER, [_header("server", r"nginx")],
              version=lambda p: _first(p, [("server", r"nginx/(\d+(?:\.\d+)*)")])),
    Signature("OpenResty", SERVER, [_header("server", r"openresty")],
              version=lambda p: _first(p, [("server", r"openresty/(\d+(?:\.\d+)*)")])),
    Signature("LiteSpeed", SERVER, [_header("server", r"litespeed"), _header("x-litespeed-cache")]),
    Signature("Microsoft IIS", SERVER, [_header("server", r"microsoft-iis")],
              version=lambda p: _first(p, [("server", r"microsoft-iis/(\d+(?:\.\d+)*)")])),
    # --- CDN -----------------------------------------------------------------
    Signature("Cloudflare", CDN, [_header("cf-ray"), _header("server", r"^cloudflare")]),
    Signature("Fastly", CDN, [_header("x-served-by", r"cache-"), _header("x-fastly-request-id")]),
    Signature("Amazon CloudFront", CDN, [_header("x-amz-cf-id"), _header("via", r"cloudfront")]),
    Signature("Akamai", CDN, [_header("x-akamai-transformed"), _header("server", r"akamaighost")]),
]


def identify(page: Page) -> List[dict]:
    """Technologies found on the page, most significant first (platforms,
    then frameworks, languages, servers, CDNs)."""
    found = []
    for sig in SIGNATURES:
        score = 0.0
        evidence = []
        for rule in sig.rules:
            hit = rule.test(page)
            if hit:
                score += rule.weight
                evidence.append(f"{rule.label}: {hit}")
        if score < 1.0:
            continue
        version = sig.version(page) if sig.version else None
        found.append({
            "name": sig.name,
            "category": sig.category,
            "category_label": CATEGORY_LABELS[sig.category],
            "version": version or None,
            "confidence": round(min(0.95, 0.5 + 0.2 * score), 2),
            "evidence": evidence[:4],
        })
    order = {c: i for i, c in enumerate((CMS, ECOMMERCE, SITE_BUILDER, FRAMEWORK, LANGUAGE, SERVER, CDN))}
    found.sort(key=lambda t: order[t["category"]])
    return found


def platform(technologies: Iterable[dict]) -> Optional[dict]:
    """The technology that says what the site is (CMS, shop, site builder)."""
    for t in technologies or []:
        if t.get("category") in PLATFORM_CATEGORIES:
            return t
    return None


def label(tech: Optional[dict]) -> str:
    if not tech:
        return ""
    return f"{tech['name']} {tech['version']}" if tech.get("version") else tech["name"]


# --- End of life -------------------------------------------------------------

# (product, branch regex on the detected version) -> last day of security support.
END_OF_LIFE: List[Tuple[str, str, date, str]] = [
    ("PHP", r"^[1-4]\.", date(2005, 1, 1), "PHP 4"),
    ("PHP", r"^5\.", date(2018, 12, 31), "PHP 5"),
    ("PHP", r"^7\.0(\.|$)", date(2019, 1, 10), "PHP 7.0"),
    ("PHP", r"^7\.1(\.|$)", date(2019, 12, 1), "PHP 7.1"),
    ("PHP", r"^7\.2(\.|$)", date(2020, 11, 30), "PHP 7.2"),
    ("PHP", r"^7\.3(\.|$)", date(2021, 12, 6), "PHP 7.3"),
    ("PHP", r"^7\.4(\.|$)", date(2022, 11, 28), "PHP 7.4"),
    ("PHP", r"^8\.0(\.|$)", date(2023, 11, 26), "PHP 8.0"),
    ("PHP", r"^8\.1(\.|$)", date(2025, 12, 31), "PHP 8.1"),
    ("PHP", r"^8\.2(\.|$)", date(2026, 12, 31), "PHP 8.2"),
    ("PHP", r"^8\.3(\.|$)", date(2027, 12, 31), "PHP 8.3"),
    ("Joomla", r"^[12]\.", date(2014, 12, 31), "Joomla 1.x/2.5"),
    ("Joomla", r"^3\.", date(2023, 8, 17), "Joomla 3"),
    ("Joomla", r"^4\.", date(2025, 10, 14), "Joomla 4"),
    ("Drupal", r"^[1-6]$", date(2016, 2, 24), "Drupal 6 or older"),
    ("Drupal", r"^7$", date(2025, 1, 5), "Drupal 7"),
    ("Drupal", r"^8$", date(2021, 11, 2), "Drupal 8"),
    ("Drupal", r"^9$", date(2023, 11, 1), "Drupal 9"),
    ("Magento", r"^1\.", date(2020, 6, 30), "Magento 1"),
    ("TYPO3", r"^([1-9]|10)\.", date(2023, 4, 30), "TYPO3 10 or older"),
    ("TYPO3", r"^11\.", date(2024, 10, 31), "TYPO3 11"),
    ("PrestaShop", r"^1\.[0-6]\.", date(2020, 1, 1), "PrestaShop 1.6 or older"),
]

LONG_UNSUPPORTED_DAYS = 3 * 365


def end_of_life(tech: dict, today: Optional[date] = None) -> Optional[dict]:
    """{"branch", "eol", "days"} when the detected branch is past its support end."""
    version = str(tech.get("version") or "")
    if not version:
        return None
    today = today or date.today()
    for product, pattern, eol, branch in END_OF_LIFE:
        if product == tech.get("name") and re.search(pattern, version):
            if today > eol:
                return {"branch": branch, "eol": eol, "days": (today - eol).days}
            return None
    return None
