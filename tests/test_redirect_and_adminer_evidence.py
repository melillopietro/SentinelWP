"""HTTP redirect and Adminer findings need evidence from the page itself."""
from scanners.exposure_scanner import _looks_like_adminer
from scanners.headers_scanner import HeadersScanner


class _Resp:
    def __init__(self, status, text="", headers=None):
        self.status_code = status
        self.text = text
        self.headers = headers or {}


def _redirect_findings(http_resp, homepage="<html><title>Studio X</title></html>"):
    scanner = HeadersScanner("https://www.site.test")
    scanner._homepage_body = homepage
    scanner._get = lambda url, **kw: http_resp
    scanner._check_https_redirect()
    return [f.title for f in scanner.findings]


def test_http_serving_the_site_is_reported():
    page = "<html><title>Studio X</title><link href='/wp-content/themes/a.css'></html>"
    assert "No HTTP to HTTPS Redirect" in _redirect_findings(_Resp(200, page))


def test_http_serving_the_same_title_is_reported():
    assert "No HTTP to HTTPS Redirect" in _redirect_findings(_Resp(200, "<title> Studio  X </title>"))


def test_hosting_placeholder_on_http_is_not_reported():
    page = "<html><title>Sito in costruzione</title><body>Hosting placeholder</body></html>"
    assert _redirect_findings(_Resp(200, page)) == []


def test_client_side_redirect_to_https_is_not_reported():
    page = '<html><meta http-equiv="refresh" content="0;url=https://www.site.test/"><a href="/wp-content/">x</a></html>'
    assert _redirect_findings(_Resp(200, page)) == []


def test_real_redirect_still_configured():
    assert _redirect_findings(_Resp(301, headers={"Location": "https://www.site.test/"})) == [
        "HTTP to HTTPS Redirect Configured"
    ]


def test_adminer_needs_its_own_markup():
    assert _looks_like_adminer("<title>Login - Adminer</title><input name='auth[username]'>")
    assert _looks_like_adminer("<title>Adminer</title><a href='https://www.adminer.org/'>Adminer</a>")
    # A WordPress page that only repeats the requested path.
    assert not _looks_like_adminer(
        "<title>Page not found – Studio X</title><link rel='canonical' href='https://x/adminer.php'>"
        "<p>Nothing found for adminer.php</p>"
    )
