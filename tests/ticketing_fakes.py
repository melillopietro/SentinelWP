"""In-memory stand-in for a Jira / ServiceNow server, used as the requests session."""
import json
import re
from urllib.parse import urlsplit


class FakeResponse:
    def __init__(self, status, payload=None, raw=None):
        self.status_code = status
        if raw is not None:
            self._body = raw
        else:
            self._body = json.dumps(payload).encode("utf-8") if payload is not None else b""

    def iter_content(self, chunk_size=16384):
        for i in range(0, len(self._body), chunk_size):
            yield self._body[i:i + chunk_size]

    def close(self):
        pass


class FakeTicketServer:
    """Session double: routes (METHOD, path regex) to handlers and records every call."""

    def __init__(self):
        self.calls = []
        self.routes = []

    def on(self, method, path_regex, status=200, payload=None, handler=None, raw=None):
        def default(_call):
            return FakeResponse(status, payload, raw)
        self.routes.append((method.upper(), re.compile(path_regex), handler or default))
        return self

    def request(self, method, url, auth=None, headers=None, params=None, data=None, **kwargs):
        call = {
            "method": method.upper(),
            "url": url,
            "path": urlsplit(url).path,
            "auth": auth,
            "headers": dict(headers or {}),
            "params": dict(params or {}),
            "json": json.loads(data) if data else None,
            "allow_redirects": kwargs.get("allow_redirects"),
        }
        self.calls.append(call)
        for m, rx, handler in reversed(self.routes):
            if m == call["method"] and rx.fullmatch(call["path"]):
                resp = handler(call)
                return resp if isinstance(resp, FakeResponse) else FakeResponse(*resp)
        return FakeResponse(404, {"errorMessages": ["No route"]})

    def find(self, method, path_regex):
        rx = re.compile(path_regex)
        return [c for c in self.calls if c["method"] == method.upper() and rx.fullmatch(c["path"])]


def fake_jira(key="SEC-101", category="new"):
    server = FakeTicketServer()
    server.on("POST", r"/rest/api/2/issue", 201, {"id": "10001", "key": key})
    server.on("GET", rf"/rest/api/2/issue/{key}", 200,
              {"key": key, "fields": {"status": {"name": "To Do", "statusCategory": {"key": category}}}})
    server.on("GET", rf"/rest/api/2/issue/{key}/transitions", 200, {"transitions": [
        {"id": "11", "name": "Start Progress", "to": {"statusCategory": {"key": "indeterminate"}}},
        {"id": "31", "name": "Done", "to": {"statusCategory": {"key": "done"}}},
    ]})
    server.on("POST", rf"/rest/api/2/issue/{key}/transitions", 204)
    server.on("POST", rf"/rest/api/2/issue/{key}/comment", 201, {"id": "1"})
    server.on("GET", r"/rest/api/2/myself", 200, {"displayName": "SentinelWP Bot"})
    server.on("GET", r"/rest/api/2/project/[A-Z0-9_]+", 200, {"key": "SEC", "name": "Security"})
    return server


SYS_ID = "0123456789abcdef0123456789abcdef"


def fake_servicenow(number="INC0010001", state="1", table="incident"):
    server = FakeTicketServer()
    server.on("POST", rf"/api/now/table/{table}", 201, {"result": {"sys_id": SYS_ID, "number": number, "state": "1"}})
    server.on("GET", rf"/api/now/table/{table}", 200, {"result": [{"sys_id": SYS_ID, "number": number, "state": state}]})
    server.on("PATCH", rf"/api/now/table/{table}/{SYS_ID}", 200, {"result": {"sys_id": SYS_ID}})
    return server
