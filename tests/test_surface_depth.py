"""Phase 4 input-surface depth: bundle mining, OpenAPI, forms, auth.

Fixture proof: demo/spa_app.py HTML shell has 0 input surface; the
bundle/OpenAPI mining must recover the real surface and the attack
modules must confirm SQLi/XSS/IDOR on it. Localhost only.
"""
import importlib.util
import threading
from pathlib import Path

import pytest

from zeroday.enumeration import (discover_bundle_surface,
                                 discover_openapi_surface,
                                 enumerate_endpoints,
                                 extract_input_surface, mine_js_bundle)
from zeroday.http_client import HttpClient


@pytest.fixture(scope="module")
def spa():
    spec = importlib.util.spec_from_file_location(
        "spa_app", Path(__file__).parent.parent / "demo" / "spa_app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    server = mod.make_server(0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


def _client(base):
    return HttpClient(base, rate_limit=0, timeout=5)


def test_mine_js_bundle_calls_routes_secrets_redacted():
    js = """
    fetch('/api/auth/login', {method:'POST',
      body: JSON.stringify({email, password})});
    axios.get(`/api/users/${user.id}`);
    axios.post('/api/comments', {body, author});
    fetch('/api/search?q=' + q);
    const routes = [{path: '/dashboard/:id'}];
    const cfg = {apiKey: "spa-fixture-secret-1234567890"};
    const pub = {apiKey: "your-api-key-here-example"};
    """
    mined = mine_js_bundle(js)
    rows = {(r["method"], r["path"]): r["params"]
            for r in mined["surface"]}
    assert rows[("POST", "/api/auth/login")] == ["email", "password",
                                                 "username"] or \
        set(rows[("POST", "/api/auth/login")]) >= {"email", "password"}
    assert rows[("GET", "/api/users/{id}")] == ["id"]
    assert set(rows[("POST", "/api/comments")]) >= {"body", "author"}
    assert "q" in rows[("GET", "/api/search")]
    assert "/dashboard/{id}" in mined["routes"]
    assert mined["secrets"] and \
        "spa-fixture-secret" not in str(mined["secrets"])
    assert "redacted" in mined["secrets"][0]["redacted"]


def test_forms_hidden_and_loose_inputs():
    html = """<form action="/transfer" method="post">
      <input type="hidden" name="csrf" value="x">
      <input name="amount"><select name="currency"></select></form>
      <input id="site-search" name="q">"""
    rows = extract_input_surface(html, "http://127.0.0.1:9/")
    form = [r for r in rows if r["path"] == "/transfer"][0]
    assert form["hidden_params"] == ["csrf"]
    assert set(form["params"]) >= {"csrf", "amount", "currency"}
    assert any("q" in r["params"] for r in rows if r["path"] == "/")


def test_openapi_refs_path_params_and_bodies():
    from zeroday.enumeration import _surface_from_openapi
    spec = {
        "openapi": "3.0.0", "servers": [{"url": "/api"}],
        "components": {
            "parameters": {"Id": {"name": "id", "in": "path"}},
            "schemas": {"Comment": {"type": "object", "properties": {
                "body": {}, "meta": {"type": "object",
                                     "properties": {"tag": {}}}}}}},
        "paths": {"/users/{id}/comments": {
            "parameters": [{"$ref": "#/components/parameters/Id"}],
            "post": {"security": [{"bearer": []}],
                     "parameters": [{"name": "verbose", "in": "query"}],
                     "requestBody": {"content": {
                         "application/x-www-form-urlencoded": {"schema": {
                             "$ref": "#/components/schemas/Comment"}}}}}}}}
    [row] = _surface_from_openapi(spec, "http://127.0.0.1:9")
    assert row["path"] == "/api/users/{id}/comments"
    assert set(row["params"]) >= {"id", "verbose", "body", "meta", "tag"}
    assert row["needs_auth"] is True and row["source"] == "openapi"


def test_spa_fixture_before_after_surface_and_confirmed(spa):
    client = _client(spa)
    shell = client.get(spa + "/").text
    before = extract_input_surface(shell, spa + "/")
    assert before == []  # HTML-only crawler: 0 input surface

    findings, surface, info = discover_bundle_surface(client, spa, shell)
    inputs = [r for r in surface if r["params"]]
    assert len(inputs) >= 5, surface
    paths = {r["path"] for r in surface}
    assert {"/api/auth/login", "/api/auth/register", "/api/search",
            "/api/users/{id}", "/api/comments"} <= paths
    assert info["spa_routes"] and info["secret_kinds"]
    assert len(findings) == 1 and "redacted" in findings[0].title
    assert "spa-fixture-secret" not in findings[0].description

    _of, openapi_surface = discover_openapi_surface(client, spa)
    assert any(r["path"] == "/api/users/{id}" and r["needs_auth"]
               for r in openapi_surface)

    # Auth: self-register + login from mined surface, re-auth works.
    from zeroday.session import Session, auth_guidance
    endpoints = sorted(paths)
    session = Session(client).attempt(surface, endpoints)
    assert session.authenticated, auth_guidance(session, surface, endpoints)
    assert session.auth_headers.get("Authorization", "").startswith("Bearer ")
    assert session.reauthenticate() == session.auth_headers

    # Confirmed findings on the mined surface (real modules).
    from zeroday.attack import AttackContext, get_module
    ctx = AttackContext(client=client, surface=surface,
                        endpoints=endpoints + ["/api/users/1"],
                        info={}, target=spa, session=session)
    confirmed = []
    for name in ("sqli", "reflected_xss", "idor"):
        confirmed += [f for f in get_module(name).run(ctx)
                      if f.confidence == "confirmed"]
    titles = " | ".join(f.title for f in confirmed)
    assert "SQL injection" in titles, titles
    assert "XSS" in titles, titles
    assert "IDOR" in titles or "direct object" in titles, titles


def test_enumerate_spa_grouped_redirects_and_surface(spa):
    client = _client(spa)
    findings, endpoints, surface = enumerate_endpoints(client)
    redirects = [f for f in findings
                 if "Redirect to sensitive path" in f.title]
    assert len(redirects) <= 1
    inputs = [r for r in surface if r.get("params")]
    assert len(inputs) >= 5, surface
    assert any(r["path"] == "/api/search" for r in inputs)


def test_auth_guidance_login_without_register():
    from zeroday.session import auth_guidance
    text = auth_guidance(None, [{"method": "POST", "path": "/api/login",
                                 "params": ["email", "password"]}],
                         ["/api/login"])
    assert "no self-register" in text and "--auth" in text
    assert "UNKNOWN" in text


def test_reauth_on_401_callback(spa):
    client = _client(spa)
    calls = {"n": 0}

    def reauth():
        calls["n"] += 1
        # Register+login a fresh account, return fresh headers.
        from zeroday.session import Session
        s = Session(client)
        s.attempt([{"method": "POST", "path": "/api/auth/register",
                    "params": ["email", "password"]},
                   {"method": "POST", "path": "/api/auth/login",
                    "params": ["email", "password"]}],
                  ["/api/auth/register", "/api/auth/login"])
        return s.auth_headers

    client.set_auth_headers({"Authorization": "Bearer expired-token"})
    client.set_reauth_callback(reauth)
    resp = client.authed_get(spa + "/api/profile")
    assert resp is not None and resp.status_code == 200
    assert calls["n"] == 1
