"""API tests against an in-memory Mongo (mongomock-motor). Background tasks run inline in TestClient."""
import io
import os
import zipfile
from pathlib import Path

import pytest

os.environ["ALLOW_DEV_LOGIN"] = "true"
os.environ.pop("GROQ_API_KEY", None)
os.environ.pop("EMERGENT_LLM_KEY", None)

from fastapi.testclient import TestClient  # noqa: E402
from mongomock_motor import AsyncMongoMockClient  # noqa: E402

import codeguard.engine  # noqa: E402
import server  # noqa: E402
from conftest import FAKE_STRIPE  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "vulnerable_app"


async def _no_osv(deps, client=None):
    return deps


@pytest.fixture
def api(monkeypatch):
    monkeypatch.setattr(server, "db", AsyncMongoMockClient()["test"])
    monkeypatch.setattr(server, "ALLOW_DEV_LOGIN", True)
    monkeypatch.setattr(codeguard.engine, "enrich_with_osv", _no_osv)
    with TestClient(server.app, base_url="https://testserver") as c:
        yield c


def fixture_zip(extra: dict = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for p in FIXTURE.iterdir():
            zf.writestr(f"vulnerable_app/{p.name}", p.read_text().replace("__FAKE_STRIPE_KEY__", FAKE_STRIPE))
        for name, content in (extra or {}).items():
            zf.writestr(f"vulnerable_app/{name}", content)
    return buf.getvalue()


def login(c):
    r = c.post("/api/auth/dev-login")
    assert r.status_code == 200
    return r.json()


def upload(c, data: bytes, name="demo.zip"):
    r = c.post("/api/analysis/upload", files={"file": (name, data, "application/zip")})
    assert r.status_code == 202, r.text
    return r.json()["analysis_id"]


def test_requires_auth(api):
    assert api.get("/api/analysis/list").status_code == 401


def test_dev_login_disabled_by_default(api, monkeypatch):
    monkeypatch.setattr(server, "ALLOW_DEV_LOGIN", False)
    assert api.post("/api/auth/dev-login").status_code == 404


def test_health_reports_engines(api):
    body = api.get("/api/health").json()
    assert body["status"] == "healthy" and body["engines"]["radon"] is True


def test_upload_scan_lifecycle(api):
    login(api)
    aid = upload(api, fixture_zip())
    doc = api.get(f"/api/analysis/{aid}").json()
    assert doc["status"] == "completed", doc.get("error")
    assert doc["grade"] == "F" and doc["progress"]["pct"] == 100
    assert doc["severity_counts"]["critical"] >= 3
    assert any(i["file_path"] == "app.py" and i["line_number"] for i in doc["security_issues"])
    assert doc["baseline"] is None

    listing = api.get("/api/analysis/list").json()
    assert listing[0]["analysis_id"] == aid and "security_issues" not in listing[0]
    assert listing[0]["issue_count"] == len(doc["security_issues"])

    sarif = api.get(f"/api/analysis/{aid}/sarif")
    assert sarif.status_code == 200 and "attachment" in sarif.headers["content-disposition"]
    assert sarif.json()["version"] == "2.1.0"
    sbom = api.get(f"/api/analysis/{aid}/sbom").json()
    assert sbom["bomFormat"] == "CycloneDX" and len(sbom["components"]) == 7

    badge = api.get(f"/api/badge/{aid}.svg")
    assert badge.headers["content-type"].startswith("image/svg") and b"codeguard" in badge.content


def test_rescan_tracks_new_and_fixed_findings(api):
    login(api)
    upload(api, fixture_zip())
    aid = upload(api, fixture_zip({"extra.js": "el.innerHTML = location.hash;\n"}))
    doc = api.get(f"/api/analysis/{aid}").json()
    assert doc["baseline"]["new"] == 1 and doc["baseline"]["fixed"] == 0
    assert [i["file_path"] for i in doc["security_issues"] if i.get("is_new")] == ["extra.js"]


def test_suppressing_a_finding_is_not_counted_as_fixed(api):
    login(api)
    upload(api, fixture_zip({"extra.js": "el.innerHTML = location.hash;\n"}))
    aid = upload(api, fixture_zip({"extra.js": "el.innerHTML = location.hash;  // codeguard-ignore -- trusted\n"}))
    doc = api.get(f"/api/analysis/{aid}").json()
    assert doc["baseline"]["fixed"] == 0 and doc["baseline"]["suppressed"] == 1
    assert [i["file_path"] for i in doc["suppressed_issues"]] == ["extra.js"]
    assert doc["suppressed_issues"][0]["suppression"]["justification"] == "trusted"
    sarif = api.get(f"/api/analysis/{aid}/sarif").json()
    assert any(r.get("suppressions") for r in sarif["runs"][0]["results"])
    assert "suppressed_issues" not in api.get("/api/analysis/list").json()[0]


def _upload_files(api, files: dict):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(f"proj/{name}", content)
    return api.get(f"/api/analysis/{upload(api, buf.getvalue(), 'proj.zip')}").json()


def test_rotated_credential_is_new_and_old_one_fixed(api):
    login(api)
    _upload_files(api, {"cfg.py": 'db_password = "Xk9mQ2pL"\n\n\n'})
    doc = _upload_files(api, {"cfg.py": '\n\n\napi_secret = "Zr7wT4nB"\n'})
    assert doc["baseline"]["new"] == 1 and doc["baseline"]["fixed"] == 1
    assert [i["line_number"] for i in doc["security_issues"] if i.get("is_new")] == [4]


def test_new_finding_after_a_scan_with_only_suppressed_findings_is_new(api):
    login(api)
    _upload_files(api, {"a.js": "el.innerHTML = location.hash;  // codeguard-ignore -- trusted\n"})
    doc = _upload_files(api, {"a.js": "el.innerHTML = location.hash;  // codeguard-ignore -- trusted\neval(location.hash);\n"})
    assert doc["baseline"]["comparable"] is True
    assert [i["rule_id"] for i in doc["security_issues"] if i.get("is_new")] == ["CG-EVAL"]


def test_bandit_marker_is_not_counted_as_fixed(api):
    login(api)
    body = "import pickle\n\n\ndef load(blob):\n    return pickle.loads(blob)\n"
    _upload_files(api, {"m.py": body})
    doc = _upload_files(api, {"m.py": "# header\n" + body.replace("loads(blob)", "loads(blob)  # codeguard-ignore -- trusted")})
    assert doc["baseline"]["fixed"] == 0 and doc["baseline"]["new"] == 0 and doc["baseline"]["suppressed"] == 1


V2_ISSUES = [
    {"severity": "critical", "type": "Hardcoded Secret Detection", "description": "Potential AWS_KEY found", "file_path": "a.py",
     "line_number": None, "recommendation": "rotate"},
    {"severity": "critical", "type": "Hardcoded Secret Detection", "description": "Potential GENERIC_SECRET found",
     "file_path": "a.py", "line_number": None, "recommendation": "rotate"},
    {"severity": "high", "type": "Vulnerable Dependency (CVE-2021-23337)", "description": "lodash", "file_path": "package.json",
     "line_number": None, "recommendation": "upgrade"},
    {"severity": "low", "type": "Code annotation found", "description": "Found: # TODO", "file_path": "b.py", "line_number": 3,
     "recommendation": "address"},
]


def _insert_v2(api, user_id, **extra):
    from datetime import datetime, timedelta, timezone
    doc = {"analysis_id": extra.pop("analysis_id", "analysis_v2doc"), "user_id": user_id, "name": "acme/legacy",
           "source_type": "github", "source_url": "https://github.com/acme/legacy", "status": "completed",
           "created_at": (datetime.now(timezone.utc) - timedelta(days=3)).isoformat(), "overall_score": 12.0,
           "metrics": {"total_files": 3, "total_lines": 100, "languages": {"python": 100}}, "security_issues": V2_ISSUES,
           "bug_risks": [], "ai_summary": "", "recommendations": [], "ai_fixes": [], "ai_refactors": [], **extra}
    api.portal.call(server.db.analyses.insert_one, doc)
    return doc["analysis_id"]


def test_stale_processing_scans_expire_instead_of_locking_the_user_out(api):
    from datetime import datetime, timedelta, timezone
    user = login(api)
    old = (datetime.now(timezone.utc) - timedelta(days=60)).isoformat()
    for n in range(3):
        _insert_v2(api, user["user_id"], analysis_id=f"analysis_stuck{n}", status="processing", created_at=old)
    fresh = _insert_v2(api, user["user_id"], analysis_id="analysis_fresh", status="processing",
                       created_at=datetime.now(timezone.utc).isoformat())
    assert api.get("/api/analysis/stats/dashboard").json()["running"] == 1  # only the fresh one
    stuck = api.get("/api/analysis/analysis_stuck0").json()
    assert stuck["status"] == "failed" and "interrupted" in stuck["error"]
    assert api.get(f"/api/analysis/{fresh}").json()["status"] == "processing"
    assert api.post("/api/analysis/upload", files={"file": ("x.zip", fixture_zip(), "application/zip")}).status_code == 202


def test_v2_documents_render_correctly_through_the_v3_api(api):
    user = login(api)
    aid = _insert_v2(api, user["user_id"])
    stats = api.get("/api/analysis/stats/dashboard").json()
    assert stats["secrets"] == 2 and stats["vulnerable_dependencies"] == 1
    assert stats["scanners"] == {"secrets": 2, "osv": 1, "patterns": 1}

    sarif = api.get(f"/api/analysis/{aid}/sarif").json()["runs"][0]
    rules = {r["id"]: r for r in sarif["tool"]["driver"]["rules"]}
    assert "LEGACY-Code-annotation-found" in rules and rules["LEGACY-Code-annotation-found"]["defaultConfiguration"]["level"] == "note"
    fps = [r["partialFingerprints"]["codeguard/v2"] for r in sarif["results"]]
    assert len(fps) == len(set(fps)) == 4

    sbom = api.get(f"/api/analysis/{aid}/sbom")
    assert sbom.status_code == 409 and "predates" in sbom.json()["detail"]


def test_no_score_delta_against_a_v2_scan(api):
    user = login(api)
    _insert_v2(api, user["user_id"], name="vulnerable_app", source_url=None, source_type="zip")
    aid = upload(api, fixture_zip(), "vulnerable_app.zip")
    baseline = api.get(f"/api/analysis/{aid}").json()["baseline"]
    assert baseline["score_delta"] is None and baseline["comparable"] is False
    assert baseline["new"] == 0 and baseline["fixed"] == 0


def test_dashboard_aggregates(api):
    login(api)
    upload(api, fixture_zip())
    stats = api.get("/api/analysis/stats/dashboard").json()
    assert stats["total_analyses"] == 1 and stats["projects"] == 1
    assert stats["posture_grade"] == "F"
    assert sum(stats["severity"].values()) == stats["total_issues"] > 0
    assert len(stats["owasp"]) == 10 and stats["secrets"] >= 2
    assert len(stats["activity"]) == 28 and stats["activity"][-1]["count"] == 1 and stats["streak"] == 1
    assert stats["riskiest"][0]["grade"] == "F"


def test_rejects_bad_input(api):
    login(api)
    assert api.post("/api/analysis/upload", files={"file": ("x.txt", b"hi")}).status_code == 400
    assert api.post("/api/analysis/github", json={"github_url": "https://gitlab.com/a/b"}).status_code == 400
    aid = upload(api, b"not-a-zip")
    doc = api.get(f"/api/analysis/{aid}").json()
    assert doc["status"] == "failed" and "valid ZIP" in doc["error"]


def test_users_cannot_read_each_others_scans(api):
    login(api)
    aid = upload(api, fixture_zip())
    api.portal.call(server.db.users.insert_one, {"user_id": "user_other", "email": "o@x.io", "name": "Other"})
    api.portal.call(server.db.user_sessions.insert_one, {
        "user_id": "user_other", "session_token": "other-token", "expires_at": "2999-01-01T00:00:00+00:00"})
    api.cookies.clear()
    headers = {"Authorization": "Bearer other-token"}
    assert api.get(f"/api/analysis/{aid}", headers=headers).status_code == 404
    assert api.delete(f"/api/analysis/{aid}", headers=headers).status_code == 404
    assert api.get(f"/api/analysis/{aid}/sarif", headers=headers).status_code == 404
    assert api.get("/api/analysis/list", headers=headers).json() == []


def test_delete(api):
    login(api)
    aid = upload(api, fixture_zip())
    assert api.delete(f"/api/analysis/{aid}").status_code == 200
    assert api.get(f"/api/analysis/{aid}").status_code == 404


# ---- sign in with GitHub ---------------------------------------------------------------------------

FRONTEND = "https://codevigil.netlify.app"
ADA = {"id": 1815, "login": "ada", "name": "Ada Lovelace", "email": "ada@example.com", "avatar_url": "https://a/ada.png"}


@pytest.fixture
def github(monkeypatch):
    """GitHub configured, and its OAuth and REST endpoints faked. Tests adjust `fake` to script failures."""
    monkeypatch.setattr(server, "GITHUB_CLIENT_ID", "client-id")
    monkeypatch.setattr(server, "GITHUB_CLIENT_SECRET", "client-secret")
    monkeypatch.setattr(server, "PUBLIC_URL", FRONTEND)
    import httpx
    fake = {"token": (200, {"access_token": "gho_test"}), "user": (200, dict(ADA)),
            "emails": (200, [{"email": "ada@private.dev", "primary": True, "verified": True}]), "error": None, "seen": []}

    async def post(self, url, **kw):
        fake["seen"].append(("POST", url, kw.get("data")))
        if fake["error"]:
            raise fake["error"]
        return httpx.Response(*fake["token"][:1], json=fake["token"][1])

    async def get(self, url, **kw):
        fake["seen"].append(("GET", url, kw.get("headers")))
        status, body = fake["emails"] if url.endswith("/user/emails") else fake["user"]
        return httpx.Response(status, json=body)
    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    monkeypatch.setattr(httpx.AsyncClient, "get", get)
    return fake


def start(c):
    """Click "Sign in with GitHub": returns the state GitHub would echo back."""
    r = c.get("/api/auth/github/login", follow_redirects=False)
    assert r.status_code == 302
    return dict(__import__("urllib.parse", fromlist=["x"]).parse_qsl(r.headers["location"].split("?", 1)[1]))


def finish(c, state, code="one-time-code"):
    return c.get(f"/api/auth/github/callback?code={code}&state={state}", follow_redirects=False)


def auth_error(r):
    from urllib.parse import parse_qs, urlparse
    assert r.status_code == 302
    return parse_qs(urlparse(r.headers["location"]).query).get("auth_error", [None])[0]


def test_login_sends_the_visitor_to_github_with_a_state(api, github):
    r = api.get("/api/auth/github/login", follow_redirects=False)
    assert r.headers["location"].startswith("https://github.com/login/oauth/authorize?")
    q = start(api)
    assert q["client_id"] == "client-id" and q["scope"] == "read:user user:email"
    assert q["redirect_uri"] == f"{FRONTEND}/api/auth/github/callback"
    assert len(q["state"]) >= 32
    cookie = r.headers["set-cookie"]
    assert "github_oauth_state=" in cookie and "HttpOnly" in cookie and "Path=/api/auth/github" in cookie


def test_callback_signs_in_and_lands_on_the_dashboard(api, github):
    r = finish(api, start(api)["state"])
    assert r.headers["location"] == f"{FRONTEND}/dashboard"
    me = api.get("/api/auth/me").json()
    assert me["name"] == "Ada Lovelace" and me["email"] == "ada@example.com" and me["picture"] == "https://a/ada.png"
    # The code was exchanged with the app's secret, and the GitHub token was only used to read the profile.
    assert ("POST", "https://github.com/login/oauth/access_token") == github["seen"][0][:2]
    assert github["seen"][0][2]["client_secret"] == "client-secret"
    user = api.portal.call(server.db.users.find_one, {"github_id": 1815})
    assert user["github_login"] == "ada" and "gho_test" not in str(user)


def test_private_email_uses_the_primary_verified_address(api, github):
    github["user"] = (200, {**ADA, "email": None})
    finish(api, start(api)["state"])
    assert api.get("/api/auth/me").json()["email"] == "ada@private.dev"


def test_returning_user_keeps_their_account_even_after_changing_email(api, github):
    finish(api, start(api)["state"])
    first = api.get("/api/auth/me").json()["user_id"]
    github["user"] = (200, {**ADA, "email": "ada@new.dev"})
    finish(api, start(api)["state"])
    assert api.get("/api/auth/me").json()["user_id"] == first


def test_existing_account_with_the_same_email_is_linked_not_duplicated(api, github):
    api.portal.call(server.db.users.insert_one, {"user_id": "user_old", "email": "ada@example.com", "name": "Ada"})
    finish(api, start(api)["state"])
    assert api.get("/api/auth/me").json()["user_id"] == "user_old"


@pytest.mark.parametrize("state", ["", "forged-state"])
def test_callback_rejects_a_missing_or_forged_state(api, github, state):
    start(api)
    r = finish(api, state)
    assert "expired or was opened in another browser" in auth_error(r)
    assert api.get("/api/auth/me").status_code == 401
    assert github["seen"] == []  # no code exchange without a matching state


def test_state_is_single_use(api, github):
    state = start(api)["state"]
    finish(api, state)
    api.post("/api/auth/logout")
    assert "expired" in auth_error(finish(api, state))


@pytest.mark.parametrize("script,message", [
    ({"token": (200, {"error": "bad_verification_code"})}, "didn't accept"),
    ({"user": (401, {"message": "Bad credentials"})}, "Couldn't read your GitHub profile"),
    ({"error": __import__("httpx").ConnectTimeout("timed out")}, "unreachable"),
])
def test_github_failures_come_back_as_readable_messages(api, github, script, message):
    github.update(script)
    r = finish(api, start(api)["state"])
    assert r.headers["location"].startswith(f"{FRONTEND}/?auth_error=")
    assert message in auth_error(r)
    assert api.get("/api/auth/me").status_code == 401


def test_cancel_on_github_is_reported(api, github):
    start(api)
    r = api.get("/api/auth/github/callback?error=access_denied", follow_redirects=False)
    assert auth_error(r) == "GitHub sign-in was cancelled."


def test_unconfigured_server_explains_instead_of_breaking(api, monkeypatch):
    monkeypatch.setattr(server, "GITHUB_CLIENT_ID", "")
    monkeypatch.setattr(server, "PUBLIC_URL", FRONTEND)
    r = api.get("/api/auth/github/login", follow_redirects=False)
    assert "isn't set up on this server yet" in auth_error(r)
    assert api.get("/api/health").json()["sign_in"] == {"github": False}


def test_without_public_url_the_request_origin_is_used(api, github, monkeypatch):
    monkeypatch.setattr(server, "PUBLIC_URL", "")
    q = start(api)
    assert q["redirect_uri"] == "https://testserver/api/auth/github/callback"


def test_database_outage_during_sign_in_is_explained(api, github, monkeypatch):
    from pymongo.errors import ServerSelectionTimeoutError

    async def down(*a, **kw):
        raise ServerSelectionTimeoutError("cluster paused")
    monkeypatch.setattr(type(server.db.users), "find_one", down)
    r = finish(api, start(api)["state"])
    assert "database is unavailable" in auth_error(r)


def test_database_outage_is_a_readable_503(api, monkeypatch):
    from pymongo.errors import ServerSelectionTimeoutError

    async def down(*a, **kw):
        raise ServerSelectionTimeoutError("cluster paused")
    # mongomock hands out a fresh wrapper per attribute access, so patch the classes
    monkeypatch.setattr(type(server.db.users), "find_one", down)
    monkeypatch.setattr(type(server.db), "command", down)
    r = api.post("/api/auth/dev-login", headers={"Origin": FRONTEND})
    assert r.status_code == 503 and "database" in r.json()["detail"].lower()
    assert r.headers["access-control-allow-origin"] == FRONTEND
    body = api.get("/api/health").json()
    assert body["database"] is False and body["status"] == "degraded"

def test_health_reports_database(api):
    body = api.get("/api/health").json()
    assert body["database"] is True and body["status"] == "healthy"


def test_cors_never_lets_other_sites_read_a_signed_in_users_data(api):
    login(api)
    evil = api.get("/api/analysis/list", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in evil.headers
    assert api.get("/api/analysis/list", headers={"Origin": FRONTEND}).headers["access-control-allow-origin"] == FRONTEND


@pytest.mark.parametrize("raw,expected", [
    (None, ["http://localhost:3000", "http://127.0.0.1:3000", "https://codevigil.netlify.app"]),
    ("*", ["http://localhost:3000", "http://127.0.0.1:3000", "https://codevigil.netlify.app"]),  # v2-era value
    ("https://a.app/, *, https://b.app", ["https://a.app", "https://b.app"]),
])
def test_cors_origins_are_always_explicit(raw, expected):
    assert server.cors_origins(raw) == expected


# ---- serverless (inline) scans ------------------------------------------------------------------------

def test_inline_scan_finishes_inside_the_request(api, monkeypatch):
    monkeypatch.setattr(server, "SCAN_INLINE", True)
    login(api)
    r = api.post("/api/analysis/upload", files={"file": ("demo.zip", fixture_zip(), "application/zip")})
    assert r.status_code == 202 and r.json()["status"] == "completed"
    assert api.get(f"/api/analysis/{r.json()['analysis_id']}").json()["grade"]


def test_inline_scan_over_budget_fails_with_a_clear_reason(api, monkeypatch):
    import asyncio

    async def slow(*args):
        await asyncio.sleep(5)
    monkeypatch.setattr(server, "SCAN_INLINE", True)
    monkeypatch.setattr(server, "INLINE_BUDGET", 0.05)
    monkeypatch.setattr(server, "run_pipeline", slow)
    login(api)
    r = api.post("/api/analysis/upload", files={"file": ("demo.zip", fixture_zip(), "application/zip")})
    assert r.json()["status"] == "failed"
    doc = api.get(f"/api/analysis/{r.json()['analysis_id']}").json()
    assert "didn't finish within" in doc["error"] and "Browser scan" in doc["error"]


def test_vercel_config_points_at_the_app_entrypoint():
    # Vercel serves `app` from server.py itself (a supported entrypoint) and routes every path to it, so the
    # config must not rewrite paths, and its functions entry must name that file.
    import json
    config = json.loads((Path(__file__).parent.parent / "vercel.json").read_text())
    assert list(config["functions"]) == ["server.py"] and "rewrites" not in config
    assert config["functions"]["server.py"]["maxDuration"] > server.INLINE_BUDGET


# ---- settings pasted into a host's dashboard ------------------------------------------------------------

def _import_server_with(env: dict) -> str:
    import subprocess
    import sys
    code = "import json, server; print(json.dumps(server.CONFIG_ERRORS))"
    return subprocess.run([sys.executable, "-c", code], cwd=Path(__file__).parent.parent, capture_output=True,
                          text=True, timeout=60, env={**os.environ, **env}).stdout.strip()


def test_quoted_mongo_url_is_accepted():
    assert _import_server_with({"MONGO_URL": '"mongodb+srv://u:p@cluster0.example.mongodb.net/?appName=x"'}) == "[]"


def test_invalid_mongo_url_is_reported_instead_of_crashing_the_api():
    errors = _import_server_with({"MONGO_URL": "https://cluster0.example.net/db"})
    assert "MONGO_URL is not a valid MongoDB connection string" in errors and "example.net" not in errors


def test_quoted_cors_origins_are_accepted():
    assert server.cors_origins('"https://a.app"') == ["https://a.app"]
    assert server.cors_origins("'https://a.app/', \"https://b.app\"") == ["https://a.app", "https://b.app"]


@pytest.mark.parametrize("url,hint", [
    ("MONGO_URL=mongodb+srv://u:Zq9Secret@cluster0.example.net/", "must start with mongodb+srv://"),
    ("mongodb+srv://u:Zq9Secret@cluster0.example.net/ ?appName=x", "spaces or line breaks"),
    ("mongodb+srv://u:<Zq9Secret>@cluster0.example.net/", "<placeholder>"),
    ("mongodb+srv://u:Zq9/Secret@cluster0.example.net/", "must be URL-encoded"),
    ("mongodb+srv://u:Zq9@Secret@cluster0.example.net/", "must be URL-encoded"),
    ("mongodb+srv://u:Zq9%Secret@cluster0.example.net/", "must be URL-encoded"),
])
def test_mongo_url_problem_names_the_mistake_without_echoing_it(url, hint):
    problem = server.mongo_url_problem(url)
    assert hint in problem and "Zq9" not in problem and "example.net" not in problem


@pytest.mark.parametrize("exc,hint", [
    (__import__("pymongo.errors", fromlist=["x"]).OperationFailure("bad auth : authentication failed", 8000), "username or password"),
    (__import__("pymongo.errors", fromlist=["x"]).ConfigurationError("The DNS query name does not exist: _mongodb._tcp.x"), "could not be found"),
    (__import__("pymongo.errors", fromlist=["x"]).ServerSelectionTimeoutError("cluster0-shard-00-00.x:27017: timed out"), "Network Access"),
])
def test_health_explains_why_the_database_is_unreachable(api, monkeypatch, exc, hint):
    async def fail(*a, **kw):
        raise exc
    monkeypatch.setattr(type(server.db), "command", fail)
    body = api.get("/api/health").json()
    assert body["database"] is False and hint in body["database_error"]
    assert "_mongodb" not in body["database_error"] and "27017" not in body["database_error"]


def test_atlas_integration_uri_wins_over_a_broken_mongo_url():
    errors = _import_server_with({"MONGODB_URI": "mongodb+srv://u:p@cluster0.example.net/?appName=x",
                                  "MONGO_URL": "https://cluster0.example.net/db"})
    assert errors == "[]"
