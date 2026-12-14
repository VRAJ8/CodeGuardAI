"""CodeGuard AI — FastAPI service.

Scans run as background jobs: POST returns immediately with an analysis_id and the
client polls GET /api/analysis/{id} for `status` + `progress`.
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
import secrets
import uuid
from collections import Counter
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlencode

import httpx
from dotenv import load_dotenv
from fastapi import APIRouter, BackgroundTasks, Depends, FastAPI, File, HTTPException, Request, Response, UploadFile
from fastapi.responses import JSONResponse, RedirectResponse
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel
from pymongo.errors import ConfigurationError, OperationFailure, PyMongoError, ServerSelectionTimeoutError
from starlette.middleware.cors import CORSMiddleware

from codeguard import __version__
from codeguard.ai import ai_enabled, triage
from codeguard.engine import disambiguate_fingerprints, scan
from codeguard.exporters import to_cyclonedx, to_sarif
from codeguard.models import SEVERITIES, Dependency, Finding
from codeguard.scanners.external import bandit_available, semgrep_available
from codeguard.scoring import grade_for
from codeguard.sources import SourceError, load_github, load_zip, parse_github_url
from codeguard.taxonomy import OWASP_TOP10

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / ".env")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("codeguard")

def env_value(name: str, default: str = "") -> str:
    """A setting as pasted into a host's dashboard: values copied from a .env file often keep their quotes."""
    return os.environ.get(name, default).strip().strip("'\"").strip()


def mongo_url_problem(url: str) -> str:
    """Why MONGO_URL was rejected, in words that never repeat any of it (it holds a password)."""
    if not url.startswith(("mongodb://", "mongodb+srv://")):
        return "it must start with mongodb+srv:// (or mongodb://), with nothing before it"
    if any(c.isspace() for c in url):
        return "it contains spaces or line breaks"
    if "<" in url or ">" in url:
        return "it still has a <placeholder>: put the real password there, without the < >"
    rest = url.split("://", 1)[1]
    userinfo = rest.rpartition("@")[0]
    if userinfo and (userinfo.count(":") > 1 or any(c in userinfo for c in "@/?#[]")
                     or re.search(r"%(?![0-9A-Fa-f]{2})", userinfo)):
        return ("the username or password has characters that must be URL-encoded (@ : / ? # [ ] %); "
                "regenerate a letters-and-numbers password in Atlas")
    return "copy it again from Atlas > Connect > Drivers and swap in the password"


# Fail fast when Mongo is unreachable (motor's default is 30s), so a login hits a clear 503, not a hang.
MONGO_TIMEOUT_MS = int(os.environ.get("MONGO_TIMEOUT_MS", "8000"))
# MONGODB_URI is what the MongoDB Atlas integration on Vercel provisions, so it wins over a hand-entered MONGO_URL.
MONGO_SETTING = "MONGODB_URI" if env_value("MONGODB_URI") else "MONGO_URL"
CONFIG_ERRORS: List[str] = []  # reported by /api/health; never includes the setting's value
try:
    client = AsyncIOMotorClient(env_value(MONGO_SETTING, "mongodb://localhost:27017"),
                                serverSelectionTimeoutMS=MONGO_TIMEOUT_MS)
except Exception as e:  # a malformed connection string must not take the whole API down with it
    log.error("%s rejected: %s", MONGO_SETTING, e.__class__.__name__)
    CONFIG_ERRORS.append(f"{MONGO_SETTING} is not a valid MongoDB connection string: "
                         f"{mongo_url_problem(env_value(MONGO_SETTING))}")
    client = AsyncIOMotorClient("mongodb://mongo-url-invalid.invalid:27017", serverSelectionTimeoutMS=MONGO_TIMEOUT_MS)
db = client[env_value("DB_NAME", "codeguard") or "codeguard"]

MAX_UPLOAD_BYTES = 25 * 1024 * 1024
MAX_CONCURRENT_SCANS = 3
FINGERPRINT_VERSION = 2  # bump whenever Finding.with_fingerprint changes; see _baseline comparisons
# Scans run in-process, so one still "processing" after this long was killed by a restart or crash (or is a
# v2 leftover) and would otherwise hold a concurrency slot forever. Real scans finish in a few minutes.
STALE_SCAN_AFTER = timedelta(minutes=30)
STALE_SCAN_ERROR = "Scan interrupted (the server restarted or the scan stalled). Re-scan to try again."


async def expire_stale_scans(user_id: Optional[str] = None) -> int:
    cutoff = (datetime.now(timezone.utc) - STALE_SCAN_AFTER).isoformat()
    query = {"status": "processing", "created_at": {"$lt": cutoff}}
    if user_id:
        query["user_id"] = user_id
    result = await db.analyses.update_many(query, {"$set": {
        "status": "failed", "error": STALE_SCAN_ERROR, "progress": {"stage": "Failed", "pct": 100}}})
    return result.modified_count
ALLOW_DEV_LOGIN = os.environ.get("ALLOW_DEV_LOGIN", "").lower() == "true"
# Sign in with GitHub: an OAuth App's credentials, plus the address visitors use. On the live site that is the
# Netlify origin, which proxies /api/*, so the OAuth App's callback URL is {PUBLIC_URL}/api/auth/github/callback
# and the session cookie stays first-party.
GITHUB_CLIENT_ID = env_value("GITHUB_CLIENT_ID")
GITHUB_CLIENT_SECRET = env_value("GITHUB_CLIENT_SECRET")
PUBLIC_URL = (env_value("PUBLIC_URL") or "").rstrip("/")
# Serverless hosts (Vercel sets VERCEL=1) stop a function once its response is sent, so a background task would never
# finish there: scans run inside the request instead, within a budget below the host's time limit. Clients poll the
# same document either way.
SCAN_INLINE = os.environ.get("SCAN_INLINE", "").lower() == "true" or os.environ.get("VERCEL") == "1"
INLINE_BUDGET = float(os.environ.get("SCAN_INLINE_BUDGET", "50"))
INLINE_TIMEOUT_ERROR = ("The scan didn't finish within {:.0f}s on this server. Browser scan handles big repos, and the "
                        "GitHub Action runs the full engine in CI.")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    try:
        await db.analyses.create_index("analysis_id", unique=True)
        await db.analyses.create_index([("user_id", 1), ("created_at", -1)])
        await db.user_sessions.create_index("session_token")
    except Exception as e:  # pragma: no cover - index creation is best-effort
        log.warning("index creation skipped: %s", e)
    try:
        if expired := await expire_stale_scans():
            log.info("marked %d stale processing scans as failed", expired)
    except Exception as e:  # pragma: no cover
        log.warning("stale-scan cleanup skipped: %s", e)
    yield
    client.close()


app = FastAPI(title="CodeGuard AI", version=__version__, lifespan=lifespan)
api_router = APIRouter(prefix="/api")
auth_router = APIRouter(prefix="/api/auth")
analysis_router = APIRouter(prefix="/api/analysis")


class User(BaseModel):
    user_id: str
    email: str
    name: str
    picture: Optional[str] = None


class AnalysisRequest(BaseModel):
    github_url: Optional[str] = None
    name: Optional[str] = None


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

# ==================== AUTH ====================

async def get_current_user(request: Request) -> User:
    token = request.cookies.get("session_token")
    if not token:
        auth = request.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else None
    if not token:
        raise HTTPException(401, "Not authenticated")
    session = await db.user_sessions.find_one({"session_token": token}, {"_id": 0})
    if not session:
        raise HTTPException(401, "Invalid session")
    expires = session["expires_at"]
    expires = datetime.fromisoformat(expires) if isinstance(expires, str) else expires
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires < datetime.now(timezone.utc):
        raise HTTPException(401, "Session expired")
    user = await db.users.find_one({"user_id": session["user_id"]}, {"_id": 0})
    if not user:
        raise HTTPException(401, "User not found")
    return User(**user)


async def _start_session(response: Response, email: str, name: str, picture: Optional[str], token: str,
                         github_id: Optional[int] = None, github_login: Optional[str] = None) -> dict:
    """Find or create the user, store a 7-day session and set its cookie on `response`.

    GitHub users are matched on their numeric GitHub id first (logins and emails can change), then on email, so
    an account from before GitHub sign-in keeps its scan history."""
    existing = await db.users.find_one({"github_id": github_id}, {"_id": 0}) if github_id is not None else None
    if existing is None:
        existing = await db.users.find_one({"email": email}, {"_id": 0})
    profile = {"email": email, "name": name, "picture": picture}
    if github_id is not None:
        profile.update(github_id=github_id, github_login=github_login)
    if existing:
        user_id = existing["user_id"]
        await db.users.update_one({"user_id": user_id}, {"$set": profile})
    else:
        user_id = f"user_{uuid.uuid4().hex[:12]}"
        await db.users.insert_one({"user_id": user_id, **profile, "created_at": now_iso()})
    await db.user_sessions.insert_one({
        "user_id": user_id, "session_token": token, "created_at": now_iso(),
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat(),
    })
    response.set_cookie("session_token", token, httponly=True, secure=True, samesite="none", path="/",
                        max_age=7 * 24 * 3600)
    return await db.users.find_one({"user_id": user_id}, {"_id": 0})


GITHUB_STATE_COOKIE = "github_oauth_state"
GITHUB_COOKIE_PATH = "/api/auth/github"
GITHUB_CALLBACK_PATH = "/api/auth/github/callback"
GITHUB_NOT_CONFIGURED = "GitHub sign-in isn't set up on this server yet. Browser scan works without an account."


def github_configured() -> bool:
    return bool(GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET)


def site_url(request: Request) -> str:
    """The origin visitors use: PUBLIC_URL when set, else this request's own (forwarded) origin."""
    if PUBLIC_URL:
        return PUBLIC_URL
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
    return f"{proto}://{host}"


def back_to_site(request: Request, path: str = "/", error: Optional[str] = None) -> RedirectResponse:
    """Send the browser back to the frontend; a failure travels as ?auth_error= for the landing page to show."""
    url = site_url(request) + path + (f"?{urlencode({'auth_error': error})}" if error else "")
    response = RedirectResponse(url, status_code=302)
    response.delete_cookie(GITHUB_STATE_COOKIE, path=GITHUB_COOKIE_PATH)
    return response


@auth_router.get("/github/login")
async def github_login(request: Request):
    """Start "Sign in with GitHub". A random state, also kept in a 10-minute cookie, ties GitHub's answer to
    this browser, so another site can't finish a sign-in on the visitor's behalf (OAuth CSRF)."""
    if not github_configured():
        return back_to_site(request, error=GITHUB_NOT_CONFIGURED)
    state = secrets.token_urlsafe(24)
    query = urlencode({"client_id": GITHUB_CLIENT_ID, "redirect_uri": site_url(request) + GITHUB_CALLBACK_PATH,
                       "scope": "read:user user:email", "state": state})
    response = RedirectResponse(f"https://github.com/login/oauth/authorize?{query}", status_code=302)
    response.set_cookie(GITHUB_STATE_COOKIE, state, max_age=600, httponly=True, secure=True, samesite="lax",
                        path=GITHUB_COOKIE_PATH)
    return response


def _primary_email(emails) -> Optional[str]:
    """The primary verified address from GET /user/emails, else any verified one."""
    if not isinstance(emails, list):
        return None
    verified = [e for e in emails if isinstance(e, dict) and e.get("verified") and e.get("email")]
    primary = next((e for e in verified if e.get("primary")), verified[0] if verified else None)
    return primary["email"] if primary else None


@auth_router.get("/github/callback")
async def github_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    """GitHub sends the visitor back here. Check the state, trade the one-time code for an access token, read
    the profile, and start a CodeGuard session. The GitHub token is used for those reads and never stored."""
    if error:  # e.g. access_denied: the visitor pressed Cancel on GitHub
        return back_to_site(request, error="GitHub sign-in was cancelled.")
    if not github_configured():
        return back_to_site(request, error=GITHUB_NOT_CONFIGURED)
    expected = request.cookies.get(GITHUB_STATE_COOKIE)
    if not (code and state and expected and secrets.compare_digest(state, expected)):
        return back_to_site(request, error="That sign-in link expired or was opened in another browser. "
                                           "Please sign in again.")
    try:
        async with httpx.AsyncClient(timeout=15) as http:
            token_resp = await http.post(
                "https://github.com/login/oauth/access_token", headers={"Accept": "application/json"},
                data={"client_id": GITHUB_CLIENT_ID, "client_secret": GITHUB_CLIENT_SECRET, "code": code,
                      "redirect_uri": site_url(request) + GITHUB_CALLBACK_PATH})
            token = token_resp.json().get("access_token") if token_resp.status_code == 200 else None
            if not token:
                log.warning("GitHub refused the code exchange: HTTP %s", token_resp.status_code)
                return back_to_site(request, error="GitHub didn't accept the sign-in. Please try again.")
            gh = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
            profile_resp = await http.get("https://api.github.com/user", headers=gh)
            profile = profile_resp.json() if profile_resp.status_code == 200 else {}
            email = profile.get("email") if isinstance(profile, dict) else None
            if isinstance(profile, dict) and profile and not email:  # private email: use the primary verified one
                emails_resp = await http.get("https://api.github.com/user/emails", headers=gh)
                email = _primary_email(emails_resp.json()) if emails_resp.status_code == 200 else None
    except httpx.HTTPError as e:
        log.warning("GitHub unreachable during sign-in: %s", e.__class__.__name__)
        return back_to_site(request, error="GitHub is unreachable right now. Try again in a minute.")
    except ValueError:
        return back_to_site(request, error="GitHub sent an unexpected answer. Please try again.")
    if not isinstance(profile, dict) or not profile.get("id") or not profile.get("login"):
        log.warning("GitHub profile read failed: HTTP %s", profile_resp.status_code)
        return back_to_site(request, error="Couldn't read your GitHub profile. Please try again.")
    login = profile["login"]
    response = back_to_site(request, "/dashboard")
    try:
        await _start_session(response, email or f"{profile['id']}+{login}@users.noreply.github.com",
                             profile.get("name") or login, profile.get("avatar_url"), secrets.token_urlsafe(32),
                             github_id=profile["id"], github_login=login)
    except PyMongoError as e:
        log.error("database error during sign-in: %s", e.__class__.__name__)
        return back_to_site(request, error="The database is unavailable right now. Try again in a minute.")
    return response


@auth_router.post("/dev-login")
async def dev_login(response: Response):
    """Local-only login for docker-compose / development. Disabled unless ALLOW_DEV_LOGIN=true."""
    if not ALLOW_DEV_LOGIN:
        raise HTTPException(404, "Not found")
    return await _start_session(response, "dev@codeguard.local", "Dev User", None, uuid.uuid4().hex)


@auth_router.get("/me")
async def get_me(user: User = Depends(get_current_user)):
    return user.model_dump()


@auth_router.post("/logout")
async def logout(request: Request, response: Response):
    token = request.cookies.get("session_token")
    if token:
        await db.user_sessions.delete_one({"session_token": token})
    response.delete_cookie("session_token", path="/")
    return {"message": "Logged out"}

# ==================== SCAN PIPELINE ====================

def _new_doc(analysis_id: str, user: User, name: str, source_type: str, source_url: Optional[str]) -> dict:
    return {
        "analysis_id": analysis_id, "user_id": user.user_id, "name": name, "source_type": source_type,
        "source_url": source_url, "status": "processing", "progress": {"stage": "Queued", "pct": 5},
        "created_at": now_iso(), "completed_at": None, "metrics": None, "security_issues": [], "bug_risks": [],
        "dependencies": [], "overall_score": None, "grade": None, "ai_summary": None, "recommendations": [],
        "ai_fixes": [], "ai_refactors": [], "engine_version": __version__,
    }


async def _guard_concurrency(user: User):
    await expire_stale_scans(user.user_id)
    running = await db.analyses.count_documents({"user_id": user.user_id, "status": "processing"})
    if running >= MAX_CONCURRENT_SCANS:
        raise HTTPException(429, f"You already have {running} scans running. Wait for one to finish, "
                                 "or delete a stuck one from your scan history.")


async def _baseline(user_id: str, name: str, source_url: Optional[str], analysis_id: str) -> Optional[dict]:
    query = {"user_id": user_id, "status": "completed", "analysis_id": {"$ne": analysis_id}}
    query.update({"source_url": source_url} if source_url else {"name": name})
    cur = db.analyses.find(query, {"_id": 0, "analysis_id": 1, "overall_score": 1, "security_issues.fingerprint": 1,
                                   "suppressed_issues.fingerprint": 1, "fingerprint_version": 1, "engine_version": 1,
                                   "created_at": 1}).sort("created_at", -1).limit(1)
    docs = await cur.to_list(1)
    return docs[0] if docs else None


async def run_pipeline(analysis_id: str, user_id: str, name: str, source_url: Optional[str],
                       zip_bytes: Optional[bytes] = None):
    async def progress(stage: str, pct: int):
        await db.analyses.update_one({"analysis_id": analysis_id}, {"$set": {"progress": {"stage": stage, "pct": pct}}})

    try:
        repo_meta = None
        await progress("Fetching source", 10)
        if source_url:
            files, repo_meta = await load_github(source_url)
        else:
            files = load_zip(zip_bytes or b"")
        if not files:
            raise SourceError("No supported source files were found.")

        report = await scan(files, progress=progress)

        ai = {"summary": "", "recommendations": [], "fixes": [], "refactors": []}
        if ai_enabled():
            await progress("AI triage & patch generation", 85)
            ai = await triage(files, report.security_issues, report.bug_risks)

        prev = await _baseline(user_id, name, source_url, analysis_id)
        baseline = None
        issues = [f.model_dump() for f in report.security_issues]
        if prev:
            # Fingerprints are only comparable within one scheme; older scans (v2 engine, or v3 before
            # fingerprint scheme 2) get a score delta but no new/fixed claims.
            comparable = prev.get("fingerprint_version") == FINGERPRINT_VERSION
            fps = lambda key: {i.get("fingerprint") for i in prev.get(key) or [] if i.get("fingerprint")}  # noqa: E731
            old, old_suppressed = fps("security_issues"), fps("suppressed_issues")
            new_fps = {i["fingerprint"] for i in issues}
            # A finding silenced by a codeguard-ignore marker is not "fixed", and one that was merely
            # un-suppressed is not "new": only real code changes move these numbers.
            suppressed_fps = {f.fingerprint for f in report.suppressed_issues}
            for i in issues:
                i["is_new"] = comparable and i["fingerprint"] not in old | old_suppressed
            baseline = {
                "analysis_id": prev["analysis_id"], "created_at": prev.get("created_at"),
                # v2 used a different scoring formula, so a delta against it would be noise, not progress
                "score_delta": (round(report.overall_score - (prev.get("overall_score") or 0), 1)
                                if prev.get("engine_version") else None),
                "new": sum(1 for i in issues if i.get("is_new")),
                "fixed": len(old - new_fps - suppressed_fps) if comparable else 0,
                "suppressed": len(old & suppressed_fps) if comparable else 0,
                "comparable": comparable,
            }

        await db.analyses.update_one({"analysis_id": analysis_id}, {"$set": {
            "status": "completed",
            "completed_at": now_iso(),
            "progress": {"stage": "Done", "pct": 100},
            "metrics": report.metrics.model_dump(),
            "security_issues": issues,
            "bug_risks": [r.model_dump() for r in report.bug_risks],
            "dependencies": [d.model_dump() for d in report.dependencies],
            "overall_score": report.overall_score,
            "grade": report.grade,
            "severity_counts": report.severity_counts,
            "owasp_counts": report.owasp_counts,
            "scanner_counts": report.scanner_counts,
            "scanners_run": report.scanners_run,
            "suppressed": report.suppressed,
            "suppressed_issues": [f.model_dump() for f in report.suppressed_issues],
            "fingerprint_version": FINGERPRINT_VERSION,
            "scan_errors": report.errors,
            "scan_warnings": report.warnings,
            "duration_ms": report.duration_ms,
            "repo_meta": repo_meta,
            "baseline": baseline,
            "ai_summary": ai.get("summary", ""),
            "recommendations": ai.get("recommendations", []),
            "ai_fixes": ai.get("fixes", []),
            "ai_refactors": ai.get("refactors", []),
        }})
    except SourceError as e:
        await _fail(analysis_id, str(e))
    except Exception as e:
        log.exception("scan %s failed", analysis_id)
        await _fail(analysis_id, f"Scan failed: {type(e).__name__}")


async def _fail(analysis_id: str, message: str):
    await db.analyses.update_one({"analysis_id": analysis_id}, {"$set": {
        "status": "failed", "error": message, "ai_summary": message, "progress": {"stage": "Failed", "pct": 100}}})

async def _start_scan(background: BackgroundTasks, analysis_id: str, *args) -> str:
    """Run the scan after the response, or (SCAN_INLINE) before it. Returns the scan's status to report."""
    if not SCAN_INLINE:
        background.add_task(run_pipeline, analysis_id, *args)
        return "processing"
    try:
        await asyncio.wait_for(run_pipeline(analysis_id, *args), INLINE_BUDGET)
    except asyncio.TimeoutError:
        await _fail(analysis_id, INLINE_TIMEOUT_ERROR.format(INLINE_BUDGET))
    doc = await db.analyses.find_one({"analysis_id": analysis_id}, {"_id": 0, "status": 1})
    return doc["status"] if doc else "failed"

# ==================== ANALYSIS ENDPOINTS ====================

@analysis_router.post("/github", status_code=202)
async def analyze_github(req: AnalysisRequest, background: BackgroundTasks, user: User = Depends(get_current_user)):
    if not req.github_url:
        raise HTTPException(400, "github_url is required")
    try:
        owner, repo, _ = parse_github_url(req.github_url)
    except SourceError as e:
        raise HTTPException(400, str(e)) from None
    await _guard_concurrency(user)
    analysis_id = f"analysis_{uuid.uuid4().hex[:12]}"
    name = req.name or f"{owner}/{repo}"
    url = req.github_url.strip()
    await db.analyses.insert_one(_new_doc(analysis_id, user, name, "github", url))
    status = await _start_scan(background, analysis_id, user.user_id, name, url)
    return {"analysis_id": analysis_id, "status": status}


@analysis_router.post("/upload", status_code=202)
async def analyze_upload(background: BackgroundTasks, file: UploadFile = File(...),
                         user: User = Depends(get_current_user)):
    if not (file.filename or "").lower().endswith(".zip"):
        raise HTTPException(400, "Only ZIP files are supported")
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "ZIP must be 25 MB or smaller")
    await _guard_concurrency(user)
    analysis_id = f"analysis_{uuid.uuid4().hex[:12]}"
    name = Path(file.filename).stem
    await db.analyses.insert_one(_new_doc(analysis_id, user, name, "zip", None))
    status = await _start_scan(background, analysis_id, user.user_id, name, None, data)
    return {"analysis_id": analysis_id, "status": status}


LIST_PROJECTION = {"_id": 0, "ai_refactors": 0, "ai_fixes": 0, "dependencies": 0, "bug_risks": 0, "suppressed_issues": 0}


def _counts(doc: dict) -> dict:
    if doc.get("severity_counts"):
        return doc["severity_counts"]
    c = Counter(i.get("severity") for i in doc.get("security_issues", []))
    return {s: c.get(s, 0) for s in SEVERITIES}


def _light(doc: dict) -> dict:
    doc = dict(doc)
    issues = doc.pop("security_issues", []) or []
    doc["severity_counts"] = _counts({**doc, "security_issues": issues})
    doc["issue_count"] = len(issues)
    if doc.get("overall_score") is not None and not doc.get("grade"):
        doc["grade"] = grade_for(doc["overall_score"])
    return doc


@analysis_router.get("/list")
async def list_analyses(user: User = Depends(get_current_user)):
    await expire_stale_scans(user.user_id)
    docs = await db.analyses.find({"user_id": user.user_id}, LIST_PROJECTION).sort("created_at", -1).to_list(200)
    return [_light(d) for d in docs]


@analysis_router.get("/stats/dashboard")
async def dashboard_stats(user: User = Depends(get_current_user)):
    await expire_stale_scans(user.user_id)
    docs = await db.analyses.find(
        {"user_id": user.user_id},
        {"_id": 0, "ai_refactors": 0, "ai_fixes": 0, "bug_risks": 0, "security_issues.description": 0,
         "security_issues.recommendation": 0, "security_issues.snippet": 0, "suppressed_issues": 0},
    ).sort("created_at", -1).to_list(500)
    return build_dashboard(docs)


def _scanner_of(issue: dict) -> str:
    """v2 findings carry no scanner; infer it from the v2 scanners' fixed `type` strings (mirrors frontend api.js)."""
    if issue.get("scanner"):
        return issue["scanner"]
    kind = issue.get("type") or ""
    if "secret" in kind.lower():
        return "secrets"
    return "osv" if kind.lower().startswith("vulnerable dependency") else "patterns"


def _vulnerable_dependency_count(doc: dict) -> int:
    if doc.get("dependencies"):
        return sum(1 for dep in doc["dependencies"] if dep.get("vulnerabilities"))
    return sum(1 for i in doc.get("security_issues", []) if _scanner_of(i) == "osv")  # v2: no inventory, count findings


def build_dashboard(docs: List[dict]) -> dict:
    completed = [d for d in docs if d.get("status") == "completed" and d.get("overall_score") is not None]
    latest = {}
    for d in completed:  # docs are newest-first, so the first seen per project is its latest scan
        latest.setdefault(d.get("source_url") or d.get("name"), d)
    projects = list(latest.values())

    severity = Counter()
    owasp = Counter()
    scanners = Counter()
    for d in projects:
        for i in d.get("security_issues", []):
            severity[i.get("severity")] += 1
            if i.get("owasp"):
                owasp[i["owasp"]] += 1
            scanners[_scanner_of(i)] += 1

    languages = Counter()
    for d in projects:
        languages.update((d.get("metrics") or {}).get("languages", {}))

    now = datetime.now(timezone.utc)

    def ts(d):
        try:
            t = datetime.fromisoformat(d["created_at"])
            return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
        except (KeyError, ValueError, TypeError):
            return now

    def avg(xs):
        return round(sum(xs) / len(xs), 1) if xs else None

    last7 = [d["overall_score"] for d in completed if now - ts(d) <= timedelta(days=7)]
    prev7 = [d["overall_score"] for d in completed if timedelta(days=7) < now - ts(d) <= timedelta(days=14)]
    per_day = Counter(ts(d).date().isoformat() for d in docs)
    activity = [{"date": (now - timedelta(days=i)).date().isoformat(),
                 "count": per_day.get((now - timedelta(days=i)).date().isoformat(), 0)} for i in range(27, -1, -1)]
    streak = 0
    for day in reversed(activity):
        if day["count"] == 0:
            if streak == 0 and day is activity[-1]:
                continue  # today without a scan doesn't break the streak yet
            break
        streak += 1

    posture = avg([d["overall_score"] for d in projects]) or 0
    deps_vulnerable = sum(_vulnerable_dependency_count(d) for d in projects)
    deps_total = sum(len(d.get("dependencies", [])) for d in projects)

    return {
        "total_analyses": len(completed),
        "projects": len(projects),
        "running": sum(1 for d in docs if d.get("status") == "processing"),
        "avg_score": avg([d["overall_score"] for d in completed]) or 0,
        "posture_score": posture,
        "posture_grade": grade_for(posture) if projects else None,
        "score_delta_7d": round(avg(last7) - avg(prev7), 1) if last7 and prev7 else None,
        "total_issues": sum(severity.values()),
        "severity": {s: severity.get(s, 0) for s in SEVERITIES},
        "secrets": sum(1 for d in projects for i in d.get("security_issues", []) if _scanner_of(i) == "secrets"),
        "vulnerable_dependencies": deps_vulnerable,
        "total_dependencies": deps_total,
        "lines_scanned": sum((d.get("metrics") or {}).get("total_lines", 0) for d in completed),
        "fixed_total": sum((d.get("baseline") or {}).get("fixed", 0) for d in completed),
        "owasp": [{"code": c, "name": n, "count": owasp.get(c, 0)} for c, n in OWASP_TOP10.items()],
        "scanners": dict(scanners.most_common()),
        "languages": dict(languages.most_common(8)),
        "trend": [{"date": d["created_at"], "score": d["overall_score"], "name": d["name"],
                   "grade": d.get("grade") or grade_for(d["overall_score"])} for d in reversed(completed[:30])],
        "activity": activity,
        "streak": streak,
        "riskiest": [
            {"analysis_id": d["analysis_id"], "name": d["name"], "score": d["overall_score"],
             "grade": d.get("grade") or grade_for(d["overall_score"]), "severity": _counts(d)}
            for d in sorted(projects, key=lambda d: d["overall_score"])[:5]
        ],
        "recent_analyses": [_light(d) for d in docs[:6]],
    }


async def _get_owned(analysis_id: str, user: User) -> dict:
    doc = await db.analyses.find_one({"analysis_id": analysis_id, "user_id": user.user_id}, {"_id": 0})
    if not doc:
        raise HTTPException(404, "Analysis not found")
    return doc


@analysis_router.get("/{analysis_id}")
async def get_analysis(analysis_id: str, user: User = Depends(get_current_user)):
    await expire_stale_scans(user.user_id)  # so a page polling a dead scan sees it fail
    doc = await _get_owned(analysis_id, user)
    if doc.get("overall_score") is not None and not doc.get("grade"):
        doc["grade"] = grade_for(doc["overall_score"])
    return doc


def _download(payload: dict, filename: str, media_type: str) -> JSONResponse:
    return JSONResponse(payload, media_type=media_type,
                        headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def _slug(name: str) -> str:
    return "".join(c if c.isalnum() or c in "-_" else "-" for c in name)[:60]


@analysis_router.get("/{analysis_id}/sarif")
async def export_sarif(analysis_id: str, user: User = Depends(get_current_user)):
    doc = await _get_owned(analysis_id, user)
    def load(items):
        out = []
        for i in items or []:
            if i.get("rule_id"):
                out.append(Finding(**i))
                continue
            # v2 finding: give each finding type its own rule so names and severities don't bleed together
            rule = "LEGACY-" + ("".join(c if c.isalnum() else "-" for c in (i.get("type") or "finding")).strip("-")[:60] or "finding")
            out.append(Finding(**{"scanner": _scanner_of(i), **i, "rule_id": rule}).with_fingerprint(
                source_line=i.get("description")))
        disambiguate_fingerprints(out)
        return out
    sarif = to_sarif(load(doc.get("security_issues")), load(doc.get("suppressed_issues")))
    return _download(sarif, f"codeguard-{_slug(doc['name'])}.sarif", "application/sarif+json")


@analysis_router.get("/{analysis_id}/sbom")
async def export_sbom(analysis_id: str, user: User = Depends(get_current_user)):
    doc = await _get_owned(analysis_id, user)
    if not doc.get("engine_version"):
        raise HTTPException(409, "This scan predates the dependency inventory. Re-scan the project to export an SBOM.")
    deps = [Dependency(**d) for d in doc.get("dependencies", [])]
    return _download(to_cyclonedx(deps, doc["name"]), f"codeguard-{_slug(doc['name'])}.cdx.json",
                     "application/vnd.cyclonedx+json")


@analysis_router.delete("/{analysis_id}")
async def delete_analysis(analysis_id: str, user: User = Depends(get_current_user)):
    result = await db.analyses.delete_one({"analysis_id": analysis_id, "user_id": user.user_id})
    if result.deleted_count == 0:
        raise HTTPException(404, "Analysis not found")
    return {"message": "Analysis deleted"}

# ==================== PUBLIC ====================

BADGE_COLORS = {"A": "#16a34a", "B": "#65a30d", "C": "#ca8a04", "D": "#ea580c", "F": "#dc2626"}


@api_router.get("/badge/{analysis_id}.svg")
async def badge(analysis_id: str):
    """Shields-style README badge. Exposes only the grade and score of that scan."""
    doc = await db.analyses.find_one({"analysis_id": analysis_id, "status": "completed"},
                                     {"_id": 0, "overall_score": 1, "grade": 1})
    grade = (doc or {}).get("grade") or (grade_for(doc["overall_score"]) if doc else "?")
    value = f"{grade} · {doc['overall_score']:.0f}" if doc else "unknown"
    color = BADGE_COLORS.get(grade, "#6b7280")
    lw, vw = 78, 8 + 7 * len(value)
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{lw + vw}" height="20" role="img" aria-label="codeguard: {value}">
<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>
<clipPath id="r"><rect width="{lw + vw}" height="20" rx="3" fill="#fff"/></clipPath>
<g clip-path="url(#r)"><rect width="{lw}" height="20" fill="#18181b"/><rect x="{lw}" width="{vw}" height="20" fill="{color}"/>
<rect width="{lw + vw}" height="20" fill="url(#s)"/></g>
<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
<text x="{lw / 2}" y="14">codeguard</text><text x="{lw + vw / 2}" y="14">{value}</text></g></svg>"""
    return Response(svg, media_type="image/svg+xml", headers={"Cache-Control": "max-age=300"})


@api_router.get("/")
async def root():
    return {"message": "CodeGuard AI API", "version": __version__}


def database_problem(exc: Exception) -> str:
    """What a failed ping means for whoever set MONGO_URL. Never includes the driver's message, which can carry
    hostnames and parts of the connection string."""
    text = str(exc).lower()
    if isinstance(exc, OperationFailure) or "auth" in text:
        return f"MongoDB rejected the username or password in {MONGO_SETTING}"
    if isinstance(exc, ConfigurationError) or "dns" in text or "nameserver" in text:
        return f"the cluster address in {MONGO_SETTING} could not be found; copy the connection string again from Atlas"
    if isinstance(exc, (ServerSelectionTimeoutError, asyncio.TimeoutError)):
        return "the cluster didn't answer: allow 0.0.0.0/0 under Atlas Network Access and check the cluster isn't paused"
    return f"the database check failed ({exc.__class__.__name__})"


async def _database_status() -> Optional[str]:
    """None when the database answers a ping, else the reason it doesn't."""
    try:
        await asyncio.wait_for(db.command("ping"), timeout=3)
        return None
    except Exception as e:  # unreachable, auth failure, paused cluster, timeout
        log.warning("database ping failed: %s", e.__class__.__name__)
        return database_problem(e)


@api_router.get("/health")
async def health():
    # Always 200 so a host's health check doesn't restart-loop the API over a database outage;
    # "database": false is the signal that logins and scans will fail.
    problem = await _database_status()
    return {
        "status": "healthy" if problem is None else "degraded", "version": __version__,
        "database": problem is None, "database_error": problem, "config_errors": CONFIG_ERRORS,
        "sign_in": {"github": github_configured()},
        "engines": {"patterns": True, "secrets": True, "radon": True, "osv": True,
                    "bandit": bandit_available(), "semgrep": semgrep_available(), "ai": ai_enabled()},
    }


@app.exception_handler(PyMongoError)
async def database_unavailable(_request: Request, exc: PyMongoError):
    # Registered handlers run inside CORSMiddleware, so the browser can read this instead of an opaque 500.
    log.error("database error: %s", exc.__class__.__name__)
    return JSONResponse({"detail": "The database is unavailable right now. Try again in a minute."}, status_code=503)


app.include_router(api_router)
app.include_router(auth_router)
app.include_router(analysis_router)

DEFAULT_ORIGINS = "http://localhost:3000,http://127.0.0.1:3000,https://codevigil.netlify.app"


def cors_origins(raw: Optional[str]) -> List[str]:
    """Explicit allow-list in every environment: sessions are SameSite=None cookies, so any allowed
    origin can read a signed-in visitor's data. "*" is dropped because Starlette answers credentialed
    requests by echoing whatever Origin asked, which would let any website read users' scans; a list
    that is only "*" (the old default) falls back to the defaults rather than locking the frontend out."""
    entries = (o.strip().strip("'\"").strip() for o in (raw or "").strip().strip("'\"").split(","))
    listed = [o.rstrip("/") for o in entries if o and o != "*"]
    if raw and "*" in raw:
        log.warning("CORS_ORIGINS '*' ignored: list the frontend origins explicitly")
    return listed or DEFAULT_ORIGINS.split(",")


# Opt-in pattern for preview deploys, e.g. ^https://deploy-preview-\d+--codevigil\.netlify\.app$
# Credentialed CORS for previews means any deploy preview can call the API as the visitor, so only
# enable it when previews are never built from untrusted (fork) pull requests.
origin_regex = os.environ.get("CORS_ORIGIN_REGEX") or None
app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origin_regex=origin_regex,
    allow_origins=cors_origins(os.environ.get("CORS_ORIGINS")),
    allow_methods=["*"],
    allow_headers=["*"],
)
