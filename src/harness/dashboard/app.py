"""Local web dashboard and form-based configuration UI for Aegis Harness."""

from __future__ import annotations

import hashlib
import hmac
import html
import os
import secrets
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlparse

from fastapi import BackgroundTasks, FastAPI, Form, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response

from harness.audit.chain import AuditChain, utc_now_iso
from harness.audit.store import StateStore
from harness.config.loader import load_config, save_config
from harness.config.schema import (
    AegisConfig,
    AuditConfig,
    DashboardConfig,
    DataClassification,
    GatewayConfig,
    GitConfig,
    HarnessConfig,
    PolicyConfig,
    ProjectConfig,
    RiskTier,
    SandboxConfig,
    TaskType,
)
from harness.gateway import GatewayError, ModelGateway
from harness.gitops import GateRunner, GitWorkflow, SecurityAuditLoop
from harness.policy import PolicyEngine, PolicyOutcome
from harness.sandbox import SandboxManager, scan_for_prompt_injection
from harness.sdd import SpecKitRunner, SpecKitWorkspace
from harness.telemetry import (
    AegisTelemetryExporter,
    HarnessEvent,
    HarnessEventType,
    compute_metrics,
)

BASE_CSS = """
:root { --bg: #0f172a; --header-bg: #020617; --card: #1e293b; --input-bg: #0f172a; --border: #334155; --text: #f1f5f9; --muted: #94a3b8; --accent: #38bdf8; --ok: #22c55e; --warn: #f59e0b; --bad: #ef4444; --btn-text: #020617; }
[data-theme="light"] { --bg: #f8fafc; --header-bg: #ffffff; --card: #ffffff; --input-bg: #f8fafc; --border: #cbd5e1; --text: #0f172a; --muted: #475569; --accent: #0284c7; --ok: #15803d; --warn: #b45309; --bad: #b91c1c; --btn-text: #ffffff; }
* { box-sizing: border-box; }
body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
header { background: var(--header-bg); border-bottom: 1px solid var(--border); padding: 14px 24px; display: flex; justify-content: space-between; align-items: center; }
header h1 { margin: 0; font-size: 1.15rem; letter-spacing: 0.02em; }
.brand-logo { background: #ffffff; padding: 6px 12px; border-radius: 8px; display: inline-flex; align-items: center; border: 1px solid var(--border); }
.brand-logo img { height: 36px; width: auto; display: block; }
nav { display: flex; align-items: center; gap: 18px; }
nav a { color: var(--muted); text-decoration: none; font-weight: 500; }
nav a.active, nav a:hover { color: var(--accent); }
main { max-width: 1180px; margin: 24px auto; padding: 0 20px 48px; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin-bottom: 24px; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 20px; }
.stat-label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
.stat-val { font-size: 1.5rem; font-weight: 700; margin-top: 4px; }
h2 { margin: 0 0 12px; font-size: 1.05rem; color: var(--accent); }
h3 { margin: 16px 0 8px; font-size: 0.95rem; color: var(--text); }
table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 600; }
.badge-ok { background: rgba(34,197,94,0.18); color: var(--ok); }
.badge-warn { background: rgba(245,158,11,0.18); color: var(--warn); }
.badge-bad { background: rgba(239,68,68,0.18); color: var(--bad); }
.form-row { margin-bottom: 14px; }
label { display: block; font-weight: 600; font-size: 0.9rem; margin-bottom: 4px; }
.help { font-size: 0.8rem; color: var(--muted); margin-top: 3px; }
input[type=text], input[type=number], select { width: 100%; max-width: 540px; padding: 8px 10px; border-radius: 6px; border: 1px solid var(--border); background: var(--input-bg); color: var(--text); font-size: 0.9rem; }
input[type=checkbox] { transform: scale(1.15); margin-right: 8px; }
button { background: var(--accent); color: var(--btn-text); border: 0; border-radius: 6px; padding: 9px 16px; font-weight: 700; cursor: pointer; font-size: 0.9rem; }
button.secondary { background: var(--border); color: var(--text); padding: 6px 10px; font-size: 0.8rem; }
.banner { padding: 10px 14px; border-radius: 8px; margin-bottom: 18px; background: rgba(34,197,94,0.15); border: 1px solid var(--ok); color: var(--ok); }
.banner-err { background: rgba(239,68,68,0.15); border: 1px solid var(--bad); color: var(--bad); }
.tier-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 14px; }
.tier-box { border: 1px solid var(--border); border-radius: 8px; padding: 12px; background: var(--input-bg); }
"""


def _page_shell(title: str, active: str, body: str, *, show_nav: bool = True) -> str:
    nav_dash = 'class="active"' if active == "dashboard" else ""
    nav_studio = 'class="active"' if active == "studio" else ""
    nav_cfg = 'class="active"' if active == "config" else ""
    nav_man = 'class="active"' if active == "manual" else ""
    nav_links = (
        f"""
    <a href="/" {nav_dash}>Dashboard</a>
    <a href="/studio" {nav_studio}>Coding Studio</a>
    <a href="/config" {nav_cfg}>Configuration</a>
    <a href="/manual" {nav_man}>User Manual</a>
    <form method="post" action="/logout" style="margin:0;display:inline;">
      <button type="submit" class="secondary">Sign Out</button>
    </form>"""
        if show_nav
        else ""
    )
    return f"""<!doctype html>
<html lang="en-GB">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="theme-color" content="#020617" />
<meta name="apple-mobile-web-app-capable" content="yes" />
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
<link rel="manifest" href="/manifest.webmanifest" />
<link rel="icon" type="image/png" href="/assets/icon-192.png" />
<link rel="apple-touch-icon" href="/assets/apple-touch-icon.png" />
<title>{html.escape(title)} - Aegis Harness</title>
<style>{BASE_CSS}</style>
<script>
(function() {{
  var saved = localStorage.getItem('harness-theme') || 'dark';
  if (saved === 'light') document.documentElement.setAttribute('data-theme', 'light');
}})();
</script>
</head>
<body>
<header>
  <a href="/" class="brand-logo" aria-label="Aegis Harness Home">
    <img src="/assets/logo.png" alt="Aegis Harness Logo" />
  </a>
  <nav>
    {nav_links}
    <button type="button" id="theme-toggle" class="secondary">Light Mode</button>
  </nav>
</header>
<main>{body}</main>
<script>
(function() {{
  var btn = document.getElementById('theme-toggle');
  function sync() {{
    var isLight = document.documentElement.getAttribute('data-theme') === 'light';
    btn.textContent = isLight ? 'Dark Mode' : 'Light Mode';
  }}
  btn.addEventListener('click', function() {{
    var isLight = document.documentElement.getAttribute('data-theme') === 'light';
    if (isLight) {{
      document.documentElement.removeAttribute('data-theme');
      localStorage.setItem('harness-theme', 'dark');
    }} else {{
      document.documentElement.setAttribute('data-theme', 'light');
      localStorage.setItem('harness-theme', 'light');
    }}
    sync();
  }});
  sync();
  if ('serviceWorker' in navigator) {{
    navigator.serviceWorker.register('/sw.js').catch(function() {{}});
  }}
}})();
</script>
</body>
</html>"""


def _outcome_badge(outcome: str) -> str:
    low = outcome.lower()
    if low in ("allow", "pass", "success", "approved", "active", "verified", "configured"):
        return f'<span class="badge badge-ok">{html.escape(outcome)}</span>'
    if low in ("require_approval", "pending", "restricted"):
        return f'<span class="badge badge-warn">{html.escape(outcome)}</span>'
    return f'<span class="badge badge-bad">{html.escape(outcome)}</span>'


def _desc(model_cls: Any, field_name: str) -> str:
    info = model_cls.model_fields.get(field_name)
    return html.escape(info.description or "") if info else ""


def _resolve_dashboard_token(cfg: HarnessConfig, root: Path, override_token: Optional[str] = None) -> str:
    if override_token:
        return override_token
    env_val = os.environ.get(cfg.dashboard.auth_token_env_var, "").strip()
    if env_val:
        return env_val
    token_file = root / ".harness" / "keys" / "dashboard.token"
    if token_file.exists():
        return token_file.read_text(encoding="utf-8").strip()
    token_file.parent.mkdir(parents=True, exist_ok=True)
    generated = secrets.token_hex(24)
    token_file.write_text(generated, encoding="utf-8")
    os.chmod(token_file, 0o600)
    return generated


def _sign_session_cookie(token: str, expires_epoch: int) -> str:
    msg = f"harness-session|{expires_epoch}".encode("utf-8")
    sig = hmac.new(token.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"{expires_epoch}.{sig}"


def _verify_session_cookie(cookie_val: Optional[str], token: str) -> bool:
    if not cookie_val or "." not in cookie_val:
        return False
    exp_str, sig = cookie_val.split(".", 1)
    if not exp_str.isdigit():
        return False
    expires_epoch = int(exp_str)
    if time.time() > expires_epoch:
        return False
    expected = _sign_session_cookie(token, expires_epoch).split(".", 1)[1]
    return hmac.compare_digest(sig, expected)


def _load_dotenv(env_path: Path) -> None:
    """Load key=value pairs from a gitignored `.env` file without overwriting existing env vars."""
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip()
        val = v.strip().strip("'").strip('"')
        if key:
            os.environ.setdefault(key, val)


def _update_dotenv(env_path: Path, updates: Dict[str, str]) -> None:
    """Persist updated key=value pairs to a gitignored `.env` file with 0600 permissions."""
    existing: Dict[str, str] = {}
    if env_path.exists():
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            existing[k.strip()] = v.strip().strip("'").strip('"')
    existing.update(updates)
    for k, v in existing.items():
        if "\n" in k or "\r" in k or "\n" in v or "\r" in v:
            raise ValueError("Environment keys and values must not contain newline characters.")
    lines = [f"{k}={v}" for k, v in sorted(existing.items())]
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(env_path, 0o600)


def _csrf_token_for_session(session_cookie: str, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), session_cookie.encode("utf-8"), hashlib.sha256).hexdigest()


def create_dashboard_app(
    config_path: Path,
    *,
    gateway_http_client: Any = None,
    telemetry_http_client: Any = None,
    auth_enabled: Optional[bool] = None,
    auth_token: Optional[str] = None,
) -> FastAPI:
    """Create the FastAPI local dashboard, coding studio, and form-based configuration webapp."""
    app = FastAPI(title="Aegis Harness Dashboard", version="0.1.0")
    init_root = config_path.parent.parent if config_path.parent.name == ".harness" else config_path.parent
    _load_dotenv(init_root / ".env")

    def _ctx():
        cfg = load_config(config_path)
        root = config_path.parent.parent if config_path.parent.name == ".harness" else config_path.parent
        audit = AuditChain(root / cfg.audit.log_path, root / cfg.audit.checkpoint_dir)
        store = StateStore(root / cfg.audit.state_db_path)
        return cfg, root, audit, store

    @app.middleware("http")
    async def security_and_auth_middleware(request: Request, call_next):
        cfg, root, _audit, _store = _ctx()
        enabled = cfg.dashboard.auth_enabled if auth_enabled is None else auth_enabled
        path = request.url.path

        # CSRF protection: for cookie-authenticated state-changing requests, verify Origin/Referer matches Host
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and not request.headers.get("authorization", "").startswith("Bearer "):
            host = request.headers.get("host", "")
            origin = request.headers.get("origin") or request.headers.get("referer")
            if origin and host:
                parsed_origin = urlparse(origin)
                if parsed_origin.netloc and parsed_origin.netloc != host:
                    return JSONResponse({"error": "Cross-origin request rejected."}, status_code=403)

        if not enabled or path in (
            "/login",
            "/logout",
            "/manifest.webmanifest",
            "/sw.js",
            "/assets/logo.png",
            "/assets/icon-192.png",
            "/assets/icon-512.png",
            "/assets/apple-touch-icon.png",
        ):
            response = await call_next(request)
        else:
            expected_token = _resolve_dashboard_token(cfg, root, override_token=auth_token)
            cookie_ok = _verify_session_cookie(request.cookies.get("harness_session"), expected_token)

            auth_header = request.headers.get("authorization", "")
            bearer_ok = False
            if auth_header.startswith("Bearer "):
                provided = auth_header[7:].strip()
                bearer_ok = hmac.compare_digest(provided, expected_token)

            if cookie_ok or bearer_ok:
                response = await call_next(request)
            elif path.startswith("/api/"):
                response = JSONResponse({"error": "Authentication required."}, status_code=401)
            else:
                response = RedirectResponse(url="/login", status_code=303)

        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        if path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.get("/login", response_class=HTMLResponse)
    async def login_page(err: Optional[str] = None) -> str:
        banner = f'<div class="banner banner-err">{html.escape(err)}</div>' if err else ""
        body = f"""
        <div class="card" style="max-width:460px;margin:40px auto;">
          <h2>Sign In to Aegis Harness</h2>
          <p class="help">Enter your dashboard access token (from <code>HARNESS_DASHBOARD_TOKEN</code> or <code>.harness/keys/dashboard.token</code>).</p>
          {banner}
          <form method="post" action="/login">
            <div class="form-row">
              <label for="token">Access Token</label>
              <input type="password" id="token" name="token" required autofocus style="width:100%;padding:8px 10px;border-radius:6px;border:1px solid var(--border);background:var(--input-bg);color:var(--text);" />
            </div>
            <button type="submit">Sign In</button>
          </form>
        </div>
        """
        return _page_shell("Sign In", "login", body, show_nav=False)

    @app.post("/login")
    async def login_submit(request: Request, token: str = Form(...)):
        cfg, root, audit, store = _ctx()
        client_ip = request.client.host if request.client else "unknown"
        now_ts = time.time()
        recent_failures = store.get_failed_logins(client_ip, now_ts)
        if len(recent_failures) >= 5:
            audit.append(
                event_type="dashboard_login_rate_limited",
                actor=f"ip:{client_ip}",
                outcome="deny",
                repository=cfg.project.name,
                policy_version=cfg.policy.version,
                data_classification=cfg.project.data_classification.value,
                details={"reason": "Too many failed login attempts"},
            )
            return HTMLResponse(
                await login_page(err="Too many failed attempts. Please wait 60 seconds."),
                status_code=429,
            )

        expected = _resolve_dashboard_token(cfg, root, override_token=auth_token)
        if not hmac.compare_digest(token.strip(), expected):
            store.record_failed_login(client_ip, now_ts)
            audit.append(
                event_type="dashboard_login_failed",
                actor=f"ip:{client_ip}",
                outcome="deny",
                repository=cfg.project.name,
                policy_version=cfg.policy.version,
                data_classification=cfg.project.data_classification.value,
                details={"reason": "Invalid dashboard access token"},
            )
            return HTMLResponse(
                await login_page(err="Invalid access token."),
                status_code=401,
            )

        store.clear_failed_logins(client_ip)

        expires_epoch = int(time.time()) + (cfg.dashboard.session_ttl_minutes * 60)
        cookie_val = _sign_session_cookie(expected, expires_epoch)
        csrf_val = _csrf_token_for_session(cookie_val, expected)
        audit.append(
            event_type="dashboard_login_success",
            actor="human:operator",
            outcome="allow",
            repository=cfg.project.name,
            policy_version=cfg.policy.version,
            data_classification=cfg.project.data_classification.value,
        )
        resp = RedirectResponse(url="/", status_code=303)
        resp.set_cookie(
            key="harness_session",
            value=cookie_val,
            httponly=True,
            samesite="lax",
            max_age=cfg.dashboard.session_ttl_minutes * 60,
        )
        resp.set_cookie(
            key="harness_csrf",
            value=csrf_val,
            httponly=False,
            samesite="lax",
            max_age=cfg.dashboard.session_ttl_minutes * 60,
        )
        return resp

    @app.post("/logout")
    async def logout_submit() -> RedirectResponse:
        resp = RedirectResponse(url="/login", status_code=303)
        resp.delete_cookie("harness_session")
        resp.delete_cookie("harness_csrf")
        return resp

    @app.get("/assets/logo.png")
    async def logo_asset() -> FileResponse:
        logo_path = Path(__file__).resolve().parent / "static" / "aegis-harness-logo.png"
        return FileResponse(logo_path, media_type="image/png")

    @app.get("/assets/icon-192.png")
    async def icon_192_asset() -> FileResponse:
        return FileResponse(Path(__file__).resolve().parent / "static" / "icon-192.png", media_type="image/png")

    @app.get("/assets/icon-512.png")
    async def icon_512_asset() -> FileResponse:
        return FileResponse(Path(__file__).resolve().parent / "static" / "icon-512.png", media_type="image/png")

    @app.get("/assets/apple-touch-icon.png")
    async def apple_icon_asset() -> FileResponse:
        return FileResponse(Path(__file__).resolve().parent / "static" / "apple-touch-icon.png", media_type="image/png")

    @app.get("/manifest.webmanifest")
    async def pwa_manifest() -> JSONResponse:
        return JSONResponse(
            {
                "name": "Aegis Harness",
                "short_name": "Harness",
                "description": "Security-first and governance-first wrapper for AI-assisted coding.",
                "start_url": "/",
                "scope": "/",
                "display": "standalone",
                "background_color": "#0f172a",
                "theme_color": "#020617",
                "icons": [
                    {"src": "/assets/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"},
                    {"src": "/assets/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
                ],
            },
            media_type="application/manifest+json",
        )

    @app.get("/sw.js")
    async def pwa_service_worker() -> Response:
        sw_code = """const CACHE_NAME = 'aegis-harness-v1';
const STATIC_ASSETS = [
  '/manifest.webmanifest',
  '/assets/logo.png',
  '/assets/icon-192.png',
  '/assets/icon-512.png',
  '/assets/apple-touch-icon.png'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(STATIC_ASSETS)).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.pathname.startsWith('/api/')) {
    return;
  }
  event.respondWith(
    fetch(event.request).catch(() => caches.match(event.request))
  );
});
"""
        return Response(content=sw_code, media_type="application/javascript")

    @app.get("/api/metrics")
    async def api_metrics() -> JSONResponse:
        _cfg, _root, audit, _store = _ctx()
        metrics = compute_metrics(audit.read_all())
        return JSONResponse(metrics.model_dump())

    @app.get("/api/audit")
    async def api_audit() -> JSONResponse:
        _cfg, _root, audit, _store = _ctx()
        return JSONResponse([e.model_dump() for e in audit.read_all()])

    @app.get("/studio", response_class=HTMLResponse)
    async def coding_studio() -> str:
        cfg, root, audit, store = _ctx()
        tasks = store.list_tasks()
        verify = audit.verify()
        queue_counts = store.telemetry_queue_counts()
        sdd_ws = SpecKitWorkspace(root)
        sdd_features = sdd_ws.list_features()
        sdd_opts = "".join(
            f'<option value="{html.escape(f)}">{html.escape(f)}</option>'
            for f in sdd_features
        ) or '<option value="">(no specs yet)</option>'

        all_models: List[str] = []
        for prov in cfg.gateway.providers:
            for m in prov.models:
                if m not in all_models:
                    all_models.append(m)

        model_opts = "".join(
            f'<option value="{html.escape(m)}" {"selected" if m == cfg.gateway.default_model else ""}>{html.escape(m)}</option>'
            for m in all_models
        )
        task_opts = "".join(
            f'<option value="{html.escape(t["task_id"])}">{html.escape(t["task_id"])} - {html.escape(t["title"][:32])} ({html.escape(t["risk_tier"])})</option>'
            for t in tasks
        ) or '<option value="studio-default">studio-default (medium)</option>'

        task_type_opts = "".join(
            f'<option value="{tt.value}" {"selected" if tt == TaskType.GENERATE else ""}>{tt.value}</option>'
            for tt in TaskType
        )

        body = f"""
        <style>
          .studio-layout {{ display: grid; grid-template-columns: 270px 1fr 270px; gap: 16px; align-items: start; }}
          @media (max-width: 980px) {{ .studio-layout {{ grid-template-columns: 1fr; }} }}
          .chat-feed {{ min-height: 400px; max-height: 540px; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; padding: 12px; border: 1px solid var(--border); border-radius: 8px; background: var(--input-bg); margin-bottom: 12px; }}
          .msg {{ padding: 10px 14px; border-radius: 8px; border: 1px solid var(--border); background: var(--card); }}
          .msg-user {{ border-left: 3px solid var(--accent); }}
          .msg-ai {{ border-left: 3px solid var(--ok); }}
          .msg-err {{ border-left: 3px solid var(--bad); }}
          .msg pre {{ white-space: pre-wrap; word-break: break-word; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; margin: 6px 0 0; }}
          .md-view {{ font-size: 0.9rem; line-height: 1.55; margin-top: 6px; max-height: 360px; overflow-y: auto; padding: 10px 12px; border-radius: 6px; border: 1px solid var(--border); background: var(--card); }}
          .md-view h1, .md-view h2, .md-view h3 {{ margin: 10px 0 6px; font-size: 1rem; }}
          .md-view h1 {{ font-size: 1.12rem; border-bottom: 1px solid var(--border); padding-bottom: 4px; }}
          .md-view p {{ margin: 6px 0; }}
          .md-view ul, .md-view ol {{ margin: 6px 0 6px 20px; padding: 0; }}
          .md-view pre {{ background: var(--input-bg); padding: 8px 10px; border-radius: 6px; overflow-x: auto; font-size: 0.82rem; }}
          .md-view code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.84em; background: var(--input-bg); padding: 1px 4px; border-radius: 4px; }}
          .md-view pre code {{ background: none; padding: 0; }}
          .md-view blockquote {{ margin: 6px 0; padding-left: 10px; border-left: 3px solid var(--accent); color: var(--muted); }}
          .chips {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }}
          .chip {{ font-size: 0.72rem; padding: 2px 7px; border-radius: 999px; border: 1px solid var(--border); color: var(--muted); }}
          textarea#prompt-input {{ width: 100%; min-height: 88px; padding: 10px; border-radius: 8px; border: 1px solid var(--border); background: var(--input-bg); color: var(--text); font-family: inherit; font-size: 0.92rem; resize: vertical; }}
        </style>
        <div class="studio-layout">
          <div class="card">
            <h2>Task &amp; Model</h2>
            <div class="form-row">
              <label>Active Task</label>
              <select id="task-select">{task_opts}</select>
            </div>
            <div class="form-row">
              <label>Task Type</label>
              <select id="task-type">{task_type_opts}</select>
            </div>
            <div class="form-row">
              <label>Model</label>
              <select id="model-select">{model_opts}</select>
              <div class="help">Repo classification: <strong>{html.escape(cfg.project.data_classification.value)}</strong></div>
            </div>
            <hr style="border:0;border-top:1px solid var(--border);margin:14px 0;" />
            <h3>Quick New Task</h3>
            <div class="form-row">
              <input type="text" id="new-task-title" placeholder="Task title..." />
            </div>
            <div class="form-row">
              <select id="new-task-risk">
                <option value="low">low</option>
                <option value="medium" selected>medium</option>
                <option value="high">high</option>
              </select>
            </div>
            <button type="button" id="create-task-btn" class="secondary">Create Task</button>
            <hr style="border:0;border-top:1px solid var(--border);margin:14px 0;" />
            <h3>Spec Kit SDD</h3>
            <div class="form-row">
              <label>Primary Feature Spec</label>
              <select id="sdd-feature-select">{sdd_opts}</select>
            </div>
            <div style="display:flex;gap:6px;margin-bottom:10px;">
              <button type="button" id="sdd-attach-btn" class="secondary" style="flex:1;">+ Add to Task</button>
              <button type="button" id="sdd-library-btn" class="secondary" style="flex:1;">Spec Library</button>
            </div>
            <div class="form-row">
              <label>Specs Attached to Task</label>
              <div id="task-specs-chips" class="chips" style="min-height:22px;"></div>
            </div>
            <div class="form-row">
              <label>SDD Stage</label>
              <select id="sdd-stage-select">
                <option value="specify">specify (spec.md)</option>
                <option value="plan" selected>plan (plan.md)</option>
                <option value="tasks">tasks (tasks.md)</option>
                <option value="implement">implement (code)</option>
              </select>
            </div>
            <button type="button" id="sdd-run-btn" style="margin-bottom:10px;">Develop Spec (SDD)</button>
            <div class="form-row">
              <input type="text" id="sdd-new-slug" placeholder="New spec name (e.g. auth-api)..." />
            </div>
            <button type="button" id="sdd-init-btn" class="secondary">+ New Spec</button>
          </div>

          <div class="card">
            <h2>Governed Coding Studio</h2>
            <p class="help">Every prompt is scanned for prompt injection, redacted for secrets and PII, policy-checked, audited, and emitted to Aegis (<code>{html.escape(cfg.aegis.endpoint)}</code>).</p>
            <div id="sdd-library-panel" style="display:none;margin-bottom:12px;padding:12px;border:1px solid var(--accent);border-radius:8px;background:var(--input-bg);">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
                <strong>Spec Library</strong>
                <div style="display:flex;gap:8px;align-items:center;">
                  <input type="text" id="sdd-library-filter" placeholder="Filter specs..." style="padding:5px 8px;border-radius:6px;border:1px solid var(--border);background:var(--card);color:var(--text);font-size:0.85rem;" />
                  <button type="button" class="secondary" id="sdd-library-close-btn">Close</button>
                </div>
              </div>
              <div id="sdd-library-list" style="display:flex;flex-direction:column;gap:8px;max-height:300px;overflow-y:auto;"></div>
            </div>
            <div id="sdd-editor-panel" style="display:none;margin-bottom:12px;padding:12px;border:1px solid var(--border);border-radius:8px;background:var(--input-bg);">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
                <div>
                  <strong id="sdd-editor-title">Spec Editor</strong>
                  <span class="help" id="sdd-editor-meta" style="margin-left:8px;"></span>
                </div>
                <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
                  <button type="button" class="secondary sdd-tab-btn" data-file="spec.md">spec.md</button>
                  <button type="button" class="secondary sdd-tab-btn" data-file="plan.md">plan.md</button>
                  <button type="button" class="secondary sdd-tab-btn" data-file="tasks.md">tasks.md</button>
                  <button type="button" class="secondary" id="sdd-tpl-btn">Template Form</button>
                  <button type="button" class="secondary" id="sdd-mode-btn">Edit</button>
                  <button type="button" id="sdd-save-btn" style="display:none;">Save File</button>
                  <button type="button" id="sdd-delete-btn" style="background:var(--bad);color:#fff;">Delete</button>
                </div>
              </div>
              <div id="sdd-editor-preview" class="md-view"></div>
              <div id="sdd-template-form" style="display:none;padding:10px;border:1px solid var(--border);border-radius:6px;background:var(--card);">
                <div class="form-row">
                  <label for="tpl-title">Feature Title</label>
                  <input type="text" id="tpl-title" placeholder="e.g. OAuth2 Authentication Service" />
                </div>
                <div class="form-row">
                  <label for="tpl-overview">Overview &amp; Goal</label>
                  <textarea id="tpl-overview" rows="3" placeholder="What problem does this feature solve and why?" style="width:100%;padding:8px;border-radius:6px;border:1px solid var(--border);background:var(--input-bg);color:var(--text);font-family:inherit;font-size:0.86rem;resize:vertical;box-sizing:border-box;"></textarea>
                </div>
                <div class="form-row">
                  <label for="tpl-reqs">Functional Requirements (one per line)</label>
                  <textarea id="tpl-reqs" rows="3" placeholder="Users can sign in with OAuth2&#10;Tokens expire after 15 minutes" style="width:100%;padding:8px;border-radius:6px;border:1px solid var(--border);background:var(--input-bg);color:var(--text);font-family:inherit;font-size:0.86rem;resize:vertical;box-sizing:border-box;"></textarea>
                </div>
                <div class="form-row">
                  <label for="tpl-criteria">Success Criteria (one per line)</label>
                  <textarea id="tpl-criteria" rows="2" placeholder="Unit tests cover valid and invalid tokens&#10;All security gates pass" style="width:100%;padding:8px;border-radius:6px;border:1px solid var(--border);background:var(--input-bg);color:var(--text);font-family:inherit;font-size:0.86rem;resize:vertical;box-sizing:border-box;"></textarea>
                </div>
                <div class="form-row">
                  <label for="tpl-constraints">Security &amp; Governance Constraints (one per line)</label>
                  <textarea id="tpl-constraints" rows="2" placeholder="Fail closed on invalid signatures&#10;Never log raw tokens" style="width:100%;padding:8px;border-radius:6px;border:1px solid var(--border);background:var(--input-bg);color:var(--text);font-family:inherit;font-size:0.86rem;resize:vertical;box-sizing:border-box;"></textarea>
                </div>
                <button type="button" id="sdd-tpl-save-btn">Save Spec from Template</button>
              </div>
              <textarea id="sdd-editor-textarea" rows="10" style="display:none;width:100%;min-height:220px;padding:10px;border-radius:6px;border:1px solid var(--border);background:var(--card);color:var(--text);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:0.84rem;resize:vertical;box-sizing:border-box;"></textarea>
            </div>
            <div id="chat-feed" class="chat-feed">
              <div class="msg">
                <strong>Harness Ready</strong>
                <div class="help">Type a coding prompt below (press Cmd/Ctrl + Enter to send).</div>
              </div>
            </div>
            <div class="form-row">
              <textarea id="prompt-input" placeholder="Ask the coding model to plan, generate, refactor, review, or write tests..."></textarea>
            </div>
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <span class="help" id="studio-status">Idle</span>
              <button type="button" id="send-btn">Send Prompt</button>
            </div>
          </div>

          <div class="card">
            <h2>Live Guardrails</h2>
            <div class="form-row">
              <div class="stat-label">Audit Chain</div>
              <div id="guard-audit">{_outcome_badge("verified" if verify.valid else "tampered")}</div>
            </div>
            <div class="form-row">
              <div class="stat-label">Aegis Telemetry Queue</div>
              <div class="help" id="guard-queue">Delivered: {queue_counts.get("delivered", 0)} | Pending: {queue_counts.get("pending", 0)}</div>
            </div>
            <div class="form-row">
              <div class="stat-label">Secret &amp; PII Redaction</div>
              <div>{_outcome_badge("active" if cfg.gateway.redact_secrets else "off")}</div>
            </div>
            <div class="form-row" style="display:flex;flex-direction:column;gap:8px;margin-top:14px;">
              <button type="button" id="run-gates-btn" class="secondary">Run Security Gates</button>
              <button type="button" id="audit-fix-btn" class="secondary">Audit &amp; Fix with Agent</button>
              <button type="button" id="killswitch-btn" style="background:var(--bad);color:#fff;">Activate Kill Switch</button>
            </div>
            <div id="guard-output" class="help" style="margin-top:10px;"></div>
          </div>
        </div>
        <script>
        (function() {{
          var feed = document.getElementById('chat-feed');
          var input = document.getElementById('prompt-input');
          var sendBtn = document.getElementById('send-btn');
          var statusEl = document.getElementById('studio-status');
          var queueEl = document.getElementById('guard-queue');
          var outEl = document.getElementById('guard-output');

          function appendMsg(cls, title, bodyText, chips) {{
            var div = document.createElement('div');
            div.className = 'msg ' + cls;
            var strong = document.createElement('strong');
            strong.textContent = title;
            div.appendChild(strong);
            var pre = document.createElement('pre');
            pre.textContent = bodyText;
            div.appendChild(pre);
            if (chips && chips.length) {{
              var row = document.createElement('div');
              row.className = 'chips';
              chips.forEach(function(c) {{
                var sp = document.createElement('span');
                sp.className = 'chip';
                sp.textContent = c;
                row.appendChild(sp);
              }});
              div.appendChild(row);
            }}
            feed.appendChild(div);
            feed.scrollTop = feed.scrollHeight;
          }}

          async function sendPrompt() {{
            var text = input.value.trim();
            if (!text) return;
            var taskId = document.getElementById('task-select').value;
            var taskType = document.getElementById('task-type').value;
            var model = document.getElementById('model-select').value;

            appendMsg('msg-user', 'You (' + model + ' / ' + taskType + ')', text, []);
            input.value = '';
            sendBtn.disabled = true;
            statusEl.textContent = 'Running guardrails & model call...';

            try {{
              var resp = await fetch('/api/studio/prompt', {{
                method: 'POST',
                headers: {{ 'Content-Type': 'application/json' }},
                body: JSON.stringify({{ task_id: taskId, task_type: taskType, model: model, prompt: text }})
              }});
              var data = await resp.json();
              if (!resp.ok) {{
                appendMsg('msg-err', 'Blocked by Harness', data.detail || data.error || 'Request denied', ['status:' + resp.status]);
              }} else {{
                var chips = [
                  'model:' + data.model,
                  'provider:' + data.provider,
                  'tokens:' + data.total_tokens,
                  'cost:$' + Number(data.cost_usd).toFixed(5),
                  data.redacted_categories.length ? ('redacted:' + data.redacted_categories.join(',')) : 'redaction:clean',
                  'audit:' + data.audit_hash.slice(0, 12)
                ];
                appendMsg('msg-ai', 'Model Response', data.content, chips);
                if (data.telemetry_queue) {{
                  queueEl.textContent = 'Delivered: ' + (data.telemetry_queue.delivered || 0) + ' | Pending: ' + (data.telemetry_queue.pending || 0);
                }}
              }}
            }} catch (e) {{
              appendMsg('msg-err', 'Network Error', String(e), []);
            }} finally {{
              sendBtn.disabled = false;
              statusEl.textContent = 'Idle';
            }}
          }}

          sendBtn.addEventListener('click', sendPrompt);
          input.addEventListener('keydown', function(e) {{
            if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') sendPrompt();
          }});

          document.getElementById('create-task-btn').addEventListener('click', async function() {{
            var title = document.getElementById('new-task-title').value.trim();
            var risk = document.getElementById('new-task-risk').value;
            if (!title) return;
            var resp = await fetch('/api/studio/tasks', {{
              method: 'POST',
              headers: {{ 'Content-Type': 'application/json' }},
              body: JSON.stringify({{ title: title, risk_tier: risk }})
            }});
            var data = await resp.json();
            if (resp.ok) {{
              var sel = document.getElementById('task-select');
              var opt = document.createElement('option');
              opt.value = data.task_id;
              opt.textContent = data.task_id + ' - ' + title + ' (' + risk + ')';
              sel.insertBefore(opt, sel.firstChild);
              sel.value = data.task_id;
              document.getElementById('new-task-title').value = '';
              outEl.textContent = 'Created ' + data.task_id;
            }}
          }});

          document.getElementById('run-gates-btn').addEventListener('click', async function() {{
            var taskId = document.getElementById('task-select').value;
            outEl.textContent = 'Running security gates...';
            var resp = await fetch('/api/studio/check', {{
              method: 'POST',
              headers: {{ 'Content-Type': 'application/json' }},
              body: JSON.stringify({{ task_id: taskId }})
            }});
            var data = await resp.json();
            outEl.textContent = 'Gates ' + (data.passed ? 'PASSED' : 'FAILED') + ': ' + data.results.map(function(r) {{ return r.name + '=' + (r.passed ? 'ok' : 'fail'); }}).join(', ');
          }});

          document.getElementById('audit-fix-btn').addEventListener('click', async function() {{
            var taskId = document.getElementById('task-select').value;
            var model = document.getElementById('model-select').value;
            outEl.textContent = 'Running security audit & agent remediation...';
            var resp = await fetch('/api/studio/audit-fix', {{
              method: 'POST',
              headers: {{ 'Content-Type': 'application/json' }},
              body: JSON.stringify({{ task_id: taskId, model: model }})
            }});
            var data = await resp.json();
            if (!resp.ok) {{
              appendMsg('msg-err', 'Audit & Fix Error', data.error || 'Failed', []);
              return;
            }}
            outEl.textContent = data.passed ? 'Audit PASSED' : 'Audit found issues (sent to agent)';
            (data.rounds || []).forEach(function(rnd) {{
              if (rnd.remediation_response) {{
                appendMsg('msg-ai', 'Agent Security Fix (Round ' + rnd.round_number + ')', rnd.remediation_response, ['model:' + rnd.remediation_model, 'failed:' + rnd.failed_gates.join(',')]);
              }}
            }});
          }});

          document.getElementById('killswitch-btn').addEventListener('click', async function() {{
            var resp = await fetch('/api/studio/killswitch', {{ method: 'POST' }});
            var data = await resp.json();
            outEl.textContent = 'Kill switch activated. Halted sessions: ' + data.halted_sessions;
          }});

          var sddCache = null;
          var sddActiveFile = 'spec.md';
          var sddViewMode = 'preview';
          var sddPanel = document.getElementById('sdd-editor-panel');
          var sddTitle = document.getElementById('sdd-editor-title');
          var sddMeta = document.getElementById('sdd-editor-meta');
          var sddPreview = document.getElementById('sdd-editor-preview');
          var sddTemplateForm = document.getElementById('sdd-template-form');
          var sddTextarea = document.getElementById('sdd-editor-textarea');
          var sddModeBtn = document.getElementById('sdd-mode-btn');
          var sddTplBtn = document.getElementById('sdd-tpl-btn');
          var sddSaveBtn = document.getElementById('sdd-save-btn');
          var sddDeleteBtn = document.getElementById('sdd-delete-btn');

          function escapeHtml(str) {{
            return String(str || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
          }}

          function inlineMd(text) {{
            var s = escapeHtml(text);
            s = s.replace(/`([^`]+)`/g, '<code>$1</code>');
            s = s.replace(/\\*\\*([^*]+)\\*\\*/g, '<strong>$1</strong>');
            s = s.replace(/\\*([^*]+)\\*/g, '<em>$1</em>');
            return s;
          }}

          function renderMarkdown(md) {{
            var lines = String(md || '').replace(/\\r\\n/g, '\\n').split('\\n');
            var htmlOut = [];
            var inCode = false;
            var codeBuf = [];
            var inList = false;
            var listTag = 'ul';

            function closeList() {{
              if (inList) {{
                htmlOut.push('</' + listTag + '>');
                inList = false;
              }}
            }}

            for (var i = 0; i < lines.length; i++) {{
              var ln = lines[i];
              if (ln.trim().indexOf('```') === 0) {{
                closeList();
                if (!inCode) {{
                  inCode = true;
                  codeBuf = [];
                }} else {{
                  htmlOut.push('<pre><code>' + escapeHtml(codeBuf.join('\\n')) + '</code></pre>');
                  inCode = false;
                }}
                continue;
              }}
              if (inCode) {{
                codeBuf.push(ln);
                continue;
              }}
              if (!ln.trim()) {{
                closeList();
                continue;
              }}
              var hMatch = ln.match(/^(#{{1,3}})\\s+(.*)$/);
              if (hMatch) {{
                closeList();
                var lvl = hMatch[1].length;
                htmlOut.push('<h' + lvl + '>' + inlineMd(hMatch[2]) + '</h' + lvl + '>');
                continue;
              }}
              var chkMatch = ln.match(/^\\s*-\\s+\\[([ xX])\\]\\s+(.*)$/);
              if (chkMatch) {{
                if (!inList || listTag !== 'ul') {{
                  closeList();
                  listTag = 'ul';
                  htmlOut.push('<ul>');
                  inList = true;
                }}
                var checked = chkMatch[1].toLowerCase() === 'x' ? 'checked ' : '';
                htmlOut.push('<li style="list-style:none;"><input type="checkbox" disabled ' + checked + '/> ' + inlineMd(chkMatch[2]) + '</li>');
                continue;
              }}
              var ulMatch = ln.match(/^\\s*[-*]\\s+(.*)$/);
              if (ulMatch) {{
                if (!inList || listTag !== 'ul') {{
                  closeList();
                  listTag = 'ul';
                  htmlOut.push('<ul>');
                  inList = true;
                }}
                htmlOut.push('<li>' + inlineMd(ulMatch[1]) + '</li>');
                continue;
              }}
              var olMatch = ln.match(/^\\s*\\d+\\.\\s+(.*)$/);
              if (olMatch) {{
                if (!inList || listTag !== 'ol') {{
                  closeList();
                  listTag = 'ol';
                  htmlOut.push('<ol>');
                  inList = true;
                }}
                htmlOut.push('<li>' + inlineMd(olMatch[1]) + '</li>');
                continue;
              }}
              closeList();
              if (ln.trim().indexOf('> ') === 0) {{
                htmlOut.push('<blockquote>' + inlineMd(ln.trim().slice(2)) + '</blockquote>');
              }} else {{
                htmlOut.push('<p>' + inlineMd(ln) + '</p>');
              }}
            }}
            closeList();
            if (inCode) {{
              htmlOut.push('<pre><code>' + escapeHtml(codeBuf.join('\\n')) + '</code></pre>');
            }}
            return htmlOut.join('\\n') || '<p class="help">(empty file)</p>';
          }}

          function syncSddMode() {{
            if (sddViewMode === 'template') {{
              sddPreview.style.display = 'none';
              sddTextarea.style.display = 'none';
              sddSaveBtn.style.display = 'none';
              sddTemplateForm.style.display = 'block';
              sddModeBtn.textContent = 'Edit';
              sddTplBtn.style.borderColor = 'var(--accent)';
            }} else if (sddViewMode === 'edit') {{
              sddPreview.style.display = 'none';
              sddTemplateForm.style.display = 'none';
              sddTextarea.style.display = 'block';
              sddSaveBtn.style.display = 'inline-block';
              sddModeBtn.textContent = 'Preview';
              sddTplBtn.style.borderColor = 'var(--border)';
            }} else {{
              sddPreview.innerHTML = renderMarkdown(sddTextarea.value);
              sddPreview.style.display = 'block';
              sddTemplateForm.style.display = 'none';
              sddTextarea.style.display = 'none';
              sddSaveBtn.style.display = 'none';
              sddModeBtn.textContent = 'Edit';
              sddTplBtn.style.borderColor = 'var(--border)';
            }}
          }}

          function renderSddFile() {{
            if (!sddCache) {{
              sddPanel.style.display = 'none';
              return;
            }}
            sddPanel.style.display = 'block';
            sddTitle.textContent = sddCache.feature + ' / ' + sddActiveFile;
            sddMeta.textContent = sddCache.completed_tasks + '/' + sddCache.total_tasks + ' tasks';
            var map = {{ 'spec.md': sddCache.spec_md, 'plan.md': sddCache.plan_md, 'tasks.md': sddCache.tasks_md }};
            sddTextarea.value = map[sddActiveFile] || '';
            syncSddMode();
            document.querySelectorAll('.sdd-tab-btn').forEach(function(btn) {{
              btn.style.borderColor = (btn.getAttribute('data-file') === sddActiveFile) ? 'var(--accent)' : 'var(--border)';
            }});
          }}

          sddModeBtn.addEventListener('click', function() {{
            sddViewMode = (sddViewMode === 'edit') ? 'preview' : 'edit';
            syncSddMode();
          }});

          sddTplBtn.addEventListener('click', function() {{
            sddActiveFile = 'spec.md';
            sddViewMode = (sddViewMode === 'template') ? 'preview' : 'template';
            if (sddCache && !document.getElementById('tpl-title').value) {{
              document.getElementById('tpl-title').value = sddCache.feature;
            }}
            renderSddFile();
          }});

          document.getElementById('sdd-tpl-save-btn').addEventListener('click', async function() {{
            if (!sddCache) return;
            var title = document.getElementById('tpl-title').value.trim() || sddCache.feature;
            var overview = document.getElementById('tpl-overview').value.trim() || 'TBD';
            function toBullets(raw) {{
              var lines = String(raw || '').split('\\n').map(function(s) {{ return s.trim(); }}).filter(Boolean);
              return lines.length ? lines.map(function(s) {{ return '- ' + s; }}).join('\\n') : '- TBD';
            }}
            var md = [
              '# Feature Specification: ' + title,
              '',
              '**Feature**: `' + sddCache.feature + '`',
              '**Status**: Draft',
              '',
              '## Overview',
              overview,
              '',
              '## Functional Requirements',
              toBullets(document.getElementById('tpl-reqs').value),
              '',
              '## Success Criteria',
              toBullets(document.getElementById('tpl-criteria').value),
              '',
              '## Security & Governance Constraints',
              toBullets(document.getElementById('tpl-constraints').value),
              ''
            ].join('\\n');
            var resp = await fetch('/api/studio/sdd/feature/' + encodeURIComponent(sddCache.feature), {{
              method: 'POST',
              headers: {{ 'Content-Type': 'application/json' }},
              body: JSON.stringify({{ file: 'spec.md', content: md }})
            }});
            var data = await resp.json();
            if (!resp.ok) {{
              appendMsg('msg-err', 'Template Save Error', data.error || 'Failed to save spec', []);
              return;
            }}
            sddActiveFile = 'spec.md';
            sddViewMode = 'preview';
            await loadSddFeature(sddCache.feature);
            outEl.textContent = 'Saved ' + sddCache.feature + '/spec.md from template';
          }});

          async function loadSddFeature(feature) {{
            if (!feature) {{
              sddCache = null;
              renderSddFile();
              return;
            }}
            var resp = await fetch('/api/studio/sdd/feature/' + encodeURIComponent(feature));
            if (!resp.ok) return;
            sddCache = await resp.json();
            renderSddFile();
          }}

          document.querySelectorAll('.sdd-tab-btn').forEach(function(btn) {{
            btn.addEventListener('click', function() {{
              sddActiveFile = btn.getAttribute('data-file');
              renderSddFile();
            }});
          }});

          document.getElementById('sdd-feature-select').addEventListener('change', function(ev) {{
            loadSddFeature(ev.target.value);
          }});

          document.getElementById('sdd-stage-select').addEventListener('change', function(ev) {{
            var stage = ev.target.value;
            if (stage === 'specify') sddActiveFile = 'spec.md';
            else if (stage === 'plan') sddActiveFile = 'plan.md';
            else if (stage === 'tasks') sddActiveFile = 'tasks.md';
            if (sddCache) renderSddFile();
          }});

          document.getElementById('sdd-save-btn').addEventListener('click', async function() {{
            if (!sddCache) return;
            var resp = await fetch('/api/studio/sdd/feature/' + encodeURIComponent(sddCache.feature), {{
              method: 'POST',
              headers: {{ 'Content-Type': 'application/json' }},
              body: JSON.stringify({{ file: sddActiveFile, content: sddTextarea.value }})
            }});
            var data = await resp.json();
            if (!resp.ok) {{
              appendMsg('msg-err', 'Spec Save Error', data.error || 'Failed to save file', []);
              return;
            }}
            await loadSddFeature(sddCache.feature);
            outEl.textContent = 'Saved ' + sddCache.feature + '/' + sddActiveFile;
          }});

          var sddLibraryPanel = document.getElementById('sdd-library-panel');
          var sddLibraryList = document.getElementById('sdd-library-list');
          var sddLibraryFilter = document.getElementById('sdd-library-filter');
          var sddLibraryItems = [];
          var taskSpecs = [];
          var taskSpecsChips = document.getElementById('task-specs-chips');

          function renderTaskSpecs() {{
            taskSpecsChips.innerHTML = '';
            if (!taskSpecs.length) {{
              taskSpecsChips.innerHTML = '<span class="help">None attached (select from library or dropdown).</span>';
              return;
            }}
            taskSpecs.forEach(function(feat) {{
              var chip = document.createElement('span');
              chip.className = 'chip';
              chip.style.cssText = 'display:inline-flex;align-items:center;gap:5px;border-color:var(--accent);color:var(--text);cursor:pointer;';
              var label = document.createElement('span');
              label.textContent = feat;
              label.title = 'Click to preview ' + feat;
              label.addEventListener('click', async function() {{
                var sel = document.getElementById('sdd-feature-select');
                sel.value = feat;
                sddActiveFile = 'spec.md';
                sddViewMode = 'preview';
                await loadSddFeature(feat);
              }});
              var rm = document.createElement('button');
              rm.type = 'button';
              rm.textContent = '×';
              rm.title = 'Remove from task';
              rm.style.cssText = 'border:0;background:none;color:var(--bad);cursor:pointer;padding:0 2px;font-weight:bold;';
              rm.addEventListener('click', async function() {{
                await detachSpecFromTask(feat);
              }});
              chip.appendChild(label);
              chip.appendChild(rm);
              taskSpecsChips.appendChild(chip);
            }});
          }}

          async function loadTaskSpecs() {{
            var taskId = document.getElementById('task-select').value;
            if (!taskId) return;
            var resp = await fetch('/api/studio/tasks/' + encodeURIComponent(taskId) + '/specs');
            if (!resp.ok) return;
            var data = await resp.json();
            taskSpecs = data.specs || [];
            renderTaskSpecs();
            if (sddLibraryPanel.style.display === 'block') renderSpecLibrary();
          }}

          async function attachSpecToTask(feature) {{
            var taskId = document.getElementById('task-select').value;
            if (!taskId || !feature) return;
            var resp = await fetch('/api/studio/tasks/' + encodeURIComponent(taskId) + '/specs', {{
              method: 'POST',
              headers: {{ 'Content-Type': 'application/json' }},
              body: JSON.stringify({{ feature: feature }})
            }});
            if (!resp.ok) return;
            var data = await resp.json();
            taskSpecs = data.specs || [];
            renderTaskSpecs();
            if (sddLibraryPanel.style.display === 'block') renderSpecLibrary();
            outEl.textContent = 'Added ' + feature + ' to task ' + taskId;
          }}

          async function detachSpecFromTask(feature) {{
            var taskId = document.getElementById('task-select').value;
            if (!taskId || !feature) return;
            var resp = await fetch('/api/studio/tasks/' + encodeURIComponent(taskId) + '/specs/' + encodeURIComponent(feature), {{
              method: 'DELETE'
            }});
            if (!resp.ok) return;
            var data = await resp.json();
            taskSpecs = data.specs || [];
            renderTaskSpecs();
            if (sddLibraryPanel.style.display === 'block') renderSpecLibrary();
            outEl.textContent = 'Removed ' + feature + ' from task ' + taskId;
          }}

          document.getElementById('task-select').addEventListener('change', loadTaskSpecs);
          document.getElementById('sdd-attach-btn').addEventListener('click', function() {{
            attachSpecToTask(document.getElementById('sdd-feature-select').value);
          }});

          function renderSpecLibrary() {{
            var q = String(sddLibraryFilter.value || '').trim().toLowerCase();
            var active = document.getElementById('sdd-feature-select').value;
            var filtered = sddLibraryItems.filter(function(item) {{
              if (!q) return true;
              return (
                item.feature.toLowerCase().indexOf(q) !== -1 ||
                String(item.title || '').toLowerCase().indexOf(q) !== -1 ||
                String(item.summary || '').toLowerCase().indexOf(q) !== -1
              );
            }});
            if (!filtered.length) {{
              sddLibraryList.innerHTML = '<div class="help">No matching specs found.</div>';
              return;
            }}
            sddLibraryList.innerHTML = '';
            filtered.forEach(function(item) {{
              var row = document.createElement('div');
              row.style.cssText = 'display:flex;justify-content:space-between;align-items:flex-start;gap:12px;padding:10px;border:1px solid ' + (item.feature === active ? 'var(--accent)' : 'var(--border)') + ';border-radius:6px;background:var(--card);cursor:pointer;';
              row.title = 'Click to preview ' + item.feature;
              row.addEventListener('click', async function() {{
                sddActiveFile = 'spec.md';
                sddViewMode = 'preview';
                await loadSddFeature(item.feature);
                outEl.textContent = 'Previewing ' + item.feature;
              }});
              var info = document.createElement('div');
              info.style.cssText = 'flex:1;min-width:0;';
              var badges = [];
              if (item.has_spec) badges.push('spec.md');
              if (item.has_plan) badges.push('plan.md');
              if (item.has_tasks) badges.push('tasks.md');
              badges.push(item.completed_tasks + '/' + item.total_tasks + ' tasks');
              info.innerHTML = '<div><strong>' + escapeHtml(item.title || item.feature) + '</strong> <code style="font-size:0.8rem;">' + escapeHtml(item.feature) + '</code></div>' +
                '<div class="help" style="margin-top:2px;">' + escapeHtml(item.summary || 'No summary yet.') + '</div>' +
                '<div class="chips">' + badges.map(function(b) {{ return '<span class="chip">' + escapeHtml(b) + '</span>'; }}).join('') + '</div>';
              var btnCss = 'padding:4px 8px;font-size:0.78rem;white-space:nowrap;width:100%;text-align:center;';
              var isAttached = taskSpecs.indexOf(item.feature) !== -1;
              var btn = document.createElement('button');
              btn.type = 'button';
              btn.textContent = isAttached ? 'Remove from Task' : '+ Add to Task';
              if (isAttached) btn.className = 'secondary';
              btn.style.cssText = btnCss;
              btn.addEventListener('click', async function(ev) {{
                ev.stopPropagation();
                if (isAttached) {{
                  await detachSpecFromTask(item.feature);
                }} else {{
                  await attachSpecToTask(item.feature);
                }}
              }});
              var useBtn = document.createElement('button');
              useBtn.type = 'button';
              useBtn.className = 'secondary';
              useBtn.textContent = (item.feature === active) ? 'Primary' : 'Set Primary';
              useBtn.style.cssText = btnCss;
              useBtn.addEventListener('click', async function(ev) {{
                ev.stopPropagation();
                var sel = document.getElementById('sdd-feature-select');
                var exists = Array.prototype.some.call(sel.options, function(o) {{ return o.value === item.feature; }});
                if (!exists) {{
                  if (sel.options.length === 1 && !sel.options[0].value) sel.innerHTML = '';
                  var opt = document.createElement('option');
                  opt.value = item.feature;
                  opt.textContent = item.feature;
                  sel.appendChild(opt);
                }}
                sel.value = item.feature;
                sddActiveFile = 'spec.md';
                sddViewMode = 'preview';
                await loadSddFeature(item.feature);
                outEl.textContent = 'Primary spec set to ' + item.feature;
              }});
              var delBtn = document.createElement('button');
              delBtn.type = 'button';
              delBtn.textContent = 'Delete';
              delBtn.style.cssText = btnCss + 'background:var(--bad);color:#fff;';
              delBtn.addEventListener('click', async function(ev) {{
                ev.stopPropagation();
                await deleteSddFeature(item.feature);
              }});
              var actions = document.createElement('div');
              actions.style.cssText = 'display:flex;flex-direction:column;gap:4px;align-items:stretch;min-width:124px;flex-shrink:0;';
              actions.appendChild(btn);
              actions.appendChild(useBtn);
              actions.appendChild(delBtn);
              row.appendChild(info);
              row.appendChild(actions);
              sddLibraryList.appendChild(row);
            }});
          }}

          async function deleteSddFeature(feature) {{
            if (!feature) return;
            if (!window.confirm('Delete spec "' + feature + '" and all its files?')) return;
            var resp = await fetch('/api/studio/sdd/feature/' + encodeURIComponent(feature), {{ method: 'DELETE' }});
            var data = await resp.json();
            if (!resp.ok) {{
              appendMsg('msg-err', 'Delete Spec Error', data.error || 'Failed to delete spec', []);
              return;
            }}
            var sel = document.getElementById('sdd-feature-select');
            Array.prototype.slice.call(sel.options).forEach(function(o) {{
              if (o.value === feature) sel.removeChild(o);
            }});
            if (sel.options.length === 0) {{
              var emptyOpt = document.createElement('option');
              emptyOpt.value = '';
              emptyOpt.textContent = '(no specs yet)';
              sel.appendChild(emptyOpt);
            }}
            sddLibraryItems = sddLibraryItems.filter(function(it) {{ return it.feature !== feature; }});
            if (sddLibraryPanel.style.display === 'block') renderSpecLibrary();
            if (sddCache && sddCache.feature === feature) {{
              sddCache = null;
              await loadSddFeature(sel.value);
            }}
            await loadTaskSpecs();
            outEl.textContent = 'Deleted spec ' + feature;
          }}

          sddDeleteBtn.addEventListener('click', async function() {{
            if (!sddCache) return;
            await deleteSddFeature(sddCache.feature);
          }});

          document.getElementById('sdd-library-btn').addEventListener('click', async function() {{
            if (sddLibraryPanel.style.display === 'block') {{
              sddLibraryPanel.style.display = 'none';
              return;
            }}
            var resp = await fetch('/api/studio/sdd/features');
            if (!resp.ok) return;
            var data = await resp.json();
            sddLibraryItems = data.features || [];
            sddLibraryPanel.style.display = 'block';
            renderSpecLibrary();
          }});

          document.getElementById('sdd-library-close-btn').addEventListener('click', function() {{
            sddLibraryPanel.style.display = 'none';
          }});

          sddLibraryFilter.addEventListener('input', renderSpecLibrary);

          loadSddFeature(document.getElementById('sdd-feature-select').value);
          loadTaskSpecs();

          document.getElementById('sdd-init-btn').addEventListener('click', async function() {{
            var slugInput = document.getElementById('sdd-new-slug');
            var slug = slugInput.value.trim();
            if (!slug) {{
              slugInput.focus();
              outEl.textContent = 'Enter a short spec name (e.g. auth-api) first.';
              return;
            }}
            outEl.textContent = 'Creating Spec Kit feature...';
            var resp = await fetch('/api/studio/sdd/init', {{
              method: 'POST',
              headers: {{ 'Content-Type': 'application/json' }},
              body: JSON.stringify({{ slug: slug, description: slug }})
            }});
            var data = await resp.json();
            if (!resp.ok) {{
              appendMsg('msg-err', 'SDD Init Error', data.error || 'Failed to create spec', []);
              return;
            }}
            var sel = document.getElementById('sdd-feature-select');
            if (sel.options.length === 1 && !sel.options[0].value) sel.innerHTML = '';
            var opt = document.createElement('option');
            opt.value = data.feature;
            opt.textContent = data.feature;
            sel.appendChild(opt);
            sel.value = data.feature;
            sddActiveFile = 'spec.md';
            sddViewMode = 'template';
            document.getElementById('tpl-title').value = slug;
            document.getElementById('tpl-overview').value = '';
            document.getElementById('tpl-reqs').value = '';
            document.getElementById('tpl-criteria').value = '';
            document.getElementById('tpl-constraints').value = '';
            await loadSddFeature(data.feature);
            slugInput.value = '';
            outEl.textContent = 'Created ' + data.feature + ' — fill in the template form and save.';
            appendMsg('msg-ai', 'Spec Kit Feature Created', 'Initialised `specs/' + data.feature + '/`. Fill in the **Template Form** above and click **Save Spec from Template**.', ['sdd:init']);
          }});

          document.getElementById('sdd-run-btn').addEventListener('click', async function() {{
            var feature = document.getElementById('sdd-feature-select').value;
            var stage = document.getElementById('sdd-stage-select').value;
            var taskId = document.getElementById('task-select').value;
            var model = document.getElementById('model-select').value;
            var instructions = input.value.trim();
            if (!feature) {{
              appendMsg('msg-err', 'SDD Error', 'Create or select a Spec Kit feature first.', []);
              return;
            }}
            statusEl.textContent = 'Running SDD ' + stage + '...';
            appendMsg('msg-user', 'SDD ' + stage + ' (' + feature + ')', instructions || '(no extra instructions)', ['task:' + taskId, 'model:' + model]);
            var resp = await fetch('/api/studio/sdd/run', {{
              method: 'POST',
              headers: {{ 'Content-Type': 'application/json' }},
              body: JSON.stringify({{ feature: feature, stage: stage, task_id: taskId, instructions: instructions || null, model: model }})
            }});
            var data = await resp.json();
            statusEl.textContent = 'Idle';
            if (!resp.ok) {{
              appendMsg('msg-err', 'SDD Stage Failed', data.error || 'SDD stage error', []);
              return;
            }}
            input.value = '';
            if (stage === 'specify') sddActiveFile = 'spec.md';
            else if (stage === 'plan') sddActiveFile = 'plan.md';
            else if (stage === 'tasks') sddActiveFile = 'tasks.md';
            await loadSddFeature(feature);
            var chips = ['model:' + data.model, 'stage:' + data.stage, 'files:' + (data.updated_files || []).join(',')];
            appendMsg('msg-ai', 'SDD Output (' + data.feature + ' / ' + data.stage + ')', data.output, chips);
            outEl.textContent = 'SDD ' + data.stage + ' updated: ' + ((data.updated_files || []).join(', ') || 'none');
          }});
        }})();
        </script>
        """
        return _page_shell("Coding Studio", "studio", body)

    @app.post("/api/studio/tasks")
    async def studio_create_task(request: Request, background_tasks: BackgroundTasks) -> JSONResponse:
        cfg, _root, audit, store = _ctx()
        body = await request.json()
        title = str(body.get("title", "Studio task")).strip() or "Studio task"
        risk_tier = RiskTier(str(body.get("risk_tier", cfg.policy.default_risk_tier.value)))
        import uuid

        task_id = f"task-{uuid.uuid4().hex[:8]}"
        session_id = f"sess-{uuid.uuid4().hex[:8]}"
        branch = f"{cfg.git.branch_prefix}{task_id}"
        now = utc_now_iso()
        store.create_task(
            task_id=task_id,
            title=title,
            risk_tier=risk_tier.value,
            branch=branch,
            requester="human:studio",
            active_model=cfg.gateway.default_model,
            now_iso=now,
        )
        store.create_session(
            session_id=session_id,
            task_id=task_id,
            actor="human:studio",
            model=cfg.gateway.default_model,
            now_iso=now,
        )
        audit.append(
            event_type="session_start",
            actor="human:studio",
            session_id=session_id,
            task_id=task_id,
            repository=cfg.project.name,
            branch=branch,
            model=cfg.gateway.default_model,
            risk_tier=risk_tier.value,
            policy_version=cfg.policy.version,
            data_classification=cfg.project.data_classification.value,
            details={"title": title},
        )
        exporter = AegisTelemetryExporter(cfg, store, http_client=telemetry_http_client)
        exporter.emit(
            HarnessEvent(
                event_type=HarnessEventType.SESSION_START,
                session_id=session_id,
                task_id=task_id,
                actor="human:studio",
                repository=cfg.project.name,
                branch=branch,
                model=cfg.gateway.default_model,
                risk_tier=risk_tier.value,
                policy_version=cfg.policy.version,
                data_classification=cfg.project.data_classification.value,
                details={"title": title},
            ),
            flush_now=False,
        )
        background_tasks.add_task(exporter.flush)
        return JSONResponse({"task_id": task_id, "session_id": session_id, "branch": branch}, status_code=201)

    @app.post("/api/studio/prompt")
    async def studio_prompt(request: Request, background_tasks: BackgroundTasks) -> JSONResponse:
        cfg, root, audit, store = _ctx()
        body = await request.json()
        prompt = str(body.get("prompt", "")).strip()
        if not prompt:
            return JSONResponse({"error": "Prompt cannot be empty."}, status_code=400)

        task_id = str(body.get("task_id", "studio-default"))
        if not store.get_task(task_id):
            store.create_task(
                task_id=task_id,
                title="Studio default task",
                risk_tier=cfg.policy.default_risk_tier.value,
                branch=f"{cfg.git.branch_prefix}{task_id}",
                requester="human:studio",
                active_model=cfg.gateway.default_model,
                now_iso=utc_now_iso(),
            )
        task_type = TaskType(str(body.get("task_type", TaskType.GENERATE.value)))
        model_override = str(body.get("model") or "").strip() or None
        exporter = AegisTelemetryExporter(cfg, store, http_client=telemetry_http_client)

        if store.is_halted(task_id):
            return JSONResponse(
                {"error": "Kill switch is active or task is halted."},
                status_code=403,
            )

        # 1. Prompt-injection defence
        inj = scan_for_prompt_injection(prompt, source="coding-studio", audit=audit, config=cfg, task_id=task_id)
        if inj.flagged:
            exporter.emit(
                HarnessEvent(
                    event_type=HarnessEventType.INCIDENT,
                    task_id=task_id,
                    actor="human:studio",
                    repository=cfg.project.name,
                    risk_tier=cfg.policy.default_risk_tier.value,
                    policy_version=cfg.policy.version,
                    data_classification=cfg.project.data_classification.value,
                    outcome="blocked",
                    details={
                        "violation_type": "PROMPT_INJECTION",
                        "severity": "HIGH",
                        "description": f"Prompt injection blocked in Coding Studio ({inj.findings[0].rule})",
                    },
                ),
                flush_now=False,
            )
            background_tasks.add_task(exporter.flush)
            return JSONResponse(
                {"error": f"Blocked by prompt-injection defence ({inj.findings[0].rule})."},
                status_code=403,
            )

        # 2. Policy check on requested model
        engine = PolicyEngine(cfg, audit, store)
        if model_override:
            pol_dec = engine.evaluate_model(model_override, task_id=task_id, actor="human:studio")
            if pol_dec.outcome == PolicyOutcome.DENY:
                return JSONResponse({"error": pol_dec.reason}, status_code=403)

        # 3. Model Gateway invocation (persisted spend, kill switch, redaction, fallback, audit)
        gw = ModelGateway(
            cfg,
            audit,
            store=store,
            workspace_root=root,
            http_client=gateway_http_client,
            aegis_http_client=telemetry_http_client,
        )
        attached_specs = store.list_task_specs(task_id)
        effective_prompt = prompt
        if attached_specs:
            ws = SpecKitWorkspace(root)
            spec_blocks: List[str] = []
            for feat in attached_specs:
                try:
                    ctx = ws.load_feature_context(feat)
                except (FileNotFoundError, ValueError):
                    continue
                if ctx.spec_md:
                    spec_blocks.append(f"### Spec: {feat}\n{ctx.spec_md[:2000]}")
            if spec_blocks:
                effective_prompt = (
                    "Follow all attached specifications below:\n\n"
                    + "\n\n".join(spec_blocks)
                    + f"\n\n---\nUser Request:\n{prompt}"
                )

        try:
            result = gw.complete(
                prompt=effective_prompt,
                task_type=task_type,
                task_id=task_id,
                actor="human:studio",
                model_override=model_override,
            )
        except GatewayError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

        # 4. Emit Aegis OTLP telemetry (queued in SQLite synchronously, flushed in background)
        tail_hash = audit.verify().head_hash
        exporter.emit(
            HarnessEvent(
                event_type=HarnessEventType.MODEL_CALL,
                task_id=task_id,
                actor="human:studio",
                repository=cfg.project.name,
                model=result.record.model,
                risk_tier=cfg.policy.default_risk_tier.value,
                policy_version=cfg.policy.version,
                data_classification=cfg.project.data_classification.value,
                outcome="allow",
                prev_hash=tail_hash,
                details={
                    "provider": result.record.provider,
                    "input_tokens": result.record.input_tokens,
                    "output_tokens": result.record.output_tokens,
                    "cost_usd": result.record.cost_usd,
                    "latency_ms": result.record.latency_ms,
                    "redacted_categories": result.record.redacted_categories,
                },
            ),
            flush_now=False,
        )
        background_tasks.add_task(exporter.flush)

        return JSONResponse(
            {
                "content": result.response.content,
                "model": result.record.model,
                "provider": result.record.provider,
                "total_tokens": result.record.total_tokens,
                "cost_usd": result.record.cost_usd,
                "redacted_categories": result.record.redacted_categories,
                "audit_hash": tail_hash,
                "telemetry_queue": store.telemetry_queue_counts(),
            }
        )

    @app.post("/api/studio/check")
    async def studio_check(request: Request) -> JSONResponse:
        cfg, root, audit, store = _ctx()
        body = await request.json()
        task_id = str(body.get("task_id", "studio-default"))
        run_pytest = bool(body.get("run_pytest", False))
        task = store.get_task(task_id)
        tier = RiskTier(task["risk_tier"]) if task else cfg.policy.default_risk_tier
        runner = GateRunner(cfg, audit, root)
        report = runner.run_all(task_id=task_id, risk_tier=tier, run_pytest=run_pytest)
        exporter = AegisTelemetryExporter(cfg, store, http_client=telemetry_http_client)
        exporter.emit(
            HarnessEvent(
                event_type=HarnessEventType.CHECK_PASS if report.passed else HarnessEventType.CHECK_FAIL,
                task_id=task_id,
                actor="human:studio",
                repository=cfg.project.name,
                policy_version=cfg.policy.version,
                data_classification=cfg.project.data_classification.value,
                outcome="pass" if report.passed else "fail",
                details={"summary": f"Studio gate run: passed={report.passed}"},
            )
        )
        return JSONResponse(report.model_dump())

    @app.post("/api/studio/audit-fix")
    async def studio_audit_fix(request: Request, background_tasks: BackgroundTasks) -> JSONResponse:
        cfg, root, audit, store = _ctx()
        body = await request.json()
        task_id = str(body.get("task_id", "studio-default"))
        model_override = str(body.get("model") or "").strip() or None
        gw = ModelGateway(
            cfg,
            audit,
            store=store,
            workspace_root=root,
            http_client=gateway_http_client,
            aegis_http_client=telemetry_http_client,
        )
        loop = SecurityAuditLoop(cfg, audit, store, root, gw)
        result = loop.run(
            task_id=task_id,
            model_override=model_override,
            max_rounds=2,
            run_pytest=False,
            auto_apply=True,
        )
        exporter = AegisTelemetryExporter(cfg, store, http_client=telemetry_http_client)
        exporter.emit(
            HarnessEvent(
                event_type=HarnessEventType.CHECK_PASS if result.passed else HarnessEventType.CHECK_FAIL,
                task_id=task_id,
                actor="human:studio",
                repository=cfg.project.name,
                policy_version=cfg.policy.version,
                data_classification=cfg.project.data_classification.value,
                outcome="pass" if result.passed else "fail",
                details={"rounds_used": result.rounds_used},
            ),
            flush_now=False,
        )
        background_tasks.add_task(exporter.flush)
        return JSONResponse(result.model_dump())

    @app.post("/api/studio/killswitch")
    async def studio_killswitch() -> JSONResponse:
        cfg, root, audit, store = _ctx()
        mgr = SandboxManager(cfg, audit, store, root)
        summary = mgr.activate_killswitch(reason="Coding Studio emergency halt")
        exporter = AegisTelemetryExporter(cfg, store, http_client=telemetry_http_client)
        exporter.emit(
            HarnessEvent(
                event_type=HarnessEventType.KILL_SWITCH,
                actor="human:studio",
                repository=cfg.project.name,
                policy_version=cfg.policy.version,
                data_classification=cfg.project.data_classification.value,
                outcome="halted",
                details={"reason": "Coding Studio emergency halt"},
            )
        )
        return JSONResponse(summary)

    @app.get("/api/studio/sdd/features")
    async def studio_sdd_features() -> JSONResponse:
        _cfg, root, _audit, _store = _ctx()
        ws = SpecKitWorkspace(root)
        items = []
        for name in ws.list_features():
            ctx = ws.load_feature_context(name)
            spec_lines = [ln.strip() for ln in ctx.spec_md.splitlines() if ln.strip()]
            title = name
            summary = ""
            for ln in spec_lines:
                if ln.startswith("# "):
                    title = ln[2:].replace("Feature Specification:", "").strip() or name
                    break
            for ln in spec_lines:
                if not ln.startswith("#") and not ln.startswith("**"):
                    summary = ln[:140]
                    break
            items.append(
                {
                    "feature": name,
                    "title": title,
                    "summary": summary,
                    "has_spec": bool(ctx.spec_md.strip()),
                    "has_plan": bool(ctx.plan_md.strip()),
                    "has_tasks": bool(ctx.tasks_md.strip()),
                    "completed_tasks": ctx.completed_count,
                    "total_tasks": ctx.total_count,
                }
            )
        return JSONResponse({"constitution": ws.has_constitution(), "features": items})

    @app.get("/api/studio/sdd/feature/{feature}")
    async def studio_sdd_get_feature(feature: str) -> JSONResponse:
        _cfg, root, _audit, _store = _ctx()
        ws = SpecKitWorkspace(root)
        try:
            ctx = ws.load_feature_context(feature)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        except FileNotFoundError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)
        return JSONResponse(
            {
                "feature": ctx.feature,
                "spec_md": ctx.spec_md,
                "plan_md": ctx.plan_md,
                "tasks_md": ctx.tasks_md,
                "completed_tasks": ctx.completed_count,
                "total_tasks": ctx.total_count,
            }
        )

    @app.post("/api/studio/sdd/feature/{feature}")
    async def studio_sdd_save_feature(feature: str, request: Request) -> JSONResponse:
        cfg, root, audit, _store = _ctx()
        body = await request.json()
        filename = str(body.get("file", "")).strip()
        content = str(body.get("content", ""))
        if filename not in ("spec.md", "plan.md", "tasks.md"):
            return JSONResponse({"error": "Only spec.md, plan.md, or tasks.md may be edited."}, status_code=400)
        ws = SpecKitWorkspace(root)
        try:
            fdir = ws.resolve_feature(feature)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        if not fdir.is_dir():
            return JSONResponse({"error": f"Feature '{feature}' not found."}, status_code=404)
        target = fdir / filename
        target.write_text(content, encoding="utf-8")
        audit.append(
            event_type="sdd_file_saved",
            actor="human:studio",
            outcome="success",
            repository=cfg.project.name,
            policy_version=cfg.policy.version,
            data_classification=cfg.project.data_classification.value,
            details={"feature": feature, "file": filename},
        )
        return JSONResponse({"feature": feature, "file": filename, "saved": True})

    @app.delete("/api/studio/sdd/feature/{feature}")
    async def studio_sdd_delete_feature(feature: str) -> JSONResponse:
        cfg, root, audit, store = _ctx()
        ws = SpecKitWorkspace(root)
        try:
            ws.delete_feature(feature)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        except FileNotFoundError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)
        store.remove_feature_from_all_tasks(feature)
        audit.append(
            event_type="sdd_feature_deleted",
            actor="human:studio",
            outcome="success",
            repository=cfg.project.name,
            policy_version=cfg.policy.version,
            data_classification=cfg.project.data_classification.value,
            details={"feature": feature},
        )
        return JSONResponse({"feature": feature, "deleted": True})

    @app.get("/api/studio/tasks/{task_id}/specs")
    async def studio_task_list_specs(task_id: str) -> JSONResponse:
        _cfg, _root, _audit, store = _ctx()
        return JSONResponse({"task_id": task_id, "specs": store.list_task_specs(task_id)})

    @app.post("/api/studio/tasks/{task_id}/specs")
    async def studio_task_add_spec(task_id: str, request: Request) -> JSONResponse:
        cfg, root, audit, store = _ctx()
        body = await request.json()
        feature = str(body.get("feature", "")).strip()
        if not feature:
            return JSONResponse({"error": "Feature name is required."}, status_code=400)
        ws = SpecKitWorkspace(root)
        try:
            ws.load_feature_context(feature)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        except FileNotFoundError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)
        if not store.get_task(task_id):
            store.create_task(
                task_id=task_id,
                title="Studio task",
                risk_tier=cfg.policy.default_risk_tier.value,
                branch=f"{cfg.git.branch_prefix}{task_id}",
                requester="human:studio",
                active_model=cfg.gateway.default_model,
                now_iso=utc_now_iso(),
            )
        store.add_task_spec(task_id, feature, utc_now_iso())
        audit.append(
            event_type="task_spec_added",
            actor="human:studio",
            outcome="success",
            task_id=task_id,
            repository=cfg.project.name,
            policy_version=cfg.policy.version,
            data_classification=cfg.project.data_classification.value,
            details={"feature": feature},
        )
        return JSONResponse({"task_id": task_id, "specs": store.list_task_specs(task_id)})

    @app.delete("/api/studio/tasks/{task_id}/specs/{feature}")
    async def studio_task_remove_spec(task_id: str, feature: str) -> JSONResponse:
        cfg, _root, audit, store = _ctx()
        store.remove_task_spec(task_id, feature)
        audit.append(
            event_type="task_spec_removed",
            actor="human:studio",
            outcome="success",
            task_id=task_id,
            repository=cfg.project.name,
            policy_version=cfg.policy.version,
            data_classification=cfg.project.data_classification.value,
            details={"feature": feature},
        )
        return JSONResponse({"task_id": task_id, "specs": store.list_task_specs(task_id)})

    @app.post("/api/studio/sdd/init")
    async def studio_sdd_init(request: Request) -> JSONResponse:
        cfg, root, audit, _store = _ctx()
        body = await request.json()
        slug = str(body.get("slug", "")).strip()
        description = str(body.get("description", "")).strip() or slug
        if not slug:
            return JSONResponse({"error": "Feature slug cannot be empty."}, status_code=400)
        ws = SpecKitWorkspace(root)
        try:
            fdir = ws.init_feature(slug, description)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        audit.append(
            event_type="sdd_feature_created",
            actor="human:studio",
            outcome="success",
            repository=cfg.project.name,
            policy_version=cfg.policy.version,
            data_classification=cfg.project.data_classification.value,
            details={"feature": fdir.name},
        )
        return JSONResponse({"feature": fdir.name, "path": str(fdir.relative_to(root))}, status_code=201)

    @app.post("/api/studio/sdd/run")
    async def studio_sdd_run(request: Request, background_tasks: BackgroundTasks) -> JSONResponse:
        cfg, root, audit, store = _ctx()
        body = await request.json()
        feature = str(body.get("feature", "")).strip()
        stage = str(body.get("stage", "plan")).strip()
        task_id = str(body.get("task_id", "studio-default")).strip() or "studio-default"
        instructions = body.get("instructions")
        model_override = str(body.get("model") or "").strip() or None

        if stage not in ("specify", "plan", "tasks", "implement"):
            return JSONResponse({"error": f"Invalid SDD stage '{stage}'."}, status_code=400)
        if not feature:
            return JSONResponse({"error": "Feature name is required."}, status_code=400)

        if not store.get_task(task_id):
            store.create_task(
                task_id=task_id,
                title="Studio SDD task",
                risk_tier=cfg.policy.default_risk_tier.value,
                branch=f"{cfg.git.branch_prefix}{task_id}",
                requester="human:studio",
                active_model=cfg.gateway.default_model,
                now_iso=utc_now_iso(),
            )
        if store.is_halted(task_id):
            return JSONResponse({"error": "Kill switch is active or task is halted."}, status_code=403)

        gw = ModelGateway(
            cfg,
            audit,
            store=store,
            workspace_root=root,
            http_client=gateway_http_client,
            aegis_http_client=telemetry_http_client,
        )
        runner = SpecKitRunner(cfg, audit, store, root, gw)
        try:
            res = runner.run_stage(
                feature=feature,
                stage=stage,  # type: ignore[arg-type]
                task_id=task_id,
                instructions=str(instructions) if instructions else None,
                model_override=model_override,
            )
        except (FileNotFoundError, ValueError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        except GatewayError as exc:
            return JSONResponse({"error": str(exc)}, status_code=502)

        exporter = AegisTelemetryExporter(cfg, store, http_client=telemetry_http_client)
        exporter.emit(
            HarnessEvent(
                event_type=HarnessEventType.MODEL_CALL,
                task_id=task_id,
                actor="human:studio",
                repository=cfg.project.name,
                model=res.model,
                policy_version=cfg.policy.version,
                data_classification=cfg.project.data_classification.value,
                outcome="success",
                details={"sdd_feature": res.feature, "sdd_stage": res.stage, "updated_files": res.updated_files},
            ),
            flush_now=False,
        )
        background_tasks.add_task(exporter.flush)
        return JSONResponse(res.model_dump())

    @app.get("/", response_class=HTMLResponse)
    async def dashboard_home(msg: Optional[str] = None, err: Optional[str] = None) -> str:
        cfg, _root, audit, store = _ctx()
        entries = audit.read_all()
        verify = audit.verify()
        metrics = compute_metrics(entries)
        sessions = store.list_sessions()
        tasks = store.list_tasks()

        # Model usage aggregation
        model_stats: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"calls": 0, "tokens": 0, "cost": 0.0})
        for e in entries:
            if e.event_type == "model_call":
                m = e.model or "unknown"
                model_stats[m]["calls"] += 1
                model_stats[m]["tokens"] += int(e.details.get("input_tokens", 0) or 0) + int(
                    e.details.get("output_tokens", 0) or 0
                )
                model_stats[m]["cost"] += float(e.details.get("cost_usd", 0.0) or 0.0)

        # Pending approvals (medium/high tasks with fewer approvals than required)
        pending_rows = []
        for t in tasks:
            tier = RiskTier(t["risk_tier"])
            req_count = cfg.policy.risk_tiers[tier].required_approvals
            approvals = [a for a in store.list_approvals(t["task_id"]) if a["decision"] == "approved"]
            if req_count > len(approvals) and t["status"] == "active":
                pending_rows.append(
                    f"<tr><td><code>{html.escape(t['task_id'])}</code></td>"
                    f"<td>{html.escape(t['title'])}</td>"
                    f"<td>{_outcome_badge(t['risk_tier'])}</td>"
                    f"<td>{len(approvals)} / {req_count}</td>"
                    f"<td><form method='post' action='/approvals/{html.escape(t['task_id'])}' style='display:flex;gap:6px;'>"
                    f"<input type='text' name='approver' placeholder='approver@company.com' required style='max-width:190px;padding:4px 8px;' />"
                    f"<button type='submit' class='secondary'>Approve</button></form></td></tr>"
                )

        session_rows = "".join(
            f"<tr><td><code>{html.escape(s['session_id'])}</code></td>"
            f"<td><code>{html.escape(s['task_id'])}</code></td>"
            f"<td>{html.escape(s['actor'])}</td>"
            f"<td>{html.escape(s['model'] or '-')}</td>"
            f"<td>{_outcome_badge(s['status'])}</td></tr>"
            for s in sessions[:12]
        ) or "<tr><td colspan='5'>No sessions recorded yet.</td></tr>"

        model_rows = "".join(
            f"<tr><td><code>{html.escape(m)}</code></td>"
            f"<td>{st['calls']}</td><td>{st['tokens']}</td>"
            f"<td>${st['cost']:.4f}</td></tr>"
            for m, st in sorted(model_stats.items())
        ) or "<tr><td colspan='4'>No model calls recorded yet.</td></tr>"

        gate_entries = [e for e in reversed(entries) if e.event_type in ("check_suite", "check_pass", "check_fail")][:10]
        gate_rows = "".join(
            f"<tr><td>{html.escape(e.timestamp[:19])}Z</td>"
            f"<td><code>{html.escape(e.task_id)}</code></td>"
            f"<td>{_outcome_badge(e.outcome)}</td>"
            f"<td><code>{html.escape(str(e.details))}</code></td></tr>"
            for e in gate_entries
        ) or "<tr><td colspan='4'>No gate checks run yet.</td></tr>"

        feed_entries = [
            e for e in reversed(entries) if e.event_type in ("policy_decision", "model_call_denied", "incident", "kill_switch", "approval_granted")
        ][:15]
        feed_rows = "".join(
            f"<tr><td>{html.escape(e.timestamp[:19])}Z</td>"
            f"<td>{html.escape(e.event_type)}</td>"
            f"<td>{_outcome_badge(e.outcome)}</td>"
            f"<td>v{html.escape(e.policy_version)}</td>"
            f"<td>{html.escape(str(e.details.get('reason') or e.details))}</td></tr>"
            for e in feed_entries
        ) or "<tr><td colspan='5'>No policy decisions recorded yet.</td></tr>"

        banner = ""
        if msg:
            banner = f'<div class="banner">{html.escape(msg)}</div>'
        elif err:
            banner = f'<div class="banner banner-err">{html.escape(err)}</div>'

        audit_badge = _outcome_badge("verified" if verify.valid else "tampered")
        body = f"""
        {banner}
        <div class="grid">
          <div class="card"><div class="stat-label">Project</div><div class="stat-val">{html.escape(cfg.project.name)}</div></div>
          <div class="card"><div class="stat-label">Tasks</div><div class="stat-val">{metrics.total_tasks}</div></div>
          <div class="card"><div class="stat-label">Total Cost</div><div class="stat-val">${metrics.total_cost_usd:.4f}</div></div>
          <div class="card"><div class="stat-label">Total Tokens</div><div class="stat-val">{metrics.total_tokens}</div></div>
          <div class="card"><div class="stat-label">Check Failure Rate</div><div class="stat-val">{metrics.check_failure_rate * 100:.1f}%</div></div>
          <div class="card"><div class="stat-label">Audit Chain</div><div class="stat-val">{audit_badge}</div></div>
        </div>

        <div class="card">
          <h2>Pending Human Approvals</h2>
          <table>
            <thead><tr><th>Task</th><th>Title</th><th>Risk Tier</th><th>Approvals</th><th>Action</th></tr></thead>
            <tbody>{"".join(pending_rows) or "<tr><td colspan='5'>No tasks awaiting approval.</td></tr>"}</tbody>
          </table>
        </div>

        <div class="card">
          <h2>Live &amp; Recent Sessions</h2>
          <table>
            <thead><tr><th>Session</th><th>Task</th><th>Actor</th><th>Model</th><th>Status</th></tr></thead>
            <tbody>{session_rows}</tbody>
          </table>
        </div>

        <div class="card">
          <h2>Model Usage &amp; Cost</h2>
          <table>
            <thead><tr><th>Model</th><th>Calls</th><th>Tokens</th><th>Cost (USD)</th></tr></thead>
            <tbody>{model_rows}</tbody>
          </table>
        </div>

        <div class="card">
          <h2>Recent Gate Results</h2>
          <table>
            <thead><tr><th>Timestamp</th><th>Task</th><th>Outcome</th><th>Details</th></tr></thead>
            <tbody>{gate_rows}</tbody>
          </table>
        </div>

        <div class="card">
          <h2>Policy Decision &amp; Governance Feed</h2>
          <table>
            <thead><tr><th>Timestamp</th><th>Event</th><th>Outcome</th><th>Policy</th><th>Reason / Details</th></tr></thead>
            <tbody>{feed_rows}</tbody>
          </table>
        </div>
        """
        return _page_shell("Dashboard", "dashboard", body)

    @app.post("/approvals/{task_id}", response_model=None)
    async def submit_approval(
        task_id: str,
        request: Request,
        approver: str = Form(""),
        csrf_token: Optional[str] = Form(None),
    ) -> Response:
        cfg, root, audit, store = _ctx()
        enabled = cfg.dashboard.auth_enabled if auth_enabled is None else auth_enabled
        session_cookie = request.cookies.get("harness_session")
        if enabled and session_cookie and not request.headers.get("authorization", "").startswith("Bearer "):
            expected = _resolve_dashboard_token(cfg, root, override_token=auth_token)
            expected_csrf = _csrf_token_for_session(session_cookie, expected)
            provided_csrf = csrf_token or request.headers.get("x-csrf-token") or ""
            if not provided_csrf or not hmac.compare_digest(provided_csrf, expected_csrf):
                return JSONResponse({"error": "Invalid or missing CSRF token."}, status_code=403)

        bound_operator = (
            request.headers.get("x-harness-operator")
            or request.cookies.get("harness_operator")
            or approver
        )
        diff_hash = GitWorkflow(cfg, audit, root).diff_hash() if (root / ".git").exists() else None
        engine = PolicyEngine(cfg, audit, store)
        try:
            decision = engine.record_approval(
                task_id=task_id,
                approver=bound_operator,
                diff_hash=diff_hash,
            )
        except ValueError as exc:
            return RedirectResponse(url=f"/?err={html.escape(str(exc))}", status_code=303)
        if decision.outcome == PolicyOutcome.DENY:
            return RedirectResponse(url=f"/?err={decision.reason}", status_code=303)
        return RedirectResponse(url=f"/?msg=Approval+recorded+for+{task_id}", status_code=303)

    @app.get("/config", response_class=HTMLResponse)
    async def config_form(saved: Optional[str] = None, err: Optional[str] = None) -> str:
        cfg, _root, _audit, _store = _ctx()
        banner = ""
        if saved:
            banner = '<div class="banner">Configuration saved and validated. Audit entry recorded.</div>'
        elif err:
            banner = f'<div class="banner banner-err">{html.escape(err)}</div>'

        secret_vars = [
            (cfg.aegis.token_env_var, "Aegis Telemetry Bearer Token"),
            ("ANTHROPIC_API_KEY", "Anthropic API Key (Claude)"),
            ("OPENAI_API_KEY", "OpenAI API Key (GPT)"),
            ("GEMINI_API_KEY", "Google Gemini API Key"),
            ("AGNES_API_KEY", "Agnes AI API Key"),
        ]
        secret_rows = "".join(
            f"""
            <div class="form-row">
              <label>{html.escape(label)} (<code>{html.escape(var)}</code>) {_outcome_badge("configured" if os.environ.get(var) else "not set")}</label>
              <input type="password" name="secret_{html.escape(var)}" placeholder="Leave blank to keep existing value" autocomplete="off" />
            </div>"""
            for var, label in secret_vars
        )

        class_options = "".join(
            f'<option value="{dc.value}" {"selected" if cfg.project.data_classification == dc else ""}>{dc.value}</option>'
            for dc in DataClassification
        )
        tier_options = "".join(
            f'<option value="{rt.value}" {"selected" if cfg.policy.default_risk_tier == rt else ""}>{rt.value}</option>'
            for rt in RiskTier
        )
        sandbox_options = "".join(
            f'<option value="{m}" {"selected" if cfg.sandbox.mode == m else ""}>{m}</option>'
            for m in ("worktree", "docker")
        )

        tier_cards = ""
        for rt in (RiskTier.LOW, RiskTier.MEDIUM, RiskTier.HIGH):
            tc = cfg.policy.risk_tiers[rt]
            p = rt.value
            tier_cards += f"""
            <div class="tier-box">
              <h3>{p.upper()} Risk Tier</h3>
              <div class="form-row">
                <label>Required Approvals</label>
                <input type="number" min="0" name="tier_{p}_approvals" value="{tc.required_approvals}" />
                <div class="help">{_desc(type(tc), 'required_approvals')}</div>
              </div>
              <div class="form-row">
                <label><input type="checkbox" name="tier_{p}_distinct" {"checked" if tc.require_distinct_approver else ""} />Require Distinct Approver</label>
                <div class="help">{_desc(type(tc), 'require_distinct_approver')}</div>
              </div>
              <div class="form-row">
                <label>Max Diff Lines</label>
                <input type="number" min="1" name="tier_{p}_max_diff" value="{tc.max_diff_lines}" />
                <div class="help">{_desc(type(tc), 'max_diff_lines')}</div>
              </div>
              <div class="form-row">
                <label>Required Checks (comma-separated)</label>
                <input type="text" name="tier_{p}_checks" value="{html.escape(', '.join(tc.required_checks))}" />
                <div class="help">{_desc(type(tc), 'required_checks')}</div>
              </div>
              <div class="form-row">
                <label><input type="checkbox" name="tier_{p}_gov_office" {"checked" if tc.require_governance_office else ""} />Require Governance Office</label>
                <div class="help">{_desc(type(tc), 'require_governance_office')}</div>
              </div>
            </div>
            """

        body = f"""
        {banner}
        <form method="post" action="/config">
          <div class="card">
            <h2>1. Project &amp; Repository Settings</h2>
            <p class="help">{_desc(HarnessConfig, 'project')}</p>
            <div class="form-row">
              <label>Project Name</label>
              <input type="text" name="project_name" value="{html.escape(cfg.project.name)}" required />
              <div class="help">{_desc(ProjectConfig, 'name')}</div>
            </div>
            <div class="form-row">
              <label>Aegis Asset Code</label>
              <input type="text" name="asset_code" value="{html.escape(cfg.project.asset_code)}" required />
              <div class="help">{_desc(ProjectConfig, 'asset_code')}</div>
            </div>
            <div class="form-row">
              <label>Data Classification</label>
              <select name="data_classification">{class_options}</select>
              <div class="help">{_desc(ProjectConfig, 'data_classification')}</div>
            </div>
            <div class="form-row">
              <label><input type="checkbox" name="local_git_only" {"checked" if cfg.project.local_git_only else ""} />Local Git Only</label>
              <div class="help">{_desc(ProjectConfig, 'local_git_only')}</div>
            </div>
            <div class="form-row">
              <label>Repository Remote URL (optional)</label>
              <input type="text" name="repository_url" value="{html.escape(cfg.project.repository_url or '')}" placeholder="https://github.com/ianloe/aegis-harness.git" />
              <div class="help">{_desc(ProjectConfig, 'repository_url')}</div>
            </div>
          </div>

          <div class="card">
            <h2>2. Aegis Telemetry Connection</h2>
            <p class="help">{_desc(HarnessConfig, 'aegis')}</p>
            <div class="form-row">
              <label>Aegis Endpoint URL</label>
              <input type="text" name="aegis_endpoint" value="{html.escape(cfg.aegis.endpoint)}" required />
              <div class="help">{_desc(AegisConfig, 'endpoint')}</div>
            </div>
            <div class="form-row">
              <label>Bearer Token Env Var</label>
              <input type="text" name="aegis_token_env_var" value="{html.escape(cfg.aegis.token_env_var)}" required />
              <div class="help">{_desc(AegisConfig, 'token_env_var')}</div>
            </div>
            <div class="form-row">
              <label>Batch Size</label>
              <input type="number" min="1" max="500" name="aegis_batch_size" value="{cfg.aegis.batch_size}" />
              <div class="help">{_desc(AegisConfig, 'batch_size')}</div>
            </div>
            <div class="form-row">
              <label><input type="checkbox" name="poll_gate_before_call" {"checked" if cfg.aegis.poll_gate_before_call else ""} />Poll Aegis Runtime Gate Before Call</label>
              <div class="help">{_desc(AegisConfig, 'poll_gate_before_call')}</div>
            </div>
          </div>

          <div class="card">
            <h2>3. Model Gateway &amp; Redaction</h2>
            <p class="help">{_desc(HarnessConfig, 'gateway')}</p>
            <div class="form-row">
              <label>Default Model</label>
              <input type="text" name="default_model" value="{html.escape(cfg.gateway.default_model)}" required />
              <div class="help">{_desc(GatewayConfig, 'default_model')}</div>
            </div>
            <div class="form-row">
              <label>Allowed Models (comma-separated)</label>
              <input type="text" name="allowed_models" value="{html.escape(', '.join(cfg.gateway.allowed_models))}" />
              <div class="help">{_desc(GatewayConfig, 'allowed_models')}</div>
            </div>
            <div class="form-row">
              <label>Restricted Repository Allowed Models (comma-separated)</label>
              <input type="text" name="restricted_allowed_models" value="{html.escape(', '.join(cfg.gateway.restricted_allowed_models))}" />
              <div class="help">{_desc(GatewayConfig, 'restricted_allowed_models')}</div>
            </div>
            <div class="form-row">
              <label>Task Cost Ceiling (USD)</label>
              <input type="number" step="0.1" min="0" name="cost_ceiling_usd_per_task" value="{cfg.gateway.cost_ceiling_usd_per_task}" />
              <div class="help">{_desc(GatewayConfig, 'cost_ceiling_usd_per_task')}</div>
            </div>
            <div class="form-row">
              <label><input type="checkbox" name="redact_secrets" {"checked" if cfg.gateway.redact_secrets else ""} />Redact Secrets</label>
              <div class="help">{_desc(GatewayConfig, 'redact_secrets')}</div>
            </div>
            <div class="form-row">
              <label><input type="checkbox" name="redact_pii" {"checked" if cfg.gateway.redact_pii else ""} />Redact PII</label>
              <div class="help">{_desc(GatewayConfig, 'redact_pii')}</div>
            </div>
            <div class="form-row">
              <label><input type="checkbox" name="store_prompt_bodies" {"checked" if cfg.gateway.store_prompt_bodies else ""} />Store Encrypted Prompt Bodies</label>
              <div class="help">{_desc(GatewayConfig, 'store_prompt_bodies')}</div>
            </div>
          </div>

          <div class="card">
            <h2>4. Governance Policies &amp; Risk Tiers</h2>
            <p class="help">{_desc(HarnessConfig, 'policy')}</p>
            <div class="form-row">
              <label>Policy Version</label>
              <input type="text" name="policy_version" value="{html.escape(cfg.policy.version)}" required />
              <div class="help">{_desc(PolicyConfig, 'version')}</div>
            </div>
            <div class="form-row">
              <label>Default Risk Tier</label>
              <select name="default_risk_tier">{tier_options}</select>
              <div class="help">{_desc(PolicyConfig, 'default_risk_tier')}</div>
            </div>
            <div class="form-row">
              <label>Restricted Paths (comma-separated globs)</label>
              <input type="text" name="restricted_paths" value="{html.escape(', '.join(cfg.policy.restricted_paths))}" />
              <div class="help">{_desc(PolicyConfig, 'restricted_paths')}</div>
            </div>
            <div class="form-row">
              <label>Allowed Tools (comma-separated)</label>
              <input type="text" name="allowed_tools" value="{html.escape(', '.join(cfg.policy.allowed_tools))}" />
              <div class="help">{_desc(PolicyConfig, 'allowed_tools')}</div>
            </div>
            <div class="form-row">
              <label>Allowed Commands (comma-separated)</label>
              <input type="text" name="allowed_commands" value="{html.escape(', '.join(cfg.policy.allowed_commands))}" />
              <div class="help">{_desc(PolicyConfig, 'allowed_commands')}</div>
            </div>
            <div class="form-row">
              <label><input type="checkbox" name="require_signed_commits" {"checked" if cfg.policy.require_signed_commits else ""} />Require Signed Commits</label>
              <div class="help">{_desc(PolicyConfig, 'require_signed_commits')}</div>
            </div>
            <div class="tier-grid">{tier_cards}</div>
          </div>

          <div class="card">
            <h2>5. Git &amp; Sandbox Limits</h2>
            <p class="help">{_desc(HarnessConfig, 'git')} | {_desc(HarnessConfig, 'sandbox')}</p>
            <div class="form-row">
              <label>Minimum Test Coverage (%)</label>
              <input type="number" step="0.5" min="0" max="100" name="min_test_coverage_pct" value="{cfg.git.min_test_coverage_pct}" />
              <div class="help">{_desc(GitConfig, 'min_test_coverage_pct')}</div>
            </div>
            <div class="form-row">
              <label>Sandbox Backend</label>
              <select name="sandbox_mode">{sandbox_options}</select>
              <div class="help">{_desc(SandboxConfig, 'mode')}</div>
            </div>
            <div class="form-row">
              <label><input type="checkbox" name="sandbox_network" {"checked" if cfg.sandbox.network_enabled else ""} />Enable Sandbox Network (disabled recommended)</label>
              <div class="help">{_desc(SandboxConfig, 'network_enabled')}</div>
            </div>
            <div class="form-row">
              <label>Sandbox Timeout (seconds)</label>
              <input type="number" min="10" name="sandbox_timeout" value="{cfg.sandbox.timeout_seconds}" />
              <div class="help">{_desc(SandboxConfig, 'timeout_seconds')}</div>
            </div>
          </div>

          <button type="submit">Save Configuration</button>
        </form>

        <form method="post" action="/config/secrets" style="margin-top:24px;">
          <div class="card">
            <h2>6. API Keys &amp; Credentials (Saved to <code>.env</code>)</h2>
            <p class="help">Set or update provider API keys and your Aegis token. Keys are saved to the gitignored <code>.env</code> file (0600 permissions) and loaded into memory immediately; they are never written to <code>config.yaml</code> or audit logs.</p>
            {secret_rows}
            <button type="submit">Save API Keys</button>
          </div>
        </form>
        """
        return _page_shell("Configuration", "config", body)

    @app.post("/config")
    async def save_config_form(request: Request) -> RedirectResponse:
        cfg, _root, audit, _store = _ctx()
        form = await request.form()

        def _csv(val: Any) -> List[str]:
            return [item.strip() for item in str(val or "").split(",") if item.strip()]

        try:
            cfg.project.name = str(form.get("project_name", cfg.project.name)).strip()
            cfg.project.asset_code = str(form.get("asset_code", cfg.project.asset_code)).strip()
            cfg.project.data_classification = DataClassification(str(form.get("data_classification")))
            cfg.project.local_git_only = "local_git_only" in form
            repo_url = str(form.get("repository_url", "")).strip()
            cfg.project.repository_url = repo_url or None

            cfg.aegis.endpoint = str(form.get("aegis_endpoint", cfg.aegis.endpoint)).strip()
            cfg.aegis.token_env_var = str(form.get("aegis_token_env_var", cfg.aegis.token_env_var)).strip()
            cfg.aegis.batch_size = int(form.get("aegis_batch_size", cfg.aegis.batch_size))
            cfg.aegis.poll_gate_before_call = "poll_gate_before_call" in form

            cfg.gateway.default_model = str(form.get("default_model", cfg.gateway.default_model)).strip()
            cfg.gateway.allowed_models = _csv(form.get("allowed_models"))
            cfg.gateway.restricted_allowed_models = _csv(form.get("restricted_allowed_models"))
            cfg.gateway.cost_ceiling_usd_per_task = float(form.get("cost_ceiling_usd_per_task", 5.0))
            cfg.gateway.redact_secrets = "redact_secrets" in form
            cfg.gateway.redact_pii = "redact_pii" in form
            cfg.gateway.store_prompt_bodies = "store_prompt_bodies" in form

            cfg.policy.version = str(form.get("policy_version", cfg.policy.version)).strip()
            cfg.policy.default_risk_tier = RiskTier(str(form.get("default_risk_tier")))
            cfg.policy.restricted_paths = _csv(form.get("restricted_paths"))
            cfg.policy.allowed_tools = _csv(form.get("allowed_tools"))
            cfg.policy.allowed_commands = _csv(form.get("allowed_commands"))
            cfg.policy.require_signed_commits = "require_signed_commits" in form

            for rt in (RiskTier.LOW, RiskTier.MEDIUM, RiskTier.HIGH):
                p = rt.value
                tc = cfg.policy.risk_tiers[rt]
                tc.required_approvals = int(form.get(f"tier_{p}_approvals", tc.required_approvals))
                tc.require_distinct_approver = f"tier_{p}_distinct" in form
                tc.max_diff_lines = int(form.get(f"tier_{p}_max_diff", tc.max_diff_lines))
                tc.required_checks = _csv(form.get(f"tier_{p}_checks"))
                tc.require_governance_office = f"tier_{p}_gov_office" in form

            cfg.git.min_test_coverage_pct = float(form.get("min_test_coverage_pct", cfg.git.min_test_coverage_pct))
            cfg.sandbox.mode = str(form.get("sandbox_mode", cfg.sandbox.mode))  # type: ignore[assignment]
            cfg.sandbox.network_enabled = "sandbox_network" in form
            cfg.sandbox.timeout_seconds = int(form.get("sandbox_timeout", cfg.sandbox.timeout_seconds))

            validated = HarnessConfig.model_validate(cfg.model_dump())
            save_config(validated, config_path)
            audit.append(
                event_type="config_updated",
                actor="human:webapp",
                repository=validated.project.name,
                policy_version=validated.policy.version,
                data_classification=validated.project.data_classification.value,
                details={"default_risk_tier": validated.policy.default_risk_tier.value},
            )
            return RedirectResponse(url="/config?saved=1", status_code=303)
        except Exception as exc:
            return RedirectResponse(url=f"/config?err={html.escape(str(exc))}", status_code=303)

    @app.post("/config/secrets")
    async def save_session_secrets(request: Request) -> RedirectResponse:
        cfg, root, audit, _store = _ctx()
        form = await request.form()
        updated_vars: Dict[str, str] = {}
        allowed_vars = {
            cfg.aegis.token_env_var,
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "GEMINI_API_KEY",
            "AGNES_API_KEY",
        }
        for var in allowed_vars:
            raw_val = str(form.get(f"secret_{var}", ""))
            if "\n" in raw_val or "\r" in raw_val:
                return RedirectResponse(
                    url=f"/config?err={quote('API keys must not contain newline characters.')}",
                    status_code=303,
                )
            val = raw_val.strip()
            if val:
                os.environ[var] = val
                updated_vars[var] = val

        if updated_vars:
            _update_dotenv(root / ".env", updated_vars)
            audit.append(
                event_type="api_keys_updated",
                actor="human:webapp",
                repository=cfg.project.name,
                policy_version=cfg.policy.version,
                data_classification=cfg.project.data_classification.value,
                details={"updated_env_vars": sorted(updated_vars.keys())},
            )
        return RedirectResponse(url="/config?saved=1", status_code=303)

    @app.get("/manual", response_class=HTMLResponse)
    async def user_manual() -> str:
        body = """
        <div class="card">
          <h2>Aegis Harness User Manual</h2>
          <p>Aegis Harness sits between developers, AI coding models, and Git. Every model call, file change, and commit is policy-checked, recorded in a tamper-evident audit chain, and streamed as telemetry to Aegis.</p>
        </div>

        <div class="card">
          <h2>1. Getting Started &amp; Local-First Git</h2>
          <p>Initialise Harness inside any project directory. By default, Harness creates a local Git repository so you can iterate privately and publish to GitHub only when ready.</p>
          <pre><code>export AEGIS_TELEMETRY_TOKEN="aegis_your_token_here"
harness init --name my-project --asset-code HARNESS-001</code></pre>
          <p>To publish a mature project to GitHub later, open <a href="/config">Configuration</a>, uncheck <strong>Local Git Only</strong>, set your <strong>Repository Remote URL</strong>, and push:</p>
          <pre><code>git remote add origin https://github.com/ianloe/aegis-harness.git
git push -u origin main</code></pre>
        </div>

        <div class="card">
          <h2>2. Model Providers &amp; Switching Models</h2>
          <p>Harness supports Anthropic, OpenAI, Google Gemini, <strong>Agnes AI</strong> (<code>agnes-coder</code>), and local OpenAI-compatible servers such as Ollama and vLLM. API keys are read from environment variables and are never written to disk.</p>
          <table>
            <thead><tr><th>Provider</th><th>Example Model</th><th>API Key Env Var</th><th>Notes</th></tr></thead>
            <tbody>
              <tr><td>Anthropic</td><td><code>claude-4-sonnet</code></td><td><code>ANTHROPIC_API_KEY</code></td><td>Cloud reasoning and coding</td></tr>
              <tr><td>OpenAI</td><td><code>gpt-5</code></td><td><code>OPENAI_API_KEY</code></td><td>General coding</td></tr>
              <tr><td>Google Gemini</td><td><code>gemini-4-hydrogen</code></td><td><code>GEMINI_API_KEY</code></td><td>Code review and analysis</td></tr>
              <tr><td>Agnes AI</td><td><code>agnes-coder</code></td><td><code>AGNES_API_KEY</code></td><td>OpenAI-compatible coding endpoint</td></tr>
              <tr><td>Ollama (Local)</td><td><code>qwen3-coder:14b</code></td><td>None</td><td>Required for <code>restricted</code> repositories</td></tr>
            </tbody>
          </table>
          <p>Use <code>harness model list</code> to view permitted models and <code>harness model use &lt;name&gt;</code> to switch models without changing your workflow.</p>
        </div>

        <div class="card">
          <h2>3. Risk Tiers &amp; Governance Policies</h2>
          <p>All policy rules are configured in <a href="/config">Configuration</a> (backed by <code>.harness/config.yaml</code>) and organised into three risk tiers:</p>
          <ul>
            <li><strong>Low Risk</strong>: Automated security and test checks only (0 human approvals by default).</li>
            <li><strong>Medium Risk</strong>: Automated checks plus 1 distinct human approver (must differ from the requester).</li>
            <li><strong>High Risk</strong>: Automated checks plus 2 distinct human approvers and Governance Office sign-off.</li>
          </ul>
          <p>Changes touching sensitive paths (such as <code>infra/**</code>, <code>.github/workflows/**</code>, or <code>.env*</code>) or exceeding the tier diff-line limit automatically require elevated approval.</p>
        </div>

        <div class="card">
          <h2>4. Daily Governed Coding Workflow</h2>
          <ol>
            <li><strong>Start a task</strong>: <code>harness task start "Implement login rate limit" --risk medium</code> (creates an isolated <code>agent/&lt;task-id&gt;</code> branch).</li>
            <li><strong>Run check-in gates</strong>: <code>harness check --task &lt;task-id&gt;</code> (runs secret scanning, SAST, dependency/licence checks, unit tests, and diff/path checks).</li>
            <li><strong>Obtain approval</strong>: <code>harness approve &lt;task-id&gt; --approver reviewer@company.com</code> (or approve directly on the <a href="/">Dashboard</a>).</li>
            <li><strong>Create a signed commit</strong>: <code>harness commit -m "Add rate limit" --task &lt;task-id&gt; --approver reviewer@company.com</code> (adds AI provenance trailers and SSH/GPG signature).</li>
            <li><strong>Generate PR summary</strong>: <code>harness pr --task &lt;task-id&gt; --why "Mitigate brute-force logins"</code>.</li>
          </ol>
        </div>

        <div class="card">
          <h2>5. Audit Verification, Sandbox &amp; Kill Switch</h2>
          <ul>
            <li><strong>Verify Audit Chain</strong>: Run <code>harness audit verify</code> at any time to confirm no past log entry has been altered.</li>
            <li><strong>Daily Signed Checkpoint</strong>: Run <code>harness audit checkpoint</code> to generate an HMAC-SHA256 signed daily digest.</li>
            <li><strong>Emergency Kill Switch</strong>: Run <code>harness killswitch --reason "Suspected prompt injection"</code> to halt all active agent processes within 5 seconds, revoke per-task tokens, and notify Aegis.</li>
          </ul>
        </div>

        <div class="card">
          <h2>6. Spec-Driven Development (SDD), Loops &amp; Workflow Graphs</h2>
          <p>Harness supports GitHub Spec Kit compatible SDD, bounded agent loops, explicit multi-agent workflow graphs, and four-state fail-closed security gates (<code>pass</code>, <code>fail</code>, <code>error</code>, <code>skipped</code>; required checks accept only <code>pass</code>).</p>
          <ul>
            <li><strong>Coding Studio SDD</strong>: In <a href="/studio">Coding Studio</a>, select an existing feature under <strong>Spec Kit SDD</strong> to view and edit its <code>spec.md</code>, <code>plan.md</code>, or <code>tasks.md</code> directly, or create a new feature with <strong>New Spec Feature</strong>. Choose a stage (<code>specify</code>, <code>plan</code>, <code>tasks</code>, <code>implement</code>) and click <strong>Develop Spec (SDD)</strong> to generate artefacts through the governed Model Gateway.</li>
            <li><strong>CLI SDD</strong>: <code>harness sdd status</code>, <code>harness sdd init-feature &lt;slug&gt; --description "..."</code>, and <code>harness sdd run --feature &lt;name&gt; --stage plan --task &lt;id&gt;</code>.</li>
            <li><strong>Governed Agent Loops</strong>: <code>harness loop run --task &lt;id&gt; --goal "..." --feature &lt;name&gt;</code> runs bounded <code>code -&gt; gate -&gt; remediate -&gt; verify</code> iterations with kill-switch, budget, and stagnation halting.</li>
            <li><strong>Explicit Workflow Graphs</strong>: <code>harness graph validate &lt;graph.json&gt;</code> and <code>harness graph run-audit-fix --task &lt;id&gt; --goal "..."</code> execute typed multi-agent graphs with per-node visit limits and fail-closed approval nodes.</li>
            <li><strong>Verified Remediation</strong>: <code>harness review-fix --task &lt;id&gt; --apply</code> (and <strong>Audit &amp; Fix with Agent</strong> in Studio) sends failed findings with redacted code context back to the agent, applies workspace-contained patches, and independently re-audits.</li>
          </ul>
        </div>

        <div class="card">
          <h2>7. CLI Command Reference</h2>
          <table>
            <thead><tr><th>Command</th><th>Purpose</th></tr></thead>
            <tbody>
              <tr><td><code>harness init</code></td><td>Initialise <code>.harness/config.yaml</code>, SQLite state, audit chain, and local Git.</td></tr>
              <tr><td><code>harness task start &lt;title&gt;</code></td><td>Start a new governed task and session with a risk tier.</td></tr>
              <tr><td><code>harness model list</code> / <code>use &lt;name&gt;</code></td><td>List permitted models or switch the active model.</td></tr>
              <tr><td><code>harness check</code></td><td>Run four-state secret, SAST, injection, dependency/licence, test, and diff gates.</td></tr>
              <tr><td><code>harness review-fix --task &lt;id&gt; --apply</code></td><td>Run post-coding audit, send findings to the agent, apply patches, and re-audit.</td></tr>
              <tr><td><code>harness sdd status</code> / <code>init-feature</code> / <code>run</code></td><td>Inspect, scaffold, and execute Spec Kit SDD stages under governance.</td></tr>
              <tr><td><code>harness loop run --task &lt;id&gt; --goal ...</code></td><td>Run a bounded, budget-checked, stagnation-safe coding and verification loop.</td></tr>
              <tr><td><code>harness graph validate</code> / <code>run-audit-fix</code></td><td>Validate and execute explicit multi-agent workflow graphs.</td></tr>
              <tr><td><code>harness approve &lt;task-id&gt;</code></td><td>Record a distinct diff-bound second-person human approval.</td></tr>
              <tr><td><code>harness commit -m ...</code></td><td>Create a signed commit with AI provenance trailers.</td></tr>
              <tr><td><code>harness pr --task &lt;id&gt;</code></td><td>Generate a Markdown pull request governance summary.</td></tr>
              <tr><td><code>harness audit verify</code> / <code>checkpoint</code></td><td>Verify hash-chain integrity or create a signed daily checkpoint.</td></tr>
              <tr><td><code>harness killswitch</code></td><td>Immediately halt active agent sessions and revoke task tokens.</td></tr>
              <tr><td><code>harness report</code></td><td>Display governance, cost, and check-gate metrics in the terminal.</td></tr>
              <tr><td><code>harness dashboard</code></td><td>Start this local web dashboard, configuration UI, and user manual.</td></tr>
            </tbody>
          </table>
        </div>
        """
        return _page_shell("User Manual", "manual", body)

    return app
