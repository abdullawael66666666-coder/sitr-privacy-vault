"""Loopback-only local web server. No content is logged or sent anywhere."""
from __future__ import annotations

import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__, local_ai
from .engine import analyze, restore, sanitize
from .vault import Vault, VaultError

WEB_DIR = Path(__file__).resolve().parent / "web"
MAX_BODY = 5 * 1024 * 1024
DEFAULT_VAULT = Path.home() / ".sitr" / "vault.db"


def make_handler(vault_path: Path = DEFAULT_VAULT):
    csrf = secrets.token_urlsafe(32)

    class Handler(BaseHTTPRequestHandler):
        server_version = "Sitr"
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):  # never log request content
            pass

        # -- helpers -----------------------------------------------------
        def _send(self, code, body: bytes, ctype="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; script-src 'self'; style-src 'self'; "
                             "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code, obj):
            self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

        def _read_json(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                raise ValueError("Request too large (5 MB limit).")
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode("utf-8"))

        # -- routes ------------------------------------------------------
        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/api/health":
                return self._json(200, {"ok": True, "version": __version__,
                                        "local_ai": local_ai.status()})
            if path == "/api/session":
                return self._json(200, {"csrf_token": csrf})
            name = "index.html" if path in ("/", "") else path.lstrip("/")
            if name not in ("index.html", "styles.css", "app.js"):
                return self._json(404, {"error": "Not found."})
            target = WEB_DIR / name
            if not target.exists():
                return self._json(404, {"error": "UI file missing."})
            ctype = {"index.html": "text/html; charset=utf-8",
                     "styles.css": "text/css; charset=utf-8",
                     "app.js": "text/javascript; charset=utf-8"}[name]
            return self._send(200, target.read_bytes(), ctype)

        def do_POST(self):
            if self.headers.get("X-Sitr-CSRF") != csrf:
                return self._json(403, {"error": "Missing or invalid CSRF token."})
            path = self.path.split("?", 1)[0]
            try:
                data = self._read_json()
                if path == "/api/analyze":
                    return self._json(200, analyze(
                        data.get("text", ""), data.get("custom_terms", []),
                        data.get("allowlist", []), float(data.get("min_confidence", 0.5))))
                if path == "/api/sanitize":
                    return self._json(200, self._sanitize(data))
                if path == "/api/restore":
                    return self._json(200, {"restored": self._restore(data)})
                if path == "/api/local-ai/suggest":
                    return self._json(200, {"suggestions": local_ai.suggest(data.get("text", ""))})
                return self._json(404, {"error": "Not found."})
            except local_ai.LocalAIUnavailable as exc:
                return self._json(503, {"error": str(exc)})
            except (ValueError, VaultError, json.JSONDecodeError) as exc:
                return self._json(400, {"error": str(exc)})

        def _sanitize(self, data):
            result = sanitize(
                data.get("text", ""), data.get("mode", "pseudonymize"),
                data.get("categories"), data.get("custom_terms", []),
                data.get("allowlist", []), float(data.get("min_confidence", 0.5)))
            passphrase = data.get("passphrase") or ""
            session_id = None
            if passphrase and result["mappings"]:
                type_by_token = {}
                for f in result["findings"]:
                    type_by_token.setdefault(f["type"], f["type"])
                with Vault(vault_path, passphrase) as vault:
                    session_id = vault.create_session(data.get("session_name", ""))
                    for token, original in result["mappings"].items():
                        ftype = token.strip("[]").rsplit("_", 1)[0]
                        vault.put(session_id, token, ftype, original)
                # With a vault, originals stay encrypted server-side only.
                result["mappings"] = {}
            result["session_id"] = session_id
            result["mappings_count"] = len(result["mappings"]) or (
                sum(result["counts"].values()) if session_id else 0)
            return result

        def _restore(self, data):
            mappings = data.get("mappings") or {}
            if data.get("session_id"):
                with Vault(vault_path, data.get("passphrase") or "") as vault:
                    mappings = vault.mappings(data["session_id"])
            return restore(data.get("text", ""), mappings)

    return Handler


def serve(host: str = "127.0.0.1", port: int = 8767, vault_path: Path = DEFAULT_VAULT):
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Sitr binds to loopback only.")
    server = ThreadingHTTPServer((host, port), make_handler(vault_path))
    print(f"Sitr {__version__} running at http://{host}:{port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
