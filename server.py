#!/usr/bin/env python3
"""
Direct Tunnel v2 — Production Signaling & Zero-Storage Binary Relay Server.

- Zero bytes of transferred files are ever written to server disk.
- Tuned for 512 MB free-tier containers (Render Free, Docker, Oracle Cloud).
- Strict pre-accept Origin/scheme validation (anti-CSWSH), 5s first-frame auth,
  bounded OrderedDict non-blocking rate limiting, CSP injection protection,
  and RFC 5987 UTF-8 safe Content-Disposition headers.
"""

import asyncio
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import unicodedata
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from typing import Deque, Dict, Optional, Set, Tuple
from urllib.parse import quote, urlparse

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

STATIC_DIR = os.path.join(os.path.dirname(os.path.realpath(__file__)), "static")

# Conservative limits safe for 512 MB RAM (Render Free Hobby tier)
MAX_ROOMS = 16
MAX_CONNS_TOTAL = 32
MAX_CONNS_PER_IP = 6
MAX_WS_BINARY_BYTES = 1024 * 1024 + 256  # 1 MB chunk + framing/GCM overhead
MAX_WS_TEXT_BYTES = 16 * 1024            # 16 KB control JSON cap
MAX_TIER2_BODY = 4096                    # 4 KB max JSON body for POST /tier2
MAX_TIER2_SIZE = 50 * 1024 * 1024 * 1024 # 50 GB max declared stream size
TIER2_TOKEN_TTL_SEC = 60.0               # Unfetched download token expires in 60s
TIER2_FIRST_CHUNK_TIMEOUT_SEC = 60.0
AUTH_TIMEOUT_SEC = 5.0
UNPAIRED_TTL_SEC = 300.0                 # 5 min unpaired room expiry
DISCONNECT_GRACE_SEC = 300.0             # 5 min grace period for tab-switch/background resume
IDLE_TTL_SEC = 900.0                     # 15 min idle/paused room expiry
MAX_FAILED_JOINS = 5                     # Burn unpaired room after 5 bad attempts
QUEUE_MAX_ITEMS = 2                      # ~2 MB RAM max per active Tier 2 stream

# Non-blocking per-IP sliding-window rate limiter (bounded OrderedDict)
RATE_WINDOW_SEC = 10.0
RATE_MAX_HITS = 15
RATE_MAX_IPS = 2048

_ROOM_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,48}$")
_HOST_RE = re.compile(r"^(?:[a-z0-9.-]+(?::\d{1,5})?|\[[0-9a-f:]+\](?::\d{1,5})?)$")
_WIN_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
}
_RESERVED_MSG_TYPES = frozenset({"auth", "auth_ok", "error", "peer_joined", "peer_offline", "pong"})


def const_eq(a: object, b: Optional[str]) -> bool:
    """Constant-time UTF-8 comparison that never raises TypeError on non-ASCII strings."""
    if not isinstance(a, str) or not isinstance(b, str) or not b:
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def hash_room_id(room_id: str) -> str:
    return hashlib.sha256(room_id.encode("utf-8")).hexdigest()


def normalize_host_port(scheme: str, netloc: str) -> str:
    nl = netloc.lower()
    if scheme in ("http", "ws") and nl.endswith(":80"):
        return nl[:-3]
    if scheme in ("https", "wss") and nl.endswith(":443"):
        return nl[:-4]
    return nl


def sanitize_filename(name: str) -> str:
    """Strip path separators, leading dots, bidi/control chars, and Windows reserved names."""
    base = os.path.basename(name or "download.bin")
    cleaned_chars = []
    for ch in base:
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf") or ch in '\\/:*?"<>|\r\n;':
            cleaned_chars.append("_")
        else:
            cleaned_chars.append(ch)
    cleaned = "".join(cleaned_chars).lstrip(".").strip()
    if cleaned in ("", ".", ".."):
        return "download.bin"
    stem, _ext = os.path.splitext(cleaned)
    if stem.upper() in _WIN_RESERVED:
        cleaned = f"_{cleaned}"
    return cleaned[:200]


def make_content_disposition(filename: str) -> str:
    """Build RFC 5987 UTF-8 safe Content-Disposition header with pure-ASCII fallback."""
    safe = sanitize_filename(filename)
    ascii_fallback = safe.encode("ascii", "replace").decode("ascii").replace('"', "_")
    utf8_encoded = quote(safe, safe="")
    return f"attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{utf8_encoded}"


def unblock_queue_with_eof(q: Optional[asyncio.Queue]) -> None:
    """Ensure a consumer waiting on q.get() wakes up even when q is full."""
    if q is None:
        return
    try:
        q.put_nowait(None)
    except asyncio.QueueFull:
        try:
            q.get_nowait()
        except asyncio.QueueEmpty:
            pass
        try:
            q.put_nowait(None)
        except asyncio.QueueFull:
            pass


class RateLimiter:
    """Non-blocking bounded OrderedDict sliding-window rate limiter."""

    def __init__(
        self,
        max_hits: int = RATE_MAX_HITS,
        window: float = RATE_WINDOW_SEC,
        max_ips: int = RATE_MAX_IPS,
    ):
        self.max_hits = max_hits
        self.window = window
        self.max_ips = max_ips
        self.hits: "OrderedDict[str, Deque[float]]" = OrderedDict()

    def allow(self, ip: str) -> bool:
        now = time.monotonic()
        dq = self.hits.get(ip)
        if dq is None:
            if len(self.hits) >= self.max_ips:
                # Evict oldest entry (O(1))
                self.hits.popitem(last=False)
            dq = deque()
            self.hits[ip] = dq
        else:
            self.hits.move_to_end(ip)

        while dq and now - dq[0] > self.window:
            dq.popleft()
        if len(dq) >= self.max_hits:
            return False
        dq.append(now)
        return True


class Room:
    def __init__(self, room_hash: str, sender_token: str = "", receiver_token: Optional[str] = None):
        self.room_hash = room_hash
        self.sender_token = sender_token
        self.receiver_token = receiver_token
        self.sender_ws: Optional[WebSocket] = None
        self.receiver_ws: Optional[WebSocket] = None
        self.created_at = time.monotonic()
        self.last_activity = self.created_at
        self.failed_joins = 0
        self.paired = False
        self.both_disconnected_at: Optional[float] = None

        # Bounded RAM-only queue for Tier 2 Native HTTP Streaming Download
        self.http_queue: Optional[asyncio.Queue] = None
        self.http_meta: Optional[dict] = None
        self.http_token: Optional[str] = None
        self.http_token_expires: float = 0.0
        self.http_active = False
        self.http_fetching = False

    def touch(self) -> None:
        self.last_activity = time.monotonic()

    def clear_stale_tier2(self, now: float) -> bool:
        if self.http_active and not self.http_fetching and self.http_token and now > self.http_token_expires:
            q = self.http_queue
            self.http_active = False
            self.http_token = None
            self.http_queue = None
            self.http_meta = None
            unblock_queue_with_eof(q)
            return True
        return False

    def is_expired(self, now: float) -> bool:
        if not self.paired and (now - self.created_at) > UNPAIRED_TTL_SEC:
            return True
        if self.both_disconnected_at is not None and (now - self.both_disconnected_at) > DISCONNECT_GRACE_SEC:
            return True
        if (now - self.last_activity) > IDLE_TTL_SEC:
            return True
        return False


def _parse_allowed_origins() -> Set[str]:
    raw = os.environ.get("ALLOWED_ORIGINS", "").strip()
    if not raw:
        return set()
    return {item.strip().lower().rstrip("/") for item in raw.split(",") if item.strip()}


class RelayState:
    def __init__(self, allow_insecure_lan: bool = False):
        self.allow_insecure_lan = allow_insecure_lan
        self.allowed_origins = _parse_allowed_origins()
        self.rooms: Dict[str, Room] = {}
        self.ip_conns: Dict[str, int] = {}
        self.total_conns = 0
        self.limiter = RateLimiter()
        self.lock = asyncio.Lock()

    def client_ip(self, scope) -> str:
        client = scope.get("client")
        return client[0] if client else "unknown"

    def is_origin_allowed(self, origin: Optional[str], host: Optional[str], req_scheme: str) -> bool:
        """Strict same-origin + scheme check to block CSWSH and scheme downgrades."""
        if not origin or origin == "null" or not host:
            return False
        parsed = urlparse(origin)
        if parsed.scheme not in ("http", "https"):
            return False
        if parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            return False

        norm_origin = f"{parsed.scheme}://{normalize_host_port(parsed.scheme, parsed.netloc)}"
        if self.allowed_origins and norm_origin in self.allowed_origins:
            return True

        expected_scheme = "https" if req_scheme in ("https", "wss") else "http"
        if parsed.scheme != expected_scheme:
            return False
        return normalize_host_port(parsed.scheme, parsed.netloc) == normalize_host_port(expected_scheme, host)

    async def safe_close_ws(self, ws: Optional[WebSocket], code: int = 1000, reason: str = "") -> None:
        if ws is None:
            return
        try:
            await asyncio.wait_for(ws.close(code=code, reason=reason), timeout=5.0)
        except Exception:
            pass

    async def safe_send_text(self, ws: Optional[WebSocket], text: str) -> bool:
        if ws is None:
            return False
        try:
            await asyncio.wait_for(ws.send_text(text), timeout=10.0)
            return True
        except Exception:
            return False

    async def sweep_expired(self) -> None:
        while True:
            await asyncio.sleep(30)
            try:
                now = time.monotonic()
                to_close = []
                async with self.lock:
                    for rh, room in list(self.rooms.items()):
                        room.clear_stale_tier2(now)
                        if room.is_expired(now):
                            to_close.append((room.sender_ws, room.receiver_ws, room.http_queue))
                            del self.rooms[rh]
                for s_ws, r_ws, q in to_close:
                    unblock_queue_with_eof(q)
                    await self.safe_close_ws(s_ws, code=1000, reason="Room expired")
                    await self.safe_close_ws(r_ws, code=1000, reason="Room expired")
            except asyncio.CancelledError:
                raise
            except Exception:
                # Never let a transient error kill the sweeper loop permanently
                pass


def create_app(allow_insecure_lan: Optional[bool] = None) -> FastAPI:
    if allow_insecure_lan is None:
        allow_insecure_lan = os.environ.get("TUNNEL_INSECURE_LAN", "0") == "1"

    state = RelayState(allow_insecure_lan=allow_insecure_lan)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        sweeper = asyncio.create_task(state.sweep_expired())
        try:
            yield
        finally:
            sweeper.cancel()
            try:
                await sweeper
            except asyncio.CancelledError:
                pass

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.relay = state

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        raw_host = (request.headers.get("host") or "").lower()
        is_https = request.url.scheme == "https"
        ws_scheme = "wss" if is_https else "ws"
        if is_https:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        if raw_host and _HOST_RE.match(raw_host):
            connect_src = f"'self' {ws_scheme}://{raw_host}"
        else:
            connect_src = "'self' wss: ws:"

        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; "
            "script-src 'self'; "
            "style-src 'self'; "
            f"connect-src {connect_src}; "
            "img-src 'self' data: blob:; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'none'; object-src 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        if request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "public, max-age=86400"
        else:
            response.headers["Cache-Control"] = "no-store, no-transform"
        return response

    @app.api_route("/", methods=["GET", "HEAD"])
    async def index(request: Request):
        if request.method == "HEAD":
            return Response(status_code=200, media_type="text/html")
        return FileResponse(os.path.join(STATIC_DIR, "index.html"), media_type="text/html")

    @app.api_route("/health", methods=["GET", "HEAD"])
    async def health(request: Request):
        if request.method == "HEAD":
            return Response(status_code=200, media_type="application/json")
        return {"ok": True}

    @app.get("/favicon.ico")
    async def favicon():
        return Response(status_code=204)

    @app.get("/robots.txt", response_class=PlainTextResponse)
    async def robots_txt(request: Request):
        base = f"{request.url.scheme}://{request.headers.get('host', '')}".rstrip("/")
        lines = [
            "User-agent: *",
            "Allow: /",
            "Disallow: /api/",
            "Disallow: /ws/",
        ]
        if _HOST_RE.match((request.headers.get("host") or "").lower()):
            lines.append(f"Sitemap: {base}/sitemap.xml")
        return PlainTextResponse("\n".join(lines) + "\n")

    @app.get("/sitemap.xml")
    async def sitemap_xml(request: Request):
        raw_host = (request.headers.get("host") or "").lower()
        loc = f"{request.url.scheme}://{raw_host}/" if _HOST_RE.match(raw_host) else "/"
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            f"  <url><loc>{loc}</loc><changefreq>monthly</changefreq><priority>1.0</priority></url>\n"
            "</urlset>\n"
        )
        return Response(content=xml, media_type="application/xml")

    @app.get("/google0c679ed91f248464.html")
    async def google_verification():
        return Response(
            content="google-site-verification: google0c679ed91f248464.html",
            media_type="text/html",
        )

    @app.get("/api/config")
    async def config():
        return {"insecure_lan_allowed": state.allow_insecure_lan}

    @app.post("/api/rooms/{room_id}/tier2")
    async def init_tier2_stream(room_id: str, request: Request):
        """
        Prepare a zero-storage bounded-queue HTTP download stream for large files
        on iOS Safari / Firefox (TLS-in-transit, 0 MB JS RAM, 0 bytes on server disk).
        """
        ip = state.client_ip(request.scope)
        if not state.limiter.allow(ip):
            raise HTTPException(status_code=429, detail="Too many requests")
        origin = request.headers.get("origin")
        host = request.headers.get("host")
        if origin and not state.is_origin_allowed(origin, host, request.url.scheme):
            raise HTTPException(status_code=403, detail="Origin not allowed")
        if not _ROOM_ID_RE.match(room_id):
            raise HTTPException(status_code=400, detail="Invalid room id")

        auth = request.headers.get("authorization") or ""
        token = auth[7:].strip() if auth.startswith("Bearer ") else ""
        if not token:
            raise HTTPException(status_code=401, detail="Missing peer token")

        # Stream JSON body with strict 4 KB cap (prevents body OOM DoS)
        cl = request.headers.get("content-length")
        if cl is not None:
            try:
                if int(cl) > MAX_TIER2_BODY:
                    raise HTTPException(status_code=413, detail="Request body too large")
            except ValueError:
                raise HTTPException(status_code=400, detail="Invalid Content-Length")

        buf = bytearray()
        async for piece in request.stream():
            if len(buf) + len(piece) > MAX_TIER2_BODY:
                raise HTTPException(status_code=413, detail="Request body too large")
            buf.extend(piece)

        try:
            body = json.loads(buf.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise HTTPException(status_code=400, detail="Invalid JSON body")
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="Expected JSON object")

        raw_name = body.get("filename", "download.bin")
        raw_size = body.get("size", 0)
        if not isinstance(raw_name, str):
            raise HTTPException(status_code=400, detail="Invalid filename")
        if not isinstance(raw_size, int) or isinstance(raw_size, bool) or raw_size < 0 or raw_size > MAX_TIER2_SIZE:
            raise HTTPException(status_code=400, detail="Invalid file size")

        rh = hash_room_id(room_id)
        async with state.lock:
            room = state.rooms.get(rh)
            if not room or not const_eq(token, room.receiver_token):
                raise HTTPException(status_code=404, detail="Room not found")
            room.clear_stale_tier2(time.monotonic())
            if room.http_active:
                raise HTTPException(status_code=409, detail="A direct download is already active")

            dl_token = secrets.token_urlsafe(24)
            room.http_queue = asyncio.Queue(maxsize=QUEUE_MAX_ITEMS)
            room.http_meta = {"filename": sanitize_filename(raw_name), "size": raw_size}
            room.http_token = dl_token
            room.http_token_expires = time.monotonic() + TIER2_TOKEN_TTL_SEC
            room.http_active = True
            room.http_fetching = False
            room.touch()

        return JSONResponse({"download_url": f"/api/rooms/{room_id}/download?t={dl_token}"})

    @app.get("/api/rooms/{room_id}/download")
    async def tier2_download(room_id: str, request: Request, t: str = Query(...)):
        """Native browser streaming download backed by bounded RAM queue (0 bytes on disk)."""
        ip = state.client_ip(request.scope)
        if not state.limiter.allow(ip):
            raise HTTPException(status_code=429, detail="Too many requests")
        if not _ROOM_ID_RE.match(room_id):
            raise HTTPException(status_code=400, detail="Invalid room id")

        rh = hash_room_id(room_id)
        async with state.lock:
            room = state.rooms.get(rh)
            if not room:
                raise HTTPException(status_code=404, detail="Stream not available")
            room.clear_stale_tier2(time.monotonic())
            if (
                not room.http_queue
                or not room.http_meta
                or not const_eq(t, room.http_token)
            ):
                raise HTTPException(status_code=404, detail="Stream not available")
            queue = room.http_queue
            meta = room.http_meta
            # Single-use token
            room.http_token = None
            room.http_fetching = True
            room.touch()

        try:
            headers = {
                "Content-Disposition": make_content_disposition(meta["filename"]),
                "Cache-Control": "no-store, no-transform",
                "X-Content-Type-Options": "nosniff",
            }
            if meta["size"] > 0:
                headers["Content-Length"] = str(meta["size"])
        except Exception:
            async with state.lock:
                if room.http_queue is queue:
                    room.http_active = False
                    room.http_fetching = False
                    room.http_queue = None
                    room.http_meta = None
            raise HTTPException(status_code=500, detail="Invalid filename header")

        async def stream_gen():
            first_chunk = True
            try:
                while True:
                    wait_sec = TIER2_FIRST_CHUNK_TIMEOUT_SEC if first_chunk else IDLE_TTL_SEC
                    chunk = await asyncio.wait_for(queue.get(), timeout=wait_sec)
                    first_chunk = False
                    if chunk is None:
                        break
                    room.touch()
                    yield chunk
            except (asyncio.TimeoutError, asyncio.CancelledError):
                pass
            finally:
                async with state.lock:
                    if room.http_queue is queue:
                        room.http_active = False
                        room.http_fetching = False
                        room.http_queue = None
                        room.http_meta = None
                    # Clean room if both sockets already left
                    if (
                        state.rooms.get(rh) is room
                        and room.sender_ws is None
                        and room.receiver_ws is None
                        and not room.http_active
                    ):
                        del state.rooms[rh]

        return StreamingResponse(stream_gen(), media_type="application/octet-stream", headers=headers)

    @app.websocket("/ws/{room_id}")
    async def room_ws(ws: WebSocket, room_id: str):
        # --- Pre-accept security checks ---
        ip = state.client_ip(ws.scope)
        origin = ws.headers.get("origin")
        host = ws.headers.get("host")
        ws_scheme = ws.url.scheme

        if not state.is_origin_allowed(origin, host, ws_scheme):
            await ws.close(code=1008, reason="Forbidden origin")
            return
        if not _ROOM_ID_RE.match(room_id):
            await ws.close(code=1008, reason="Invalid room")
            return
        if not state.limiter.allow(ip):
            await ws.close(code=1008, reason="Rate limited")
            return

        async with state.lock:
            if state.total_conns >= MAX_CONNS_TOTAL or state.ip_conns.get(ip, 0) >= MAX_CONNS_PER_IP:
                await ws.close(code=1013, reason="Server busy")
                return
            state.total_conns += 1
            state.ip_conns[ip] = state.ip_conns.get(ip, 0) + 1

        role: Optional[str] = None
        room: Optional[Room] = None
        rh = hash_room_id(room_id)
        try:
            await ws.accept()

            # Require first-frame JSON auth within 5 seconds
            try:
                raw_auth = await asyncio.wait_for(ws.receive_text(), timeout=AUTH_TIMEOUT_SEC)
                if len(raw_auth.encode("utf-8")) > MAX_WS_TEXT_BYTES:
                    await state.safe_close_ws(ws, code=1009, reason="Auth frame too large")
                    return
                auth_msg = json.loads(raw_auth)
            except Exception:
                await state.safe_close_ws(ws, code=1008, reason="Auth timeout or invalid")
                return

            if not isinstance(auth_msg, dict) or auth_msg.get("type") != "auth":
                await state.safe_close_ws(ws, code=1008, reason="Expected auth")
                return

            role = auth_msg.get("role")
            peer_token = auth_msg.get("peer_token")
            action = auth_msg.get("action")
            if role not in ("sender", "receiver") or action not in ("create", "join"):
                await state.safe_close_ws(ws, code=1008, reason="Invalid role or action")
                return

            err_payload: Optional[Tuple[dict, int]] = None
            burned_to_close: Optional[Tuple[Optional[WebSocket], Optional[WebSocket], Optional[asyncio.Queue]]] = None
            replaced_ws: Optional[WebSocket] = None
            notify_peer_ws: Optional[WebSocket] = None
            both_online = False

            async with state.lock:
                existing = state.rooms.get(rh)
                if action == "create":
                    if existing is not None:
                        expected = existing.sender_token if role == "sender" else existing.receiver_token
                        if not const_eq(peer_token, expected):
                            err_payload = ({"type": "error", "code": "room_exists", "message": "Room already in use"}, 1008)
                        else:
                            room = existing
                    else:
                        if len(state.rooms) >= MAX_ROOMS:
                            err_payload = ({"type": "error", "code": "full", "message": "Server at capacity — retry shortly"}, 1013)
                        else:
                            new_token = secrets.token_urlsafe(32)
                            room = Room(
                                rh,
                                sender_token=new_token if role == "sender" else "",
                                receiver_token=new_token if role == "receiver" else None,
                            )
                            state.rooms[rh] = room
                            peer_token = new_token
                else:
                    if existing is None:
                        err_payload = ({"type": "error", "code": "not_found", "message": "Room not found or expired"}, 1008)
                    else:
                        room = existing
                        slot_token = room.sender_token if role == "sender" else room.receiver_token
                        if slot_token:
                            if not const_eq(peer_token, slot_token):
                                room.failed_joins += 1
                                if not room.paired and room.failed_joins >= MAX_FAILED_JOINS:
                                    burned_to_close = (room.sender_ws, room.receiver_ws, room.http_queue)
                                    if state.rooms.get(rh) is room:
                                        del state.rooms[rh]
                                err_payload = ({"type": "error", "code": "occupied", "message": "Room slot occupied"}, 1008)
                        else:
                            new_token = secrets.token_urlsafe(32)
                            if role == "sender":
                                room.sender_token = new_token
                            else:
                                room.receiver_token = new_token
                            peer_token = new_token
                            room.paired = True

                if err_payload is None and room is not None:
                    replaced_ws = room.sender_ws if role == "sender" else room.receiver_ws
                    if role == "sender":
                        room.sender_ws = ws
                    else:
                        room.receiver_ws = ws
                    room.both_disconnected_at = None
                    room.touch()
                    both_online = room.sender_ws is not None and room.receiver_ws is not None
                    notify_peer_ws = room.receiver_ws if role == "sender" else room.sender_ws

            # All network I/O runs strictly outside state.lock
            if burned_to_close is not None:
                s_ws, r_ws, q = burned_to_close
                unblock_queue_with_eof(q)
                await state.safe_close_ws(s_ws, code=1008, reason="Room closed after failed joins")
                await state.safe_close_ws(r_ws, code=1008, reason="Room closed after failed joins")

            if err_payload is not None:
                msg, code = err_payload
                room = None  # Don't clear the legitimate room in finally
                await state.safe_send_text(ws, json.dumps(msg))
                await state.safe_close_ws(ws, code=code)
                return

            if replaced_ws is not None and replaced_ws is not ws:
                await state.safe_close_ws(replaced_ws, code=1000, reason="Replaced by reconnect")

            await state.safe_send_text(
                ws,
                json.dumps(
                    {
                        "type": "auth_ok",
                        "role": role,
                        "peer_token": peer_token,
                        "peer_online": both_online,
                    }
                ),
            )
            if notify_peer_ws is not None:
                await state.safe_send_text(notify_peer_ws, json.dumps({"type": "peer_joined", "role": role}))

            # --- Main signaling & zero-storage binary relay loop ---
            while True:
                message = await asyncio.wait_for(ws.receive(), timeout=IDLE_TTL_SEC)
                if message["type"] == "websocket.disconnect":
                    break

                if "bytes" in message and message["bytes"] is not None:
                    data = message["bytes"]
                    if len(data) > MAX_WS_BINARY_BYTES:
                        await state.safe_close_ws(ws, code=1009, reason="Frame too large")
                        return
                    if role != "sender":
                        await state.safe_close_ws(ws, code=1008, reason="Only sender may transmit binary frames")
                        return

                    assert room is not None
                    room.touch()

                    # Snapshot queue reference safely under lock
                    async with state.lock:
                        q = room.http_queue if room.http_active else None
                        target_ws = room.receiver_ws

                    if q is not None:
                        try:
                            await asyncio.wait_for(q.put(data), timeout=30.0)
                        except asyncio.TimeoutError:
                            await state.safe_send_text(
                                ws,
                                json.dumps({"type": "error", "code": "tier2_stalled", "message": "Direct download stalled or cancelled"}),
                            )
                    else:
                        if target_ws is None:
                            await state.safe_send_text(ws, '{"type":"peer_offline"}')
                            continue
                        try:
                            await asyncio.wait_for(target_ws.send_bytes(data), timeout=20.0)
                        except Exception:
                            # Evict stalled/dead receiver socket immediately so subsequent chunks don't stall
                            async with state.lock:
                                if room.receiver_ws is target_ws:
                                    room.receiver_ws = None
                            await state.safe_close_ws(target_ws, code=1011, reason="Receiver stalled")
                            await state.safe_send_text(ws, '{"type":"peer_offline"}')

                elif "text" in message and message["text"] is not None:
                    txt = message["text"]
                    if len(txt.encode("utf-8")) > MAX_WS_TEXT_BYTES:
                        await state.safe_close_ws(ws, code=1009, reason="Control frame too large")
                        return
                    try:
                        parsed = json.loads(txt)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(parsed, dict):
                        continue

                    mtype = parsed.get("type")
                    if not isinstance(mtype, str):
                        continue
                    if mtype == "ping":
                        await state.safe_send_text(ws, '{"type":"pong"}')
                        continue
                    if mtype in _RESERVED_MSG_TYPES:
                        continue  # Prevent peer spoofing of server-generated events

                    assert room is not None
                    room.touch()

                    if mtype == "tier2_eof" and role == "sender":
                        async with state.lock:
                            q = room.http_queue
                        if q is not None:
                            unblock_queue_with_eof(q)
                        continue

                    async with state.lock:
                        target_ws = room.receiver_ws if role == "sender" else room.sender_ws
                    if target_ws is not None:
                        await state.safe_send_text(target_ws, txt)

        except (WebSocketDisconnect, asyncio.TimeoutError, RuntimeError):
            pass
        finally:
            other_ws: Optional[WebSocket] = None
            if room is not None and role is not None:
                async with state.lock:
                    if role == "sender" and room.sender_ws is ws:
                        room.sender_ws = None
                        other_ws = room.receiver_ws
                    elif role == "receiver" and room.receiver_ws is ws:
                        room.receiver_ws = None
                        other_ws = room.sender_ws
                    if (
                        state.rooms.get(rh) is room
                        and room.sender_ws is None
                        and room.receiver_ws is None
                        and not room.http_active
                    ):
                        if room.paired:
                            room.both_disconnected_at = time.monotonic()
                        else:
                            del state.rooms[rh]
                if other_ws is not None:
                    await state.safe_send_text(other_ws, json.dumps({"type": "peer_offline", "role": role}))

            async with state.lock:
                state.total_conns = max(0, state.total_conns - 1)
                remaining = state.ip_conns.get(ip, 1) - 1
                if remaining <= 0:
                    state.ip_conns.pop(ip, None)
                else:
                    state.ip_conns[ip] = remaining

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    return app


app = create_app()
