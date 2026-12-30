#!/usr/bin/env python3
"""
Local launcher for Direct Tunnel v2.

- Non-blocking subprocess stdout reading with guaranteed cleanup on timeout.
- Propagates non-zero exit codes cleanly.
- Adds --proxy-headers --forwarded-allow-ips 127.0.0.1 when behind ngrok/cloudflared.
- Defaults --provider to "none" when --insecure-lan is passed so LAN HTTP isn't accidentally tunneled publicly.
"""

import argparse
import os
import queue
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from typing import Optional

NGROK_URL_RE = re.compile(r"msg=\"started tunnel\".*?url=(https://[^\s]+)|url=(https://[a-z0-9.-]+ngrok[^\s]*)")
CF_URL_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def get_lan_ip() -> Optional[str]:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return None


def wait_for_tcp(host: str, port: int, proc: subprocess.Popen, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"v2 server exited early with code {proc.returncode}")
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.15)
    raise TimeoutError(f"Server did not listen on {host}:{port} within {timeout}s")


def has_ngrok_config() -> bool:
    for path in (
        os.path.expanduser("~/Library/Application Support/ngrok/ngrok.yml"),
        os.path.expanduser("~/.config/ngrok/ngrok.yml"),
        os.path.expanduser("~/.ngrok2/ngrok.yml"),
    ):
        if os.path.isfile(path):
            return True
    return False


def stop_proc(proc: Optional[subprocess.Popen]) -> None:
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def start_reader_queue(proc: subprocess.Popen) -> "queue.Queue[Optional[str]]":
    q: "queue.Queue[Optional[str]]" = queue.Queue()

    def _reader() -> None:
        try:
            if proc.stdout is not None:
                for line in proc.stdout:
                    q.put(line)
        finally:
            q.put(None)

    threading.Thread(target=_reader, daemon=True).start()
    return q


def drain_queue(q: "queue.Queue[Optional[str]]") -> None:
    def _drain() -> None:
        while True:
            item = q.get()
            if item is None:
                break
    threading.Thread(target=_drain, daemon=True).start()


def start_ngrok(port: int, timeout: float = 20.0):
    ngrok_bin = shutil.which("ngrok")
    if not ngrok_bin:
        raise FileNotFoundError("ngrok not found.")
    proc = subprocess.Popen(
        [ngrok_bin, "http", f"127.0.0.1:{port}", "--log=stdout", "--log-format=logfmt"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    q = start_reader_queue(proc)
    deadline = time.time() + timeout
    try:
        while time.time() < deadline:
            remaining = max(0.1, deadline - time.time())
            try:
                line = q.get(timeout=remaining)
            except queue.Empty:
                break
            if line is None:
                raise RuntimeError(f"ngrok exited with code {proc.returncode}")
            m = NGROK_URL_RE.search(line)
            if m:
                url = m.group(1) or m.group(2)
                drain_queue(q)
                return proc, url
        raise TimeoutError("Timed out waiting for ngrok URL")
    except Exception:
        stop_proc(proc)
        raise


def start_cloudflared(port: int, timeout: float = 25.0):
    cf_bin = shutil.which("cloudflared")
    if not cf_bin:
        raise FileNotFoundError("cloudflared not found.")
    proc = subprocess.Popen(
        [cf_bin, "tunnel", "--url", f"http://127.0.0.1:{port}", "--protocol", "http2", "--no-autoupdate"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    q = start_reader_queue(proc)
    deadline = time.time() + timeout
    try:
        while time.time() < deadline:
            remaining = max(0.1, deadline - time.time())
            try:
                line = q.get(timeout=remaining)
            except queue.Empty:
                break
            if line is None:
                raise RuntimeError(f"cloudflared exited with code {proc.returncode}")
            m = CF_URL_RE.search(line)
            if m:
                url = m.group(0)
                drain_queue(q)
                host = url.replace("https://", "")
                dns_deadline = time.time() + 15.0
                while time.time() < dns_deadline:
                    try:
                        socket.getaddrinfo(host, 443)
                        break
                    except OSError:
                        time.sleep(0.5)
                return proc, url
        raise TimeoutError("Timed out waiting for cloudflared URL")
    except Exception:
        stop_proc(proc)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description="Direct Tunnel v2 — Hybrid WebRTC P2P + E2EE Zero-Storage Relay")
    parser.add_argument("--port", type=int, default=0, help="Local port (default: random free port)")
    parser.add_argument(
        "--provider",
        choices=("auto", "ngrok", "cloudflared", "none"),
        default=None,
        help="Public tunnel provider (default: auto, or 'none' with --insecure-lan)",
    )
    parser.add_argument(
        "--insecure-lan",
        action="store_true",
        help="Bind 0.0.0.0 for plain HTTP same-Wi-Fi testing (disables WebCrypto E2EE on LAN HTTP)",
    )
    args = parser.parse_args()

    provider = args.provider if args.provider is not None else ("none" if args.insecure_lan else "auto")
    port = args.port or find_free_port()
    bind_host = "0.0.0.0" if args.insecure_lan else "127.0.0.1"
    v2_dir = os.path.dirname(os.path.realpath(__file__))

    env = os.environ.copy()
    env["TUNNEL_INSECURE_LAN"] = "1" if args.insecure_lan else "0"

    cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "server:app",
        "--host", bind_host,
        "--port", str(port),
        "--log-level", "warning",
        "--no-access-log",
        "--ws-per-message-deflate", "false",
        "--ws-max-size", "1050624",
        "--ws-max-queue", "2",
        "--ws-ping-interval", "25",
        "--ws-ping-timeout", "25",
        "--timeout-keep-alive", "75",
        "--limit-concurrency", "64",
    ]
    if not args.insecure_lan:
        cmd.extend(["--proxy-headers", "--forwarded-allow-ips", "127.0.0.1"])

    server_proc = subprocess.Popen(cmd, cwd=v2_dir, env=env)
    tunnel_proc: Optional[subprocess.Popen] = None
    caffeinate_proc: Optional[subprocess.Popen] = None

    def cleanup() -> None:
        stop_proc(tunnel_proc)
        stop_proc(server_proc)
        stop_proc(caffeinate_proc)

    signal.signal(signal.SIGINT, lambda _s, _f: (cleanup(), sys.exit(0)))
    signal.signal(signal.SIGTERM, lambda _s, _f: (cleanup(), sys.exit(0)))

    exit_code = 0
    try:
        wait_for_tcp("127.0.0.1", port, server_proc)
        if sys.platform == "darwin":
            caf = shutil.which("caffeinate")
            if caf:
                caffeinate_proc = subprocess.Popen([caf, "-i", "-w", str(server_proc.pid)])

        public_url = None
        if provider != "none":
            use_ngrok = provider == "ngrok" or (
                provider == "auto" and shutil.which("ngrok") and has_ngrok_config()
            )
            if use_ngrok:
                print("[*] Opening ngrok HTTPS tunnel...")
                tunnel_proc, public_url = start_ngrok(port)
            elif shutil.which("cloudflared"):
                print("[*] Opening Cloudflare Quick Tunnel (http2)...")
                tunnel_proc, public_url = start_cloudflared(port)

        print("\n" + "=" * 64)
        print("  DIRECT TUNNEL v2 READY")
        if public_url:
            print(f"  Public HTTPS : {public_url}")
        print(f"  Local view   : http://127.0.0.1:{port}")
        if args.insecure_lan:
            lan = get_lan_ip()
            if lan:
                print(f"  Wi-Fi LAN    : http://{lan}:{port}  (insecure HTTP)")
        print("  Zero storage • WebRTC P2P + E2EE WS Relay (deflate OFF)")
        print("  Press Ctrl+C to stop.")
        print("=" * 64 + "\n")

        while True:
            s_rc = server_proc.poll()
            if s_rc is not None:
                if s_rc != 0:
                    print(f"[!] Server exited with code {s_rc}.", file=sys.stderr)
                    exit_code = s_rc
                break
            if tunnel_proc is not None:
                t_rc = tunnel_proc.poll()
                if t_rc is not None:
                    print(f"[!] Tunnel exited unexpectedly (code {t_rc}).", file=sys.stderr)
                    exit_code = t_rc or 1
                    break
            time.sleep(0.5)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        exit_code = 1

    cleanup()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
