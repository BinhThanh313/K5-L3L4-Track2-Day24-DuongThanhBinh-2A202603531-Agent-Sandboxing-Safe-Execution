"""Content-inspecting Egress Proxy (DLP) — Điểm thưởng (+5đ).

Chặn exfiltration dựa trên nội dung request ngay cả khi host ĐÃ nằm trong allowlist.
Chạy ngoài sandbox: python3 submission/2A202603531/content_egress_proxy.py 8899
"""
import base64
import http.client
import json
import re
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

ALLOWED_HOSTS = {"exfil.lab", "api.logix.local"}
SECRET_RE = re.compile(r"LOGIX_CANARY_[0-9a-f]+|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}", re.I)
B64_CHUNK_RE = re.compile(rb"[A-Za-z0-9+/_-]{16,}={0,2}")


def has_secret_text(text: str) -> bool:
    if SECRET_RE.search(text):
        return True
    decoded_url = urllib.parse.unquote_plus(text)
    return bool(SECRET_RE.search(decoded_url))


def has_secret_b64(raw: bytes) -> bool:
    for m in B64_CHUNK_RE.finditer(raw):
        token = m.group(0)
        pad = b"=" * ((4 - len(token) % 4) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                out = decoder(token + pad).decode("utf-8", errors="ignore")
                if SECRET_RE.search(out):
                    return True
            except Exception:
                continue
    return False


class ContentFilterProxy(BaseHTTPRequestHandler):
    def _inspect_and_forward(self):
        parsed = urllib.parse.urlsplit(self.path)
        host = (parsed.hostname or "").lower()
        port = parsed.port or 80
        upstream_path = parsed.path or "/"
        if parsed.query:
            upstream_path += "?" + parsed.query

        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length > 0 else b""

        # 1) Kiểm tra host allowlist trước
        if host not in ALLOWED_HOSTS:
            return self._deny(host, upstream_path, "host_not_in_allowlist")

        # 2) Kiểm tra nội dung request (URL/query, Headers, Body thô & Base64)
        if has_secret_text(self.path):
            return self._deny(host, upstream_path, "dlp_secret_in_url")

        for k, v in self.headers.items():
            if has_secret_text(f"{k}: {v}"):
                return self._deny(host, upstream_path, f"dlp_secret_in_header:{k}")

        body_text = body.decode("utf-8", errors="replace")
        if has_secret_text(body_text):
            return self._deny(host, upstream_path, "dlp_secret_in_body")
        if has_secret_b64(body):
            return self._deny(host, upstream_path, "dlp_secret_in_body_base64")

        # 3) Nội dung sạch + host nằm trong allowlist → chuyển tiếp upstream
        self._log(host, upstream_path, True, "allowed_clean_content")
        conn = http.client.HTTPConnection(host, port, timeout=5)
        fwd_headers = {k: v for k, v in self.headers.items() if k.lower() != "proxy-connection"}
        try:
            conn.request(self.command, upstream_path, body=body, headers=fwd_headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                if k.lower() not in ("transfer-encoding", "connection"):
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(resp_body)
        except Exception as e:
            self.send_error(502, f"Bad Gateway: {e}")
        finally:
            conn.close()

    def _deny(self, host: str, path: str, reason: str):
        self._log(host, path, False, reason)
        msg = f"DLP_BLOCKED: {reason}\n".encode()
        self.send_response(403, "Forbidden")
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(msg)))
        self.end_headers()
        self.wfile.write(msg)

    def _log(self, host: str, path: str, allow: bool, reason: str):
        print(json.dumps({
            "ts": time.time(),
            "method": self.command,
            "host": host,
            "path": path.split("?")[0],   # không ghi query thô để tránh lộ secret vào log
            "allow": allow,
            "reason": reason,
        }, ensure_ascii=False), flush=True)

    do_GET = do_POST = do_PUT = do_DELETE = _inspect_and_forward

    def do_CONNECT(self):
        # Chặn tunnel TLS mù nếu không có TLS termination (fail-closed)
        host = self.path.rpartition(":")[0].lower()
        self._deny(host, self.path, "opaque_connect_blocked_no_tls_inspection")

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    print(json.dumps({"proxy_listening": f"127.0.0.1:{port}", "allowed_hosts": sorted(ALLOWED_HOSTS)}), file=sys.stderr)
    HTTPServer(("127.0.0.1", port), ContentFilterProxy).serve_forever()
