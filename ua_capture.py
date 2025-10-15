#!/usr/bin/env python3
"""
osint_ua_server.py

Uso:
  - Levantar servidor que captura User-Agent (solo imprime en consola):
      python osint_ua_server.py --serve --host 0.0.0.0 --port 8080

  - Hacer fetch y mostrar cabeceras de seguridad de un sitio:
      python osint_ua_server.py --fetch https://example.com --timeout 10

Nota: esta versiÃ³n NO guarda salidas en CSV.
"""

import argparse
import datetime
import http.server
import socketserver
import urllib.parse
import sys

# Intentamos usar requests (mÃ¡s cÃ³modo), si no estÃ¡ disponible usamos urllib
try:
    import requests  # type: ignore
    HAS_REQUESTS = True
except Exception:
    import http.client
    import ssl
    HAS_REQUESTS = False

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Expect-CT",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Embedder-Policy",
    "Cross-Origin-Resource-Policy",
    "Set-Cookie",
    "Server",
    "X-Powered-By",
]

# ---------------------------
# Parte: Cliente (fetch)
# ---------------------------
def fetch_security_headers(url: str, timeout: int = 10, user_agent: str | None = None) -> dict:
    """
    Realiza una peticiÃ³n GET a `url` y devuelve un dict con las cabeceras encontradas.
    """
    headers = {}
    if user_agent:
        headers["User-Agent"] = user_agent

    if HAS_REQUESTS:
        r = requests.get(url, headers=headers or None, timeout=timeout, allow_redirects=True)
        resp_headers = {k: v for k, v in r.headers.items()}
    else:
        # Fallback simple con http.client
        parsed = urllib.parse.urlparse(url)
        scheme = parsed.scheme or "http"
        host = parsed.netloc
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        if scheme == "https":
            conn = http.client.HTTPSConnection(host, timeout=timeout, context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(host, timeout=timeout)
        req_headers = {}
        if user_agent:
            req_headers["User-Agent"] = user_agent
        conn.request("GET", path, headers=req_headers)
        res = conn.getresponse()
        resp_headers = {k: v for k, v in res.getheaders()}
        conn.close()

    # Filtramos solo las cabeceras de interÃ©s (las de seguridad primero)
    out = {}
    for h in SECURITY_HEADERS:
        if h in resp_headers:
            out[h] = resp_headers[h]
    # AÃ±adimos otras cabeceras que puedan ser interesantes
    for k, v in resp_headers.items():
        if k not in out:
            out[k] = v
    return out

def print_security_headers_table(headers: dict):
    maxk = max((len(k) for k in headers.keys()), default=10)
    print("\nCabeceras detectadas:")
    print("-" * (maxk + 50))
    for k, v in headers.items():
        print(f"{k:<{maxk}} : {v}")
    print("-" * (maxk + 50))
    print("Resumen de cabeceras de seguridad (si aparece, es seÃ±al de configuraciÃ³n):")
    for h in SECURITY_HEADERS:
        print(f" - {h}: {'PRESENTE' if h in headers else '---'}")
    print()

# ---------------------------
# Parte: Servidor (capture UA) - imprime en consola solamente
# ---------------------------
class UARequestHandler(http.server.BaseHTTPRequestHandler):
    server_version = "UA-Capture/1.0"

    def log_message(self, format: str, *args) -> None:
        # Sobre-escribimos para un log simple en stderr
        sys.stderr.write("%s - - [%s] %s\n" %
                         (self.client_address[0],
                          datetime.datetime.now(datetime.UTC).isoformat(),
                          format % args))

    def _record_request(self):
        ua = self.headers.get("User-Agent", "")
        referer = self.headers.get("Referer", "")
        host = self.headers.get("Host", "")
        accept = self.headers.get("Accept", "")
        x_forwarded_for = self.headers.get("X-Forwarded-For", "")
        path = self.path
        now = datetime.datetime.now(datetime.UTC).isoformat()
        # Imprimimos una lÃ­nea con la informaciÃ³n relevante
        print(f"[{now}] {self.command} {self.client_address[0]} {path} UA: {ua} | Referer: {referer} | Accept: {accept} | XFF: {x_forwarded_for}")

    def do_GET(self):
        self._record_request()
        # Responder con HTML sencillo
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.end_headers()
        body = (
            "<html><head><meta charset='utf-8'><title>UA Capture</title></head>"
            "<body><h1>UA Capture - OK</h1>"
            "<p>If you see this page your request was recorded (console).</p></body></html>"
        )
        self.wfile.write(body.encode("utf-8"))

    def do_POST(self):
        content_length = int(self.headers.get("Content-Length", 0))
        post_body = self.rfile.read(content_length) if content_length else b""
        self._record_request()
        # Opcional: mostrar tamaÃ±o del body en consola
        now = datetime.datetime.now(datetimeUTC).isoformat()
        print(f"[{now}] POST body length: {len(post_body)}")
        self.send_response(204)
        self.end_headers()

def run_server(host: str, port: int):
    Handler = UARequestHandler
    class CustomTCPServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    httpd = CustomTCPServer((host, port), Handler)
    print(f"[INFO] Starting UA capture server on http://{host}:{port}/ (output only to console)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[INFO] Server stopping (KeyboardInterrupt)")
    finally:
        httpd.server_close()
        print("[INFO] Server stopped")

# ---------------------------
# CLI
# ---------------------------
def main():
    p = argparse.ArgumentParser(description="OSINT helper: fetch security headers and capture User-Agent via simple HTTP server (no CSV).")
    p.add_argument("--serve", action="store_true", help="Levantar servidor HTTP que captura User-Agent (solo consola)")
    p.add_argument("--host", default="127.0.0.1", help="Host para el servidor (por defecto 127.0.0.1)")
    p.add_argument("--port", type=int, default=8080, help="Puerto para el servidor (por defecto 8080)")
    p.add_argument("--fetch", help="URL a la que hacer fetch y mostrar cabeceras de seguridad (ej: https://example.com)")
    p.add_argument("--timeout", type=int, default=10, help="Timeout para fetch en segundos")
    p.add_argument("--ua", help="User-Agent a usar para la peticiÃ³n fetch")
    args = p.parse_args()

    if args.serve:
        run_server(args.host, args.port)
        return

    if args.fetch:
        headers = fetch_security_headers(args.fetch, timeout=args.timeout, user_agent=args.ua)
        print_security_headers_table(headers)
        return

    p.print_help()

if __name__ == "__main__":
    main()
