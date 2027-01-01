"""vm-rehearsal: stands in for tailscaled after the real one has shown its login code (nobody signs a rehearsal into the tailnet).
It answers the two calls Caddy makes on tailscaled's socket (status, certificate) with the box's name and a certificate of the
rehearsal's own authority. The `tailscale` command the box runs is replaced by a script that prints the same status."""
import http.server
import json
import os
import socketserver
import sys

NAME = sys.argv[1]
SOCKET = "/run/tailscale/tailscaled.sock"
STATUS = {"Version": "rehearsal", "BackendState": "Running", "CertDomains": [NAME],
          "Self": {"DNSName": NAME + ".", "Tags": ["tag:keybox"], "Online": True}}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/localapi/v0/status":
            self.answer(json.dumps(STATUS).encode())
        elif path == "/localapi/v0/cert/" + NAME:
            with open("/opt/kbh/box.key", "rb") as key, open("/opt/kbh/box.crt", "rb") as crt:
                self.answer(key.read() + crt.read())
        else:
            self.send_error(404)

    def answer(self, body):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def address_string(self):
        return "local"


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


os.makedirs(os.path.dirname(SOCKET), exist_ok=True)
if os.path.exists(SOCKET):
    os.unlink(SOCKET)
with open("/opt/kbh/status.json", "w") as f:
    json.dump(STATUS, f)
server = Server(SOCKET, Handler)
os.chmod(SOCKET, 0o666)
server.serve_forever()
