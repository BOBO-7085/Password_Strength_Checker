"""Check a TCP port from the command line or a localhost-only web page."""

import argparse
import json
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def is_port_open(host: str, port: int, timeout: float = 3.0) -> bool:
    """Return True if a TCP connection to the host and port succeeds."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Local TCP Port Checker</title>
  <style>
    body { font: 16px system-ui, sans-serif; max-width: 38rem; margin: 3rem auto; padding: 0 1rem; color: #172033; }
    form { display: flex; gap: .75rem; align-items: end; }
    label { display: grid; gap: .35rem; }
    input, button { font: inherit; padding: .6rem; }
    button { cursor: pointer; }
    #result { margin-top: 1.25rem; font-weight: 600; }
  </style>
</head>
<body>
  <h1>Local TCP Port Checker</h1>
  <p>Check whether a TCP port on this computer accepts connections.</p>
  <form id="check-form">
    <label for="port">Port (1-65535)
      <input id="port" name="port" type="number" min="1" max="65535" required>
    </label>
    <button type="submit">Check port</button>
  </form>
  <p id="result" role="status" aria-live="polite"></p>
  <script>
    const form = document.querySelector("#check-form");
    const result = document.querySelector("#result");
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      result.textContent = "Checking...";
      try {
        const response = await fetch("/api/check", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ port: Number(form.elements.port.value) })
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "Request failed");
        result.textContent = `Port ${data.port} on localhost is ${data.status}.`;
      } catch (error) {
        result.textContent = error.message;
      }
    });
  </script>
</body>
</html>"""


class PortCheckerHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path != "/":
            self.send_error(404, "Page not found")
            return
        page = PAGE.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)

    def do_POST(self) -> None:
        if self.path != "/api/check":
            self.send_error(404, "Endpoint not found")
            return
        content_length = self.headers.get("Content-Length", "")
        if not content_length.isdecimal() or not 1 <= int(content_length) <= 1024:
            self._send_json(400, {"error": "Request body must be between 1 and 1024 bytes"})
            return
        if self.headers.get_content_type() != "application/json":
            self._send_json(415, {"error": "Content-Type must be application/json"})
            return
        try:
            payload = json.loads(self.rfile.read(int(content_length)))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_json(400, {"error": "Request body must be valid JSON"})
            return
        if not isinstance(payload, dict) or type(payload.get("port")) is not int:
            self._send_json(400, {"error": "JSON must contain an integer port"})
            return
        port = payload["port"]
        if not 1 <= port <= 65535:
            self._send_json(400, {"error": "Port must be between 1 and 65535"})
            return

        status = "open" if is_port_open("127.0.0.1", port) else "closed or unreachable"
        self._send_json(200, {"port": port, "status": status})

    def _send_json(self, status_code: int, payload: dict[str, object]) -> None:
        response = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, format: str, *args: object) -> None:
        return


def run_web_server(port: int) -> None:
    if not 1 <= port <= 65535:
        raise ValueError("Web server port must be between 1 and 65535.")
    server = ThreadingHTTPServer(("127.0.0.1", port), PortCheckerHandler)
    print(f"Port checker is running at http://127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Check one TCP port on a system you own or are authorized to test."
    )
    parser.add_argument("--web", action="store_true", help="serve the localhost HTML checker")
    parser.add_argument("--web-port", type=int, default=8765, help="web server port (default: 8765)")
    parser.add_argument("host", nargs="?", help="hostname or IP address")
    parser.add_argument("port", nargs="?", type=int, help="TCP port number (1-65535)")
    args = parser.parse_args()

    if args.web:
        if args.host is not None or args.port is not None:
            parser.error("host and port positional arguments cannot be used with --web")
        run_web_server(args.web_port)
        return
    if args.host is None or args.port is None:
        parser.error("host and port are required unless --web is specified")
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")

    if is_port_open(args.host, args.port):
        print(f"{args.host}:{args.port} is open")
    else:
        print(f"{args.host}:{args.port} is closed or unreachable")


if __name__ == "__main__":
    main()
