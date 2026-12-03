"""Demonstrate a login flow with a temporary lockout after repeated failures."""

import argparse
import json
import getpass
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from typing import Callable


MAX_FAILED_ATTEMPTS = 3
LOCKOUT_SECONDS = 30
PBKDF2_ITERATIONS = 600_000


@dataclass(frozen=True)
class LoginResult:
    authenticated: bool
    locked: bool
    remaining_attempts: int
    retry_after: int


class LoginAttemptController:
    """Authenticate one demo account and lock it temporarily after failures."""

    def __init__(
        self,
        username: str,
        password: str,
        max_failed_attempts: int = MAX_FAILED_ATTEMPTS,
        lockout_seconds: int = LOCKOUT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not username or not password:
            raise ValueError("Username and password must not be empty.")
        if max_failed_attempts < 1 or lockout_seconds < 1:
            raise ValueError("Attempt limit and lockout duration must be positive.")

        self._username = username
        self._salt = secrets.token_bytes(16)
        self._password_hash = self._hash_password(password)
        self._max_failed_attempts = max_failed_attempts
        self._lockout_seconds = lockout_seconds
        self._clock = clock
        self._failed_attempts = 0
        self._locked_until = 0.0

    def _hash_password(self, password: str) -> bytes:
        return hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            self._salt,
            PBKDF2_ITERATIONS,
        )

    def authenticate(self, username: str, password: str) -> LoginResult:
        """Check credentials, count failures, and enforce the temporary lockout."""
        now = self._clock()
        if now < self._locked_until:
            return LoginResult(
                authenticated=False,
                locked=True,
                remaining_attempts=0,
                retry_after=max(1, int(self._locked_until - now + 0.999)),
            )

        if self._locked_until:
            self._locked_until = 0.0
            self._failed_attempts = 0

        username_matches = hmac.compare_digest(
            username.encode("utf-8"), self._username.encode("utf-8")
        )
        password_matches = hmac.compare_digest(
            self._hash_password(password), self._password_hash
        )
        if username_matches and password_matches:
            self._failed_attempts = 0
            return LoginResult(True, False, self._max_failed_attempts, 0)

        self._failed_attempts += 1
        if self._failed_attempts >= self._max_failed_attempts:
            self._locked_until = now + self._lockout_seconds
            return LoginResult(
                authenticated=False,
                locked=True,
                remaining_attempts=0,
                retry_after=self._lockout_seconds,
            )
        return LoginResult(
            authenticated=False,
            locked=False,
            remaining_attempts=self._max_failed_attempts - self._failed_attempts,
            retry_after=0,
        )


PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Login Attempt Control Demo</title>
  <style>
    :root { color-scheme: light; font: 16px system-ui, sans-serif; color: #172033; background: #f4f6fb; }
    body { max-width: 38rem; margin: 3rem auto; padding: 0 1rem; }
    main { background: white; padding: 1.5rem; border-radius: 12px; box-shadow: 0 4px 20px #17203314; }
    label { display: grid; gap: .4rem; margin: 1rem 0; font-weight: 600; }
    input, button { font: inherit; padding: .65rem; }
    button { cursor: pointer; }
    #status { margin-top: 1rem; min-height: 1.5em; }
    .note { color: #4b5563; }
  </style>
</head>
<body>
  <main>
    <h1>Login Attempt Control Demo</h1>
    <p id="intro">Create an in-memory demo account. Three failed sign-in attempts trigger a 30-second lockout.</p>
    <form id="setup-form">
      <label>New username <input name="username" autocomplete="username" required maxlength="128"></label>
      <label>New password <input name="password" type="password" autocomplete="new-password" required maxlength="1024"></label>
      <label>Confirm password <input name="confirmation" type="password" autocomplete="new-password" required maxlength="1024"></label>
      <button type="submit">Create demo account</button>
    </form>
    <form id="login-form" hidden>
      <label>Username <input name="username" autocomplete="username" required maxlength="128"></label>
      <label>Password <input name="password" type="password" autocomplete="current-password" required maxlength="1024"></label>
      <button type="submit">Sign in</button>
    </form>
    <p id="status" role="status" aria-live="polite"></p>
    <p class="note">This demo listens only on this computer. Account data is held in memory and cleared when the server stops. Do not use a real password.</p>
  </main>
  <script>
    const setupForm = document.querySelector("#setup-form");
    const loginForm = document.querySelector("#login-form");
    const status = document.querySelector("#status");
    const intro = document.querySelector("#intro");
    let lockTimer;
    async function send(path, payload) {
      const response = await fetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Request failed.");
      return data;
    }
    setupForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const fields = setupForm.elements;
      if (fields.password.value !== fields.confirmation.value) {
        status.textContent = "Passwords do not match.";
        return;
      }
      try {
        await send("/api/setup", {
          username: fields.username.value,
          password: fields.password.value
        });
        setupForm.reset();
        setupForm.hidden = true;
        loginForm.hidden = false;
        intro.textContent = "Demo account created. Sign in below.";
        status.textContent = "Account ready.";
      } catch (error) {
        status.textContent = error.message;
      }
    });
    loginForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const fields = loginForm.elements;
      try {
        const data = await send("/api/login", {
          username: fields.username.value,
          password: fields.password.value
        });
        fields.password.value = "";
        if (data.authenticated) {
          status.textContent = "Login successful.";
        } else if (data.locked) {
          let remaining = data.retry_after;
          status.textContent = `Access temporarily locked. Try again in ${remaining} seconds.`;
          clearInterval(lockTimer);
          lockTimer = setInterval(() => {
            remaining -= 1;
            if (remaining <= 0) {
              clearInterval(lockTimer);
              status.textContent = "Lockout expired. You may try signing in again.";
            } else {
              status.textContent = `Access temporarily locked. Try again in ${remaining} seconds.`;
            }
          }, 1000);
        } else {
          status.textContent = `Invalid username or password. ${data.remaining_attempts} attempt(s) remaining.`;
        }
      } catch (error) {
        status.textContent = error.message;
      }
    });
  </script>
</body>
</html>"""


class LoginWebState:
    def __init__(self) -> None:
        self.controller: LoginAttemptController | None = None
        self.lock = Lock()

    def setup(self, username: str, password: str) -> bool:
        with self.lock:
            if self.controller is not None:
                return False
            self.controller = LoginAttemptController(username, password)
            return True

    def authenticate(self, username: str, password: str) -> LoginResult | None:
        with self.lock:
            if self.controller is None:
                return None
            return self.controller.authenticate(username, password)


class LoginWebHandler(BaseHTTPRequestHandler):
    def __init__(self, *args: object, state: LoginWebState, **kwargs: object) -> None:
        self.state = state
        super().__init__(*args, **kwargs)

    def do_GET(self) -> None:
        if self.path != "/":
            self.send_error(404, "Page not found")
            return
        page = PAGE.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(page)

    def do_POST(self) -> None:
        if self.path not in ("/api/setup", "/api/login"):
            self.send_error(404, "Endpoint not found")
            return
        content_length = self.headers.get("Content-Length", "")
        if not content_length.isdecimal() or not 1 <= int(content_length) <= 8192:
            self._send_json(400, {"error": "Request body must be between 1 and 8192 bytes."})
            return
        if self.headers.get_content_type() != "application/json":
            self._send_json(415, {"error": "Content-Type must be application/json."})
            return
        try:
            payload = json.loads(self.rfile.read(int(content_length)))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_json(400, {"error": "Request body must be valid JSON."})
            return
        if not isinstance(payload, dict):
            self._send_json(400, {"error": "Request body must be a JSON object."})
            return

        username = payload.get("username")
        password = payload.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            self._send_json(400, {"error": "Username and password must be strings."})
            return
        if not username.strip() or len(username) > 128 or not password or len(password) > 1024:
            self._send_json(400, {"error": "Username/password is empty or exceeds the allowed length."})
            return

        if self.path == "/api/setup":
            if not self.state.setup(username.strip(), password):
                self._send_json(409, {"error": "A demo account has already been created for this server run."})
                return
            self._send_json(200, {"created": True})
            return

        result = self.state.authenticate(username.strip(), password)
        if result is None:
            self._send_json(409, {"error": "Create a demo account before signing in."})
            return
        self._send_json(
            200,
            {
                "authenticated": result.authenticated,
                "locked": result.locked,
                "remaining_attempts": result.remaining_attempts,
                "retry_after": result.retry_after,
            },
        )

    def _send_json(self, status_code: int, payload: dict[str, object]) -> None:
        response = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(response)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, format: str, *args: object) -> None:
        return


def run_web_server(port: int) -> None:
    if not 1 <= port <= 65535:
        raise ValueError("Web server port must be between 1 and 65535.")
    state = LoginWebState()
    handler = partial(LoginWebHandler, state=state)
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    print(f"Login attempt control demo is running at http://127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the login attempt control demo.")
    parser.add_argument("--web", action="store_true", help="serve the local HTML login demo")
    parser.add_argument("--web-port", type=int, default=8769, help="web server port (default: 8769)")
    args = parser.parse_args()
    if args.web:
        run_web_server(args.web_port)
        return

    print("Demo login setup (credentials are held in memory for this run only).")
    username = input("Create username: ").strip()
    if not username:
        raise SystemExit("Username must not be empty.")

    password = getpass.getpass("Create password: ")
    if not password:
        raise SystemExit("Password must not be empty.")
    if password != getpass.getpass("Confirm password: "):
        raise SystemExit("Passwords do not match.")

    controller = LoginAttemptController(username, password)
    print(
        f"\nSign in below. {MAX_FAILED_ATTEMPTS} failed attempts trigger "
        f"a {LOCKOUT_SECONDS}-second lockout."
    )
    while True:
        attempted_username = input("Username: ").strip()
        attempted_password = getpass.getpass("Password: ")
        result = controller.authenticate(attempted_username, attempted_password)

        if result.authenticated:
            print("Login successful.")
            return
        if result.locked:
            print(f"Access temporarily locked. Try again in {result.retry_after} seconds.")
            time.sleep(result.retry_after)
            print("Lockout expired. You may try signing in again.")
        else:
            print(
                "Invalid username or password. "
                f"{result.remaining_attempts} attempt(s) remaining."
            )


if __name__ == "__main__":
    main()