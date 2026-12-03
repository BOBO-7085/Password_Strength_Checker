"""A command-line and local web password strength checker."""

import argparse
import json
from dataclasses import asdict, dataclass
from getpass import getpass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


@dataclass(frozen=True)
class StrengthResult:
    score: int
    category: str
    feedback: tuple[str, ...]


def evaluate_password(password: str) -> StrengthResult:
    """Assess a password using length and character variety."""
    has_uppercase = any(character.isupper() for character in password)
    has_lowercase = any(character.islower() for character in password)
    has_number = any(character.isdigit() for character in password)
    has_special = any(not character.isalnum() for character in password)

    score = sum(
        (
            2 if len(password) >= 12 else 1 if len(password) >= 8 else 0,
            has_uppercase,
            has_lowercase,
            has_number,
            has_special,
        )
    )

    if score <= 2:
        category = "Weak"
    elif score <= 4:
        category = "Moderate"
    elif score == 5:
        category = "Strong"
    else:
        category = "Very strong"

    feedback = []
    if len(password) < 12:
        feedback.append("Use at least 12 characters; longer passphrases are easier to remember.")
    if not has_uppercase:
        feedback.append("Add an uppercase letter.")
    if not has_lowercase:
        feedback.append("Add a lowercase letter.")
    if not has_number:
        feedback.append("Add a number.")
    if not has_special:
        feedback.append("Add a special character, such as !, #, or %.")
    if not feedback:
        feedback.append("Good mix of length and character types. Avoid reusing this password.")

    return StrengthResult(score=score, category=category, feedback=tuple(feedback))


def main() -> None:
    parser = argparse.ArgumentParser(description="Check password strength.")
    parser.add_argument(
        "--web",
        action="store_true",
        help="start the browser-based checker on localhost",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="port for the local web server (default: 8765)",
    )
    args = parser.parse_args()

    if args.web:
        run_web_server(args.port)
        return

    password = getpass("Enter a password to check (input is hidden): ")
    result = evaluate_password(password)

    print(f"\nStrength: {result.category} ({result.score}/6)")
    print("Feedback:")
    for item in result.feedback:
        print(f"- {item}")


class CheckerHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path not in ("/", "/index.html"):
            self.send_error(404, "Page not found")
            return

        page = Path(__file__).with_name("index.html").read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(page)

    def do_POST(self) -> None:
        if self.path != "/api/check":
            self.send_error(404, "Endpoint not found")
            return

        content_length = self.headers.get("Content-Length")
        if not content_length or not content_length.isdecimal():
            self.send_error(400, "A valid Content-Length is required")
            return
        length = int(content_length)
        if length < 1 or length > 4096:
            self.send_error(400, "Request body must be between 1 and 4096 bytes")
            return
        if self.headers.get_content_type() != "application/json":
            self.send_error(415, "Content-Type must be application/json")
            return

        try:
            payload = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_error(400, "Request body must be valid JSON")
            return
        if not isinstance(payload, dict) or not isinstance(payload.get("password"), str):
            self.send_error(400, "JSON must contain a password string")
            return

        response = json.dumps(asdict(evaluate_password(payload["password"]))).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(response)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, format: str, *args: object) -> None:
        # Do not log request details while handling password checks.
        return


def run_web_server(port: int) -> None:
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")

    server = HTTPServer(("127.0.0.1", port), CheckerHandler)
    print(f"Password checker is running at http://127.0.0.1:{port}")
    print("Press Ctrl+C to stop the server.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()