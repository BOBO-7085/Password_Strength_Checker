"""Flag common phishing and email-safety warning signs using local heuristics."""

import argparse
import json
import re
import sys
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


URL_PATTERN = re.compile(r"""(?i)\b(?:https?://|www\.)[^\s<>"']+""")
URGENCY_PATTERNS = (
    re.compile(r"\b(?:act|respond|verify|pay|confirm)\s+(?:immediately|now|today)\b", re.I),
    re.compile(r"\b(?:urgent|immediate action|required urgently|final warning)\b", re.I),
    re.compile(r"\bwithin\s+\d+\s+(?:hours?|minutes?)\b", re.I),
    re.compile(r"\baccount\s+(?:will be|has been)\s+(?:suspended|closed|locked)\b", re.I),
)
SENSITIVE_PATTERNS = (
    re.compile(r"\b(?:password|passcode|login credentials)\b", re.I),
    re.compile(r"\b(?:one[- ]time code|verification code|security code|OTP)\b", re.I),
    re.compile(r"\b(?:credit|debit) card number\b|\bCVV\b", re.I),
    re.compile(r"\b(?:social security|social insurance) number\b|\bSSN\b", re.I),
    re.compile(r"\b(?:bank account|routing number|private key)\b", re.I),
)
SHORTENER_DOMAINS = {
    "bit.ly",
    "t.co",
    "tinyurl.com",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
}


@dataclass(frozen=True)
class Finding:
    category: str
    description: str
    points: int


@dataclass(frozen=True)
class EmailRisk:
    level: str
    score: int
    findings: tuple[Finding, ...]
    links: tuple[str, ...]


PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Email Safety Analyzer</title>
  <style>
    :root { color-scheme: light; font: 16px system-ui, sans-serif; color: #172033; background: #f4f6fb; }
    body { max-width: 48rem; margin: 3rem auto; padding: 0 1rem; }
    main { background: white; padding: 1.5rem; border-radius: 12px; box-shadow: 0 4px 20px #17203314; }
    label { display: block; font-weight: 600; margin-bottom: .5rem; }
    textarea { box-sizing: border-box; width: 100%; min-height: 12rem; padding: .8rem; font: inherit; }
    button { margin-top: .75rem; padding: .65rem 1rem; font: inherit; cursor: pointer; }
    #result { margin-top: 1.5rem; }
    .risk { font-size: 1.2rem; font-weight: 700; }
    .note { color: #4b5563; }
  </style>
</head>
<body>
  <main>
    <h1>Email Safety Analyzer</h1>
    <p>Paste email content to check for common phishing warning signs. Content is processed locally and not saved.</p>
    <form id="scan-form">
      <label for="email">Email content</label>
      <textarea id="email" name="email" maxlength="50000" required></textarea>
      <button type="submit">Analyze email</button>
    </form>
    <section id="result" aria-live="polite"></section>
    <p class="note">This heuristic scan can miss threats or flag legitimate messages. Do not follow links or share sensitive data based only on this result.</p>
  </main>
  <script>
    const form = document.querySelector("#scan-form");
    const output = document.querySelector("#result");
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      output.replaceChildren();
      const progress = document.createElement("p");
      progress.textContent = "Analyzing...";
      output.append(progress);
      try {
        const response = await fetch("/api/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ content: form.elements.email.value })
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "Request failed");
        output.replaceChildren();
        const risk = document.createElement("p");
        risk.className = "risk";
        risk.textContent = `Risk: ${data.level} (score ${data.score})`;
        output.append(risk);
        const heading = document.createElement("h2");
        heading.textContent = "Findings";
        output.append(heading);
        if (data.findings.length) {
          const list = document.createElement("ul");
          for (const finding of data.findings) {
            const item = document.createElement("li");
            item.textContent = `${finding.category}: ${finding.description}`;
            list.append(item);
          }
          output.append(list);
        } else {
          const none = document.createElement("p");
          none.textContent = "No matching warning signs were found.";
          output.append(none);
        }
        if (data.links.length) {
          const linksHeading = document.createElement("h2");
          linksHeading.textContent = "Links found (not opened or verified)";
          output.append(linksHeading);
          const linksList = document.createElement("ul");
          for (const link of data.links) {
            const item = document.createElement("li");
            item.textContent = link;
            linksList.append(item);
          }
          output.append(linksList);
        }
      } catch (error) {
        output.replaceChildren();
        const message = document.createElement("p");
        message.textContent = error.message;
        output.append(message);
      }
    });
  </script>
</body>
</html>"""


def analyze_email(content: str) -> EmailRisk:
    """Return heuristic warning signs found in email content; no links are opened."""
    findings: list[Finding] = []

    urgency_matches = sum(bool(pattern.search(content)) for pattern in URGENCY_PATTERNS)
    if urgency_matches:
        findings.append(
            Finding(
                "Urgency",
                "Uses urgent language or a time pressure to prompt quick action.",
                min(urgency_matches * 2, 4),
            )
        )

    sensitive_matches = sum(bool(pattern.search(content)) for pattern in SENSITIVE_PATTERNS)
    if sensitive_matches:
        findings.append(
            Finding(
                "Sensitive information",
                "Mentions requesting credentials, verification codes, or financial/personal data.",
                min(sensitive_matches * 3, 6),
            )
        )

    links = tuple(match.rstrip(".,;:!?)]]}") for match in URL_PATTERN.findall(content))
    if links:
        findings.append(
            Finding(
                "Unverified links",
                "Contains links that cannot be verified from the message content alone.",
                min(len(links), 2),
            )
        )
        suspicious_links = []
        for link in links:
            normalized = link.lower()
            domain = re.sub(r"(?i)^https?://", "", normalized).split("/", 1)[0].split(":", 1)[0]
            if normalized.startswith("www."):
                domain = domain.split("/", 1)[0].split(":", 1)[0]
            if (
                normalized.startswith("http://")
                or domain in SHORTENER_DOMAINS
                or re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", domain)
            ):
                suspicious_links.append(link)
        if suspicious_links:
            findings.append(
                Finding(
                    "Suspicious link format",
                    "Contains a non-encrypted, shortened, or IP-address link; inspect it without opening.",
                    2,
                )
            )

    score = sum(finding.points for finding in findings)
    if score >= 6:
        level = "High"
    elif score >= 3:
        level = "Medium"
    elif score:
        level = "Low"
    else:
        level = "No obvious warning signs"
    return EmailRisk(level, score, tuple(findings), links)


class EmailAnalyzerHandler(BaseHTTPRequestHandler):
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
        if self.path != "/api/analyze":
            self.send_error(404, "Endpoint not found")
            return
        content_length = self.headers.get("Content-Length", "")
        if not content_length.isdecimal() or not 1 <= int(content_length) <= 200_000:
            self._send_json(400, {"error": "Request body must be between 1 and 200000 bytes"})
            return
        if self.headers.get_content_type() != "application/json":
            self._send_json(415, {"error": "Content-Type must be application/json"})
            return
        try:
            payload = json.loads(self.rfile.read(int(content_length)))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_json(400, {"error": "Request body must be valid JSON"})
            return
        if not isinstance(payload, dict) or not isinstance(payload.get("content"), str):
            self._send_json(400, {"error": "JSON must contain an email content string"})
            return
        content = payload["content"]
        if not content.strip():
            self._send_json(400, {"error": "Email content must not be empty"})
            return
        if len(content) > 50_000:
            self._send_json(400, {"error": "Email content must be at most 50000 characters"})
            return

        result = analyze_email(content)
        response = {
            "level": result.level,
            "score": result.score,
            "findings": [
                {"category": finding.category, "description": finding.description}
                for finding in result.findings
            ],
            "links": result.links,
        }
        self._send_json(200, response)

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
    server = ThreadingHTTPServer(("127.0.0.1", port), EmailAnalyzerHandler)
    print(f"Email safety analyzer is running at http://127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Scan email text for common phishing and safety warning signs."
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--file", type=Path, help="read email content from a UTF-8 text file")
    source.add_argument("--text", help="email content to scan directly")
    parser.add_argument("--web", action="store_true", help="serve the local HTML analyzer")
    parser.add_argument("--web-port", type=int, default=8767, help="web server port (default: 8767)")
    args = parser.parse_args()

    if args.web:
        if args.file is not None or args.text is not None:
            parser.error("--file and --text cannot be used with --web")
        run_web_server(args.web_port)
        return

    if args.text is not None:
        content = args.text
    elif args.file is not None:
        try:
            content = args.file.read_text(encoding="utf-8")
        except OSError as error:
            parser.error(f"cannot read {args.file}: {error}")
    elif not sys.stdin.isatty():
        content = sys.stdin.read()
    else:
        parser.error("provide --text, --file, or pipe email content to stdin")

    if not content.strip():
        parser.error("email content is empty")

    result = analyze_email(content)
    print(f"Risk: {result.level} (score {result.score})")
    if result.findings:
        print("Findings:")
        for finding in result.findings:
            print(f"- {finding.category}: {finding.description}")
    else:
        print("No matching warning signs were found.")
    if result.links:
        print("Links found (not opened or verified):")
        for link in result.links:
            print(f"- {link}")
    print("This heuristic scan can miss threats or flag legitimate messages; verify through trusted channels.")


if __name__ == "__main__":
    main()