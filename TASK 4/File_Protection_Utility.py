"""Encrypt and decrypt files with password-derived AES-GCM encryption."""

import argparse
import base64
import getpass
import json
import secrets
import sys
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
except ImportError:
    print(
        "Missing dependency: install the packages listed in TASK 4/requirements.txt.",
        file=sys.stderr,
    )
    raise SystemExit(2)


MAGIC = b"FPV1"
SALT_LENGTH = 16
NONCE_LENGTH = 12
KEY_LENGTH = 32
MAX_WEB_FILE_SIZE = 8 * 1024 * 1024


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive an AES-256 key from a password using scrypt."""
    return Scrypt(salt=salt, length=KEY_LENGTH, n=2**15, r=8, p=1).derive(
        password.encode("utf-8")
    )


def encrypt_file(source: Path, destination: Path, password: str, overwrite: bool = False) -> None:
    """Encrypt a file and write an authenticated, versioned binary container."""
    protected = encrypt_bytes(source.read_bytes(), password)
    write_output(destination, protected, overwrite)


def encrypt_bytes(plaintext: bytes, password: str) -> bytes:
    """Encrypt in-memory file content using a fresh salt and nonce."""
    salt = secrets.token_bytes(SALT_LENGTH)
    nonce = secrets.token_bytes(NONCE_LENGTH)
    header = MAGIC + salt + nonce
    ciphertext = AESGCM(derive_key(password, salt)).encrypt(nonce, plaintext, header)
    return header + ciphertext


def decrypt_file(source: Path, destination: Path, password: str, overwrite: bool = False) -> None:
    """Authenticate and decrypt a container before writing any recovered data."""
    plaintext = decrypt_bytes(source.read_bytes(), password)
    write_output(destination, plaintext, overwrite)


def decrypt_bytes(protected: bytes, password: str) -> bytes:
    """Authenticate and decrypt an in-memory protected file."""
    header_length = len(MAGIC) + SALT_LENGTH + NONCE_LENGTH
    if len(protected) < header_length + 16 or not protected.startswith(MAGIC):
        raise ValueError("File is not a valid or supported protected file.")

    salt_start = len(MAGIC)
    nonce_start = salt_start + SALT_LENGTH
    salt = protected[salt_start:nonce_start]
    nonce = protected[nonce_start:header_length]
    header = protected[:header_length]
    try:
        plaintext = AESGCM(derive_key(password, salt)).decrypt(
            nonce, protected[header_length:], header
        )
    except InvalidTag as error:
        raise ValueError(
            "Incorrect password or damaged protected file; nothing was restored."
        ) from error
    return plaintext


def write_output(destination: Path, data: bytes, overwrite: bool) -> None:
    """Write output without replacing an existing file unless explicitly requested."""
    try:
        with destination.open("wb" if overwrite else "xb") as output_file:
            output_file.write(data)
    except FileExistsError as error:
        raise FileExistsError(
            f"Output file already exists: {destination} (use --force to replace it)"
        ) from error


def default_output(source: Path, operation: str) -> Path:
    if operation == "encrypt":
        return source.with_name(source.name + ".protected")
    if source.name.endswith(".protected"):
        source_name = source.name[: -len(".protected")]
        return source.with_name(source_name + ".restored")
    return source.with_name(source.name + ".restored")


PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>File Protection Utility</title>
  <style>
    :root { color-scheme: light; font: 16px system-ui, sans-serif; color: #172033; background: #f4f6fb; }
    body { max-width: 42rem; margin: 3rem auto; padding: 0 1rem; }
    main { background: white; padding: 1.5rem; border-radius: 12px; box-shadow: 0 4px 20px #17203314; }
    label { display: grid; gap: .4rem; margin: 1rem 0; font-weight: 600; }
    input, select, button { font: inherit; padding: .65rem; }
    button { cursor: pointer; }
    .note { color: #4b5563; }
    #status { margin-top: 1rem; }
  </style>
</head>
<body>
  <main>
    <h1>File Protection Utility</h1>
    <p>Encrypt a file or restore a protected file with its password.</p>
    <form id="file-form">
      <label for="operation">Action
        <select id="operation" name="operation">
          <option value="encrypt">Protect (encrypt)</option>
          <option value="decrypt">Restore (decrypt)</option>
        </select>
      </label>
      <label for="file">File (up to 8 MB)
        <input id="file" name="file" type="file" required>
      </label>
      <label for="password">Password
        <input id="password" name="password" type="password" autocomplete="new-password" required>
      </label>
      <label id="confirm-label" for="confirm-password">Confirm password
        <input id="confirm-password" name="confirm-password" type="password" autocomplete="new-password">
      </label>
      <button id="submit" type="submit">Protect file</button>
    </form>
    <p id="status" role="status" aria-live="polite"></p>
    <p class="note">The server listens only on this computer. File data and password are processed in memory and not saved or logged. Keep your password safe; it cannot be recovered.</p>
  </main>
  <script>
    const form = document.querySelector("#file-form");
    const operation = form.elements.operation;
    const confirmLabel = document.querySelector("#confirm-label");
    const confirmPassword = form.elements["confirm-password"];
    const submit = document.querySelector("#submit");
    const status = document.querySelector("#status");
    const maxBytes = 8 * 1024 * 1024;
    operation.addEventListener("change", () => {
      const encrypting = operation.value === "encrypt";
      confirmLabel.hidden = !encrypting;
      confirmPassword.required = encrypting;
      submit.textContent = encrypting ? "Protect file" : "Restore file";
    });
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const file = form.elements.file.files[0];
      if (!file) return;
      if (file.size > maxBytes) {
        status.textContent = "File exceeds the 8 MB limit.";
        return;
      }
      if (operation.value === "encrypt" && form.elements.password.value !== confirmPassword.value) {
        status.textContent = "Passwords do not match.";
        return;
      }
      submit.disabled = true;
      status.textContent = "Processing file...";
      try {
        const bytes = new Uint8Array(await file.arrayBuffer());
        let binary = "";
        for (let offset = 0; offset < bytes.length; offset += 32768) {
          binary += String.fromCharCode(...bytes.subarray(offset, offset + 32768));
        }
        const response = await fetch("/api/process", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            operation: operation.value,
            filename: file.name,
            content: btoa(binary),
            password: form.elements.password.value,
            confirmation: confirmPassword.value
          })
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "Could not process file.");
        const raw = atob(data.content);
        const result = new Uint8Array(raw.length);
        for (let index = 0; index < raw.length; index++) result[index] = raw.charCodeAt(index);
        const download = document.createElement("a");
        download.href = URL.createObjectURL(new Blob([result], { type: "application/octet-stream" }));
        download.download = data.filename;
        download.click();
        URL.revokeObjectURL(download.href);
        status.textContent = `Done. Downloaded ${data.filename}.`;
        form.reset();
        operation.dispatchEvent(new Event("change"));
      } catch (error) {
        status.textContent = error.message;
      } finally {
        submit.disabled = false;
      }
    });
  </script>
</body>
</html>"""


class FileProtectionHandler(BaseHTTPRequestHandler):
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
        if self.path != "/api/process":
            self.send_error(404, "Endpoint not found")
            return
        content_length = self.headers.get("Content-Length", "")
        max_request_size = (MAX_WEB_FILE_SIZE * 4 // 3) + 32_768
        if not content_length.isdecimal() or not 1 <= int(content_length) <= max_request_size:
            self._send_json(400, {"error": "Request is invalid or file exceeds the 8 MB limit."})
            return
        if self.headers.get_content_type() != "application/json":
            self._send_json(415, {"error": "Content-Type must be application/json"})
            return
        try:
            payload = json.loads(self.rfile.read(int(content_length)))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_json(400, {"error": "Request body must be valid JSON"})
            return
        if not isinstance(payload, dict) or not all(
            isinstance(payload.get(key), str)
            for key in ("operation", "filename", "content", "password", "confirmation")
        ):
            self._send_json(400, {"error": "Request must include operation, filename, content, and password fields."})
            return

        operation = payload["operation"]
        password = payload["password"]
        if operation not in ("encrypt", "decrypt"):
            self._send_json(400, {"error": "Operation must be encrypt or decrypt."})
            return
        if not password:
            self._send_json(400, {"error": "Password must not be empty."})
            return
        if len(password) > 1024:
            self._send_json(400, {"error": "Password must be at most 1024 characters."})
            return
        if operation == "encrypt" and password != payload["confirmation"]:
            self._send_json(400, {"error": "Passwords do not match."})
            return
        try:
            file_bytes = base64.b64decode(payload["content"], validate=True)
            if len(file_bytes) > MAX_WEB_FILE_SIZE:
                raise ValueError("File exceeds the 8 MB limit.")
            if operation == "encrypt":
                result = encrypt_bytes(file_bytes, password)
            else:
                result = decrypt_bytes(file_bytes, password)
        except (ValueError, MemoryError) as error:
            self._send_json(400, {"error": str(error) or "File could not be processed."})
            return

        filename = Path(payload["filename"].replace("\\", "/")).name
        if not filename or filename in (".", ".."):
            filename = "file"
        if operation == "encrypt":
            output_name = filename + ".protected"
        elif filename.endswith(".protected"):
            output_name = filename[: -len(".protected")] + ".restored"
        else:
            output_name = filename + ".restored"
        self._send_json(
            200,
            {"filename": output_name, "content": base64.b64encode(result).decode("ascii")},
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
    server = ThreadingHTTPServer(("127.0.0.1", port), FileProtectionHandler)
    print(f"File protection utility is running at http://127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Protect a file with password-based authenticated encryption, or restore it."
    )
    parser.add_argument("operation", nargs="?", choices=("encrypt", "decrypt"))
    parser.add_argument("input", nargs="?", type=Path, help="file to encrypt or decrypt")
    parser.add_argument("-o", "--output", type=Path, help="output path (default derived from input)")
    parser.add_argument("--force", action="store_true", help="replace the output file if it exists")
    parser.add_argument("--web", action="store_true", help="run the local HTML file protection app")
    parser.add_argument("--web-port", type=int, default=8768, help="web server port (default: 8768)")
    args = parser.parse_args()

    if args.web:
        if args.operation is not None or args.input is not None or args.output is not None:
            parser.error("operation and input are not used with --web")
        run_web_server(args.web_port)
        return

    if args.operation is None or args.input is None:
        parser.error("operation and input are required unless --web is specified")
    source = args.input
    destination = args.output or default_output(source, args.operation)
    if not source.is_file():
        parser.error(f"input file does not exist or is not a file: {source}")
    if source.resolve() == destination.resolve():
        parser.error("input and output paths must be different")

    password = getpass.getpass("Password: ")
    if not password:
        parser.error("password must not be empty")
    if args.operation == "encrypt":
        confirmation = getpass.getpass("Confirm password: ")
        if password != confirmation:
            parser.error("passwords do not match")

    try:
        if args.operation == "encrypt":
            encrypt_file(source, destination, password, args.force)
            print(f"Protected file written to: {destination}")
        else:
            decrypt_file(source, destination, password, args.force)
            print(f"Restored file written to: {destination}")
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()