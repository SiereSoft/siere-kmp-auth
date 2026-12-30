"""Loopback-only server for the Kotlin/Wasm distribution. Keep OIDC queries out of logs."""

from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Handler(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        # The default request log includes the authorization code and state.
        pass


if __name__ == "__main__":
    root = Path(__file__).parent / "build/dist/wasmJs/productionExecutable"
    if not (root / "oidc-callback.html").is_file():
        raise SystemExit("Run ./gradlew :sample:wasmJsBrowserDistribution first.")
    with ThreadingHTTPServer(("127.0.0.1", 8082), partial(Handler, directory=root)) as server:
        print("Serving http://127.0.0.1:8082", flush=True)
        server.serve_forever()
