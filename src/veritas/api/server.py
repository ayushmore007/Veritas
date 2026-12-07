"""`veritas-api` — run the backend (website + REST API)."""

from __future__ import annotations

import argparse
import logging
import webbrowser

LOOPBACK = ("127.0.0.1", "::1", "localhost")


def main(argv: list[str] | None = None) -> int:
    import os

    import uvicorn

    from veritas.api.security import configured_key, public_demo

    parser = argparse.ArgumentParser(prog="veritas-api", description="Run the Veritas backend")
    parser.add_argument("--host", default="127.0.0.1", help="interface to bind (default: loopback only)")
    # Hosting platforms (Render, Railway, Heroku) assign the port through $PORT.
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8000")))
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    log = logging.getLogger("veritas.api")

    exposed = args.host not in LOOPBACK
    if exposed and configured_key() is None and not public_demo():
        # Without a key the API only answers loopback clients, so binding wide would be pointless
        # and a phone could not use it. Fail loudly instead of starting something that looks up.
        parser.error(
            "Binding to a non-loopback address needs VERITAS_API_KEY set "
            '(e.g. export VERITAS_API_KEY="$(openssl rand -hex 24)"), or VERITAS_PUBLIC_DEMO=1 for a '
            "hosted demo that serves only the read-only and simulation routes without a key."
        )
    url = f"http://{'localhost' if not exposed else args.host}:{args.port}"
    print("=" * 72)
    print("  VERITAS SENTINEL — backend")
    print(f"  Website:   {url}")
    print(f"  API docs:  {url}/docs")
    auth = "X-API-Key required" if configured_key() else "loopback clients only"
    if public_demo():
        auth = "public demo (read-only and simulation routes open); other routes: " + auth
    print(f"  Auth:      {auth}")
    print("=" * 72)
    if exposed:
        log.warning("Listening on %s: use HTTPS (reverse proxy) when the network is not trusted.", args.host)
    if not args.no_browser and not exposed:
        webbrowser.open(url)
    # Behind a hosting proxy the peer is the proxy; take the visitor's address from X-Forwarded-For
    # so per-visitor rate limits do not collapse into one shared bucket.
    uvicorn.run(
        "veritas.api.app:app", host=args.host, port=args.port, log_level="info",
        proxy_headers=public_demo(), forwarded_allow_ips="*" if public_demo() else None,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
