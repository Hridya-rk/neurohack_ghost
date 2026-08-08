"""Production entrypoint — runs the whole SENTRA backend as one process.

Locally, start.ps1 opens mock_api and the gateway in separate windows on fixed ports.
A deployment gets one container and one injected $PORT, so this does the same job in a
single process: it starts mock_api on a loopback-only port, waits until it is actually
serving, then starts the gateway on $PORT pointed at it. The ordering matters — the
gateway's startup hook bootstraps real account-ownership data from the upstream, and
that call silently degrades if the upstream isn't up yet.

Both servers share one event loop. The gateway proxying to mock_api is an ordinary
await, so the loop is free to serve the upstream request while the gateway handler
waits on it.

    python serve.py

Environment:
    PORT                     public port for the gateway (default 8080)
    SENTRA_UPSTREAM_PORT     loopback port for mock_api (default 9000)
    SENTRA_ALLOWED_ORIGINS   comma-separated CORS allowlist (default "*")
    SENTRA_AUTOREPLAY        fixture to replay when a dashboard connects
"""

import asyncio
import os
import sys

import uvicorn

PORT = int(os.environ.get("PORT", "8080"))
UPSTREAM_PORT = int(os.environ.get("SENTRA_UPSTREAM_PORT", "9000"))

# gateway.py reads this at import time, so it has to be set before that import below.
os.environ.setdefault("SENTRA_UPSTREAM_URL", f"http://127.0.0.1:{UPSTREAM_PORT}")


class _UpstreamServer(uvicorn.Server):
    """uvicorn installs SIGTERM/SIGINT handlers on serve(); with two servers in one
    loop the second would clobber the first's. Only the gateway needs them — the
    upstream goes down with the process."""

    def install_signal_handlers(self) -> None:
        pass


async def main() -> None:
    from mock_api.main import app as mock_app

    upstream = _UpstreamServer(
        uvicorn.Config(
            mock_app, host="127.0.0.1", port=UPSTREAM_PORT, log_level="warning"
        )
    )
    asyncio.create_task(upstream.serve())

    print(f"[SENTRA] waiting for upstream API on 127.0.0.1:{UPSTREAM_PORT}...")
    for _ in range(300):  # 30s
        if upstream.started:
            break
        await asyncio.sleep(0.1)
    else:
        print("[SENTRA] upstream API failed to start within 30s", file=sys.stderr)
        sys.exit(1)
    print("[SENTRA] upstream API up.")

    # Imported only now so its module-level SENTRA_UPSTREAM_URL read sees the value set
    # above, and so engine warmup logs land after the upstream is confirmed healthy.
    from gateway.gateway import app as gateway_app

    gateway = uvicorn.Server(
        uvicorn.Config(gateway_app, host="0.0.0.0", port=PORT, log_level="info")
    )
    print(f"[SENTRA] starting gateway on 0.0.0.0:{PORT} (warmup takes a few seconds)")
    await gateway.serve()


if __name__ == "__main__":
    asyncio.run(main())
