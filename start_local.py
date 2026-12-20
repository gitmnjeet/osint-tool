"""Start the prebuilt local TraceSutra web workspace. Python 3.12 recommended."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import secrets
import subprocess
import sys
import venv

ROOT = Path(__file__).resolve().parent
BACKEND = ROOT / "backend"
DIST = ROOT / "frontend" / "dist"
ENV = ROOT / ".venv"
PYTHON = ENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def run_server(port: int) -> None:
    os.chdir(BACKEND)
    sys.path.insert(0, str(BACKEND))
    try:
        import uvicorn
        from fastapi import HTTPException
        from fastapi.responses import FileResponse
        from fastapi.staticfiles import StaticFiles
        from dotenv import load_dotenv
    except ModuleNotFoundError as error:
        raise SystemExit("Run python start_local.py --setup first.") from error

    load_dotenv(BACKEND / ".env")
    if os.getenv("APP_ENV", "").lower() == "production":
        raise SystemExit("This launcher is for local development. Use a separate production configuration.")
    if os.getenv("SECRET_KEY", "") in {"", "dev-only-change-before-production", "replace-with-a-secure-random-secret-key"}:
        secret_file = ROOT / ".local-secret"
        if not secret_file.exists():
            with os.fdopen(os.open(secret_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
                stream.write(secrets.token_urlsafe(48))
        os.environ["SECRET_KEY"] = secret_file.read_text().strip()
    os.environ["ALLOWED_HOSTS"] = "localhost,127.0.0.1"
    os.environ["FRONTEND_ORIGIN"] = f"http://127.0.0.1:{port},http://localhost:{port}"

    from app.main import app

    # Replace only the development API's informational root in this process.
    app.router.routes[:] = [route for route in app.router.routes if getattr(route, "path", "") != "/"]
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="local_assets")

    @app.get("/TraceSutra-Demo.html", include_in_schema=False)
    def demo():
        return FileResponse(DIST / "TraceSutra-Demo.html", headers={"Cache-Control": "no-cache"})

    @app.get("/{path:path}", include_in_schema=False)
    def web_page(path: str):
        if path.split("/")[0] in {"api", "assets"} or "." in path:
            raise HTTPException(status_code=404)
        return FileResponse(DIST / "index.html", headers={"Cache-Control": "no-store"})

    print(f"Open http://127.0.0.1:{port} in your browser. Press Ctrl+C to stop.", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=port)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--setup", action="store_true", help="Create a local environment and install Python dependencies.")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    if not (DIST / "index.html").exists():
        raise SystemExit("Frontend build missing. Run npm ci and npm run build in frontend.")
    if args.setup:
        if not PYTHON.is_file():
            venv.EnvBuilder(with_pip=True).create(ENV)
        subprocess.run([str(PYTHON), "-m", "pip", "install", "-r", str(BACKEND / "requirements.txt")], check=True)
    if PYTHON.is_file() and Path(sys.prefix).resolve() != ENV.resolve():
        raise SystemExit(subprocess.call([str(PYTHON), str(Path(__file__).resolve()), "--port", str(args.port)]))
    run_server(args.port)
