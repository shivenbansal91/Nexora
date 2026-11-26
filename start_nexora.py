"""Local one-click startup, launched by run.bat."""
from __future__ import annotations

import json
import hashlib
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path
from backend.app.local_account import ACCOUNT_PATH, main as setup_account

ROOT = Path(__file__).resolve().parent
URL = 'http://127.0.0.1:8000'
# Localhost must not be sent through a configured HTTP proxy.
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def get_json(path):
    try:
        with HTTP.open(URL + path, timeout=1) as response:
            data = json.load(response)
            return data if isinstance(data, dict) else {}
    except (OSError, urllib.error.URLError, ValueError):
        return {}


def is_ready():
    return (get_json('/api').get('name') == 'Nexora Security Monitoring API'
            and get_json('/api/health').get('status') == 'ok')


def prepare_frontend():
    frontend = ROOT / 'frontend'
    index = frontend / 'dist' / 'index.html'
    inputs = [frontend / 'index.html', *frontend.glob('*.json'), *frontend.glob('*.ts'),
              *(frontend / 'src').rglob('*')]
    if index.is_file() and (frontend / 'dist' / 'assets').is_dir() and all(
        path.stat().st_mtime <= index.stat().st_mtime for path in inputs if path.is_file()
    ):
        return
    npm = shutil.which('npm.cmd' if sys.platform == 'win32' else 'npm')
    if not npm:
        raise RuntimeError('Install Node.js 24, then reopen run.bat.')
    if not (frontend / 'package.json').is_file() or not (frontend / 'package-lock.json').is_file():
        raise RuntimeError('Frontend setup files are missing. Use a complete clone of the repository.')
    dependencies = frontend / 'node_modules'
    stamp = dependencies / '.nexora-lock'
    digest = hashlib.sha256((frontend / 'package-lock.json').read_bytes()).hexdigest()
    if not stamp.is_file() or stamp.read_text() != digest or not (dependencies / 'vite' / 'package.json').is_file():
        print('Installing frontend dependencies...', flush=True)
        subprocess.run([npm, 'ci', '--no-audit', '--no-fund'], cwd=frontend, check=True)
        stamp.write_text(digest)
    print('Building the dashboard...', flush=True)
    subprocess.run([npm, 'run', 'build'], cwd=frontend, check=True)


def prepare_backend() -> str:
    environment = ROOT / '.venv'
    python = environment / ('Scripts/python.exe' if sys.platform == 'win32' else 'bin/python')
    if not python.is_file():
        print('Creating the Python environment...', flush=True)
        subprocess.run([sys.executable, '-m', 'venv', str(environment)], cwd=ROOT, check=True)
    stamp = environment / '.nexora-requirements'
    digest = hashlib.sha256((ROOT / 'requirements.txt').read_bytes()).hexdigest()
    if not stamp.is_file() or stamp.read_text() != digest:
        print('Installing Python dependencies...', flush=True)
        subprocess.run([str(python), '-m', 'pip', 'install', '-r', 'requirements.txt'], cwd=ROOT, check=True)
        stamp.write_text(digest)
    models = ROOT / 'detection' / 'models'
    if not all((models / name).is_file() for name in ('isoforest.joblib', 'isoforest_norm.json')):
        print('Training the application model...', flush=True)
        subprocess.run([str(python), '-m', 'detection.train_baseline'], cwd=ROOT, check=True)
    return str(python)


def wait_until_ready(process, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError('The server stopped during startup. Check the error above; install Python dependencies with: python -m pip install -r requirements.txt')
        if is_ready():
            return
        time.sleep(.3)
    raise RuntimeError('The server did not become healthy within 60 seconds. Check its startup messages above.')


def main():
    process = None
    try:
        if sys.argv[1:] == ['--reset-account']:
            setup_account()
            return 0
        if is_ready():
            if 'authenticated' not in get_json('/api/auth/session'):
                raise RuntimeError('An earlier Nexora server is running. Stop it and reopen run.bat to load the sign-in page.')
            print('Nexora is already running. Opening the dashboard.', flush=True)
            webbrowser.open(URL + '/')
            return 0
        # Never stop or reuse an unrelated service occupying the port.
        with socket.socket() as probe:
            try:
                probe.bind(('127.0.0.1', 8000))
            except OSError as error:
                raise RuntimeError('Port 8000 is in use, but a healthy Nexora server was not found. Close the conflicting server and try again.') from error
        if not ACCOUNT_PATH.is_file():
            setup_account()
        prepare_frontend()
        python = prepare_backend()
        print('Starting Nexora. Keep this window open. Press Ctrl+C to stop.', flush=True)
        process = subprocess.Popen([python, '-m', 'uvicorn', 'backend.app.main:app',
                                    '--host', '127.0.0.1', '--port', '8000'], cwd=ROOT)
        wait_until_ready(process)
        print(f'Nexora: {URL}/', flush=True)
        if not webbrowser.open(URL + '/'):
            print('Open the address above in your browser.', flush=True)
        return process.wait()
    except KeyboardInterrupt:
        print('\nStopping Nexora...', flush=True)
        return 0
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f'\n{error}', file=sys.stderr)
        return 1
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


if __name__ == '__main__':
    raise SystemExit(main())
