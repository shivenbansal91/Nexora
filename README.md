# Nexora

Nexora is a local security monitoring workspace that scores simulated application events, correlates related activity, and presents the evidence behind suspected incidents. The dashboard streams events and incidents as the backend processes them.

## Start on Windows

1. Install **Python 3.12 or 3.13** and **Node.js 24**, including npm. Open a new terminal after installing them so the updated `PATH` is available.
2. Clone the repository and double-click **`run.bat`** in the project root. `Start Nexora.bat` opens the same launcher.
3. On the first run, enter an email and a password of at least 12 characters in the terminal. The launcher creates `.venv`, installs dependencies, builds the frontend, and trains the application model when its artifacts are missing. The first run needs internet access for package installation and can take a few minutes.
4. Sign in when the browser opens at [127.0.0.1:8000](http://127.0.0.1:8000/). Keep the terminal open while using Nexora. Press **Ctrl+C** to stop it.

Use the **Remember me** option to keep the cookie for up to seven days across browser restarts while the server stays running. Restarting the server ends its sessions. To reset the local account, stop Nexora, open PowerShell at the project root, and run `./run.bat --reset-account`. Start it again after setting the new password.

### Manual setup and development

Run these commands in the folder containing `frontend/` and `requirements.txt`.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m detection.train_baseline
.\.venv\Scripts\python.exe -m backend.app.local_account
npm ci --prefix frontend
npm run build --prefix frontend
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

For frontend development, leave Uvicorn running and execute `npm run dev --prefix frontend` in another terminal. Open the URL Vite prints. Vite proxies `/api` and `/ws` through the same browser origin so the session cookie works with both HTTP and the event stream.

If npm reports `ENOENT` for `package.json`, check the working directory and use `--prefix frontend`. If `npm ci` reports a missing package on an older clone, update the clone to get the repaired `frontend/package-lock.json`. The optional `@emnapi/wasi-threads` pin keeps Tailwind's bundled dependency resolvable by npm 11. If port 8000 is occupied by another service, stop that service or run Nexora manually on a different port and open that server's URL.

## How Nexora works

```text
Simulator → event window → anomaly scoring and detection rules
          → correlation templates → SQLite/Postgres → REST and WebSocket → dashboard
```

Isolation Forest scores unusual application events. Rules flag supported patterns, and correlation templates use timestamps, accounts, sessions and addresses to assemble the evidence. The interface presents suspected incidents for review and shows response recommendations.

| Simulation | Evidence Nexora links |
| --- | --- |
| Brute force | Five failed logins within 120 seconds for one account across IPs and sessions. A later login and same-session access can form a compromise chain. |
| Port scan | Attempts to at least 15 distinct host/port destinations from one source IP within 60 seconds. |
| API abuse | At least 25 API calls from a source IP in a 30-second window. |
| Data exfiltration | A login, a large database read, and a bulk download in the same session. |

To demonstrate the workflow, open **Overview → Inject Attack**, select a simulation and inspect the resulting **Correlation** graph or **Incidents** record. The simulation generates records for the app. **Analytics** separates the application model's synthetic evaluation, the offline CICIDS flow benchmark and the correlation scenario checks.

## Repository layout

```text
backend/        FastAPI application, local sign-in, storage and live event delivery
frontend/       React dashboard and sign-in page, with its own npm manifest and lockfile
detection/      Feature extraction, training and offline evaluation
correlation/    Incident templates, matching and risk scoring
p2-pipeline/    Event schema and simulator
data/           Local account, raw dataset directory and benchmark artifacts
notebooks/      Exploratory data analysis
tests/          Python and frontend regression checks
docs/           Architecture diagrams, engineering notes, project files and test cases
run.bat        Windows entry point
```

Local telemetry is stored in `nexora.db`. The account email and salted password hash are stored in `data/local/account.json`. Git ignores those files, raw datasets, the Python environment, `node_modules`, the frontend build and generated model artifacts. Each clone creates its own local state. One application process owns the event pipeline and active sessions.

## Verify changes

```powershell
.\.venv\Scripts\python.exe -m pip install pytest httpx
.\.venv\Scripts\python.exe -m pytest -q
npm run lint --prefix frontend
npm run build --prefix frontend
node tests/test_panel_dismissal.mjs
node tests/test_event_display.mjs
node tests/test_live_snapshot.mjs
```

## Run with Docker Compose

Copy `.env.example` to `.env` and set `POSTGRES_PASSWORD` to a long URL-safe password. Docker builds the frontend and trains the application models. Create the account in the shared volume before opening the workspace.

```powershell
docker compose build app
docker compose run --rm --no-deps app python -m backend.app.local_account
docker compose up -d
```

Open [127.0.0.1:8000](http://127.0.0.1:8000/). Compose keeps PostgreSQL and the account file in named volumes. The local account and in-process sessions are intended for the local demo.

See the [ML upgrade notes](docs/engineering/ML_UPGRADE.md), [engineering audit](docs/engineering/AUDIT.md), [viva guide](docs/project/VIVA_GUIDE.md) and [manual test cases](docs/testing/Nexora_Test_Cases.docx) for evaluation details and demonstration material.
