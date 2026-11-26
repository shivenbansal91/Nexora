<p align="center">
  <img src="frontend/public/nexora-mark.svg" width="56" height="56" alt="">
</p>

<h1 align="center">Nexora</h1>

<p align="center">A local security monitoring lab for exploring how simulated events become incidents.</p>

<p align="center">
  <a href="#start-on-windows">Start on Windows</a> ·
  <a href="#try-a-demo">Try a demo</a> ·
  <a href="#understand-the-results">Understand the results</a> ·
  <a href="#development">Development</a>
</p>

![Nexora overview with a simulated incident, its evidence graph and the live event stream](docs/images/dashboard.jpg)

## Start on Windows

Install **Python 3.12 or 3.13** and **Node.js 24** with npm. Open a new terminal after installing them so Windows picks up the updated `PATH`.

1. Clone Nexora and double-click [run.bat](run.bat) in the project root. [Start Nexora.bat](Start%20Nexora.bat) opens the same launcher.
2. On the first run, create a local account with an email and a password of at least 12 characters. Allow a few minutes for dependency installation, the frontend build, and model training. Package installation requires internet access.
3. Sign in when Nexora opens at [127.0.0.1:8000](http://127.0.0.1:8000/). Keep the launcher window open while you use the app. Press **Ctrl+C** there to stop it.

Later launches reuse your account, installed dependencies, and trained model files. The launcher rebuilds the frontend when its inputs change. **Remember me** keeps the browser cookie for up to seven days while the server stays running. A server restart expires the session, and you can sign in again with the same password.

## Try a demo

1. Open **Overview → Inject Attack** and choose **Brute Force**, **Port Scan**, **API Abuse**, or **Data Exfiltration**. **Random Attack** picks one of these four scenarios.
2. Watch **Live Events** for records from the simulator and the detection engine’s flags.
3. Select a node in **Correlation** and choose a related event to inspect its details. Open **Investigate** to see the reconstructed timeline and suggested response.

| Scenario | Evidence you can inspect |
| --- | --- |
| Brute Force | Failed logins targeting the same account, which can span several source IPs. |
| Port Scan | Connection attempts from one source to distinct host and port destinations. |
| API Abuse | A burst of API requests linked to the same source. |
| Data Exfiltration | A login, a large database read, and a bulk download linked by session. |

## Understand the results

The local pipeline feeds simulated application events into an event window. Isolation Forest assigns anomaly scores, detection rules flag supported patterns, and correlation templates link related events using accounts, sessions, IP addresses, and timing. The app stores events and incidents and streams updates to the dashboard.

**Analytics** shows measured results with their source:

| View | What it measures |
| --- | --- |
| Real network-flow benchmark | Offline classifier and anomaly-model performance on held-out CICIDS2017 flows. |
| Live simulator activity | Events processed, flagged events, recorded incidents, and peak processing time from the local run. |
| Application model on simulated events | Anomaly-score performance on a held-out set of simulated application events. |
| Simulated correlation checks | How many of the four scenarios produced the expected incident. |

To refresh the network-flow benchmark, place the CICIDS2017 MachineLearningCVE CSVs in `data/raw/` and run the command below from the project root. The script samples up to 200,000 rows by default and writes the results to [data/processed/metrics_real.json](data/processed/metrics_real.json). Reload Analytics when the run finishes.

```powershell
.\.venv\Scripts\python.exe -m detection.benchmark_cicids --dataset cicids2017
```

## Development

| Path | Responsibility |
| --- | --- |
| [backend](backend/) | FastAPI, local sign-in, storage, and the WebSocket feed |
| [frontend](frontend/) | React workspace and sign-in page, with its own npm manifest and lockfile |
| [p2-pipeline](p2-pipeline/) | Event schema and simulator |
| [detection](detection/) | Features, model training, and offline evaluation |
| [correlation](correlation/) | Incident templates, matching, and evidence scoring |
| [tests](tests/) and [docs](docs/) | Regression checks, architecture diagrams, project reports, and test cases |

The local app stores events in `nexora.db`. The account email and salted password hash are stored in `data/local/account.json`. Git ignores local account data, databases, dependencies, raw datasets, and generated model artifacts. Run one application process for the local pipeline and its browser sessions.

<details>
<summary>Manual Windows setup and frontend development</summary>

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

With Uvicorn running, launch `npm run dev --prefix frontend` in another terminal for frontend development. Open the URL Vite prints. Vite proxies `/api` and `/ws` through the same browser origin.

</details>

<details>
<summary>Run the checks</summary>

```powershell
.\.venv\Scripts\python.exe -m pip install pytest httpx
.\.venv\Scripts\python.exe -m pytest -q
npm run lint --prefix frontend
npm run build --prefix frontend
node tests/test_panel_dismissal.mjs
node tests/test_event_display.mjs
node tests/test_live_snapshot.mjs
```

</details>

<details>
<summary>Run with Docker Compose and PostgreSQL</summary>

Copy `.env.example` to `.env` and set `POSTGRES_PASSWORD` to a long URL-safe password. Build the app, create its local account in the shared volume, and start the services.

```powershell
docker compose build app
docker compose run --rm --no-deps app python -m backend.app.local_account
docker compose up -d
```

Open [127.0.0.1:8000](http://127.0.0.1:8000/). Compose stores the PostgreSQL database and account file in named volumes.

</details>

### Common setup issues

| Symptom | What to do |
| --- | --- |
| You forgot the local password | Stop Nexora, run `.\run.bat --reset-account` in PowerShell, and start it again. |
| npm reports `ENOENT` for `package.json` | Run `npm ci --prefix frontend` from the project root. |
| `npm ci` reports a missing lockfile entry | Update an older checkout to get the current [frontend lockfile](frontend/package-lock.json). |
| Port 8000 is busy | Close the app using the port or start Uvicorn manually on another port and open that address. |

For a walkthrough with your examiner, see the [viva guide](docs/project/VIVA_GUIDE.md), [architecture diagrams](docs/architecture/diagrams/), and [manual test cases](docs/testing/Nexora_Test_Cases.docx).
