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
2. Allow a few minutes on the first run for dependency installation, the frontend build, and model training. Package installation requires internet access.
3. When Nexora opens at [127.0.0.1:8000](http://127.0.0.1:8000/), select **Create an account** and use a password of at least 12 characters. Existing launcher accounts can still **Log In**. Keep the launcher window open while you use the app. Press **Ctrl+C** there to stop it.

Later launches reuse your account, installed dependencies, and trained model files. The launcher rebuilds the frontend when its inputs change. **Remember me** keeps the browser cookie for up to seven days while the server stays running. A server restart expires the session, and you can sign in again with the same password.

If Nexora was already running when you updated it, stop the old server and reopen `run.bat` to load signup.

For a hosted demo, follow [Deploy on a Linux server](#deploy-on-a-linux-server).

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

The local app stores events, incidents, and browser-created accounts in `nexora.db`. Accounts store salted password hashes. Earlier launcher-created accounts still use `data/local/account.json`. Git ignores local account data, databases, dependencies, raw datasets, and generated model artifacts. Run one application process for the event pipeline and browser sessions.

<details>
<summary>Manual Windows setup and frontend development</summary>

Run these commands in the folder containing `frontend/` and `requirements.txt`.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m detection.train_baseline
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
<summary>Try Docker Compose on your laptop</summary>

Copy `.env.example` to `.env`. Set `POSTGRES_PASSWORD` to a long random alphanumeric password and set `SIGNUP_INVITE_CODE` to a different random alphanumeric value (24–128 characters). Leave `PUBLIC_ORIGIN` empty.

```powershell
docker compose up -d --build --wait
```

Open [127.0.0.1:8000](http://127.0.0.1:8000/) and select **Create an account**. Enter the invite code during signup. PostgreSQL stores the new accounts, events, and incidents in a named volume.

</details>

## Deploy on a Linux server

This setup serves one shared simulation workspace over HTTPS. Every member can view the same events and incidents and run the built-in demo scenarios. Share the invite code with the people you want to admit.

1. **Prepare the server.** Use a Linux server with a public IP, and point a domain or subdomain such as `nexora.example.com` to it. Install [Docker Engine with Compose](https://docs.docker.com/engine/install/ubuntu/) and [Caddy](https://caddyserver.com/docs/install). Allow inbound HTTP and HTTPS on ports 80 and 443, plus your SSH port. Compose publishes Nexora on `127.0.0.1:8000`. PostgreSQL stays on the Compose network.

2. **Copy the project and configure it.** Clone your GitHub repository after publishing the signup changes, or copy the updated workspace to the server. Run these commands from the project root to make a private environment file.

   ```bash
   umask 077
   cp .env.example .env
   openssl rand -hex 32
   openssl rand -hex 24
   nano .env
   ```

   Set `POSTGRES_PASSWORD` to the first generated value, `SIGNUP_INVITE_CODE` to the second, and `PUBLIC_ORIGIN=https://nexora.example.com` to your actual HTTPS address. Keep the database password private. Share only the invite code.

3. **Build and start Nexora.**

   ```bash
   docker compose up -d --build --wait
   docker compose ps
   curl --fail http://127.0.0.1:8000/api/health
   ```

   If startup fails, inspect `docker compose logs --tail=100 app db`.

4. **Connect Caddy.** Add this site block to `/etc/caddy/Caddyfile` using the same domain as `PUBLIC_ORIGIN`.

   ```caddyfile
   nexora.example.com {
       reverse_proxy 127.0.0.1:8000
   }
   ```

   ```bash
   sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
   sudo systemctl reload caddy
   curl --fail https://nexora.example.com/api/health
   ```

   Caddy provisions HTTPS and forwards the live WebSocket connection. If you enable per-client proxy forwarding, set `FORWARDED_ALLOW_IPS` in `.env` to the trusted proxy peer IP as seen by the app container, then run `docker compose up -d app`. Otherwise, users behind the proxy can share a rate-limit bucket. [Caddy HTTPS setup](https://caddyserver.com/docs/quick-starts/https) · [Uvicorn proxy settings](https://www.uvicorn.org/settings/#http)

5. **Check the user flow.** Open your HTTPS address, select **Create an account**, enter the invite code, and confirm the dashboard says **Event stream connected**. Sign out, then log in with the same credentials. Once everyone has registered, clear `SIGNUP_INVITE_CODE` and run `docker compose up -d app` to close registration. Existing accounts can still sign in.

### Maintain the deployment

- Back up PostgreSQL from the project root with `(umask 077; docker compose exec -T db pg_dump -U nexora -d nexora -Fc > "$HOME/nexora-backup.dump")`. The dump includes browser-created accounts and event history. If you retained earlier launcher accounts, back up the `localaccount` volume separately.
- After updating the project files, use `docker compose up -d --build --wait` to rebuild and redeploy. Keep the named volumes so accounts and history survive updates.
- To reset a browser-created password, run `docker compose exec app python -m backend.app.local_account --reset-user analyst@example.com` and then `docker compose restart app` to expire sessions. On Windows, use `.\.venv\Scripts\python.exe -m backend.app.local_account --reset-user analyst@example.com` and restart Nexora.

### Common setup issues

| Symptom | What to do |
| --- | --- |
| You forgot a launcher-created password | Stop Nexora, run `.\run.bat --reset-account` in PowerShell, and start it again. For a browser-created account, use the reset command under **Maintain the deployment**. |
| npm reports `ENOENT` for `package.json` | Run `npm ci --prefix frontend` from the project root. |
| `npm ci` reports a missing lockfile entry | Update an older checkout to get the current [frontend lockfile](frontend/package-lock.json). |
| Port 8000 is busy | Close the app using the port or start Uvicorn manually on another port and open that address. |

For a walkthrough with your examiner, see the [viva guide](docs/project/VIVA_GUIDE.md), [architecture diagrams](docs/architecture/diagrams/), and [manual test cases](docs/testing/Nexora_Test_Cases.docx).
