# SENTRA — Go-Live Guide

One document: run it locally, record the demo video, deploy the backend to Railway,
then point the Vercel dashboard at it. Follow in order — each part assumes the
previous one is done.

---

## Part 1 — Run it locally and verify it's real

### One-time setup (skip if already done)

```bash
cd D:\hackathon\neurohack_ghost
py -m pip install -r requirements.txt
py -m simulator.generate_fixtures
cd dashboard
npm install
cd ..
```

### Start the three services (3 separate terminal windows)

**Terminal 1:**
```bash
cd D:\hackathon\neurohack_ghost
py -m uvicorn mock_api.main:app --port 9000
```

**Terminal 2** (start after Terminal 1 is confirmed healthy — the gateway bootstraps
real ownership data from mock_api at startup):
```bash
cd D:\hackathon\neurohack_ghost
py -m uvicorn gateway.gateway:app --port 8080
```

**Terminal 3:**
```bash
cd D:\hackathon\neurohack_ghost\dashboard
npm run dev
```

### Verify (a 4th terminal)

```bash
curl http://localhost:9000/health
curl http://localhost:8080/_sentra/health
```
Both must say `{"status":"ok",...}`. If not, stop here and fix it before continuing
— don't record or deploy on top of a broken local state.

Open **http://localhost:5173** — you should see the dashboard, Live Traffic tab,
green "LIVE" badge top-right.

---

## Part 2 — Recording the demo video

### Before you hit record

- [ ] All 3 services confirmed healthy (Part 1)
- [ ] Restart the gateway one more time right before recording, so the traffic you
      show is fresh and clean, not mixed with earlier testing:
      ```bash
      # Ctrl+C in Terminal 2, then:
      py -m uvicorn gateway.gateway:app --port 8080
      ```
- [ ] Browser tab open on `localhost:5173`, Live Traffic tab, window sized so text
      is readable on screen recording
- [ ] A spare terminal ready to run the attack command
- [ ] Close anything else showing on screen (other tabs, notifications)

### Suggested flow (~4–5 minutes)

**1. The problem (30s, no screen action needed, just narrate or use a slide)**
"A logged-in user changes an account number in the URL. Valid token, valid syntax,
`200 OK`. A signature WAF sees nothing wrong — that's Broken Object Level
Authorization, the #1 API vulnerability."

**2. Show the dashboard idle (10s)**
Live Traffic tab, quiet, header showing zeros or near-zero. "This is our gateway,
watching live."

**3. Throw the real attack (60–90s)** — in the spare terminal:
```bash
py -m simulator.run --scenario mixed --target http://localhost:8080 --rate 3 --duration 60
```
Switch to the browser immediately. Narrate as it happens:
- Traffic starts streaming — point out the mix of green (allowed) and red (blocked)
- After ~5s, BOLA attack starts — point at a blocked row, click it, show the
  plain-English explanation in the event drawer
- Let BFLA, JWT, and the rest run — you don't need to explain every single one,
  just let the numbers climb

**4. Incidents tab (30s)**
Click into the BOLA incident. Show: severity, risk score, the narrative sentence,
the evidence table with per-detector contribution percentages, OWASP/MITRE badges.

**5. Prove it's not a WAF-style block, it's behavioral (30s)**
Manual proof, in the spare terminal (see `docs/DEMO_SCRIPT.md` for the exact
commands) — log in as a real user, show their own account works fine, then show
the same token denied on someone else's account. "Same person, same login — one
request is fine, one isn't. That's the whole idea."

**6. The numbers (20s)**
Either show `docs/BENCHMARK_REPORT.md` on screen, or state them:
"100% detection, 0.25% false positives, 2.57 milliseconds decision latency, measured
— not estimated. We ran the same attacks through a real signature WAF: it caught
zero."

**7. Close (15s)**
"Everything you saw was real traffic, real detection, real numbers — no mock data
in this demo." (True — and worth saying, because it's rare.)

### If something goes wrong mid-recording

- Traffic looks wrong / not what you expect → don't panic, restart the gateway
  (Terminal 2, Ctrl+C then re-run), wait for `Application startup complete`, retry.
- Dashboard shows nothing → refresh the browser tab (the WebSocket reconnects
  automatically to whatever gateway is currently running).
- You don't need a perfect single take — record the flow in 2–3 clips and cut them
  together if that's easier than one continuous run.

---

## Part 3 — Deploying the backend to Railway

The gateway is stateful (in-memory, single process, long-lived WebSockets), so it
can't run on Vercel's serverless functions. It needs a normal always-on container —
that's Railway. Render's free tier sleeps after inactivity and takes ~50s to wake,
which is fatal when a judge opens the link cold; Railway keeps the process up.

What deploys: `mock_api` (the protected API), the gateway, and the detection engine,
all in one container started by `serve.py`. It runs mock_api on a loopback port,
waits for it to be healthy, then starts the gateway on Railway's `$PORT` pointed at
it — the same ordering `start.ps1` does locally, and for the same reason (the
gateway bootstraps real account-ownership data from the upstream at startup).

### Step 1 — Push the deployment files

`Dockerfile`, `railway.json`, `serve.py`, and `requirements-deploy.txt` must be on
your default branch before Railway can build:

```bash
git add -A && git commit -m "Add backend deployment (Railway)" && git push
```

### Step 2 — Create the Railway service

1. Go to [railway.app](https://railway.app) → sign in with GitHub.
2. **New Project → Deploy from GitHub repo** → pick this repo.
3. Railway reads `railway.json`, sees the `Dockerfile`, and starts building. First
   build takes ~3–5 minutes (scikit-learn is the slow part).

### Step 3 — Set the environment variables

In the service → **Variables**, add:

| Variable | Value |
|---|---|
| `SENTRA_AUTOREPLAY` | `attack_events.jsonl` |
| `SENTRA_ALLOWED_ORIGINS` | your Vercel URL, e.g. `https://sentra-dashboard.vercel.app` |
| `SENTRA_JWT_SECRET` | any long random string |

`SENTRA_AUTOREPLAY` is the one that makes the demo work unattended: nothing is
aiming traffic at a deployed gateway, so without it a visitor sees an empty
dashboard. With it set, the first viewer to connect kicks off a replay of the
recorded attack fixture — scored live by the real engine, not canned results. Set
`SENTRA_ALLOWED_ORIGINS` only after Part 4 gives you the real Vercel URL; until
then leave it unset (it defaults to `*`).

### Step 4 — Get the public URL and verify

Service → **Settings → Networking → Generate Domain**. You'll get something like
`https://sentra-production.up.railway.app`. Then:

```bash
curl https://YOUR-RAILWAY-URL/_sentra/health
```

Must return `{"status":"ok",...}`. If it 502s, the container is probably still
doing engine warmup — give it ~30s and retry. Check **Deployments → Logs** for
`warmup complete` and `live ownership bootstrap: seeded N`.

---

## Part 4 — Pointing the dashboard at it on Vercel

The dashboard defaults to `replay` mode in a production build (a recorded session in
`dashboard/public/session/*.json`, no backend needed). Now that there *is* a backend,
three environment variables switch it to live — same code path either way, just a
different data source, so nothing else has to change.

### Step 1 — Set the environment variables in Vercel

Vercel project → **Settings → Environment Variables**, scope **Production**:

| Variable | Value |
|---|---|
| `VITE_MODE` | `live` |
| `VITE_API_BASE` | `https://YOUR-RAILWAY-URL` |
| `VITE_WS_URL` | `wss://YOUR-RAILWAY-URL/_sentra/ws/live` |

Two things bite here: the WebSocket URL is `wss://` (not `ws://`) because the page
is served over HTTPS and browsers refuse a plaintext socket from a secure page; and
`VITE_API_BASE` must have **no trailing slash**, since the client appends
`/_sentra/...` directly to it.

These are baked in at build time, not read at runtime — so after setting them you
have to **redeploy**, not just reload.

### Step 2 — Confirm the build is clean

```bash
cd dashboard
npm run build
```
Must finish with no red errors. (Chunk-size warnings are fine, ignore those.)

### Step 3 — Preview it locally against the deployed backend

```bash
VITE_MODE=live VITE_API_BASE=https://YOUR-RAILWAY-URL VITE_WS_URL=wss://YOUR-RAILWAY-URL/_sentra/ws/live npm run build && npm run preview
```

Open the URL it prints. You should see the **LIVE** badge and traffic streaming from
the real backend. If this works, the deploy will work.

### Step 4 — Lock down CORS

Go back to Railway and set `SENTRA_ALLOWED_ORIGINS` to your exact Vercel URL (no
trailing slash). Leaving it at `*` works but is a bad look on a security project
that a human is grading.

### Step 5 — Log into Vercel (one-time)

```bash
vercel login
```
Follow the prompt (email → confirmation link in your inbox → click it).

### Step 6 — Deploy

```bash
npx vercel --prod
```
First time, it'll ask a few questions:
- "Set up and deploy?" → **Yes**
- "Which scope?" → your account
- "Link to existing project?" → **No** (unless you've deployed this before)
- "What's your project's name?" → anything, e.g. `sentra-dashboard`
- "In which directory is your code located?" → just press Enter (it should already
  detect `.` since you're running this from inside `dashboard/`)
- It auto-detects **Vite** — accept the defaults it suggests for build command
  (`npm run build`) and output directory (`dist`)

It builds and deploys. At the end it prints your live URL, something like
`https://sentra-dashboard-xxxx.vercel.app`.

### Step 7 — Verify the deployed site

Open that URL in an incognito/private window (so you're not accidentally testing
against your own local session). Confirm:
- **LIVE** badge is visible (not REPLAY — if it says REPLAY, the env vars didn't
  make it into the build; re-check Step 1 and redeploy)
- Traffic is streaming in within a few seconds of the page loading
- Clicking into Incidents shows a real incident with a narrative
- Open the browser console (F12) — no CORS errors, no failed WebSocket

### Step 8 — Update the README with your real URLs

Open `README.md` and add a `Live demo:` line near the top (right under the docs
links) pointing at your Vercel URL, plus the Railway health URL — a judge checking
whether the backend is real will go looking for exactly that.

### Step 9 — Commit and push

Everything up to this point has been sitting uncommitted on your machine. Now's the
time:
```bash
git add -A
git status   # check nothing unexpected is staged before committing
git commit -m "Wire up SENTRA end to end: fixes, benchmarks, docs, replay deploy"
git push
```

### If the deploy fails

- **"specified token is not valid"** → run `vercel login` again.
- **Build fails on Vercel but works locally** → almost always a case-sensitivity
  issue (Vercel's build servers are Linux; Windows isn't case-sensitive about file
  paths, Linux is). Check that every import matches the exact filename casing.
- **Site deploys but shows a blank page** → open the browser console (F12) on the
  deployed URL and check for a red error — it's almost always a wrong asset base
  path or a failed import, both visible right there in the console message.
- **Site loads but sits at zero traffic** → check `SENTRA_AUTOREPLAY` is set on
  Railway. Without it nothing is generating traffic against the deployed gateway.
- **Console shows a CORS error** → `SENTRA_ALLOWED_ORIGINS` on Railway doesn't
  exactly match the origin the browser is on. It must be scheme + host with no
  trailing slash, and Vercel preview deployments get a *different* host than
  production.
- **WebSocket fails but HTTP works** → `VITE_WS_URL` is probably `ws://` instead of
  `wss://`, or missing the `/_sentra/ws/live` path.
- **Railway build fails on scikit-learn** → confirm it's building from the
  `Dockerfile` (Python 3.12 slim, prebuilt wheels) and not Nixpacks with a different
  Python version.

---

## Quick reference — the three things you'll need again

| Need | Command |
|---|---|
| Start everything locally | See Part 1 |
| Start the whole backend as one process | `py serve.py` (mock_api + gateway together, like the deploy does) |
| Re-run an attack for a fresh demo | `py -m simulator.run --scenario mixed --target http://localhost:8080 --rate 3 --duration 60` |
| Redeploy after any dashboard change | `cd dashboard && npm run build && npx vercel --prod` |
| Redeploy the backend | `git push` — Railway rebuilds on push to the default branch |
| Check the backend is alive | `curl https://YOUR-RAILWAY-URL/_sentra/health` |
| Throw a real attack at the deployed gateway | `py -m simulator.run --scenario mixed --target https://YOUR-RAILWAY-URL --rate 3 --duration 60` |
