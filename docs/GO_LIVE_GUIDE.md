# SENTRA — Go-Live Guide

One document: run it locally, record the demo video, deploy to Vercel. Follow in
order — each part assumes the previous one is done.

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

## Part 3 — Deploying the dashboard to Vercel

The gateway is stateful (in-memory, single process) — it can't be deployed to
Vercel as-is. So the **dashboard ships in "replay" mode**: it plays back a real
recorded attack session (captured earlier in this session, sitting in
`dashboard/public/session/*.json`) with no backend needed at all. Every view reads
that replay exactly like it would read a live gateway — same code path, just a
different data source.

### Step 1 — Confirm the build is clean (you've already done this once, but re-check)

```bash
cd dashboard
npm run build
```
Must finish with no red errors. (Chunk-size warnings are fine, ignore those.)

### Step 2 — Preview it locally exactly as it'll look deployed

```bash
npm run preview
```
Open the URL it prints. You should see the **REPLAY** badge, the banner ("Replay of
a recorded attack session..."), and traffic streaming from the captured session —
no backend running, and it still works. If this looks right, you're ready to deploy.

### Step 3 — Log into Vercel (one-time)

```bash
vercel login
```
Follow the prompt (email → confirmation link in your inbox → click it).

### Step 4 — Deploy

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

### Step 5 — Verify the deployed site

Open that URL in an incognito/private window (so you're not accidentally testing
against your own local session). Confirm:
- REPLAY badge and banner are visible
- Traffic is streaming
- Clicking into Incidents shows a real incident with a narrative
- The RESTART button in the banner replays the session from the top

### Step 6 — Update the README with your real URL

Open `README.md` and add a `Live demo:` line near the top (right under the docs
links) pointing at your real Vercel URL.

### Step 7 — Commit and push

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

---

## Quick reference — the three things you'll need again

| Need | Command |
|---|---|
| Start everything locally | See Part 1 |
| Re-run an attack for a fresh demo | `py -m simulator.run --scenario mixed --target http://localhost:8080 --rate 3 --duration 60` |
| Redeploy after any dashboard change | `cd dashboard && npm run build && npx vercel --prod` |
