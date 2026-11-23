# Run SKYNET on your own PC (demo mode)

This starts the real SKYNET cloud API on your computer and fills it with **fake, made-up data**
so you can click around. It is **for local use only**. It is deliberately not secure, so never
put real data in it and never make it reachable from other computers.

Words used below:
- **API**: a program you talk to over web addresses (URLs) instead of buttons.
- **venv**: a private folder of Python packages so nothing else on your PC is touched.
- **Token**: a long text you get after logging in; you show it with each request to prove who you are.

## 1. One-time setup

1. Install **Python 3.11** from https://www.python.org/downloads/ . Tick "Add python.exe to PATH".
2. Open **PowerShell** in the `cloud-brain` folder (in File Explorer: open `E:\Skynet\cloud-brain`,
   click the address bar, type `powershell`, press Enter).
3. Create and enter the venv, then install:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

If PowerShell blocks the activate script, run `Set-ExecutionPolicy -Scope Process Bypass` first.

## 2. Start the server with demo data

```powershell
python -m gateway.devserver --seed
```

- The first run creates a `.devdata` folder (database + random throwaway secrets) and fills it
  with: 1 demo organisation, 4 users, 3 sensors, 2000 fake attacks from the last 7 days, a few
  threat indicators, 5 firewall rules and 1 signed rule rollout (in "canary" stage).
- It prints, **once**, the demo password and 3 sensor keys. Copy them now. (The password is also
  kept in `.devdata\dev.env` as `DEV_PASSWORD`.)
- Logins (all use that one password): `admin@demo.test`, `operator@demo.test`,
  `viewer@demo.test`, `deployer@demo.test` (a second admin; see "Rules and rollouts" below).
- Next time, run `python -m gateway.devserver` (no `--seed`) to start with the data already there.
  Running with `--seed` again is harmless: it sees the data and changes nothing.
- Another port: `--port 8001`. It only listens on `127.0.0.1` (this PC only).

Leave this window open while you use it.

## 3. Click around in the browser

Open http://127.0.0.1:8000/docs . This page lists every call and lets you try it.

To log in there:
1. Open **POST /auth/login**, click **Try it out**, put
   `{"email": "admin@demo.test", "password": "<the demo password>"}` in the box, click **Execute**.
2. Copy the `access_token` value from the response.
3. Click the green **Authorize** button (top right), paste the token, click **Authorize**.
4. Now any call you try is made as that user. Tokens last 15 minutes; log in again after that.

Or with PowerShell instead of the browser:

```powershell
$body = '{"email":"admin@demo.test","password":"PASTE_PASSWORD"}'
$tok = (Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/auth/login `
        -ContentType application/json -Body $body).access_token
$h = @{ Authorization = "Bearer $tok" }
```

(`curl.exe` also works: `curl.exe -X POST http://127.0.0.1:8000/auth/login -H "content-type: application/json" -d "{\"email\":\"admin@demo.test\",\"password\":\"PASTE_PASSWORD\"}"`,
then add `-H "Authorization: Bearer <token>"` to later calls.)

## 4. Six example calls (PowerShell, after the three lines above)

```powershell
# 1. Dashboard overview: totals, blocked %, attack types, sensor status
Invoke-RestMethod http://127.0.0.1:8000/dashboard/overview?window=7d -Headers $h

# 2. Top attackers (the IP addresses causing the most events)
Invoke-RestMethod "http://127.0.0.1:8000/dashboard/top-attackers?window=7d&limit=5" -Headers $h

# 3. Threat score: 0-100 risk number and why
Invoke-RestMethod http://127.0.0.1:8000/dashboard/threat-score -Headers $h

# 4. List firewall rules
(Invoke-RestMethod http://127.0.0.1:8000/rules -Headers $h).items | Format-Table name, status, severity

# 5. Create a draft rule (changes the demo data; a draft is not active anywhere)
$rule = @{ name="My test rule"; rule_type="dns_block"; severity="low"
           content="bad-site.example.org" } | ConvertTo-Json
Invoke-RestMethod -Method Post http://127.0.0.1:8000/rules -Headers $h `
        -ContentType application/json -Body $rule

# 6. View rule rollouts (deployments)
Invoke-RestMethod http://127.0.0.1:8000/deployments -Headers $h
```

Other dashboard pages to try: `/dashboard/top-targets`, `/dashboard/timeseries`,
`/dashboard/live-feed`, `/dashboard/attack-map`, and `/events`, `/assets`, `/intel/...`.

## Rules and rollouts (why there are two admins)

SKYNET enforces "four eyes": the person who writes a rule cannot approve it, and the person who
approves or rolls it out cannot be the same one. In the demo, `operator` wrote the rules,
`admin` approved them, and `deployer` created the rollout. To try the flow yourself, log in as
`operator`, create a rule, **POST /rules/{id}/submit**, then as `admin` **POST /rules/{id}/approve**.
The AI rule writer is switched off (no AI key is set), so its calls answer "503 unavailable".
No threat feeds are contacted; nothing here talks to the internet.

## 5. Run the tests

```powershell
python -m pytest -q          # takes several minutes and prints little until the end
python -m ruff check .       # style check
python -m mypy gateway tests # type check
```

## 6. Stop and reset

- **Stop**: click the PowerShell window and press **Ctrl+C**.
- **Reset to a clean demo**: stop the server, delete the `.devdata` folder (new secrets and a
  new password too), then run `python -m gateway.devserver --seed` again.

## Common errors

| What you see | What it means / what to do |
|---|---|
| `REFUSED: SKYNET_ENV is not dev` | A `SKYNET_ENV` setting (e.g. `prod`) exists on your PC. Remove it: `Remove-Item Env:SKYNET_ENV`. The refusal is a safety feature. |
| `REFUSED: SKYNET_DATABASE_URL is not sqlite` or `... host is not local` | Your PC has settings pointing at a real database or Redis. Clear those `SKYNET_*` variables in this window. |
| `REFUSED: dev server only binds to loopback` | You passed `--host` with a non-local address. Leave `--host` off. |
| `error while attempting to bind ... port` | Port 8000 is busy. Use `--port 8001`. |
| `ModuleNotFoundError` (fakeredis, gateway...) | The venv is not active or the install was skipped. Redo step 1 (`pip install -e ".[dev]"`). |
| `401 Invalid credentials` | Wrong password or expired token. The password is in `.devdata\dev.env`. |
| `429 Too many requests` | You clicked very fast; wait a minute. Restarting the server also clears the counters. |
| `Demo data already present` | Normal: seeding is idempotent. Delete `.devdata` to rebuild. |
