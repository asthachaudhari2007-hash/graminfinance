# GraminFinance
Python 3.10 · Team IMPACT X · offline-first payments, scam check and loan requests for rural India

## Run locally (Windows PowerShell)
    python -m venv venv
    .\venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    uvicorn backend.main:app --reload --host 0.0.0.0 --port 8000
Open http://localhost:8000 in Chrome.

## What works offline (after the first visit online)
- Scam check: runs on the phone (frontend/rules.js, generated from backend/fraud.py)
- Payments and loan requests: saved on the phone, sent automatically when the signal returns
- Log in once while online; the login is remembered offline. Approval by the cooperative needs the server.

## After editing backend/fraud.py
    python tools/export_rules.py        # refreshes frontend/rules.js
    python -m tests.eval_fraud          # accuracy of the server rules
    node tests/eval_rules_js.js         # accuracy of the offline rules

## Deploy free on Render
1. Push this repo to GitHub.
2. render.com > New > Blueprint > pick the repo (uses render.yaml). Or New > Web Service with:
   build `pip install -r requirements.txt`, start `uvicorn backend.main:app --host 0.0.0.0 --port $PORT`,
   plan Free, env PYTHON_VERSION=3.10.11 and GF_DEMO=1.
3. Open the https URL on your phone in Chrome, wait for it to load once, then Add to Home screen.
Free services sleep after 15 minutes idle (about 1 minute to wake) and lose server-side data on restart.

## Demo story: Ramesh, a farmer in Pratapgarh
1. A WhatsApp message offers a Rs 10,000 loan if he pays Rs 500 first.
2. He checks it in GraminFinance, which warns him in Hindi, even with no signal.
3. He pays a mandi trader with no signal; the payment is queued and settles when signal returns.
4. He asks for a real loan by voice; the request is saved and sent when he is online.
5. The cooperative approves it and the record appears on the ledger.
