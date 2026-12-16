# GraminFinance - hackathon starter

## Run
    pip install -r requirements.txt
    uvicorn backend.main:app --reload --host 0.0.0.0 --port 8000
Open http://localhost:8000 (farmer app) and http://localhost:8000/coop.html (cooperative dashboard).
Use Chrome (voice input needs Web Speech API). For phone testing use the same Wi-Fi: http://<laptop-ip>:8000
(Service worker needs https or localhost; for the phone demo use ngrok / cloudflared.)

## Demo script (90 s)
1. Paste scam SMS -> HIGH risk, spoken warning in Hindi.
2. Airplane mode -> pay Rs 500 -> shows "waiting for network" -> network back -> auto-settles.
3. Apply for loan by voice -> terms spoken -> open coop.html -> Approve -> ledger hash appears, integrity VALID.

## Next steps
- Swap rule scorer for IndicBERT / LLM classifier (backend/fraud.py)
- Swap hash-chain ledger for Polygon testnet via web3.py (backend/ledger.py)
- Replace browser speech with Bhashini / IndicConformer for Bhojpuri, Awadhi, Maithili
- Twilio SMS reminders after approval
- Port UI to React Native + WatermelonDB (roadmap)
