import hmac, json, os, re, secrets, time, uuid
from pathlib import Path
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from .fraud import check_hybrid
from .ledger import Ledger

app = FastAPI(title="GraminFinance")
ledger = Ledger()
DEMO = os.environ.get("GF_DEMO", "1") == "1"      # demo mode shows the OTP on screen; set GF_DEMO=0 once SMS is wired
STORE = Path(__file__).parent.parent / "gf_data.json"   # users + sessions survive restarts (replaced by SQLite on Day 4)
users: dict[str, dict] = {}
sessions: dict[str, dict] = {}
if STORE.exists():
    _d = json.loads(STORE.read_text(encoding="utf-8")); users, sessions = _d.get("users", {}), _d.get("sessions", {})
def save(): STORE.write_text(json.dumps({"users": users, "sessions": sessions}), encoding="utf-8")

otps: dict[str, dict] = {}
payments: dict[str, dict] = {}
loans: dict[str, dict] = {}
PHONE = re.compile(r"^[6-9]\d{9}$")
UPI = re.compile(r"^[\w.\-]{2,}@[a-zA-Z]{2,}$")

class Msg(BaseModel): text: str
class PhoneReq(BaseModel): phone: str
class VerifyReq(BaseModel): phone: str; otp: str
class LinkReq(BaseModel): name: str; upi: str
class Tx(BaseModel): client_id: str; payee: str; amount: float; created_at: int
class SyncReq(BaseModel): transactions: list[Tx]
class LoanReq(BaseModel): amount: float; purpose: str = ""; client_id: str | None = None

def public(u): return {"phone": u["phone"], "name": u.get("name", ""), "upi": u.get("upi", ""), "linked": bool(u.get("upi"))}
def current_user(authorization: str | None = Header(default=None)):
    s = sessions.get((authorization or "").removeprefix("Bearer ").strip())
    if not s or s["exp"] < time.time() or s["phone"] not in users:
        raise HTTPException(401, "Please log in again")
    return users[s["phone"]]

# ---------- login ----------
@app.post("/api/auth/send-otp")
def send_otp(r: PhoneReq):
    if not PHONE.match(r.phone): raise HTTPException(400, "Enter a valid 10-digit mobile number")
    rec, now = otps.setdefault(r.phone, {"sent": []}), time.time()
    rec["sent"] = [t for t in rec["sent"] if now - t < 600]
    if len(rec["sent"]) >= 3: raise HTTPException(429, "Too many OTP requests. Try again in 10 minutes.")
    rec.update(code=str(secrets.randbelow(900000) + 100000), exp=now + 300, tries=0); rec["sent"].append(now)
    # TODO (Day 5): when GF_DEMO=0, send rec["code"] by SMS with Twilio instead of returning it
    return {"sent": True, **({"demo_otp": rec["code"]} if DEMO else {})}

@app.post("/api/auth/verify")
def verify(r: VerifyReq):
    rec = otps.get(r.phone)
    if not rec or "code" not in rec or rec["exp"] < time.time(): raise HTTPException(400, "OTP expired. Request a new one.")
    rec["tries"] += 1
    if rec["tries"] > 5: rec.pop("code"); raise HTTPException(429, "Too many wrong tries. Request a new OTP.")
    if not hmac.compare_digest(rec["code"], r.otp.strip()): raise HTTPException(400, "Wrong OTP")
    rec.pop("code")
    u = users.setdefault(r.phone, {"phone": r.phone, "created": int(time.time())})
    tok = secrets.token_urlsafe(32); sessions[tok] = {"phone": r.phone, "exp": time.time() + 30 * 86400}; save()
    return {"token": tok, "profile": public(u)}

@app.post("/api/auth/logout")
def logout(authorization: str | None = Header(default=None)):
    sessions.pop((authorization or "").removeprefix("Bearer ").strip(), None); save(); return {"ok": True}

@app.get("/api/me")
def me(u=Depends(current_user)): return public(u)

@app.post("/api/me/link")
def link(r: LinkReq, u=Depends(current_user)):
    name, upi = r.name.strip()[:60], r.upi.strip().lower()
    if len(name) < 2: raise HTTPException(400, "Enter your name")
    if not UPI.match(upi): raise HTTPException(400, "Enter a valid UPI ID, like name@bank")
    u.update(name=name, upi=upi); save(); return public(u)

# ---------- scam check (public: works without login) ----------
@app.post("/api/fraud/check")
def fraud_check(m: Msg): return check_hybrid(m.text)

# ---------- payments (need a linked account) ----------
@app.post("/api/payments/sync")
def sync(req: SyncReq, u=Depends(current_user)):
    out = []
    for t in req.transactions:
        if not u.get("upi"):
            out.append({"client_id": t.client_id, "status": "rejected", "reason": "Link your account first"}); continue
        if t.amount <= 0 or t.amount > 50000:
            out.append({"client_id": t.client_id, "status": "rejected", "reason": "Amount must be Rs 1 - 50,000"}); continue
        if t.client_id not in payments:          # same tx synced twice is ignored (idempotent)
            payments[t.client_id] = {**t.model_dump(), "payer": u["phone"], "from_upi": u["upi"], "status": "settled", "ref": uuid.uuid4().hex[:10]}
        out.append({"client_id": t.client_id, "status": "settled", "ref": payments[t.client_id]["ref"]})
    return {"results": out}

@app.get("/api/payments")
def list_payments(u=Depends(current_user)): return [p for p in payments.values() if p["payer"] == u["phone"]]

# ---------- loans ----------
@app.post("/api/loans/apply")
def apply(req: LoanReq, u=Depends(current_user)):
    if not u.get("upi"): raise HTTPException(403, "Link your account first")
    if not 500 <= req.amount <= 10000: raise HTTPException(400, "Demo loans are Rs 500 - 10,000")
    for old in loans.values():                      # same request sent twice (offline retry) = same loan
        if req.client_id and old.get("client_id") == req.client_id and old["phone"] == u["phone"]: return old
    months, rate = 6, 7.0                         # DEMO terms, not real bank rates
    total = req.amount * (1 + rate / 100 * months / 12); lid = uuid.uuid4().hex[:8]
    ph = u["phone"]
    loans[lid] = {"id": lid, "client_id": req.client_id, "name": f"{u['name']} ({ph[:2]}••••••{ph[-2:]})", "phone": ph, "amount": req.amount, "purpose": req.purpose,
                  "months": months, "rate_pa": rate, "emi": round(total / months, 2), "status": "pending", "tx_hash": None}
    return loans[lid]

@app.get("/api/loans/mine")
def my_loans(u=Depends(current_user)): return [l for l in loans.values() if l["phone"] == u["phone"]]

@app.get("/api/loans")
def list_loans(): return list(loans.values())   # cooperative dashboard (demo: open; add staff login later)

@app.post("/api/loans/{lid}/approve")
def approve(lid: str):
    if lid not in loans: raise HTTPException(404, "Loan not found")
    loan = loans[lid]
    if loan["status"] != "approved":
        block = ledger.add({"loan_id": lid, "amount": loan["amount"], "event": "APPROVED"})
        loan.update(status="approved", tx_hash="0x" + block["hash"][:40])
    return loan

@app.get("/api/ledger")
def get_ledger(): return {"valid": ledger.verify(), "blocks": ledger.blocks}

app.mount("/", StaticFiles(directory=Path(__file__).parent.parent / "frontend", html=True), name="web")
