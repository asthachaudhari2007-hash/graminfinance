import hmac, json, os, re, secrets, sqlite3, time, uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from .fraud import check_hybrid
from .ledger import Ledger

app = FastAPI(title="GraminFinance")
ledger = Ledger()
ROOT = Path(__file__).parent.parent
DEMO = os.environ.get("GF_DEMO", "1") == "1"      # demo mode shows the OTP on screen; set GF_DEMO=0 once SMS is wired
DB_PATH = os.environ.get("GF_DB", str(ROOT / "gf.db"))
PHONE = re.compile(r"^[6-9]\d{9}$")
UPI = re.compile(r"^[\w.\-]{2,}@[a-zA-Z]{2,}$")
otps: dict[str, dict] = {}                        # short-lived (5 min), fine to keep in memory

# ---------- database (SQLite: one file, no setup) ----------
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(phone TEXT PRIMARY KEY, name TEXT DEFAULT '', upi TEXT DEFAULT '', created INTEGER);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, phone TEXT, exp REAL);
CREATE TABLE IF NOT EXISTS payments(client_id TEXT PRIMARY KEY, payer TEXT, from_upi TEXT, payee TEXT, amount REAL, created_at INTEGER, ref TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS loans(id TEXT PRIMARY KEY, client_id TEXT, phone TEXT, name TEXT, amount REAL, purpose TEXT, months INTEGER, rate_pa REAL,
  emi REAL, status TEXT, tx_hash TEXT, created_at INTEGER, approved_at INTEGER);
CREATE TABLE IF NOT EXISTS ledger(idx INTEGER PRIMARY KEY, body TEXT);
"""
def q(sql, args=(), one=False):
    con = sqlite3.connect(DB_PATH, timeout=10); con.row_factory = sqlite3.Row
    try:
        rows = con.execute(sql, args).fetchall(); con.commit()
        return (rows[0] if rows else None) if one else rows
    finally: con.close()

def init():
    con = sqlite3.connect(DB_PATH); con.executescript(SCHEMA); con.commit(); con.close()
    old = ROOT / "gf_data.json"                   # one-time import of users from the earlier JSON file
    if old.exists() and not q("SELECT 1 FROM users LIMIT 1", one=True):
        d = json.loads(old.read_text(encoding="utf-8"))
        for u in d.get("users", {}).values():
            q("INSERT OR IGNORE INTO users(phone,name,upi,created) VALUES(?,?,?,?)", (u["phone"], u.get("name", ""), u.get("upi", ""), u.get("created", 0)))
        for t, s in d.get("sessions", {}).items(): q("INSERT OR IGNORE INTO sessions VALUES(?,?,?)", (t, s["phone"], s["exp"]))
    ledger.blocks = [json.loads(r["body"]) for r in q("SELECT body FROM ledger ORDER BY idx")]
init()

class Msg(BaseModel): text: str
class PhoneReq(BaseModel): phone: str
class VerifyReq(BaseModel): phone: str; otp: str
class LinkReq(BaseModel): name: str; upi: str
class Tx(BaseModel): client_id: str; payee: str; amount: float; created_at: int
class SyncReq(BaseModel): transactions: list[Tx]
class LoanReq(BaseModel): amount: float; purpose: str = ""; client_id: str | None = None

def public(u): return {"phone": u["phone"], "name": u["name"] or "", "upi": u["upi"] or "", "linked": bool(u["upi"])}
def current_user(authorization: str | None = Header(default=None)):
    s = q("SELECT phone, exp FROM sessions WHERE token=?", ((authorization or "").removeprefix("Bearer ").strip(),), one=True)
    u = q("SELECT * FROM users WHERE phone=?", (s["phone"],), one=True) if s else None
    if not s or s["exp"] < time.time() or not u: raise HTTPException(401, "Please log in again")
    return dict(u)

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
    q("INSERT OR IGNORE INTO users(phone, created) VALUES(?,?)", (r.phone, int(time.time())))
    tok = secrets.token_urlsafe(32); q("INSERT INTO sessions VALUES(?,?,?)", (tok, r.phone, time.time() + 30 * 86400))
    return {"token": tok, "profile": public(dict(q("SELECT * FROM users WHERE phone=?", (r.phone,), one=True)))}

@app.post("/api/auth/logout")
def logout(authorization: str | None = Header(default=None)):
    q("DELETE FROM sessions WHERE token=?", ((authorization or "").removeprefix("Bearer ").strip(),)); return {"ok": True}

@app.get("/api/me")
def me(u=Depends(current_user)): return public(u)

@app.post("/api/me/link")
def link(r: LinkReq, u=Depends(current_user)):
    name, upi = r.name.strip()[:60], r.upi.strip().lower()
    if len(name) < 2: raise HTTPException(400, "Enter your name")
    if not UPI.match(upi): raise HTTPException(400, "Enter a valid UPI ID, like name@bank")
    q("UPDATE users SET name=?, upi=? WHERE phone=?", (name, upi, u["phone"]))
    return public({**u, "name": name, "upi": upi})

# ---------- scam check (public: works without login) ----------
@app.post("/api/fraud/check")
def fraud_check(m: Msg): return check_hybrid(m.text)

# ---------- payments (need a linked account) ----------
@app.post("/api/payments/sync")
def sync(req: SyncReq, u=Depends(current_user)):
    out = []
    for t in req.transactions:
        if not u["upi"]:
            out.append({"client_id": t.client_id, "status": "rejected", "reason": "Link your account first"}); continue
        if t.amount <= 0 or t.amount > 50000:
            out.append({"client_id": t.client_id, "status": "rejected", "reason": "Amount must be Rs 1 - 50,000"}); continue
        row = q("SELECT ref FROM payments WHERE client_id=?", (t.client_id,), one=True)    # same tx synced twice = settled once
        ref = row["ref"] if row else uuid.uuid4().hex[:10]
        if not row: q("INSERT INTO payments VALUES(?,?,?,?,?,?,?,?)", (t.client_id, u["phone"], u["upi"], t.payee, t.amount, t.created_at, ref, "settled"))
        out.append({"client_id": t.client_id, "status": "settled", "ref": ref})
    return {"results": out}

@app.get("/api/payments")
def list_payments(u=Depends(current_user)):
    return [dict(r) for r in q("SELECT * FROM payments WHERE payer=? ORDER BY created_at DESC", (u["phone"],))]

# ---------- loans ----------
def loan_out(r):
    l = dict(r)
    if l["status"] == "approved" and l["approved_at"]:      # repayment plan: one instalment every 30 days
        base = datetime.fromtimestamp(l["approved_at"], timezone.utc)
        l["schedule"] = [{"n": i, "due": (base + timedelta(days=30 * i)).date().isoformat(), "amount": l["emi"]} for i in range(1, l["months"] + 1)]
    return l

@app.post("/api/loans/apply")
def apply(req: LoanReq, u=Depends(current_user)):
    if not u["upi"]: raise HTTPException(403, "Link your account first")
    if not 500 <= req.amount <= 10000: raise HTTPException(400, "Demo loans are Rs 500 - 10,000")
    if req.client_id:                                       # same request sent twice (offline retry) = same loan
        old = q("SELECT * FROM loans WHERE client_id=? AND phone=?", (req.client_id, u["phone"]), one=True)
        if old: return loan_out(old)
    months, rate = 6, 7.0                                   # DEMO terms, not real bank rates
    total = req.amount * (1 + rate / 100 * months / 12); lid = uuid.uuid4().hex[:8]; ph = u["phone"]
    q("INSERT INTO loans VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (lid, req.client_id, ph, f"{u['name']} ({ph[:2]}••••••{ph[-2:]})", req.amount, req.purpose,
      months, rate, round(total / months, 2), "pending", None, int(time.time()), None))
    return loan_out(q("SELECT * FROM loans WHERE id=?", (lid,), one=True))

@app.get("/api/loans/mine")
def my_loans(u=Depends(current_user)):
    return [loan_out(r) for r in q("SELECT * FROM loans WHERE phone=? ORDER BY created_at DESC", (u["phone"],))]

@app.get("/api/loans")
def list_loans(): return [loan_out(r) for r in q("SELECT * FROM loans ORDER BY created_at DESC")]   # co-op dashboard (demo: open; add staff login later)

@app.post("/api/loans/{lid}/approve")
def approve(lid: str):
    row = q("SELECT * FROM loans WHERE id=?", (lid,), one=True)
    if not row: raise HTTPException(404, "Loan not found")
    if row["status"] != "approved":
        block = ledger.add({"loan_id": lid, "amount": row["amount"], "event": "APPROVED"})
        q("INSERT INTO ledger(idx, body) VALUES(?,?)", (block["index"], json.dumps(block)))
        q("UPDATE loans SET status='approved', tx_hash=?, approved_at=? WHERE id=?", ("0x" + block["hash"][:40], int(time.time()), lid))
    return loan_out(q("SELECT * FROM loans WHERE id=?", (lid,), one=True))

@app.get("/api/ledger")
def get_ledger(): return {"valid": ledger.verify(), "blocks": ledger.blocks}

app.mount("/", StaticFiles(directory=ROOT / "frontend", html=True), name="web")
