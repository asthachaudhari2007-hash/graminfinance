import uuid
from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from .fraud import check
from .ledger import Ledger

app = FastAPI(title="GraminFinance")
ledger = Ledger()
payments: dict[str, dict] = {}   # client_id -> tx (idempotent sync)
loans: dict[str, dict] = {}

class Msg(BaseModel):
    text: str

class Tx(BaseModel):
    client_id: str
    payee: str
    amount: float
    created_at: int

class SyncReq(BaseModel):
    transactions: list[Tx]

class LoanReq(BaseModel):
    name: str = "Farmer"
    amount: float
    purpose: str = ""

@app.post("/api/fraud/check")
def fraud_check(m: Msg):
    return check(m.text)

@app.post("/api/payments/sync")
def sync(req: SyncReq):
    out = []
    for t in req.transactions:
        if t.client_id not in payments:          # same tx synced twice is ignored
            payments[t.client_id] = {**t.model_dump(), "status": "settled", "ref": uuid.uuid4().hex[:10]}
        out.append({"client_id": t.client_id, "status": "settled", "ref": payments[t.client_id]["ref"]})
    return {"results": out}

@app.post("/api/loans/apply")
def apply(req: LoanReq):
    if not 500 <= req.amount <= 10000:
        raise HTTPException(400, "Demo loans are Rs 500 - 10,000")
    months, rate = 6, 7.0                         # DEMO terms, not real bank rates
    total = req.amount * (1 + rate / 100 * months / 12)
    lid = uuid.uuid4().hex[:8]
    loans[lid] = {"id": lid, "name": req.name, "amount": req.amount, "purpose": req.purpose,
                  "months": months, "rate_pa": rate, "emi": round(total / months, 2),
                  "status": "pending", "tx_hash": None}
    return loans[lid]

@app.get("/api/loans")
def list_loans():
    return list(loans.values())

@app.post("/api/loans/{lid}/approve")
def approve(lid: str):
    if lid not in loans:
        raise HTTPException(404, "Loan not found")
    loan = loans[lid]
    if loan["status"] != "approved":
        block = ledger.add({"loan_id": lid, "amount": loan["amount"], "event": "APPROVED"})
        loan.update(status="approved", tx_hash="0x" + block["hash"][:40])
    return loan

@app.get("/api/ledger")
def get_ledger():
    return {"valid": ledger.verify(), "blocks": ledger.blocks}

app.mount("/", StaticFiles(directory=Path(__file__).parent.parent / "frontend", html=True), name="web")
