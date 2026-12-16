"""Tamper-evident hash-chained ledger. Stand-in for Polygon testnet (swap in web3.py later)."""
import hashlib, json, time

class Ledger:
    def __init__(self):
        self.blocks = []

    def add(self, payload: dict) -> dict:
        prev = self.blocks[-1]["hash"] if self.blocks else "0" * 64
        body = {"index": len(self.blocks), "ts": int(time.time()), "payload": payload, "prev": prev}
        body["hash"] = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        self.blocks.append(body)
        return body

    def verify(self) -> bool:
        prev = "0" * 64
        for b in self.blocks:
            c = {k: v for k, v in b.items() if k != "hash"}
            if b["prev"] != prev or hashlib.sha256(json.dumps(c, sort_keys=True).encode()).hexdigest() != b["hash"]:
                return False
            prev = b["hash"]
        return True
