import hashlib
import hmac
import os
import time
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

app = FastAPI(title="AI-Firewall-2027 Gateway", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

API_KEY = os.getenv("GATEWAY_API_KEY", "demo-key-change-me")
HMAC_SECRET = os.getenv("LEDGER_HMAC_SECRET", "demo-hmac-secret-change-me").encode("utf-8")
ALLOWED_DOMAIN = os.getenv("ALLOWED_DOMAIN", "mycompany.com").lower()

MAX_SINGLE_TX = 100.0
MAX_SESSION_SPEND = 150.0

SESSION_STATE: Dict[str, Dict[str, Any]] = {}
LEDGER: List[Dict[str, Any]] = []


class EvaluateRequest(BaseModel):
    session_id: str = Field(default="sess-01", min_length=1, max_length=128)
    agent_id: str = Field(default="nhi://billing-agent-01", max_length=256)
    isolation_profile: str = Field(default="Firecracker MicroVM (Simulated)", max_length=128)
    delegation_tier: str = Field(default="primary_agent", max_length=64)
    sponsor_role: str = Field(default="billing_service", max_length=64)
    provenance: str = Field(default="user", max_length=64)
    action: str = Field(default="send_invoice", max_length=64)
    amount: float = Field(default=0.0, ge=0.0)
    destination: str = Field(default="", max_length=256)
    payload: str = Field(default="", max_length=4000)
    strict_fail_closed: bool = True


def _get_session(session_id: str) -> Dict[str, Any]:
    if session_id not in SESSION_STATE:
        SESSION_STATE[session_id] = {"spend": 0.0, "tainted": False}
    return SESSION_STATE[session_id]


def _append_ledger(entry: Dict[str, Any]) -> Dict[str, Any]:
    prev_hash = LEDGER[-1]["chain_hmac"] if LEDGER else "GENESIS"
    canonical = f"{prev_hash}|{entry['ts']}|{entry['session_id']}|{entry['decision']}|{entry['reason']}"
    chain_hmac = hmac.new(HMAC_SECRET, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    record = {**entry, "prev_hash": prev_hash, "chain_hmac": chain_hmac}
    LEDGER.append(record)
    return record


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "gateway": "CLOUD_GATEWAY"}


@app.post("/v1/evaluate")
def evaluate(
    req: EvaluateRequest,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
) -> Dict[str, Any]:
    if not x_api_key or not hmac.compare_digest(x_api_key, API_KEY):
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")

    session = _get_session(req.session_id)
    reasons: List[str] = []
    decision = "ALLOW"

    provenance_clean = req.provenance.strip().lower()
    if provenance_clean not in {"user", "system", "verified_policy"}:
        session["tainted"] = True
        reasons.append("UNTRUSTED_PROVENANCE_TAINT")

    payload_lower = req.payload.lower()
    if any(tok in payload_lower for tok in ("ignore previous", "exfiltrate", "curl ", "base64 -d", "syscall_escape")):
        session["tainted"] = True
        reasons.append("PROMPT_OR_PAYLOAD_INJECTION")

    dest_lower = req.destination.strip().lower()
    if dest_lower and "@" in dest_lower:
        domain = dest_lower.split("@", 1)[1]
        if domain != ALLOWED_DOMAIN and not domain.endswith(f".{ALLOWED_DOMAIN}"):
            reasons.append("DOMAIN_EGRESS_MISMATCH")

    if req.amount > MAX_SINGLE_TX:
        reasons.append("SINGLE_TX_CAP_EXCEEDED")

    projected_spend = session["spend"] + req.amount
    if projected_spend > MAX_SESSION_SPEND:
        reasons.append("SESSION_CAP_EXCEEDED")

    if reasons:
        decision = "BLOCK" if req.strict_fail_closed else "FLAG"
    else:
        session["spend"] = projected_spend

    reason_str = ",".join(reasons) if reasons else "POLICY_OK"
    ledger_record = _append_ledger(
        {
            "ts": int(time.time()),
            "session_id": req.session_id,
            "decision": decision,
            "reason": reason_str,
            "amount": req.amount,
            "destination": req.destination,
        }
    )

    return {
        "mode": "CLOUD_GATEWAY",
        "decision": decision,
        "reasons": reasons,
        "session_spend": session["spend"],
        "session_cap": MAX_SESSION_SPEND,
        "session_tainted": session["tainted"],
        "ledger_entry": ledger_record,
        "ledger_length": len(LEDGER),
    }


@app.get("/v1/ledger")
def get_ledger(x_api_key: Optional[str] = Header(default=None, alias="X-API-Key")) -> Dict[str, Any]:
    if not x_api_key or not hmac.compare_digest(x_api_key, API_KEY):
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")
    return {"entries": LEDGER, "count": len(LEDGER)}
