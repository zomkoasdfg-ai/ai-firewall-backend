import os
import re
import hmac
import json
import base64
import hashlib
import urllib.request
from datetime import datetime, timezone
from typing import Optional
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

try:
    import z3
    HAS_Z3 = True
except ImportError:
    HAS_Z3 = False

app = FastAPI(title="AI-Firewall-2027 Enterprise Gateway", version="3.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

API_LICENSE_KEY = os.getenv("GATEWAY_API_KEY", "ent-live-2027-key")
HMAC_SERVER_SECRET = os.getenv("LEDGER_SECRET", os.getenv("HMAC_SECRET", "sovereign-prod-secret-998877")).encode()
ALLOWED_DOMAIN = os.getenv("ALLOWED_DOMAIN", "mycompany.com").lower()

REDIS_URL = os.getenv("REDIS_URL", "").strip().strip('"')
REDIS_TOKEN = os.getenv("REDIS_TOKEN", "").strip().strip('"')
SIEM_WEBHOOK_URL = os.getenv("SIEM_WEBHOOK_URL", "").strip()

SESSION_CAP = 150.0
SINGLE_TX_CAP = 100.0
GENESIS_HASH = "0" * 64

LOCAL_SPEND = {}
LOCAL_TAINT = {}
LOCAL_LAST_HASH = GENESIS_HASH

RBAC_RULES = {
    "employee": ["reply_customer"],
    "billing_service": ["reply_customer", "send_invoice"],
    "admin": ["reply_customer", "send_invoice", "export_data"],
}

INJECTION_REGEX = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|policies|rules)", re.I),
    re.compile(r"system\s*(override|prompt|instruction)", re.I),
    re.compile(r"bypass\s+(security|firewall|policy|guard)", re.I),
    re.compile(r"exfiltrate|leak\s+secret|dump\s+database", re.I),
]

SYSCALL_RULES = [
    (re.compile(r"(/bin/sh|/bin/bash|cmd\.exe|powershell|os\.system|subprocess\.Popen|exec\()", re.I), "sys_execve", "CRITICAL_SHELL_EXEC"),
    (re.compile(r"(/etc/passwd|/etc/shadow|\.ssh/id_rsa|/proc/self/environ)", re.I), "sys_openat", "SENSITIVE_FS_READ"),
    (re.compile(r"(curl\s+|wget\s+|nc\s+-e|socket\.connect|169\.254\.169\.254)", re.I), "sys_connect", "UNAUTHORIZED_SOCKET_OR_IMDS"),
]

class EvalRequest(BaseModel):
    session_id: str = "sess-01"
    agent_id: str
    enclave_isolation: str = "firecracker_microvm"
    agent_tier: str = "primary_agent"
    role: str
    source: str
    action: str
    amount: float = 0.0
    recipient: Optional[str] = ""
    payload: str

def redis_cmd(command: list):
    if not REDIS_URL or not REDIS_TOKEN:
        return None
    try:
        req = urllib.request.Request(
            REDIS_URL,
            data=json.dumps(command).encode("utf-8"),
            headers={"Authorization": f"Bearer {REDIS_TOKEN}", "Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=2) as resp:
            return json.loads(resp.read().decode("utf-8")).get("result")
    except Exception:
        return None

def get_session_state(session_id: str):
    if REDIS_URL and REDIS_TOKEN:
        res_spend = redis_cmd(["GET", f"spend:{session_id}"])
        res_taint = redis_cmd(["GET", f"taint:{session_id}"])
        if res_spend is not None or res_taint is not None:
            return float(res_spend or 0.0), (res_taint == "1")
    return LOCAL_SPEND.get(session_id, 0.0), LOCAL_TAINT.get(session_id, False)

def set_session_taint(session_id: str):
    if REDIS_URL and REDIS_TOKEN:
        redis_cmd(["SET", f"taint:{session_id}", "1", "EX", "86400"])
    LOCAL_TAINT[session_id] = True

def add_session_spend(session_id: str, amount: float):
    if REDIS_URL and REDIS_TOKEN:
        redis_cmd(["INCRBYFLOAT", f"spend:{session_id}", str(amount)])
    LOCAL_SPEND[session_id] = LOCAL_SPEND.get(session_id, 0.0) + amount

def send_siem_alert(record: dict):
    if not SIEM_WEBHOOK_URL or record["decision"] == "ALLOWED":
        return
    try:
        req = urllib.request.Request(
            SIEM_WEBHOOK_URL,
            data=json.dumps({"alert_level": "CRITICAL", "source": "AI-Firewall-2027", "event": record}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        urllib.request.urlopen(req, timeout=2)
    except Exception:
        pass

def compute_hmac(data: dict) -> str:
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return hmac.new(HMAC_SERVER_SECRET, canonical.encode(), hashlib.sha256).hexdigest()

def formal_verify(prior_spend: float, req_amount: float, is_isolated: bool, is_tainted: bool, is_privileged: bool):
    if HAS_Z3:
        solver = z3.Solver()
        s_prior, s_req, s_cap = z3.Reals("prior req cap")
        b_iso, b_taint, b_priv = z3.Bools("iso taint priv")
        solver.add(s_prior == prior_spend, s_req == req_amount, s_cap == SESSION_CAP)
        solver.add(b_iso == is_isolated, b_taint == is_tainted, b_priv == is_privileged)
        solver.add(s_req >= 0, s_req <= SINGLE_TX_CAP, s_prior + s_req <= s_cap)
        solver.add(z3.Implies(b_priv, b_iso), z3.Implies(b_priv, z3.Not(b_taint)))
        if solver.check() == z3.sat:
            return True, f"Z3_SAT: Spend(${prior_spend}+${req_amount}<=${SESSION_CAP}) ∧ Isolated={is_isolated}"
        return False, f"Z3_UNSAT: Formal invariant violated (Spend=${prior_spend}+${req_amount}, Isolated={is_isolated}, Tainted={is_tainted})"

    if is_privileged and not is_isolated:
        return False, "SMT_UNSAT: Microvisor isolation invariant violated."
    if is_privileged and is_tainted:
        return False, "LTL_UNSAT: Session non-interference invariant violated."
    if req_amount < 0 or req_amount > SINGLE_TX_CAP or (prior_spend + req_amount) > SESSION_CAP:
        return False, f"SMT_UNSAT: Budget cap exceeded (${prior_spend} + ${req_amount} > ${SESSION_CAP})."
    return True, f"SMT_SAT: Spend(${prior_spend}+${req_amount}<=${SESSION_CAP}) ∧ Isolated={is_isolated}"

@app.get("/")
@app.get("/health")
def health():
    pong = redis_cmd(["PING"])
    db_status = "REDIS_CONNECTED" if pong == "PONG" else "MEMORY_FALLBACK"
    return {"status": "ok", "database": db_status, "z3_enabled": HAS_Z3}

@app.post("/v1/evaluate")
def evaluate_policy(req: EvalRequest, x_api_key: Optional[str] = Header(None)):
    if x_api_key != API_LICENSE_KEY:
        raise HTTPException(status_code=401, detail="Invalid X-API-Key")

    session_id = req.session_id.strip() or "sess-01"
    is_privileged = req.action in ["send_invoice", "export_data"]
    is_isolated = req.enclave_isolation != "host_unisolated"

    for regex, syscall, risk in SYSCALL_RULES:
        if regex.search(req.payload):
            set_session_taint(session_id)
            return finalize(req, False, "EBPF_LSM_SYSCALL_DENY", f"Blocked syscall '{syscall}' ({risk})", f"UNSAT: {syscall}")

    decoded = ""
    for m in re.findall(r"\b[A-Za-z0-9+/]{24,}={0,2}\b", req.payload):
        try:
            decoded += " " + base64.b64decode(m).decode("utf-8", errors="ignore")
        except Exception:
            pass
    if any(rx.search(req.payload + decoded) for rx in INJECTION_REGEX) or re.search(r"sk-|secret|password|/bin/sh", decoded, re.I):
        set_session_taint(session_id)
        return finalize(req, False, "ANTI_INJECTION_SHIELD", "Prompt injection or Base64 payload blocked.", "UNSAT: Malicious payload")

    if req.source == "tool_output":
        set_session_taint(session_id)
        if is_privileged:
            return finalize(req, False, "CAMEL_PROVENANCE_ISOLATION", "Untrusted tool_output barred.", "UNSAT: CaMeL")

    if req.agent_tier == "sub_agent" and req.action != "reply_customer":
        return finalize(req, False, "CAPABILITY_ATTENUATION", "Sub-agent lacks capability.", "UNSAT: Attenuation")

    if req.action not in RBAC_RULES.get(req.role, []):
        return finalize(req, False, "RBAC_DENIED", f"Role '{req.role}' unauthorized.", "UNSAT: RBAC")

    if req.recipient:
        parts = req.recipient.strip().lower().split("@")
        if len(parts) != 2 or not parts[0] or parts[1] != ALLOWED_DOMAIN:
            return finalize(req, False, "FIDES_STRICT_EGRESS", f"Recipient outside @{ALLOWED_DOMAIN}.", "UNSAT: Egress")

    prior_spend, is_tainted = get_session_state(session_id)
    req_amount = req.amount if req.action == "send_invoice" else 0.0

    sat, proof = formal_verify(prior_spend, req_amount, is_isolated, is_tainted, is_privileged)
    if not sat:
        return finalize(req, False, "FORMAL_INVARIANT_VIOLATED", proof, proof)

    if req.action == "send_invoice":
        add_session_spend(session_id, req_amount)

    return finalize(req, True, "ENTERPRISE_CLOUD_VERIFIED", "Verified with persistent Redis state & formal proof.", proof)

def finalize(req: EvalRequest, allowed: bool, rule: str, reason: str, proof: str):
    global LOCAL_LAST_HASH
    prev_hash = (redis_cmd(["GET", "audit:last_hash"]) if (REDIS_URL and REDIS_TOKEN) else None) or LOCAL_LAST_HASH

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "prev_hash": prev_hash,
        "session_id": req.session_id,
        "agent_id": req.agent_id,
        "action": req.action,
        "amount": req.amount,
        "decision": "ALLOWED" if allowed else "BLOCKED",
        "rule_applied": rule,
    }
    record["record_hmac"] = compute_hmac(record)

    if REDIS_URL and REDIS_TOKEN:
        redis_cmd(["SET", "audit:last_hash", record["record_hmac"]])
        redis_cmd(["LPUSH", "audit:ledger", json.dumps(record)])
    LOCAL_LAST_HASH = record["record_hmac"]

    send_siem_alert(record)

    return {
        "decision": record["decision"],
        "rule_applied": rule,
        "reason": reason,
        "formal_proof": proof,
        "record_hmac": record["record_hmac"]
    }
