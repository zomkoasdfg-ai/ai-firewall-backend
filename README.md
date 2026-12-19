# AI-Firewall-2027 Backend

FastAPI policy gateway for runtime agent evaluation, threshold enforcement, and HMAC-chained audit logging.

## Endpoints
- `GET /health` — Service health check
- `POST /v1/evaluate` — Policy evaluation (`ALLOW` / `BLOCK`) with `X-API-Key`
- `GET /v1/ledger` — HMAC-chained decision log with `X-API-Key`
