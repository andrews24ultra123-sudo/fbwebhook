from fastapi import FastAPI, Request, Header, HTTPException
import hmac, hashlib, base64, json, requests
from typing import Optional

app = FastAPI()

# ==== TEST CONFIG (hard-coded for your throwaway account) ====
SIGNING_MODE = "HMAC"  # keep HMAC for Fireblocks “secret key” webhooks
WEBHOOK_SECRET = "4c6a45e888b9e8f4e95f67cbb346e8a1d4dfc30f7acb27c4f95e88eebbbf4d90"  # 256-bit hex (test)
TELEGRAM_BOT_TOKEN = "8252963389:AAHFAF6leFCXdccMao5-C3HCBMMmYPlIJjI"
TELEGRAM_CHAT_ID = "54380770"
DEV_TEST_TOKEN = "dev-test-ok"  # lets you hit /test-notify safely during testing
# ============================================================

# --- Signature verification (HMAC) ---
def verify_hmac_sha256(body: bytes, signature_header: Optional[str]) -> bool:
    if not signature_header:
        return False
    mac = hmac.new(WEBHOOK_SECRET.encode(), body, hashlib.sha256).digest()
    expect_hex = mac.hex()
    expect_b64 = base64.b64encode(mac).decode()
    # Accept hex OR base64 (Fireblocks may send either)
    return hmac.compare_digest(signature_header, expect_hex) or hmac.compare_digest(signature_header, expect_b64)

# --- Telegram ---
def send_telegram(msg: str) -> None:
    try:
        url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
        requests.post(url, json={"chat_id": TELEGRAM_CHAT_ID, "text": msg}, timeout=6)
    except Exception as e:
        print("Telegram error:", e)

# --- Pretty-format event ---
def pick(d: dict, *keys):
    return {k: d.get(k) for k in keys if k in d}

def format_event(payload: dict) -> str:
    t = payload.get("type") or payload.get("eventType") or payload.get("notificationType")
    data = payload.get("data") or {}
    tx = data if isinstance(data, dict) else {}

    event_id = payload.get("id") or tx.get("id") or tx.get("txId")
    status = tx.get("status")
    asset = tx.get("assetId") or tx.get("asset") or tx.get("currency")
    amount = tx.get("amount") or tx.get("amountInfo", {}).get("amount")
    src = tx.get("source", {}) or tx.get("sourceAddress") or tx.get("from")
    dst = tx.get("destination", {}) or tx.get("destinationAddress") or tx.get("to")
    txhash = tx.get("txHash") or tx.get("hash")
    created = tx.get("createdAt") or tx.get("created")

    def addr(a):
        if isinstance(a, dict):
            return a.get("address") or a.get("name") or a.get("id") or str(pick(a, "type", "name"))
        return str(a) if a else ""

    lines = [
        "🔥 Fireblocks Event",
        f"Type: {t or 'unknown'}",
        f"ID: {event_id or '-'}",
        f"Status: {status or '-'}",
        f"Asset: {asset or '-'}    Amount: {amount or '-'}",
        f"From: {addr(src)}",
        f"To:   {addr(dst)}",
    ]
    if txhash: lines.append(f"TxHash: {txhash}")
    if created: lines.append(f"Created: {created}")
    return "\n".join(lines)

@app.get("/healthz")
def health():
    return {"ok": True, "mode": SIGNING_MODE}

@app.post("/test-notify")
async def test_notify(request: Request, x_dev_token: Optional[str] = Header(default=None)):
    if x_dev_token != DEV_TEST_TOKEN:
        raise HTTPException(status_code=401, detail="Unauthorized")
    body = await request.json()
    send_telegram("✅ Test: " + json.dumps(body)[:900])
    return {"sent": True}

@app.post("/fireblocks/webhook")
async def fireblocks_webhook(
    request: Request,
    x_fireblocks_signature: Optional[str] = Header(default=None),
    x_webhook_secret: Optional[str] = Header(default=None),
    hmacsignature: Optional[str] = Header(default=None),
):
    raw = await request.body()

    # HMAC verification (accept common header names)
    verified = False
    for sig in (x_fireblocks_signature, x_webhook_secret, hmacsignature):
        if verify_hmac_sha256(raw, sig):
            verified = True
            break

    if not verified:
        raise HTTPException(status_code=401, detail="Invalid signature")

    try:
        payload = await request.json()
    except Exception:
        payload = {}

    msg = format_event(payload) if payload else "🔥 Fireblocks Event (unparsed)\n" + raw.decode(errors="ignore")[:900]
    send_telegram(msg)
    return {"status": "ok"}
