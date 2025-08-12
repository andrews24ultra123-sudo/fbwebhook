from fastapi import FastAPI, Request, Header, HTTPException
import base64, hashlib, requests, os
from typing import Optional

app = FastAPI()

# Use your Railway var for the PEM
FIREBLOCKS_PUBLIC_KEY_PEM = os.getenv("FIREBLOCKS_PUBLIC_KEY_PEM", "")
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "8252963389:AAHFAF6leFCXdccMao5-C3HCBMMmYPlIJjI")
TELEGRAM_CHAT_ID   = os.getenv("TELEGRAM_CHAT_ID", "54380770")
TIMEOUT_S = 6

def verify_rsa_sha512(body: bytes, signature_b64: Optional[str]) -> bool:
    if not signature_b64 or not FIREBLOCKS_PUBLIC_KEY_PEM:
        return False
    try:
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        public_key = load_pem_public_key(FIREBLOCKS_PUBLIC_KEY_PEM.encode())
        digest = hashlib.sha512(body).digest()
        signature = base64.b64decode(signature_b64)
        public_key.verify(signature, digest, padding.PKCS1v15(), hashes.SHA512())
        return True
    except Exception:
        return False

def send_telegram(msg: str) -> None:
    try:
        url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
        requests.post(url, json={"chat_id": TELEGRAM_CHAT_ID, "text": msg}, timeout=TIMEOUT_S)
    except Exception as e:
        print("Telegram error:", e)

@app.get("/healthz")
def health():
    return {"ok": True, "mode": "RSA"}

@app.post("/fireblocks/webhook")
async def fireblocks_webhook(request: Request, fireblocks_signature: Optional[str] = Header(default=None)):
    raw = await request.body()
    if not verify_rsa_sha512(raw, fireblocks_signature):
        raise HTTPException(status_code=401, detail="Invalid signature")

    try:
        payload = await request.json()
    except Exception:
        payload = {}
    t = payload.get("type") or payload.get("eventType") or payload.get("notificationType") or "unknown"
    data = payload.get("data") or {}
    tx_id = data.get("id") or data.get("txId")
    status = data.get("status")
    asset  = data.get("assetId") or data.get("asset") or data.get("currency")
    amount = data.get("amount") or (data.get("amountInfo") or {}).get("amount")

    msg = f"🔥 Fireblocks Event\nType: {t}\nID: {tx_id or '-'}\nStatus: {status or '-'}\nAsset: {asset or '-'}    Amount: {amount or '-'}"
    send_telegram(msg)
    return {"status": "ok"}
