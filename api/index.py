import os
import time
import secrets
import hashlib
import json
import requests
from urllib.parse import urlencode
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

ADMIN_KEY = os.getenv("ADMIN_KEY", "")
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "").rstrip("/")
KV_URL = os.getenv("KV_REST_API_URL", "")
KV_TOKEN = os.getenv("KV_REST_API_TOKEN", "")
PAIR_TTL = 300

app = FastAPI(title="MyPhoneGuard V3.5 Vercel", version="3.5")


def kv_cmd(*args):
    if not KV_URL or not KV_TOKEN:
        raise HTTPException(500, "Database (KV_REST_API_URL / KV_REST_API_TOKEN) not configured in Vercel")
    r = requests.post(KV_URL, headers={"Authorization": f"Bearer {KV_TOKEN}"}, json=list(args), timeout=10)
    r.raise_for_status()
    return r.json().get("result")


def kv_get_json(key):
    val = kv_cmd("GET", key)
    return json.loads(val) if val else None


def kv_set_json(key, data, ex=None):
    if ex:
        kv_cmd("SET", key, json.dumps(data), "EX", ex)
    else:
        kv_cmd("SET", key, json.dumps(data))


def hash_secret(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def require_admin(key: str | None):
    if not ADMIN_KEY:
        raise HTTPException(503, "ADMIN_KEY is not configured in Vercel")
    if not key or not secrets.compare_digest(key, ADMIN_KEY):
        raise HTTPException(401, "Invalid PC admin key")


def require_device(auth: str | None):
    if not auth or not auth.startswith("Bearer "):
        raise HTTPException(401, "Missing device token")
    token = auth[7:]
    dev_id = kv_cmd("GET", f"tok:{hash_secret(token)}")
    if not dev_id:
        raise HTTPException(401, "Unknown device token")
    dev = kv_get_json(f"dev:{dev_id}")
    if not dev:
        raise HTTPException(401, "Device not found")
    return dev


class PairRequest(BaseModel):
    code: str = Field(min_length=6, max_length=12)
    device_name: str = Field(default="Mobile Browser", max_length=60)


class LockCommand(BaseModel):
    device_id: str
    locked: bool
    message: str = Field(default="This device is locked by MyPhoneGuard PC Control.", max_length=500)


@app.get("/health")
def health():
    return {"ok": True, "service": "MyPhoneGuard V3.5 Vercel"}


@app.get("/", response_class=HTMLResponse)
@app.get("/pair", response_class=HTMLResponse)
def mobile_web_portal(code: str = ""):
    safe_code = "".join(c for c in code.upper() if c.isalnum())[:12]
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>MyPhoneGuard V3.5</title>
<script src="https://unpkg.com/html5-qrcode"></script>
<style>
  body {{ margin:0; font-family:'Segoe UI',Arial,sans-serif; background:#0b1220; color:#e2e8f0; display:flex; flex-direction:column; align-items:center; justify-content:center; min-height:100vh; }}
  .card {{ background:#17243a; padding:24px; border-radius:14px; width:90%; max-width:400px; box-shadow:0 10px 25px rgba(0,0,0,0.5); text-align:center; border:1px solid #253858; }}
  h2 {{ color:#60a5fa; margin-top:0; }}
  input {{ width:100%; padding:12px; margin:8px 0; border-radius:8px; border:1px solid #334155; background:#0b1220; color:#fff; font-size:16px; box-sizing:border-box; text-align:center; }}
  button {{ width:100%; padding:13px; margin-top:10px; border:none; border-radius:8px; background:#2563eb; color:#fff; font-size:16px; font-weight:bold; cursor:pointer; }}
  button.sec {{ background:#334155; }}
  #reader {{ width:100%; margin-top:10px; border-radius:8px; overflow:hidden; display:none; }}
  #lock-screen {{ position:fixed; top:0; left:0; width:100vw; height:100vh; background:#7f1d1d; color:#fff; display:none; flex-direction:column; align-items:center; justify-content:center; z-index:9999; text-align:center; padding:20px; box-sizing:border-box; }}
  .status {{ margin-top:14px; font-size:14px; color:#94a3b8; }}
</style>
</head>
<body>

<div class="card" id="pair-box">
  <h2>MyPhoneGuard V3.5</h2>
  <input id="devName" placeholder="Device Name" value="Redmi Note 12 Pro 5G">
  <input id="codeIn" placeholder="8-Digit Pairing Code" value="{safe_code}" maxlength="12" style="letter-spacing:2px;font-weight:bold;text-transform:uppercase;">
  <button class="sec" onclick="startScanner()">Scan PC QR Code</button>
  <div id="reader"></div>
  <div style="margin-top:12px;background:#0b1220;padding:10px;border-radius:8px;">
    <span id="capText" style="color:#38bdf8;font-weight:bold;"></span>
    <input id="capAns" type="number" placeholder="Enter CAPTCHA Answer">
  </div>
  <button onclick="submitPair()">CONNECT TO PC</button>
  <div class="status" id="statusText">Enter code or scan QR to request PC access.</div>
</div>

<div class="card" id="connected-box" style="display:none;">
  <h2 style="color:#4ade80;">Connected to PC</h2>
  <p>This device is actively monitored by MyPhoneGuard Control Center.</p>
  <p style="font-size:13px;color:#94a3b8;">Keep this browser tab open to receive instant Lock/Unlock commands.</p>
</div>

<div id="lock-screen">
  <div style="font-size:54px;font-weight:bold;">LOCKED</div>
  <h1 style="margin:10px 0;">DEVICE LOCKED</h1>
  <p id="lockMsg" style="font-size:18px;max-width:340px;line-height:1.5;">Locked by PC Administrator.</p>
  <p style="margin-top:30px;font-size:13px;color:#fca5a5;">Waiting for PC Unlock command...</p>
</div>

<script>
let a = Math.floor(Math.random()*8)+2, b = Math.floor(Math.random()*8)+2;
document.getElementById('capText').innerText = `CAPTCHA: ${{a}} + ${{b}} = ?`;
let html5QrCode = null;
let deviceToken = localStorage.getItem('mpg_token') || '';

if(deviceToken) {{
  document.getElementById('pair-box').style.display = 'none';
  document.getElementById('connected-box').style.display = 'block';
  startPolling();
}}

function startScanner() {{
  const rDiv = document.getElementById('reader');
  rDiv.style.display = 'block';
  html5QrCode = new Html5Qrcode("reader");
  html5QrCode.start({{ facingMode: "environment" }}, {{ fps: 10, qrbox: 220 }},
    (decodedText) => {{
      try {{
        const u = new URL(decodedText);
        const c = u.searchParams.get("code");
        if(c) document.getElementById('codeIn').value = c;
      }} catch(e) {{
        document.getElementById('codeIn').value = decodedText;
      }}
      html5QrCode.stop();
      rDiv.style.display = 'none';
      document.getElementById('statusText').innerText = "QR Scanned! Solve CAPTCHA and click Connect.";
    }}
  ).catch(err => alert("Camera error: " + err));
}}

async function submitPair() {{
  const ans = parseInt(document.getElementById('capAns').value);
  if(ans !== a + b) {{
    a = Math.floor(Math.random()*8)+2; b = Math.floor(Math.random()*8)+2;
    document.getElementById('capText').innerText = `CAPTCHA: ${{a}} + ${{b}} = ?`;
    document.getElementById('capAns').value = '';
    document.getElementById('statusText').innerText = "Wrong CAPTCHA! Try again.";
    return;
  }}
  const code = document.getElementById('codeIn').value.trim().toUpperCase();
  const device_name = document.getElementById('devName').value.trim() || "Mobile Browser";
  if(!code) return alert("Enter pairing code!");

  document.getElementById('statusText').innerText = "Request sent! Waiting for PC Approval...";
  const res = await fetch('/device/request-pair', {{
    method: 'POST', headers: {{'Content-Type':'application/json'}},
    body: JSON.stringify({{code, device_name}})
  }});
  const data = await res.json();
  if(!res.ok) {{
    document.getElementById('statusText').innerText = "Error: " + (data.detail || "Failed");
    return;
  }}
  waitForApproval(data.req_id);
}}

function waitForApproval(reqId) {{
  const timer = setInterval(async () => {{
    const res = await fetch('/device/check-approval/' + reqId);
    const data = await res.json();
    if(data.status === 'approved') {{
      clearInterval(timer);
      deviceToken = data.token;
      localStorage.setItem('mpg_token', deviceToken);
      document.getElementById('pair-box').style.display = 'none';
      document.getElementById('connected-box').style.display = 'block';
      startPolling();
    }} else if(data.status === 'rejected') {{
      clearInterval(timer);
      document.getElementById('statusText').innerText = "Connection Rejected by PC!";
    }}
  }}, 2000);
}}

function startPolling() {{
  setInterval(async () => {{
    try {{
      const res = await fetch('/device/state', {{
        headers: {{'Authorization': 'Bearer ' + deviceToken}}
      }});
      if(res.status === 401) {{
        localStorage.removeItem('mpg_token');
        location.reload();
        return;
      }}
      const data = await res.json();
      const lockEl = document.getElementById('lock-screen');
      if(data.locked) {{
        document.getElementById('lockMsg').innerText = data.lock_msg;
        lockEl.style.display = 'flex';
        if(document.documentElement.requestFullscreen && !document.fullscreenElement) {{
          document.documentElement.requestFullscreen().catch(()=>{{}});
        }}
      }} else {{
        lockEl.style.display = 'none';
        if(document.exitFullscreen && document.fullscreenElement) {{
          document.exitFullscreen().catch(()=>{{}});
        }}
      }}
    }} catch(e) {{}}
  }}, 1500);
}}
</script>
</body>
</html>"""


@app.post("/admin/pairing")
def create_pairing(x_admin_key: str | None = Header(default=None)):
    require_admin(x_admin_key)
    code = secrets.token_urlsafe(6).replace("-", "").replace("_", "").upper()[:8]
    kv_set_json(f"pair:{hash_secret(code)}", {"used": False}, ex=PAIR_TTL)
    base = PUBLIC_BASE_URL if PUBLIC_BASE_URL else "https://your-project.vercel.app"
    url = f"{base}/pair?{urlencode({'code': code})}"
    return {"ok": True, "code": code, "expires_in": PAIR_TTL, "qr_url": url}


@app.post("/device/request-pair")
def request_pair(body: PairRequest):
    pkey = f"pair:{hash_secret(body.code.strip().upper())}"
    pdata = kv_get_json(pkey)
    if not pdata or pdata.get("used"):
        raise HTTPException(403, "Invalid or expired pairing code")
    kv_cmd("DEL", pkey)
    req_id = secrets.token_hex(8)
    device_id = secrets.token_hex(6)
    token = secrets.token_urlsafe(32)
    req_obj = {
        "req_id": req_id,
        "device_name": body.device_name,
        "token": token,
        "device_id": device_id,
        "status": "pending",
    }
    kv_set_json(f"req:{req_id}", req_obj, ex=600)
    kv_cmd("SADD", "pending_ids", req_id)
    return {"ok": True, "req_id": req_id}


@app.get("/device/check-approval/{req_id}")
def check_approval(req_id: str):
    row = kv_get_json(f"req:{req_id}")
    if not row:
        raise HTTPException(404, "Request not found")
    if row["status"] == "approved":
        return {"status": "approved", "token": row["token"]}
    return {"status": row["status"]}


@app.get("/admin/pending")
def get_pending(x_admin_key: str | None = Header(default=None)):
    require_admin(x_admin_key)
    ids = kv_cmd("SMEMBERS", "pending_ids") or []
    pending_list = []
    for rid in ids:
        row = kv_get_json(f"req:{rid}")
        if row and row["status"] == "pending":
            pending_list.append({"req_id": rid, "device_name": row["device_name"]})
        else:
            kv_cmd("SREM", "pending_ids", rid)
    return {"pending": pending_list}


@app.post("/admin/approve/{req_id}/{decision}")
def decide_request(req_id: str, decision: str, x_admin_key: str | None = Header(default=None)):
    require_admin(x_admin_key)
    if decision not in ("approve", "reject"):
        raise HTTPException(400, "Invalid decision")
    row = kv_get_json(f"req:{req_id}")
    if not row or row["status"] != "pending":
        raise HTTPException(404, "Pending request not found")
    kv_cmd("SREM", "pending_ids", req_id)
    if decision == "approve":
        row["status"] = "approved"
        kv_set_json(f"req:{req_id}", row, ex=300)
        dev_data = {
            "id": row["device_id"],
            "name": row["device_name"],
            "last_seen": time.time(),
            "locked": True,
            "lock_msg": "Device Locked upon PC Approval!",
        }
        kv_set_json(f"dev:{row['device_id']}", dev_data)
        kv_cmd("SET", f"tok:{hash_secret(row['token'])}", row["device_id"])
        kv_cmd("SADD", "device_ids", row["device_id"])
    else:
        row["status"] = "rejected"
        kv_set_json(f"req:{req_id}", row, ex=120)
    return {"ok": True}


@app.get("/device/state")
def device_state(authorization: str | None = Header(default=None)):
    dev = require_device(authorization)
    dev["last_seen"] = time.time()
    kv_set_json(f"dev:{dev['id']}", dev)
    return {"locked": bool(dev["locked"]), "lock_msg": dev["lock_msg"]}


@app.get("/admin/devices")
def list_devices(x_admin_key: str | None = Header(default=None)):
    require_admin(x_admin_key)
    now = time.time()
    ids = kv_cmd("SMEMBERS", "device_ids") or []
    out = []
    for did in ids:
        d = kv_get_json(f"dev:{did}")
        if d:
            out.append({
                "id": d["id"],
                "name": d["name"],
                "online": (now - d["last_seen"]) < 15,
                "locked": bool(d["locked"]),
            })
    return {"devices": out}


@app.post("/admin/lock")
def set_lock(body: LockCommand, x_admin_key: str | None = Header(default=None)):
    require_admin(x_admin_key)
    d = kv_get_json(f"dev:{body.device_id}")
    if not d:
        raise HTTPException(404, "Device not found")
    d["locked"] = body.locked
    d["lock_msg"] = body.message
    kv_set_json(f"dev:{body.device_id}", d)
    return {"ok": True}