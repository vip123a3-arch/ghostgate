import asyncio, hashlib, os, random, time
from collections import defaultdict, deque

import httpx
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse

SALT = os.getenv("FP_SALT", "ghost-salt-2025")


class Protector:
    def __init__(self, window: int = 10, max_req: int = 30, ban_sec: int = 30):
        self.window = window
        self.max_req = max_req
        self.ban_sec = ban_sec
        self.hits = defaultdict(deque)
        self.bans = {}
        self.signatures = defaultdict(int)

    def _client_ip(self, req):
        return req.client.host if req.client else "unknown"

    def fingerprint(self, req):
        raw = f"{self._client_ip(req)}|{req.headers.get('user-agent', '')}|{SALT}"
        return hashlib.sha256(raw.encode()).hexdigest()

    def _cleanup_bans(self, now):
        for fp in [k for k, exp in self.bans.items() if exp <= now]:
            del self.bans[fp]

    def check(self, req):
        now = time.time()
        self._cleanup_bans(now)
        fp = self.fingerprint(req)
        if fp in self.bans:
            return False, "banned", fp
        q = self.hits[fp]
        while q and now - q[0] > self.window:
            q.popleft()
        q.append(now)
        self.signatures[fp] += 1
        if len(q) > self.max_req:
            self.bans[fp] = now + self.ban_sec
            return False, "rate_limited", fp
        return True, "ok", fp

    def top_attackers(self, limit=10):
        ranked = sorted(self.signatures.items(), key=lambda x: x[1], reverse=True)[:limit]
        return [{"signature": fp[:12], "score": c} for fp, c in ranked]


app = FastAPI(title="GhostGate")
guard = Protector(window=10, max_req=30, ban_sec=30)


@app.middleware("http")
async def shield(request: Request, call_next):
    allowed, status, fp = guard.check(request)
    if not allowed:
        return JSONResponse(
            {"status": status, "signature": fp[:12], "msg": "تم توقيفك — بصمة مجهولة"},
            status_code=429 if status == "rate_limited" else 403,
        )
    response = await call_next(request)
    response.headers["X-Ghost-Sig"] = fp[:8]
    if "server" in response.headers:
        del response.headers["server"]
    return response


@app.get("/", response_class=HTMLResponse)
async def home():
    return HTMLResponse(PAGE)


@app.post("/api/echo")
async def echo(request: Request, msg: str = Form("hi")):
    return {"echo": msg, "sig": guard.fingerprint(request)[:12]}


@app.get("/api/tracker")
async def tracker():
    return {
        "top_attackers": guard.top_attackers(10),
        "banned": [b[:12] for b in list(guard.bans.keys())[:20]],
        "active_ips_hashed": len(guard.hits),
    }


@app.get("/admin-panel")
async def honeypot(request: Request):
    fp = guard.fingerprint(request)
    guard.signatures[fp] += 10
    guard.bans[fp] = time.time() + guard.ban_sec * 5
    return {"status": "tagged", "signature": fp[:12]}


UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5) AppleWebKit/605.1.15 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/123.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    "Mozilla/5.0 (Android 14; Mobile; rv:119.0) Gecko/119.0 Firefox/119.0",
]


@app.post("/api/simulate")
async def simulate(request: Request, n: int = Form(300)):
    base = str(request.base_url).rstrip("/")
    sent = failed = 0
    codes = defaultdict(int)
    lim = asyncio.Semaphore(40)

    async with httpx.AsyncClient(timeout=5.0) as client:
        async def one():
            nonlocal sent, failed
            async with lim:
                try:
                    r = await client.get(
                        f"{base}/?r={random.random()}",
                        headers={"User-Agent": random.choice(UAS)},
                    )
                    codes[str(r.status_code)] += 1
                    sent += 1
                except Exception:
                    failed += 1

        await asyncio.gather(*[one() for _ in range(min(n, 600))])

    return {
        "sent": sent,
        "failed": failed,
        "codes": dict(codes),
        "top_attackers": guard.top_attackers(10),
        "banned_count": len(guard.bans),
    }


PAGE = """<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>GhostGate</title>
<style>
*{box-sizing:border-box}
body{font-family:system-ui;background:#0b0d12;color:#e6e6e6;margin:0;padding:1.2rem}
h1{text-align:center;font-size:1.15rem;margin:0 0 1.2rem}
.card{background:#151820;padding:1.1rem;border-radius:14px;margin:0 auto 1rem;max-width:720px;
      box-shadow:0 4px 20px rgba(0,0,0,.4)}
h2{margin:0 0 .7rem;font-size:.95rem;color:#7fb0ff}
button{width:100%;padding:.75rem;border:none;border-radius:9px;margin-top:.5rem;
       font-size:.95rem;font-weight:600;color:#fff;background:#4f8cff;cursor:pointer}
button.alt{background:#2ea56f}
button.alt2{background:#a15bff}
pre{background:#0b0d12;padding:.8rem;border-radius:8px;font-size:.75rem;max-height:260px;
    overflow:auto;color:#9fe6b0;white-space:pre-wrap;direction:ltr;text-align:left}
</style></head><body>
<h1>GhostGate — الدرع والمتتبع</h1>
<div class="card">
  <h2>اختبار الدرع</h2>
  <button onclick="sim()">محاكاة هجوم على نفس السيرفر</button>
  <button class="alt" onclick="track()">عرض المتتبع</button>
  <pre id="out">جاهز...</pre>
</div>
<div class="card">
  <h2>الفخ</h2>
  <button class="alt2" onclick="trap()">افتح /admin-panel (فخ)</button>
  <pre id="trapOut">جاهز...</pre>
</div>
<script>
async function sim(){
  out.textContent="جاري المحاكاة...";
  const fd=new FormData(); fd.append("n","300");
  const r=await fetch("/api/simulate",{method:"POST",body:fd});
  out.textContent=JSON.stringify(await r.json(),null,2);
}
async function track(){
  const r=await fetch("/api/tracker");
  out.textContent=JSON.stringify(await r.json(),null,2);
}
async function trap(){
  const r=await fetch("/admin-panel");
  trapOut.textContent=JSON.stringify(await r.json(),null,2);
}
</script></body></html>"""
