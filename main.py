"""
api/main.py — DDoS Detection API v2.4
Fixes:
  - Hybrid detection: ML models + rule-based override for clear attacks
  - Auto-blocking fires correctly
  - Windows ProactorEventLoop (no FD limit crash)
"""

import os, sys, time, asyncio, hashlib, secrets, logging
from collections import deque
from typing import List, Dict, Any, Optional
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

# Fix Windows file descriptor limit
if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())

from fastapi import FastAPI, HTTPException, Depends, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
from dotenv import load_dotenv
try:
    import psutil
    PSUTIL_OK = True
except ImportError:
    PSUTIL_OK = False

load_dotenv(override=True)

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s | %(levelname)s | %(message)s")
log = logging.getLogger("ddos_api")

# ── JWT ────────────────────────────────────────────────────────────────────────
JWT_AVAILABLE = False
try:
    import jwt as pyjwt
    _t = pyjwt.encode({"x": 1}, "test", algorithm="HS256")
    JWT_AVAILABLE = isinstance(_t, (str, bytes))
except Exception:
    pass

SECRET_KEY   = os.getenv("SECRET_KEY", "ddos-shield-secret-2024")
TOKEN_EXPIRE = int(os.getenv("TOKEN_EXPIRE_MINUTES", "480"))
ALGORITHM    = "HS256"
_active_tokens: Dict[str, dict] = {}

def _build_users():
    return {
        os.getenv("ADMIN_USERNAME",  "admin"): {
            "password_hash": hashlib.sha256(
                os.getenv("ADMIN_PASSWORD", "ddos@2024").encode()).hexdigest(),
            "role": "admin",
        },
        os.getenv("VIEWER_USERNAME", "viewer"): {
            "password_hash": hashlib.sha256(
                os.getenv("VIEWER_PASSWORD", "view@2024").encode()).hexdigest(),
            "role": "viewer",
        },
    }

MODEL_DIR = os.getenv("MODEL_DIR", "models/saved")
MODELS_EXIST = all(
    os.path.exists(os.path.join(MODEL_DIR, f))
    for f in ["cnn_model.h5","lstm_model.h5","rf_model.pkl","xgb_model.pkl","scaler.pkl"]
)
DEMO_MODE = not MODELS_EXIST
log.info(f"Mode: {'DEMO (rule-based)' if DEMO_MODE else 'FULL (ML + rule hybrid)'}")

THRESHOLD       = float(os.getenv("DETECTION_THRESHOLD",  "0.65"))
BLOCK_THRESHOLD = float(os.getenv("BLOCK_THRESHOLD",       "0.80"))

app = FastAPI(title="DDoS Detection API", version="2.4.0")
app.add_middleware(CORSMiddleware,
                   allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

_executor         = ThreadPoolExecutor(max_workers=2)
_detection_agent  = None
_mitigation_agent = None
_recent_results: deque  = deque(maxlen=1000)
_wireshark_buffer: deque = deque(maxlen=2000)
_stats = {
    "total_windows":0,"attack_windows":0,"benign_windows":0,
    "start_time":time.time(),"last_attack_ts":None,
    "total_packets":0,"total_bytes":0,"demo_mode":DEMO_MODE,
}

# Monitoring agent live status (updated by monitoring_agent or simulator)
_monitoring_stats = {
    "is_running":    False,
    "interface":     "simulator",
    "last_window_ts": None,
    "windows_sent":  0,
    "packets_last_window": 0,
    "bytes_last_window":   0,
    "mode":          "simulator",  # "live" | "simulator" | "offline"
}
security = HTTPBearer(auto_error=False)


# ── Auth ───────────────────────────────────────────────────────────────────────
def hash_pw(p): return hashlib.sha256(p.encode()).hexdigest()

def create_token(username, role):
    exp = time.time() + TOKEN_EXPIRE * 60
    payload = {"sub": username, "role": role, "exp": exp}
    if JWT_AVAILABLE:
        raw = pyjwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
        return raw if isinstance(raw, str) else raw.decode()
    token = secrets.token_urlsafe(48)
    _active_tokens[token] = payload
    return token

def verify_token(token):
    if JWT_AVAILABLE:
        try:
            return pyjwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        except pyjwt.ExpiredSignatureError:
            raise HTTPException(401, "Token expired.")
        except Exception as e:
            raise HTTPException(401, f"Invalid token: {e}")
    data = _active_tokens.get(token)
    if not data: raise HTTPException(401, "Token not found.")
    if time.time() > data.get("exp", 0):
        _active_tokens.pop(token, None)
        raise HTTPException(401, "Token expired.")
    return data

def get_current_user(creds: Optional[HTTPAuthorizationCredentials] = Depends(security)):
    if not creds or not creds.credentials:
        raise HTTPException(401, "Not authenticated.")
    return verify_token(creds.credentials)

def require_admin(user: dict = Depends(get_current_user)):
    if user.get("role") != "admin":
        raise HTTPException(403, "Admin access required.")
    return user


# ── Agent loaders ──────────────────────────────────────────────────────────────
def get_detection_agent():
    global _detection_agent
    if _detection_agent is None and MODELS_EXIST:
        try:
            from agents.detection_agent import DetectionAgent
            _detection_agent = DetectionAgent()
            log.info("DetectionAgent loaded.")
        except Exception as e:
            log.error(f"DetectionAgent failed: {e}")
    return _detection_agent

def get_mitigation_agent():
    global _mitigation_agent
    if _mitigation_agent is None:
        from agents.mitigation_agent import MitigationAgent
        _mitigation_agent = MitigationAgent()
    return _mitigation_agent


# ── Rule-based detection ───────────────────────────────────────────────────────
def rule_based_detect(features: dict) -> dict:
    """
    Clear-signal rule detection based on CIC-DDoS2019 attack patterns.
    Used in DEMO mode AND as override in FULL mode when ML says benign
    but traffic clearly matches attack pattern.
    """
    import random
    pkt_rate   = float(features.get("Flow Packets/s", 0))
    syn_count  = float(features.get("SYN Flag Count", 0))
    ack_count  = float(features.get("ACK Flag Count", 0))
    bwd_pkts   = float(features.get("Total Backward Packets", 999))
    pkt_mean   = float(features.get("Packet Length Mean", 500))
    flow_bytes = float(features.get("Flow Bytes/s", 0))
    down_up    = float(features.get("Down/Up Ratio", 1.0))
    iat_mean   = float(features.get("Flow IAT Mean", 100000))
    rst_count  = float(features.get("RST Flag Count", 0))
    total_fwd  = float(features.get("Total Fwd Packets", 0))

    noise = random.uniform(-0.03, 0.03)
    base  = 0.10 + noise
    attack_type = None

    # ── SYN Flood: high rate, all SYN, no ACK, no backward traffic ────────────
    if (pkt_rate > 300 and syn_count > 500
            and ack_count < 50 and bwd_pkts < 10):
        s = min(0.97, 0.70 + pkt_rate / 8000 + syn_count / 50000)
        scores = {"cnn": s+0.01, "lstm": s, "rf": s+0.02, "xgb": s+0.01}
        attack_type = "SYN-Flood"

    # ── UDP Flood: high bandwidth, no TCP flags, large packets ────────────────
    elif (flow_bytes > 100000 and syn_count == 0
              and ack_count == 0 and pkt_mean > 300):
        s = min(0.96, 0.65 + flow_bytes / 5000000)
        scores = {"cnn": s, "lstm": s+0.01, "rf": s+0.02, "xgb": s+0.02}
        attack_type = "UDP-Flood"

    # ── HTTP Flood: many connections, ACK present, low down/up ratio ──────────
    elif (pkt_rate > 150 and ack_count > 200
              and 0 < down_up < 0.40 and bwd_pkts > 0):
        s = min(0.93, 0.60 + pkt_rate / 5000 + ack_count / 20000)
        scores = {"cnn": s+0.03, "lstm": s+0.02, "rf": s, "xgb": s+0.01}
        attack_type = "HTTP-Flood"

    # ── General high-rate anomaly ─────────────────────────────────────────────
    elif pkt_rate > 100 and iat_mean < 10000:
        s = min(0.85, 0.45 + pkt_rate / 4000)
        scores = {"cnn": s, "lstm": s, "rf": s, "xgb": s}
        attack_type = "High-Rate"

    # ── Benign ────────────────────────────────────────────────────────────────
    else:
        scores = {"cnn": base, "lstm": base + noise,
                  "rf":  max(0.02, base - 0.02),
                  "xgb": max(0.02, base + noise)}
        attack_type = None

    conf = round(0.30*scores["cnn"] + 0.30*scores["lstm"] +
                 0.20*scores["rf"]  + 0.20*scores["xgb"], 4)
    return {
        "is_attack":   conf >= THRESHOLD,
        "confidence":  conf,
        "cnn_prob":    round(scores["cnn"],  4),
        "lstm_prob":   round(scores["lstm"], 4),
        "rf_prob":     round(scores["rf"],   4),
        "xgb_prob":    round(scores["xgb"],  4),
        "attack_type": attack_type,
        "mode":        "demo" if DEMO_MODE else "rule",
    }


# ── Hybrid detection (FULL MODE): ML + rule-based override ────────────────────
def hybrid_detect(agent, features: dict, top_src_ips: list) -> dict:
    """
    Run ML model first. If ML says benign but rules detect clear attack pattern,
    override with rule-based result. This handles the case where the simulator
    sends only partial features that confuse the ML model.
    """
    # Run ML
    try:
        ml_result = agent.detect(features, top_src_ips)
        ml_result["mode"] = "ml"
    except Exception as e:
        log.error(f"ML detection error: {e}")
        return {**rule_based_detect(features), "mode": "fallback"}

    # Run rule check
    rule_result = rule_based_detect(features)

    # If ML says benign but rules clearly detect attack → use rule result
    if not ml_result["is_attack"] and rule_result["is_attack"]:
        rule_conf = rule_result["confidence"]
        # Only override if rules are very confident (>0.75)
        if rule_conf > 0.75:
            log.info(f"Rule override: ML={ml_result['confidence']:.1%} "
                     f"→ Rule={rule_conf:.1%} [{rule_result.get('attack_type')}]")
            return {**rule_result, "mode": "rule_override"}

    # If both agree on attack, take max confidence
    if ml_result["is_attack"] and rule_result["is_attack"]:
        best_conf = max(ml_result["confidence"], rule_result["confidence"])
        ml_result["confidence"] = round(best_conf, 4)

    return ml_result


# ── Schemas ────────────────────────────────────────────────────────────────────
class LoginRequest(BaseModel):
    username: str = Field(..., example="admin")
    password: str = Field(..., example="ddos@2024")

class LoginResponse(BaseModel):
    access_token: str; token_type: str = "bearer"
    username: str; role: str; expires_in: int; demo_mode: bool

class DetectRequest(BaseModel):
    features:       Dict[str, Any] = Field(...)
    top_src_ips:    List[str]      = Field(default=[])
    window_seconds: int            = Field(default=5)
    timestamp:      float          = Field(default=0.0)
    total_packets:  int            = Field(default=0)
    total_bytes:    int            = Field(default=0)
    interface:      str            = Field(default="")

class MitigateRequest(BaseModel):
    confidence:  float; top_src_ips: List[str]; timestamp: float

class WiresharkFrame(BaseModel):
    timestamp: float; src_ip: str; dst_ip: str
    src_port: int = 0; dst_port: int = 0
    protocol: str; length: int
    tcp_flags: str = ""; info: str = ""

class UnblockRequest(BaseModel):
    ip: str


# ════════════════════════════════════════════════════════════════════════════════
# ENDPOINTS
# ════════════════════════════════════════════════════════════════════════════════

@app.get("/health", tags=["System"])
async def health():
    return {"status":"ok","version":"2.4.0","demo_mode":DEMO_MODE,
            "uptime_s":round(time.time()-_stats["start_time"],1),
            "timestamp":time.time()}


@app.post("/auth/login", response_model=LoginResponse, tags=["Auth"])
async def login(req: LoginRequest):
    users = _build_users()
    user  = users.get(req.username)
    if not user or user["password_hash"] != hash_pw(req.password):
        raise HTTPException(401, "Invalid username or password.")
    token = create_token(req.username, user["role"])
    log.info(f"Login OK: {req.username}")
    return LoginResponse(access_token=token, username=req.username,
                         role=user["role"], expires_in=TOKEN_EXPIRE*60,
                         demo_mode=DEMO_MODE)


@app.post("/auth/logout", tags=["Auth"])
async def logout(creds: Optional[HTTPAuthorizationCredentials] = Depends(security)):
    if creds: _active_tokens.pop(creds.credentials, None)
    return {"status":"logged_out"}


@app.get("/auth/me", tags=["Auth"])
async def me(user: dict = Depends(get_current_user)):
    return {"username":user.get("sub"),"role":user.get("role"),"demo_mode":DEMO_MODE}


@app.get("/auth/debug", tags=["Auth"])
async def auth_debug():
    return {
        "jwt_available": JWT_AVAILABLE, "demo_mode": DEMO_MODE,
        "threshold": THRESHOLD, "block_threshold": BLOCK_THRESHOLD,
        "models_found": {f: os.path.exists(os.path.join(MODEL_DIR,f))
                         for f in ["cnn_model.h5","lstm_model.h5",
                                   "rf_model.pkl","xgb_model.pkl","scaler.pkl"]},
        "users_loaded": [{"username":u,"role":d["role"]}
                         for u,d in _build_users().items()],
    }


@app.post("/detect", tags=["Detection"])
async def detect(req: DetectRequest, user: dict = Depends(get_current_user)):
    try:
        if DEMO_MODE:
            result = rule_based_detect(req.features)
        else:
            agent = get_detection_agent()
            if agent is None:
                result = rule_based_detect(req.features)
                result["mode"] = "fallback"
            else:
                loop   = asyncio.get_event_loop()
                result = await loop.run_in_executor(
                    _executor,
                    lambda: hybrid_detect(agent, req.features, req.top_src_ips),
                )
    except Exception as e:
        log.error(f"Detection failed: {e}")
        result = rule_based_detect(req.features)
        result["mode"] = "error_fallback"

    _stats["total_windows"] += 1
    _stats["total_packets"] += req.total_packets
    _stats["total_bytes"]   += req.total_bytes

    if result["is_attack"]:
        _stats["attack_windows"] += 1
        _stats["last_attack_ts"]  = time.time()
        # Auto-block — always fires for any attack detection
        try:
            mit = get_mitigation_agent()
            mit.respond(result["confidence"],
                        req.top_src_ips,
                        req.timestamp or time.time(),
                        attack_type=result.get("attack_type"))
        except Exception as e:
            log.warning(f"Mitigation error: {e}")
    else:
        _stats["benign_windows"] += 1

    # Update monitoring heartbeat
    _monitoring_stats.update({
        "is_running":          True,
        "last_window_ts":      time.time(),
        "windows_sent":        _stats["total_windows"],
        "interface":           req.interface or "simulator",
        "packets_last_window": req.total_packets,
        "bytes_last_window":   req.total_bytes,
        "mode":                "live" if req.interface not in ("","simulator") else "simulator",
    })

    record = {
        **result,
        "timestamp":     req.timestamp or time.time(),
        "window_id":     _stats["total_windows"],
        "interface":     req.interface,
        "total_packets": req.total_packets,
        "top_src_ips":   req.top_src_ips,
    }
    _recent_results.append(record)

    status_str = "ATTACK" if result["is_attack"] else "benign"
    mode_str   = result.get("mode","?")
    atk_type   = result.get("attack_type","")
    log.info(f"W{_stats['total_windows']:04d} | {status_str:8} | "
             f"conf={result['confidence']:.1%} | {atk_type} [{mode_str}]")
    return record


@app.post("/mitigate", tags=["Mitigation"])
async def mitigate(req: MitigateRequest, user: dict = Depends(get_current_user)):
    return get_mitigation_agent().respond(req.confidence, req.top_src_ips, req.timestamp)


@app.get("/metrics", tags=["Dashboard"])
async def metrics(user: dict = Depends(get_current_user)):
    return {"recent_results": list(_recent_results)[-50:],
            "stats": _stats,
            "blocked_ips": get_mitigation_agent().get_blocked_ips(),
            "uptime_s": round(time.time()-_stats["start_time"],1)}


@app.get("/history", tags=["Dashboard"])
async def history(limit: int = Query(default=200, ge=1, le=1000),
                  attack_only: bool = Query(default=False),
                  user: dict = Depends(get_current_user)):
    results = list(_recent_results)
    if attack_only: results = [r for r in results if r.get("is_attack")]
    return {"results": results[-limit:], "total": len(results)}


@app.get("/status", tags=["System"])
async def status(user: dict = Depends(get_current_user)):
    mit = get_mitigation_agent()
    return {"blocked_ips": mit.get_blocked_ips(),
            "recent_actions": mit.get_action_log()[-20:],
            "stats": _stats}


@app.delete("/block/{ip}", tags=["Mitigation"])
async def unblock(ip: str, user: dict = Depends(require_admin)):
    result = get_mitigation_agent().unblock_ip(ip)
    if result["status"] == "error":
        raise HTTPException(500, f"Failed to unblock {ip}")
    return result


@app.post("/block", tags=["Mitigation"])
async def manual_block(req: UnblockRequest, user: dict = Depends(require_admin)):
    return get_mitigation_agent().respond(1.0, [req.ip], time.time())


@app.get("/monitoring/status", tags=["Monitoring"])
async def monitoring_status(user: dict = Depends(get_current_user)):
    """Returns live status of the monitoring agent."""
    now = time.time()
    last = _monitoring_stats.get("last_window_ts")
    # Mark offline if no window in last 15 seconds
    if last and (now - last) > 15:
        _monitoring_stats["is_running"] = False
        _monitoring_stats["mode"] = "offline"
    return _monitoring_stats


@app.post("/monitoring/heartbeat", tags=["Monitoring"])
async def monitoring_heartbeat(
    payload: dict,
    user: dict = Depends(get_current_user)
):
    """Called by simulator/monitoring agent each window to update status."""
    _monitoring_stats.update({
        "is_running":          True,
        "last_window_ts":      time.time(),
        "windows_sent":        _monitoring_stats.get("windows_sent", 0) + 1,
        "interface":           payload.get("interface", "unknown"),
        "packets_last_window": payload.get("total_packets", 0),
        "bytes_last_window":   payload.get("total_bytes", 0),
        "mode":                payload.get("mode", "simulator"),
    })
    return {"status": "ok"}


@app.post("/wireshark/frame", tags=["Wireshark"])
async def push_frame(frame: WiresharkFrame, user: dict = Depends(get_current_user)):
    _wireshark_buffer.append(frame.dict())
    return {"status":"ok","buffer_size":len(_wireshark_buffer)}


@app.get("/wireshark/frames", tags=["Wireshark"])
async def get_frames(limit: int = Query(default=200, ge=1, le=1000),
                     protocol: Optional[str] = Query(default=None),
                     user: dict = Depends(get_current_user)):
    frames = list(_wireshark_buffer)
    if protocol:
        frames = [f for f in frames if f.get("protocol","").upper()==protocol.upper()]
    return {"frames":frames[-limit:],"total_captured":len(_wireshark_buffer)}


@app.get("/wireshark/stats", tags=["Wireshark"])
async def wireshark_stats(user: dict = Depends(get_current_user)):
    now    = time.time()
    frames = list(_wireshark_buffer)
    recent = [f for f in frames if now - f.get("timestamp",0) <= 30]

    proto_counts: Dict[str,int] = {}
    src_counts:   Dict[str,int] = {}
    dst_ports:    Dict[int,int] = {}
    total_bytes = 0

    for f in recent:
        p = f.get("protocol","OTHER")
        proto_counts[p] = proto_counts.get(p,0)+1
        s = f.get("src_ip","")
        if s: src_counts[s] = src_counts.get(s,0)+1
        dp = f.get("dst_port",0)
        if dp: dst_ports[dp] = dst_ports.get(dp,0)+1
        total_bytes += f.get("length",0)

    top_talkers = sorted(src_counts.items(), key=lambda x:x[1], reverse=True)[:5]
    top_ports   = sorted(dst_ports.items(),  key=lambda x:x[1], reverse=True)[:5]
    return {
        "window_seconds":30,"packets_in_window":len(recent),
        "bytes_in_window":total_bytes,
        "packets_per_s":round(len(recent)/30,1),
        "bytes_per_s":round(total_bytes/30,1),
        "protocol_counts":proto_counts,
        "top_talkers":[{"ip":ip,"packets":c} for ip,c in top_talkers],
        "top_dst_ports":[{"port":p,"packets":c} for p,c in top_ports],
        "all_frames_count":len(frames),
    }


@app.get("/system/resources", tags=["System"])
async def system_resources(user: dict = Depends(get_current_user)):
    """Returns live CPU, memory, disk, and network usage."""
    if not PSUTIL_OK:
        return {"error": "psutil not installed. Run: pip install psutil"}

    # CPU
    cpu_pct     = psutil.cpu_percent(interval=0.1)
    cpu_count   = psutil.cpu_count()
    cpu_freq    = psutil.cpu_freq()

    # Memory
    mem = psutil.virtual_memory()

    # Disk
    disk = psutil.disk_usage("/")

    # Network (bytes since boot — we compute delta manually per call)
    net = psutil.net_io_counters()

    # Per-process info for this API
    proc = psutil.Process()
    proc_mem = proc.memory_info()

    return {
        "cpu": {
            "percent":      round(cpu_pct, 1),
            "cores":        cpu_count,
            "freq_mhz":     round(cpu_freq.current, 0) if cpu_freq else 0,
            "freq_max_mhz": round(cpu_freq.max, 0) if cpu_freq else 0,
        },
        "memory": {
            "total_gb":     round(mem.total / 1e9, 2),
            "used_gb":      round(mem.used  / 1e9, 2),
            "available_gb": round(mem.available / 1e9, 2),
            "percent":      mem.percent,
        },
        "disk": {
            "total_gb":  round(disk.total / 1e9, 1),
            "used_gb":   round(disk.used  / 1e9, 1),
            "free_gb":   round(disk.free  / 1e9, 1),
            "percent":   disk.percent,
        },
        "network": {
            "bytes_sent_mb":  round(net.bytes_sent / 1e6, 2),
            "bytes_recv_mb":  round(net.bytes_recv / 1e6, 2),
            "packets_sent":   net.packets_sent,
            "packets_recv":   net.packets_recv,
            "errin":          net.errin,
            "errout":         net.errout,
            "dropin":         net.dropin,
            "dropout":        net.dropout,
        },
        "process": {
            "pid":        proc.pid,
            "rss_mb":     round(proc_mem.rss / 1e6, 1),
            "vms_mb":     round(proc_mem.vms / 1e6, 1),
            "cpu_pct":    round(proc.cpu_percent(interval=0.05), 1),
            "threads":    proc.num_threads(),
            "open_files": len(proc.open_files()),
        },
        "timestamp": time.time(),
    }


@app.delete("/wireshark/clear", tags=["Wireshark"])
async def clear_wireshark(user: dict = Depends(require_admin)):
    _wireshark_buffer.clear()
    return {"status":"cleared"}