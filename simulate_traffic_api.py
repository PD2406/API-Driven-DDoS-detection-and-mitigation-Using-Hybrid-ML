"""
simulate_traffic_api.py  —  DDoS Traffic Simulator (Windows, no Scapy needed)
Posts feature vectors directly to /detect. Works in both DEMO and FULL mode.

Run:
    python simulate_traffic_api.py                  # mixed 120s
    python simulate_traffic_api.py --mode syn       # SYN flood
    python simulate_traffic_api.py --mode udp       # UDP flood
    python simulate_traffic_api.py --mode http      # HTTP flood
    python simulate_traffic_api.py --mode normal    # benign only
    python simulate_traffic_api.py --mode mixed     # all types
    python simulate_traffic_api.py --duration 300   # 5 minutes
    python simulate_traffic_api.py --interval 2     # faster (2s windows)
"""

import argparse, os, time, random, requests, sys
from dotenv import load_dotenv
load_dotenv(override=True)

parser = argparse.ArgumentParser()
parser.add_argument("--mode",     default="mixed",
                    choices=["syn","udp","http","normal","mixed"])
parser.add_argument("--duration", type=int,   default=120)
parser.add_argument("--interval", type=float, default=3.0,  # reduced to 3s
                    help="Seconds between windows (default 3)")
parser.add_argument("--api",      default=os.getenv("API_URL","http://127.0.0.1:8000"))
parser.add_argument("--username", default=os.getenv("ADMIN_USERNAME","admin"))
parser.add_argument("--password", default=os.getenv("ADMIN_PASSWORD","ddos@2024"))
args = parser.parse_args()

# ── Login ─────────────────────────────────────────────────────────────────────
print(f"\n{'='*60}")
print(f"  DDoS Simulator  |  API: {args.api}")
print(f"  Mode: {args.mode}  |  Duration: {args.duration}s  |  Window: {args.interval}s")
print(f"{'='*60}")
print(f"\n[Sim] Connecting to API ...")

try:
    r = requests.post(f"{args.api}/auth/login",
                      json={"username": args.username, "password": args.password},
                      timeout=5)
    if r.status_code == 200:
        data    = r.json()
        TOKEN   = data["access_token"]
        HEADERS = {"Authorization": f"Bearer {TOKEN}"}
        mode_str = "DEMO (rule-based)" if data.get("demo_mode") else "FULL (ML models)"
        print(f"[Sim] Logged in as '{args.username}'  |  System mode: {mode_str}")
        print(f"[Sim] Dashboard: http://localhost:8501\n")
    else:
        print(f"[Sim] Login failed ({r.status_code}): {r.text}")
        print("[Sim] Start API: uvicorn api.main:app --reload")
        sys.exit(1)
except requests.exceptions.ConnectionError:
    print(f"[Sim] Cannot connect to {args.api}")
    print("[Sim] Start API first: uvicorn api.main:app --reload")
    sys.exit(1)

# ── Feature helpers ───────────────────────────────────────────────────────────
def rv(lo, hi): return round(random.uniform(lo, hi), 3)
def ri(lo, hi): return random.randint(lo, hi)
def ip():       return f"10.{ri(0,255)}.{ri(0,255)}.{ri(1,254)}"
def ips(n):     return [ip() for _ in range(n)]

# ── Attack Pattern 1: SYN Flood ───────────────────────────────────────────────
def syn_flood():
    n = ri(8000, 20000)
    return ({
        "Flow Packets/s":        n / 5,
        "Flow Bytes/s":          n * rv(44, 66) / 5,
        "Total Fwd Packets":     n,
        "Total Backward Packets": 0,
        "Flow Duration":         rv(4e6, 5e6),
        "Fwd Packet Length Mean": rv(44, 66),
        "Fwd Packet Length Std":  rv(0.5, 3),
        "Packet Length Mean":     rv(44, 66),
        "Packet Length Std":      rv(0.5, 3),
        "Packet Length Variance": rv(0.25, 9),
        "Flow IAT Mean":          rv(100, 800),
        "Flow IAT Std":           rv(10, 100),
        "Flow IAT Max":           rv(500, 2000),
        "Flow IAT Min":           rv(5, 50),
        "Fwd IAT Mean":           rv(100, 800),
        "Fwd Packets/s":          n / 5,
        "Bwd Packets/s":          0,
        "SYN Flag Count":         n,
        "ACK Flag Count":         0,
        "FIN Flag Count":         0,
        "PSH Flag Count":         0,
        "RST Flag Count":         0,
        "Down/Up Ratio":          0,
        "Init_Win_bytes_forward": ri(0, 512),
        "Min Packet Length":      rv(40, 54),
        "Max Packet Length":      rv(60, 80),
        "Average Packet Size":    rv(44, 66),
        "Total Length of Fwd Packets": n * rv(40, 66),
        "Total Length of Bwd Packets": 0,
        "Fwd Header Length":      n * 20,
        "Bwd Header Length":      0,
        "Subflow Fwd Packets":    n,
        "Subflow Fwd Bytes":      int(n * rv(40, 66)),
    }, ips(50), "SYN-FLOOD")

# ── Attack Pattern 2: UDP Flood ───────────────────────────────────────────────
def udp_flood():
    n    = ri(5000, 12000)
    size = rv(512, 1472)
    return ({
        "Flow Packets/s":         n / 5,
        "Flow Bytes/s":           n * size / 5,
        "Total Fwd Packets":      n,
        "Total Backward Packets": 0,
        "Flow Duration":          rv(4e6, 5e6),
        "Fwd Packet Length Mean": size,
        "Fwd Packet Length Std":  rv(5, 20),
        "Packet Length Mean":     size,
        "Packet Length Std":      rv(5, 20),
        "Packet Length Variance": rv(25, 400),
        "Flow IAT Mean":          rv(50, 500),
        "Flow IAT Std":           rv(5, 50),
        "Flow IAT Max":           rv(200, 1000),
        "Flow IAT Min":           rv(5, 30),
        "Fwd IAT Mean":           rv(50, 500),
        "Fwd Packets/s":          n / 5,
        "Bwd Packets/s":          0,
        "SYN Flag Count":         0,
        "ACK Flag Count":         0,
        "FIN Flag Count":         0,
        "PSH Flag Count":         0,
        "RST Flag Count":         0,
        "Down/Up Ratio":          0,
        "Min Packet Length":      rv(400, 600),
        "Max Packet Length":      rv(1400, 1500),
        "Average Packet Size":    size,
        "Total Length of Fwd Packets": int(n * size),
        "Total Length of Bwd Packets": 0,
        "Fwd Header Length":      n * 8,
        "Bwd Header Length":      0,
        "Subflow Fwd Packets":    n,
        "Subflow Fwd Bytes":      int(n * size),
        "Init_Win_bytes_forward": 0,
        "act_data_pkt_fwd":       n,
    }, ips(30), "UDP-FLOOD")

# ── Attack Pattern 3: HTTP Flood ──────────────────────────────────────────────
def http_flood():
    n   = ri(3000, 8000)
    bwd = ri(100, 500)
    return ({
        "Flow Packets/s":         n / 5,
        "Flow Bytes/s":           n * rv(200, 500) / 5,
        "Total Fwd Packets":      n,
        "Total Backward Packets": bwd,
        "Flow Duration":          rv(4e6, 5e6),
        "Fwd Packet Length Mean": rv(200, 500),
        "Fwd Packet Length Std":  rv(50, 150),
        "Bwd Packet Length Mean": rv(200, 800),
        "Bwd Packet Length Std":  rv(100, 400),
        "Packet Length Mean":     rv(200, 500),
        "Packet Length Std":      rv(80, 200),
        "Packet Length Variance": rv(6400, 40000),
        "Flow IAT Mean":          rv(500, 3000),
        "Flow IAT Std":           rv(100, 500),
        "Flow IAT Max":           rv(2000, 8000),
        "Flow IAT Min":           rv(50, 200),
        "Fwd IAT Mean":           rv(500, 3000),
        "Fwd Packets/s":          n / 5,
        "Bwd Packets/s":          bwd / 5,
        "SYN Flag Count":         ri(500, n // 2),
        "ACK Flag Count":         ri(1000, n),
        "FIN Flag Count":         ri(10, 100),
        "PSH Flag Count":         ri(100, n // 2),
        "RST Flag Count":         ri(50, 500),
        "Down/Up Ratio":          rv(0.05, 0.3),
        "Min Packet Length":      rv(60, 100),
        "Max Packet Length":      rv(400, 800),
        "Average Packet Size":    rv(200, 500),
        "Total Length of Fwd Packets": int(n * rv(200, 500)),
        "Total Length of Bwd Packets": int(bwd * rv(200, 800)),
        "Fwd Header Length":      n * 32,
        "Bwd Header Length":      bwd * 32,
        "Init_Win_bytes_forward": ri(8192, 65535),
        "Init_Win_bytes_backward": ri(4096, 32768),
        "Subflow Fwd Packets":    n,
        "Subflow Fwd Bytes":      int(n * rv(200, 500)),
    }, ips(200), "HTTP-FLOOD")

# ── Normal Traffic ────────────────────────────────────────────────────────────
def normal_traffic():
    n   = ri(20, 150)
    bwd = ri(10, 100)
    return ({
        "Flow Packets/s":         rv(5, 50),
        "Flow Bytes/s":           rv(1000, 80000),
        "Total Fwd Packets":      n,
        "Total Backward Packets": bwd,
        "Flow Duration":          rv(1e5, 5e6),
        "Fwd Packet Length Mean": rv(200, 800),
        "Fwd Packet Length Std":  rv(100, 400),
        "Bwd Packet Length Mean": rv(200, 800),
        "Bwd Packet Length Std":  rv(100, 400),
        "Packet Length Mean":     rv(200, 800),
        "Packet Length Std":      rv(100, 400),
        "Packet Length Variance": rv(10000, 160000),
        "Flow IAT Mean":          rv(50000, 500000),
        "Flow IAT Std":           rv(10000, 200000),
        "Flow IAT Max":           rv(200000, 1000000),
        "Flow IAT Min":           rv(1000, 50000),
        "Fwd IAT Mean":           rv(50000, 500000),
        "Fwd Packets/s":          rv(3, 30),
        "Bwd Packets/s":          rv(2, 20),
        "SYN Flag Count":         ri(1, 5),
        "ACK Flag Count":         ri(5, 50),
        "FIN Flag Count":         ri(0, 3),
        "PSH Flag Count":         ri(0, 10),
        "RST Flag Count":         ri(0, 2),
        "Down/Up Ratio":          rv(0.5, 2.0),
        "Min Packet Length":      rv(40, 100),
        "Max Packet Length":      rv(800, 1500),
        "Average Packet Size":    rv(200, 800),
        "Total Length of Fwd Packets": int(n * rv(200, 800)),
        "Total Length of Bwd Packets": int(bwd * rv(200, 800)),
        "Fwd Header Length":      ri(100, 800),
        "Bwd Header Length":      ri(100, 800),
        "Init_Win_bytes_forward": ri(8192, 65535),
        "Init_Win_bytes_backward": ri(8192, 65535),
        "Subflow Fwd Packets":    n,
        "Subflow Fwd Bytes":      int(n * ri(100, 500)),
    }, ips(2), "normal")

# ── Post one window ────────────────────────────────────────────────────────────
def post(features, src_ips, label, w):
    payload = {
        "features":       features,
        "top_src_ips":    src_ips,
        "window_seconds": int(args.interval),
        "timestamp":      time.time(),
        "total_packets":  int(features.get("Total Fwd Packets",0)),
        "total_bytes":    int(features.get("Flow Bytes/s",0) * args.interval),
        "interface":      "simulator",
    }
    try:
        resp = requests.post(f"{args.api}/detect",
                             json=payload, headers=HEADERS, timeout=10)
        if resp.status_code == 200:
            res  = resp.json()
            conf = res.get("confidence", 0)
            pred = "ATTACK" if res.get("is_attack") else "benign"
            ok   = "✓" if (pred=="ATTACK") == (label!="normal") else "✗"
            bar  = "█" * int(conf * 20) + "░" * (20-int(conf*20))
            mode = f"[{res.get('mode','ml')}]" if "mode" in res else ""
            print(f"  W{w:03d} |{bar}| {conf:.0%}  {label:<12} → {pred:<8} {ok} {mode}")
        else:
            # Print full error so user can see what's wrong
            print(f"  W{w:03d} ERROR {resp.status_code}: {resp.text[:120]}")
    except Exception as e:
        print(f"  W{w:03d} EXCEPTION: {e}")
        print(f"       Is API running?  uvicorn api.main:app --reload")

# ── Run ────────────────────────────────────────────────────────────────────────
def run():
    if args.mode == "normal":
        phases = [(args.duration, "normal")]
    elif args.mode == "syn":
        phases = [(args.duration, "syn")]
    elif args.mode == "udp":
        phases = [(args.duration, "udp")]
    elif args.mode == "http":
        phases = [(args.duration, "http")]
    else:
        # mixed: 20s normal → 15s syn → 10s normal → 15s udp → 10s normal → 15s http
        cycle  = [("normal",20),("syn",15),("normal",10),
                  ("udp",15),("normal",10),("http",15),("normal",10)]
        phases = []
        total  = 0
        for mode, dur in cycle * 20:
            if total >= args.duration: break
            d = min(dur, args.duration - total)
            phases.append((d, mode))
            total += d

    w = 0
    for phase_dur, mode in phases:
        end = time.time() + phase_dur
        desc = {
            "syn":    "SYN FLOOD — high pkt/s, all SYN, no ACK, tiny packets",
            "udp":    "UDP FLOOD — large packets, extreme bandwidth, no flags",
            "http":   "HTTP FLOOD — valid TCP, ACK present, 200 botnet IPs",
            "normal": "Normal traffic — HTTPS/HTTP browsing",
        }
        print(f"\n  ── {mode.upper():<10} {phase_dur}s ─────────────────────────────")
        print(f"     {desc.get(mode,'')}")
        while time.time() < end:
            w += 1
            if   mode == "syn":  feats, src, label = syn_flood()
            elif mode == "udp":  feats, src, label = udp_flood()
            elif mode == "http": feats, src, label = http_flood()
            else:                feats, src, label = normal_traffic()
            post(feats, src, label, w)
            time.sleep(args.interval)

    print(f"\n[Sim] Done. {w} windows sent.")
    print("[Sim] Refresh dashboard to see final results: http://localhost:8501")

if __name__ == "__main__":
    try:
        run()
    except KeyboardInterrupt:
        print("\n[Sim] Stopped by user.")