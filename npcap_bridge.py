"""
npcap_bridge.py — Live packet capture via Npcap + tshark → FastAPI
FIX: Uses tshark -T fields -e ... -E separator=, (CSV format)
     Much more reliable than JSON parsing across tshark versions.
     One line = one packet, comma-separated fields.
"""

import argparse, queue, subprocess, sys, time, threading, requests, os
from typing import Optional
from dotenv import load_dotenv
load_dotenv(override=True)

parser = argparse.ArgumentParser()
parser.add_argument("--iface",    default="",
                    help="Interface name or number (from tshark -D)")
parser.add_argument("--api",      default=os.getenv("API_URL","http://127.0.0.1:8000"))
parser.add_argument("--username", default=os.getenv("ADMIN_USERNAME","admin"))
parser.add_argument("--password", default=os.getenv("ADMIN_PASSWORD","ddos@2024"))
parser.add_argument("--list",     action="store_true")
args = parser.parse_args()


def list_interfaces():
    print("\nAvailable interfaces:\n")
    try:
        r = subprocess.run(["tshark","-D"],capture_output=True,text=True,timeout=5)
        out = r.stdout or r.stderr
        print(out if out.strip() else "No interfaces found. Is Npcap installed?")
        print('\nExample: python npcap_bridge.py --iface "Wi-Fi"')
        print('         python npcap_bridge.py --iface 1')
    except FileNotFoundError:
        print("ERROR: tshark not found in PATH.")
        print("Install Wireshark (tick TShark) and add C:\\Program Files\\Wireshark to PATH")
    sys.exit(0)


def do_login(api_url, username, password) -> dict:
    print(f"[Bridge] Connecting to {api_url} ...")
    try:
        r = requests.post(f"{api_url}/auth/login",
                          json={"username":username,"password":password},timeout=5)
        if r.status_code == 200:
            print("[Bridge] Authenticated.")
            return {"Authorization":f"Bearer {r.json()['access_token']}",
                    "Content-Type":"application/json"}
        print(f"[Bridge] Login failed ({r.status_code})")
        sys.exit(1)
    except requests.exceptions.ConnectionError:
        print(f"[Bridge] Cannot connect to {api_url}")
        print("[Bridge] Start API: uvicorn api.main:app --reload")
        sys.exit(1)


# ── Parse CSV line from tshark -T fields ─────────────────────────────────────
# Field order: frame.time_epoch,frame.len,ip.src,ip.dst,
#              tcp.srcport,tcp.dstport,tcp.flags,
#              udp.srcport,udp.dstport,_ws.col.Protocol
FIELDS = [
    "frame.time_epoch","frame.len",
    "ip.src","ip.dst",
    "tcp.srcport","tcp.dstport","tcp.flags",
    "udp.srcport","udp.dstport",
    "_ws.col.Protocol",
]

def parse_csv_line(line: str) -> Optional[dict]:
    """Parse one CSV line from tshark -T fields output."""
    line = line.strip()
    if not line:
        return None

    parts = line.split(",")
    if len(parts) < len(FIELDS):
        # Pad with empty strings if fewer fields
        parts += [""] * (len(FIELDS) - len(parts))

    def g(i, default=""):
        v = parts[i].strip() if i < len(parts) else ""
        return v if v else default

    # Timestamp
    try:
        ts = float(g(0)) if g(0) else time.time()
    except ValueError:
        ts = time.time()

    # Frame length
    try:
        length = int(g(1, "0"))
    except ValueError:
        length = 0

    src_ip = g(2, "0.0.0.0")
    dst_ip = g(3, "0.0.0.0")

    # Protocol from tshark's own protocol column (most reliable)
    proto_col = g(9, "").upper().strip()

    tcp_sport = g(4)
    tcp_dport = g(5)
    tcp_flags = g(6)
    udp_sport = g(7)
    udp_dport = g(8)

    # Determine protocol
    if tcp_sport or tcp_dport:
        protocol = "TCP"
        src_port = int(tcp_sport) if tcp_sport.isdigit() else 0
        dst_port = int(tcp_dport) if tcp_dport.isdigit() else 0
    elif udp_sport or udp_dport:
        protocol = "UDP"
        src_port = int(udp_sport) if udp_sport.isdigit() else 0
        dst_port = int(udp_dport) if udp_dport.isdigit() else 0
    elif "ICMP" in proto_col:
        protocol = "ICMP"
        src_port = dst_port = 0
    elif "ARP" in proto_col:
        protocol = "ARP"
        src_port = dst_port = 0
    elif "DNS" in proto_col:
        protocol = "DNS"
        src_port = dst_port = 0
    elif proto_col and proto_col not in ("","N/A","-"):
        protocol = proto_col[:10]   # use tshark's column directly
        src_port = dst_port = 0
    else:
        protocol = "OTHER"
        src_port = dst_port = 0

    # Parse TCP flags
    flags_str = ""
    if tcp_flags:
        try:
            # tshark gives hex like 0x0002 or decimal
            fv = int(tcp_flags, 16) if tcp_flags.startswith("0x") else int(tcp_flags)
            parts_f = []
            if fv & 0x002: parts_f.append("SYN")
            if fv & 0x010: parts_f.append("ACK")
            if fv & 0x001: parts_f.append("FIN")
            if fv & 0x004: parts_f.append("RST")
            if fv & 0x008: parts_f.append("PSH")
            flags_str = "-".join(parts_f) or "—"
        except Exception:
            flags_str = tcp_flags[:10]

    info = (f"{src_ip}:{src_port} → {dst_ip}:{dst_port} [{flags_str}]"
            if protocol == "TCP"
            else f"{src_ip} → {dst_ip} [{protocol}]")

    return {
        "timestamp": ts,
        "src_ip":    src_ip,
        "dst_ip":    dst_ip,
        "src_port":  src_port,
        "dst_port":  dst_port,
        "protocol":  protocol,
        "length":    length,
        "tcp_flags": flags_str,
        "info":      info,
    }


# ── Single sender thread with persistent session ──────────────────────────────
def sender_worker(fq: queue.Queue, api_url: str, headers: dict):
    session = requests.Session()
    session.headers.update(headers)
    sent = 0
    while True:
        try:
            frame = fq.get(timeout=2)
        except queue.Empty:
            continue
        if frame is None:
            session.close()
            return
        try:
            r = session.post(f"{api_url}/wireshark/frame",json=frame,timeout=3)
            if r.status_code == 401:
                print("[Bridge] 401 — restart bridge to re-login")
                session.close()
                return
            sent += 1
            if sent % 500 == 0:
                print(f"[Bridge] {sent} frames sent (queue={fq.qsize()})")
        except Exception:
            time.sleep(0.2)


def stderr_logger(proc):
    if proc.stderr is None: return
    for line in proc.stderr:
        line = line.strip()
        if line and "Capturing on" not in line:
            print(f"[tshark] {line}")


# ── Main capture ──────────────────────────────────────────────────────────────
def run_bridge(iface: str, api_url: str, headers: dict):
    # Use -T fields with CSV output — works on ALL tshark versions
    cmd = [
        "tshark",
        "-i",  iface or "1",
        "-T",  "fields",           # field-based output
        "-E",  "separator=,",      # comma-separated
        "-E",  "occurrence=f",     # first value only (no duplicates)
        "-E",  "header=n",         # no header line
        "-l",                      # line-buffered
    ]
    for f in FIELDS:
        cmd += ["-e", f]

    print(f"\n[Bridge] Interface : {iface or '1'}")
    print(f"[Bridge] Format    : tshark -T fields (CSV, most compatible)")
    print(f"[Bridge] API       : {api_url}")
    print("[Bridge] Dashboard → 'Live traffic (Npcap)' tab")
    print("[Bridge] Ctrl+C to stop\n")

    fq: queue.Queue = queue.Queue(maxsize=3000)

    sender = threading.Thread(target=sender_worker,
                               args=(fq, api_url, headers), daemon=True)
    sender.start()

    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1, encoding="utf-8", errors="replace",
        )
        threading.Thread(target=stderr_logger, args=(proc,), daemon=True).start()

        if proc.stdout is None:
            print("[Bridge] ERROR: cannot open tshark stdout")
            sys.exit(1)

        captured = dropped = 0
        for line in proc.stdout:
            frame = parse_csv_line(line)
            if frame:
                try:
                    fq.put_nowait(frame)
                    captured += 1
                except queue.Full:
                    dropped += 1

                if captured == 1:
                    print(f"[Bridge] First packet: "
                          f"{frame['protocol']} "
                          f"{frame['src_ip']} → {frame['dst_ip']}")
                if captured % 500 == 0:
                    print(f"[Bridge] Captured={captured} "
                          f"queue={fq.qsize()} dropped={dropped}")

    except FileNotFoundError:
        print("\n[Bridge] tshark not found — install Wireshark and add to PATH")
        sys.exit(1)
    except KeyboardInterrupt:
        print(f"\n[Bridge] Stopped. captured={captured} dropped={dropped}")
    finally:
        fq.put(None)
        sender.join(timeout=3)


if __name__ == "__main__":
    if args.list:
        list_interfaces()
    print("="*55)
    print("  Npcap Bridge  —  Live Packet Capture")
    print("="*55)
    hdrs = do_login(args.api, args.username, args.password)
    run_bridge(args.iface, args.api, hdrs)