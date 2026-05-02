"""
dashboard/app.py — DDoS Shield Dashboard v2.5
Navigation: sidebar dropdown (no tabs)
Sections: Detection | Live Traffic | Model Analysis | Mitigation | System Resources | Settings | How It Works
"""

import time, os, requests, pandas as pd
import plotly.graph_objects as go
import plotly.express as px
import streamlit as st
from datetime import datetime
from dotenv import load_dotenv
load_dotenv(override=True)

API_URL = os.getenv("API_URL", "http://127.0.0.1:8000")

st.set_page_config(
    page_title="DDoS Shield",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""<style>
.blocked-ip{background:#ff4b4b15;border-left:3px solid #ff4b4b;
  padding:6px 12px;border-radius:4px;font-family:monospace;font-size:13px;margin:4px 0}
.sev-Critical{background:#ff000015;border-left:4px solid #ff0000;
  padding:10px 14px;border-radius:6px;margin-bottom:8px}
.sev-High{background:#ff4b4b15;border-left:4px solid #ff4b4b;
  padding:10px 14px;border-radius:6px;margin-bottom:8px}
.sev-Medium{background:#ffaa0015;border-left:4px solid #ffaa00;
  padding:10px 14px;border-radius:6px;margin-bottom:8px}
.sev-Low{background:#fbbf2415;border-left:4px solid #fbbf24;
  padding:10px 14px;border-radius:6px;margin-bottom:8px}
.sev-Info{background:#4c9fff15;border-left:4px solid #4c9fff;
  padding:10px 14px;border-radius:6px;margin-bottom:8px}
.atk-badge{display:inline-block;padding:2px 10px;border-radius:12px;
  font-size:11px;font-weight:600;margin-right:6px}
.badge-SYN{background:#ff4b4b22;color:#ff4b4b;border:1px solid #ff4b4b55}
.badge-UDP{background:#a78bfa22;color:#7c3aed;border:1px solid #a78bfa55}
.badge-HTTP{background:#fbbf2422;color:#92400e;border:1px solid #fbbf2455}
.badge-High{background:#34d39922;color:#065f46;border:1px solid #34d39955}
.badge-Unk{background:#94a3b822;color:#475569;border:1px solid #94a3b855}
.stat-ok{color:#00cc88;font-weight:600}
.stat-warn{color:#ffaa00;font-weight:600}
.stat-err{color:#ff4b4b;font-weight:600}
</style>""", unsafe_allow_html=True)

# ── Session state ─────────────────────────────────────────────────────────────
_DEF = {
    "threshold": 0.65, "block_threshold": 0.85, "alert_threshold": 0.65,
    "refresh_rate": 3, "auto_refresh": True, "max_history": 200,
    "show_benign": True, "window_seconds": 5,
}
for k, v in [("token", None), ("username", None), ("role", None),
              ("login_err", ""), ("settings", _DEF.copy()),
              ("page", "📈 Detection")]:
    if k not in st.session_state:
        st.session_state[k] = v

S = st.session_state["settings"]

# ── API helpers ───────────────────────────────────────────────────────────────
def hdrs():
    t = st.session_state.get("token")
    return {"Authorization": f"Bearer {t}"} if t else {}

def api_get(path, default=None):
    try:
        r = requests.get(f"{API_URL}{path}", headers=hdrs(), timeout=4)
        if r.status_code == 401:
            st.session_state["token"] = None; st.rerun()
        r.raise_for_status()
        return r.json()
    except Exception:
        return default

def api_post(path, data):
    try:
        r = requests.post(f"{API_URL}{path}", json=data, headers=hdrs(), timeout=5)
        if r.status_code == 401:
            st.session_state["token"] = None; st.rerun()
        return r.json()
    except Exception:
        return {"status": "error"}

def api_delete(path):
    try:
        return requests.delete(f"{API_URL}{path}", headers=hdrs(), timeout=4).json()
    except Exception:
        return {"status": "error"}

def atk_badge(t):
    t = t or "Unknown"
    cls = {"SYN-Flood": "badge-SYN", "UDP-Flood": "badge-UDP",
           "HTTP-Flood": "badge-HTTP", "High-Rate": "badge-High"}.get(t, "badge-Unk")
    return f'<span class="atk-badge {cls}">{t}</span>'

def sev_css(label):
    return f"sev-{label}" if label in ("Critical","High","Medium","Low","Info") else "sev-Info"

# ════════════════════════════════════════════════════════════════════════════════
# LOGIN PAGE
# ════════════════════════════════════════════════════════════════════════════════
if not st.session_state["token"]:
    api_ok = False
    try:
        api_ok = requests.get(f"{API_URL}/health", timeout=2).status_code == 200
    except Exception:
        pass

    _, mid, _ = st.columns([1, 1.3, 1])
    with mid:
        st.markdown("<div style='height:40px'></div>", unsafe_allow_html=True)
        st.markdown("""
        <div style='text-align:center;margin-bottom:1.6rem'>
          <div style='font-size:52px;margin-bottom:.5rem'>🛡️</div>
          <h2 style='margin:0;font-weight:500'>DDoS Shield</h2>
          <p style='color:gray;font-size:13px;margin:6px 0 0'>
            Multi-Agent Detection System</p>
        </div>""", unsafe_allow_html=True)

        if not api_ok:
            st.error("**API offline.**\n\n```\nuvicorn api.main:app --reload\n```")
            st.stop()

        with st.form("login_form", clear_on_submit=False):
            username = st.text_input("Username", placeholder="admin")
            password = st.text_input("Password", type="password", placeholder="••••••••")
            submitted = st.form_submit_button("Sign in",
                            use_container_width=True, type="primary")

        if submitted:
            if not username or not password:
                st.session_state["login_err"] = "Enter both fields."
            else:
                try:
                    resp = requests.post(f"{API_URL}/auth/login",
                        json={"username": username, "password": password}, timeout=5)
                    if resp.status_code == 200:
                        d = resp.json()
                        st.session_state.update({
                            "token": d["access_token"],
                            "username": d["username"],
                            "role": d["role"],
                            "login_err": "",
                        })
                        st.rerun()
                    elif resp.status_code == 401:
                        st.session_state["login_err"] = "Wrong credentials.  Default: admin / ddos@2024"
                    else:
                        st.session_state["login_err"] = f"Server error {resp.status_code}"
                except requests.exceptions.ConnectionError:
                    st.session_state["login_err"] = f"Cannot reach {API_URL}"
                except Exception as e:
                    st.session_state["login_err"] = str(e)

        if st.session_state["login_err"]:
            st.error(st.session_state["login_err"])

        st.markdown("""<div style='text-align:center;margin-top:1rem;
          font-size:12px;color:gray'>
          Admin: <code>admin / ddos@2024</code> &nbsp;|&nbsp;
          Viewer: <code>viewer / view@2024</code>
        </div>""", unsafe_allow_html=True)
    st.stop()

# ════════════════════════════════════════════════════════════════════════════════
# AUTHENTICATED — fetch all data once
# ════════════════════════════════════════════════════════════════════════════════
is_admin = st.session_state.get("role") == "admin"
mon_status = api_get("/monitoring/status", {}) or {}

# ── SIDEBAR ───────────────────────────────────────────────────────────────────
with st.sidebar:
    # User info
    role = st.session_state.get("role", "")
    uname = st.session_state.get("username", "")
    role_color = "#4c9fff" if is_admin else "#34d399"
    st.markdown(
        f"<div style='font-size:14px'><b>{uname}</b> "
        f"<span style='background:{role_color}22;color:{role_color};"
        f"border:1px solid {role_color}55;padding:1px 8px;border-radius:10px;"
        f"font-size:10px;font-weight:600'>{role}</span></div>",
        unsafe_allow_html=True)
    st.caption("DDoS Shield v2.5")
    st.divider()

    # ── Navigation dropdown ───────────────────────────────────────────────────
    PAGES = [
        "📈 Detection",
        "📡 Live traffic",
        "🤖 Model analysis",
        "🛡️ Mitigation & Alerts",
        "💻 System resources",
        "⚙️ Settings",
        "🧠 How it works",
    ]
    selected_page = st.selectbox(
        "Navigate to",
        PAGES,
        index=PAGES.index(st.session_state["page"])
              if st.session_state["page"] in PAGES else 0,
        key="nav_dropdown",
    )
    st.session_state["page"] = selected_page
    st.divider()

    # ── Status panel ──────────────────────────────────────────────────────────
    h = api_get("/health", {}) or {}
    demo = h.get("demo_mode", True)
    if h.get("status") == "ok":
        st.success(f"API online · {'DEMO' if demo else 'ML'}")
    else:
        st.error("API offline")

    ws = api_get("/wireshark/stats", {}) or {}
    total_cap = ws.get("all_frames_count", 0)
    pps = ws.get("packets_per_s", 0)
    if total_cap > 0:
        st.success(f"Bridge: {total_cap} frames · {pps}/s")
    else:
        st.warning("Bridge offline")
        st.caption('npcap_bridge.py --iface "Wi-Fi"')

    mon_running = mon_status.get("is_running", False)
    mon_mode    = mon_status.get("mode", "offline")
    mon_wins    = mon_status.get("windows_sent", 0)
    if mon_running and mon_mode == "live":
        st.success(f"Monitor: LIVE · {mon_status.get('interface','?')}")
    elif mon_running:
        st.info(f"Monitor: Simulator · {mon_wins} wins")
    else:
        st.warning("Monitor: offline")

    st.divider()
    S["auto_refresh"] = st.toggle("Auto-refresh", value=S["auto_refresh"], key="sb_ar")
    S["refresh_rate"] = st.slider("Refresh (s)", 1, 15, S["refresh_rate"], key="sb_rr")
    S["threshold"]    = st.slider("Threshold", 0.0, 1.0, S["threshold"], 0.01, key="sb_th")
    st.divider()

    if st.button("Sign out", use_container_width=True):
        api_post("/auth/logout", {})
        for k in ["token", "username", "role", "login_err"]:
            st.session_state[k] = None if k != "login_err" else ""
        st.rerun()
    if st.button("Refresh now"):
        st.rerun()

# ── Fetch all data ────────────────────────────────────────────────────────────
metrics     = api_get("/metrics", {}) or {}
history     = api_get(f"/history?limit={S['max_history']}", {}) or {}
status_data = api_get("/status", {}) or {}
mon_status  = api_get("/monitoring/status", {}) or mon_status

stats       = metrics.get("stats", {})
results     = history.get("results", [])
blocked_ips = metrics.get("blocked_ips", [])

total   = stats.get("total_windows", 0)
attacks = stats.get("attack_windows", 0)
benign  = total - attacks
rate    = f"{attacks/total*100:.1f}%" if total > 0 else "—"
last_ts = stats.get("last_attack_ts")
last_s  = datetime.fromtimestamp(last_ts).strftime("%H:%M:%S") if last_ts else "None"

# ── Global header + KPIs ─────────────────────────────────────────────────────
st.title(f"🛡️ {selected_page}")
st.caption(f"**{uname}** · {datetime.now().strftime('%H:%M:%S')} · {API_URL}")

c1,c2,c3,c4,c5,c6 = st.columns(6)
c1.metric("Windows",     f"{total:,}")
c2.metric("Attacks",     f"{attacks:,}")
c3.metric("Benign",      f"{benign:,}")
c4.metric("Attack rate", rate)
c5.metric("Blocked IPs", len(blocked_ips))
c6.metric("Last attack", last_s)
st.divider()

page = selected_page

# ════════════════════════════════════════════════════════════════════════════════
# PAGE: Detection
# ════════════════════════════════════════════════════════════════════════════════
if page == "📈 Detection":
    left, right = st.columns([2, 1])

    with left:
        st.subheader("Confidence timeline")
        if results:
            df = pd.DataFrame(results)
            df["dt"]    = pd.to_datetime(df["timestamp"], unit="s")
            df["label"] = df["is_attack"].map({True: "Attack", False: "Benign"})
            df["color"] = df["is_attack"].map({True: "#ff4b4b", False: "#00cc88"})

            fig = go.Figure()
            fig.add_trace(go.Scatter(
                x=df["dt"], y=df["confidence"], mode="lines+markers",
                line=dict(color="#4c9fff", width=1.5),
                marker=dict(color=df["color"].tolist(), size=7),
                hovertemplate="<b>%{text}</b><br>Conf:%{y:.1%}<br>%{x}<extra></extra>",
                text=df["label"]))
            fig.add_hrect(y0=S["threshold"], y1=1.0,
                          fillcolor="#ff4b4b", opacity=0.05, line_width=0)
            fig.add_hline(y=S["threshold"], line_dash="dot", line_color="#ffaa00",
                          annotation_text=f"Threshold {S['threshold']:.0%}")
            fig.update_layout(height=300, template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                margin=dict(l=0, r=0, t=10, b=0),
                yaxis=dict(range=[0,1], showgrid=True, gridcolor="#2d3140"),
                xaxis=dict(showgrid=True, gridcolor="#2d3140"))
            st.plotly_chart(fig, use_container_width=True)

            st.subheader("Recent windows")
            show = df.copy()
            if not S["show_benign"]:
                show = show[show["is_attack"]]
            rows = []
            for _, row in show.tail(20).sort_values("dt", ascending=False).iterrows():
                sev_d  = row.get("severity", {}) if isinstance(row.get("severity"), dict) else {}
                rows.append({
                    "Time":   row["dt"].strftime("%H:%M:%S"),
                    "Label":  row["label"],
                    "Conf":   row["confidence"],
                    "CNN":    row.get("cnn_prob", 0),
                    "LSTM":   row.get("lstm_prob", 0),
                    "RF":     row.get("rf_prob", 0),
                    "XGB":    row.get("xgb_prob", 0),
                    "Type":   row.get("attack_type", "—") or "—",
                    "Sev":    f"{sev_d.get('score','—')}/10" if row["is_attack"] else "—",
                    "Level":  sev_d.get("label", "—") if row["is_attack"] else "—",
                })
            show_df = pd.DataFrame(rows)
            fmt = {c: "{:.1%}" for c in ["Conf","CNN","LSTM","RF","XGB"]}
            st.dataframe(
                show_df.style.format(fmt)
                .map(lambda v: "color:#ff4b4b;font-weight:500" if v=="Attack" else "",
                     subset=["Label"])
                .map(lambda v: ("color:#ff0000;font-weight:600" if "Critical" in str(v) else
                                "color:#ff4b4b;font-weight:500" if "High" in str(v) else
                                "color:#ffaa00" if "Medium" in str(v) else ""),
                     subset=["Level"]),
                use_container_width=True, hide_index=True)
        else:
            st.info("No data yet.")
            st.code("python simulate_traffic_api.py --mode mixed --duration 300",
                    language="bash")

    with right:
        st.subheader("Latest window")
        if results:
            lat  = results[-1]
            conf = lat.get("confidence", 0)
            atk  = lat.get("is_attack", False)
            atk_t = lat.get("attack_type") or "—"
            sev_d = lat.get("severity", {}) if isinstance(lat.get("severity"), dict) else {}

            if atk:
                sev_label = sev_d.get("label", "High")
                sev_score = sev_d.get("score", 0)
                sev_color = sev_d.get("color", "#ff4b4b")
                st.error(f"⚠️ ATTACK  {conf:.1%}")
                st.markdown(
                    f"{atk_badge(atk_t)} "
                    f"<span style='font-size:12px;color:{sev_color};font-weight:600'>"
                    f"Severity: {sev_label} ({sev_score}/10)</span>",
                    unsafe_allow_html=True)
                fig_g = go.Figure(go.Indicator(
                    mode="gauge+number", value=sev_score,
                    title={"text": "Severity", "font": {"size": 12}},
                    gauge={"axis": {"range": [0,10]},
                           "bar": {"color": sev_color},
                           "steps": [{"range":[0,3],"color":"#1e293b"},
                                     {"range":[3,6],"color":"#292524"},
                                     {"range":[6,10],"color":"#4c0000"}]}))
                fig_g.update_layout(height=160, template="plotly_dark",
                    paper_bgcolor="rgba(0,0,0,0)", margin=dict(l=10,r=10,t=30,b=0))
                st.plotly_chart(fig_g, use_container_width=True)
            else:
                st.success(f"✅ Benign  {conf:.1%}")

            df_b = pd.DataFrame({
                "Model": ["CNN","LSTM","RF","XGB"],
                "P": [lat.get("cnn_prob",0), lat.get("lstm_prob",0),
                      lat.get("rf_prob",0),  lat.get("xgb_prob",0)]})
            fig_b = px.bar(df_b, x="P", y="Model", orientation="h",
                color="P", color_continuous_scale=["#00cc88","#ffaa00","#ff4b4b"],
                range_color=[0,1])
            fig_b.update_layout(height=130, template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                margin=dict(l=0,r=0,t=0,b=0), coloraxis_showscale=False,
                xaxis=dict(range=[0,1]))
            st.plotly_chart(fig_b, use_container_width=True)

            top_ips = lat.get("top_src_ips", [])
            if top_ips and atk:
                st.caption("Source IPs:")
                for ip in top_ips[:4]:
                    st.code(ip, language=None)

        if total > 0:
            st.subheader("Distribution")
            fig_pie = go.Figure(go.Pie(
                labels=["Benign","Attack"], values=[benign, attacks],
                hole=0.55, marker_colors=["#00cc88","#ff4b4b"]))
            fig_pie.update_layout(height=180, template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                margin=dict(l=0,r=0,t=0,b=0), legend=dict(orientation="h"))
            st.plotly_chart(fig_pie, use_container_width=True)

# ════════════════════════════════════════════════════════════════════════════════
# PAGE: Live traffic
# ════════════════════════════════════════════════════════════════════════════════
elif page == "📡 Live traffic":
    w1,w2,w3,w4 = st.columns(4)
    w1.metric("Packets/s",  pps)
    w2.metric("Bytes/s",    f"{ws.get('bytes_per_s',0):,.0f}")
    w3.metric("Total",      total_cap)
    w4.metric("In 30s",     ws.get("packets_in_window",0))

    if total_cap == 0:
        st.divider()
        st.info("No live packets captured yet.")
        st.markdown("""
**Start live capture:**
```bash
python npcap_bridge.py --list
python npcap_bridge.py --iface "Wi-Fi"
```
Run the terminal as **Administrator** if you see permission errors.
        """)
    else:
        st.divider()
        ca, cb = st.columns([3,2])
        with ca:
            proto = ws.get("protocol_counts", {})
            if proto:
                st.subheader("Protocol distribution")
                fig_p = go.Figure(go.Pie(
                    labels=list(proto.keys()), values=list(proto.values()), hole=0.45,
                    marker_colors=["#4c9fff","#a78bfa","#34d399",
                                   "#fbbf24","#f87171","#94a3b8"]))
                fig_p.update_layout(height=230, template="plotly_dark",
                    paper_bgcolor="rgba(0,0,0,0)",
                    margin=dict(l=0,r=0,t=10,b=0), legend=dict(orientation="h"))
                st.plotly_chart(fig_p, use_container_width=True)

        with cb:
            talkers = ws.get("top_talkers", [])
            if talkers:
                st.subheader("Top talkers")
                df_t = pd.DataFrame(talkers)
                fig_t = px.bar(df_t, x="packets", y="ip", orientation="h",
                               color_discrete_sequence=["#4c9fff"])
                fig_t.update_layout(height=220, template="plotly_dark",
                    paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                    margin=dict(l=0,r=0,t=0,b=0), showlegend=False)
                st.plotly_chart(fig_t, use_container_width=True)

        st.divider()
        st.subheader("Live packet table")
        fr_resp = api_get("/wireshark/frames?limit=300", {}) or {}
        frames  = fr_resp.get("frames", [])
        if frames:
            cf1, cf2, cf3 = st.columns([2,2,1])
            with cf1: pf  = st.selectbox("Protocol", ["All","TCP","UDP","ICMP","ARP","DNS"], key="lv_pf")
            with cf2: ipf = st.text_input("Filter source IP", "", key="lv_ip")
            with cf3:
                st.write("")
                if is_admin and st.button("Clear buffer"):
                    api_delete("/wireshark/clear"); st.rerun()

            df_f = pd.DataFrame(frames)
            df_f["time"] = (pd.to_datetime(df_f["timestamp"], unit="s")
                            .dt.strftime("%H:%M:%S.%f").str[:-3])
            if pf != "All": df_f = df_f[df_f["protocol"] == pf]
            if ipf:          df_f = df_f[df_f["src_ip"].str.contains(ipf, na=False)]
            sc = [c for c in ["time","src_ip","dst_ip","src_port","dst_port",
                               "protocol","length","tcp_flags","info"] if c in df_f.columns]
            st.dataframe(
                df_f[sc].tail(150).sort_values("time", ascending=False)
                .style.map(lambda v: ("color:#ff4b4b;font-weight:500" if v=="SYN" else
                                      "color:#ffaa00" if v in ("UDP","ICMP") else ""),
                           subset=["protocol"] if "protocol" in df_f.columns else []),
                use_container_width=True, hide_index=True, height=400)

# ════════════════════════════════════════════════════════════════════════════════
# PAGE: Model analysis
# ════════════════════════════════════════════════════════════════════════════════
elif page == "🤖 Model analysis":
    if not results:
        st.info("Run simulate_traffic_api.py first.")
    else:
        df = pd.DataFrame(results)
        df["dt"] = pd.to_datetime(df["timestamp"], unit="s")

        st.subheader("All model probabilities over time")
        fig_m = go.Figure()
        for col, color, name in [("cnn_prob","#4c9fff","CNN"),
                                   ("lstm_prob","#a78bfa","LSTM"),
                                   ("rf_prob","#34d399","RF"),
                                   ("xgb_prob","#fbbf24","XGBoost")]:
            if col in df.columns:
                fig_m.add_trace(go.Scatter(x=df["dt"], y=df[col], name=name,
                    line=dict(color=color, width=1.5), mode="lines"))
        fig_m.add_hline(y=S["threshold"], line_dash="dot", line_color="#ffaa00")
        fig_m.update_layout(height=280, template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
            margin=dict(l=0,r=0,t=10,b=0), yaxis=dict(range=[0,1]),
            legend=dict(orientation="h"))
        st.plotly_chart(fig_m, use_container_width=True)

        cl, cr = st.columns(2)
        with cl:
            st.subheader("Confidence histogram")
            fig_h = px.histogram(df, x="confidence", nbins=25,
                                  color_discrete_sequence=["#4c9fff"])
            fig_h.add_vline(x=S["threshold"], line_dash="dot", line_color="#ffaa00")
            fig_h.update_layout(height=220, template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                margin=dict(l=0,r=0,t=10,b=0))
            st.plotly_chart(fig_h, use_container_width=True)

        with cr:
            mc = [c for c in ["cnn_prob","lstm_prob","rf_prob","xgb_prob"] if c in df.columns]
            if len(mc) >= 2:
                st.subheader("Model correlation")
                corr = df[mc].corr()
                fig_c = px.imshow(corr, text_auto=True,
                    color_continuous_scale=["#1a1a2e","#4c9fff","#00cc88"],
                    zmin=0, zmax=1)
                fig_c.update_layout(height=220, template="plotly_dark",
                    paper_bgcolor="rgba(0,0,0,0)", margin=dict(l=0,r=0,t=10,b=0))
                st.plotly_chart(fig_c, use_container_width=True)

        if "attack_type" in df.columns:
            atk_df = df[df["is_attack"] == True].copy()
            if len(atk_df) > 0:
                st.subheader("Attack type breakdown")
                counts = atk_df["attack_type"].value_counts().reset_index()
                counts.columns = ["Type","Count"]
                fig_a = px.bar(counts, x="Type", y="Count", color="Type",
                    color_discrete_map={"SYN-Flood":"#ff4b4b","UDP-Flood":"#a78bfa",
                                        "HTTP-Flood":"#fbbf24","High-Rate":"#34d399"})
                fig_a.update_layout(height=200, template="plotly_dark",
                    paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                    margin=dict(l=0,r=0,t=10,b=0), showlegend=False)
                st.plotly_chart(fig_a, use_container_width=True)

# ════════════════════════════════════════════════════════════════════════════════
# PAGE: Mitigation & Alerts
# ════════════════════════════════════════════════════════════════════════════════
elif page == "🛡️ Mitigation & Alerts":
    actions = status_data.get("recent_actions", [])

    if actions:
        type_counts = {}
        for e in actions:
            t = e.get("attack_type","Unknown")
            type_counts[t] = type_counts.get(t,0)+1
        s1,s2,s3,s4 = st.columns(4)
        s1.metric("Total alerts",len(actions))
        s2.metric("SYN floods",  type_counts.get("SYN-Flood",0))
        s3.metric("UDP floods",  type_counts.get("UDP-Flood",0))
        s4.metric("HTTP floods", type_counts.get("HTTP-Flood",0))
        st.divider()

    m1, m2 = st.columns([1,1])

    with m1:
        st.subheader("Blocked IPs")
        if blocked_ips:
            for ip in blocked_ips:
                ci, cb2 = st.columns([3,1])
                with ci:
                    st.markdown(f'<div class="blocked-ip">{ip}</div>',
                                unsafe_allow_html=True)
                with cb2:
                    if is_admin and st.button("Unblock", key=f"u_{ip}"):
                        api_delete(f"/block/{ip}"); st.rerun()
        else:
            st.info("No IPs blocked yet.\n\nBlocking triggers automatically on attack detection.")

        if is_admin:
            st.divider()
            st.subheader("Manual block")
            mip = st.text_input("IP address", placeholder="10.0.0.1", key="mit_ip")
            if st.button("Block IP", disabled=not mip):
                api_post("/block", {"ip": mip}); st.rerun()

    with m2:
        st.subheader("Alert log")
        af1, af2 = st.columns(2)
        with af1:
            ftype = st.selectbox("Attack type",
                ["All","SYN-Flood","UDP-Flood","HTTP-Flood","High-Rate"], key="mit_ftype")
        with af2:
            fsev = st.selectbox("Min severity",
                ["All","Low","Medium","High","Critical"], key="mit_fsev")

        sev_order = {"Info":0,"Low":1,"Medium":2,"High":3,"Critical":4}
        min_sev   = sev_order.get(fsev, 0) if fsev != "All" else 0

        shown = 0
        for entry in reversed(actions[-50:]):
            atk_t   = entry.get("attack_type","Unknown") or "Unknown"
            sev_d   = entry.get("severity",{}) if isinstance(entry.get("severity"),dict) else {}
            sev_lbl = sev_d.get("label","Info")
            sev_s   = sev_d.get("score",0)
            sev_c   = sev_d.get("color","#4c9fff")

            if ftype != "All" and atk_t != ftype: continue
            if sev_order.get(sev_lbl,0) < min_sev:  continue

            ts     = datetime.fromtimestamp(entry.get("timestamp",0)).strftime("%H:%M:%S")
            ips    = ", ".join(entry.get("top_src_ips",[])[:3]) or "—"
            conf   = entry.get("confidence",0)
            acts   = entry.get("actions",[])
            newly  = entry.get("newly_blocked",[])
            box    = sev_css(sev_lbl)

            blocked_str = ""
            if newly:
                blocked_str = (f"<br><span style='color:#ff4b4b;font-size:11px'>"
                               f"🚫 Blocked: {', '.join(newly[:3])}</span>")

            act_icons = []
            if "alert_logged"          in acts: act_icons.append("📋 Logged")
            if any("blocked:" in a     for a in acts): act_icons.append("🚫 IP blocked")
            if "rate_limit:applied"    in acts: act_icons.append("⏱ Rate limited")

            st.markdown(f"""
            <div class="{box}">
              <div style='display:flex;align-items:center;gap:8px;margin-bottom:4px'>
                {atk_badge(atk_t)}
                <span style='font-size:11px;color:{sev_c};font-weight:600'>
                  {sev_lbl} · {sev_s}/10</span>
                <span style='font-size:11px;color:#888;margin-left:auto'>{ts}</span>
              </div>
              <div style='font-size:12px'>
                Confidence: <b>{conf:.0%}</b> &nbsp;
                IPs: <code style='font-size:11px'>{ips}</code>
              </div>
              <div style='font-size:11px;color:#888;margin-top:3px'>
                {" · ".join(act_icons)}{blocked_str}
              </div>
            </div>""", unsafe_allow_html=True)
            shown += 1
            if shown >= 20: break

        if shown == 0:
            st.info("No alerts yet.\n\n"
                    "Run: `python simulate_traffic_api.py --mode mixed`")

# ════════════════════════════════════════════════════════════════════════════════
# PAGE: System resources
# ════════════════════════════════════════════════════════════════════════════════
elif page == "💻 System resources":
    res = api_get("/system/resources", {}) or {}

    if "error" in res:
        st.error(res["error"])
        st.code("pip install psutil", language="bash")
        st.stop()

    if not res:
        st.warning("Cannot fetch resources. Is API running?")
        st.stop()

    cpu  = res.get("cpu",     {})
    mem  = res.get("memory",  {})
    disk = res.get("disk",    {})
    net  = res.get("network", {})
    proc = res.get("process", {})

    # ── CPU ───────────────────────────────────────────────────────────────────
    st.subheader("CPU")
    r1,r2,r3,r4 = st.columns(4)
    cpu_pct = cpu.get("percent", 0)
    r1.metric("Usage",       f"{cpu_pct:.1f}%")
    r2.metric("Cores",        cpu.get("cores", 0))
    r3.metric("Frequency",   f"{cpu.get('freq_mhz',0):.0f} MHz")
    r4.metric("Max freq",    f"{cpu.get('freq_max_mhz',0):.0f} MHz")

    # CPU gauge
    ca, cb = st.columns(2)
    with ca:
        fig_cpu = go.Figure(go.Indicator(
            mode="gauge+number+delta", value=cpu_pct,
            delta={"reference": 60, "valueformat": ".1f"},
            title={"text": "CPU usage %", "font": {"size":14}},
            number={"suffix": "%", "font": {"size":28}},
            gauge={
                "axis":  {"range":[0,100], "tickwidth":1, "tickcolor":"#888"},
                "bar":   {"color": "#ff4b4b" if cpu_pct>80 else
                                   "#ffaa00" if cpu_pct>60 else "#00cc88",
                          "thickness": 0.75},
                "bgcolor": "rgba(0,0,0,0)",
                "borderwidth": 0,
                "steps": [{"range":[0,60],  "color":"#1a2a1a"},
                           {"range":[60,80], "color":"#2a2a1a"},
                           {"range":[80,100],"color":"#2a1a1a"}],
                "threshold": {"line":{"color":"#ff4b4b","width":3},
                              "thickness":0.75,"value":80},
            }))
        fig_cpu.update_layout(height=220, template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)", margin=dict(l=20,r=20,t=50,b=10))
        st.plotly_chart(fig_cpu, use_container_width=True)

    # ── Memory ────────────────────────────────────────────────────────────────
    with cb:
        mem_pct = mem.get("percent", 0)
        fig_mem = go.Figure(go.Indicator(
            mode="gauge+number", value=mem_pct,
            title={"text": "Memory usage %", "font": {"size":14}},
            number={"suffix": "%", "font": {"size":28}},
            gauge={
                "axis":  {"range":[0,100]},
                "bar":   {"color": "#ff4b4b" if mem_pct>85 else
                                   "#ffaa00" if mem_pct>70 else "#4c9fff",
                          "thickness": 0.75},
                "bgcolor": "rgba(0,0,0,0)",
                "borderwidth": 0,
                "steps": [{"range":[0,70],  "color":"#1a1a2a"},
                           {"range":[70,85], "color":"#2a1a2a"},
                           {"range":[85,100],"color":"#2a1a1a"}],
                "threshold": {"line":{"color":"#ff4b4b","width":3},
                              "thickness":0.75, "value":85},
            }))
        fig_mem.update_layout(height=220, template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)", margin=dict(l=20,r=20,t=50,b=10))
        st.plotly_chart(fig_mem, use_container_width=True)

    # Memory detail row
    m1,m2,m3,m4 = st.columns(4)
    m1.metric("Total RAM",   f"{mem.get('total_gb',0):.1f} GB")
    m2.metric("Used",        f"{mem.get('used_gb',0):.2f} GB")
    m3.metric("Available",   f"{mem.get('available_gb',0):.2f} GB")
    m4.metric("Used %",      f"{mem_pct:.1f}%")

    # Memory stacked bar
    mu = mem.get("used_gb", 0)
    ma = mem.get("available_gb", 0)
    fig_mbar = go.Figure()
    fig_mbar.add_trace(go.Bar(name="Used",      x=[mu], y=["RAM"],
        orientation="h", marker_color="#ff4b4b",
        text=[f"Used {mu:.2f} GB"], textposition="inside"))
    fig_mbar.add_trace(go.Bar(name="Available", x=[ma], y=["RAM"],
        orientation="h", marker_color="#00cc88",
        text=[f"Free {ma:.2f} GB"], textposition="inside"))
    fig_mbar.update_layout(height=70, barmode="stack", template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=0,r=0,t=0,b=0), showlegend=True,
        legend=dict(orientation="h", y=1.5),
        xaxis=dict(showticklabels=False), yaxis=dict(showticklabels=False))
    st.plotly_chart(fig_mbar, use_container_width=True)

    st.divider()

    # ── Disk + Network side by side ───────────────────────────────────────────
    d_col, n_col = st.columns(2)

    with d_col:
        st.subheader("Disk")
        disk_pct = disk.get("percent", 0)
        dg1,dg2,dg3 = st.columns(3)
        dg1.metric("Total", f"{disk.get('total_gb',0):.0f} GB")
        dg2.metric("Used",  f"{disk.get('used_gb',0):.1f} GB")
        dg3.metric("Free",  f"{disk.get('free_gb',0):.1f} GB")

        fig_disk = go.Figure(go.Pie(
            values=[disk.get("used_gb",0), disk.get("free_gb",0)],
            labels=["Used","Free"], hole=0.6,
            marker_colors=["#ff4b4b" if disk_pct>85 else
                           "#ffaa00" if disk_pct>70 else "#4c9fff",
                           "#1e293b"],
            textinfo="percent"))
        fig_disk.add_annotation(text=f"{disk_pct}%", x=0.5, y=0.5,
            font_size=20, showarrow=False, font_color="#ffffff")
        fig_disk.update_layout(height=210, template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            margin=dict(l=0,r=0,t=10,b=0), legend=dict(orientation="h"))
        st.plotly_chart(fig_disk, use_container_width=True)

        # Disk interpretation
        if disk_pct > 85:
            st.error(f"Disk {disk_pct}% full — alert logs may fail!")
        elif disk_pct > 70:
            st.warning(f"Disk {disk_pct}% full — consider cleanup.")
        else:
            st.success(f"Disk {disk_pct}% — plenty of space.")

    with n_col:
        st.subheader("Network I/O (since boot)")
        sent_mb = net.get("bytes_sent_mb", 0)
        recv_mb = net.get("bytes_recv_mb", 0)
        ng1,ng2 = st.columns(2)
        ng1.metric("Sent",     f"{sent_mb:.1f} MB")
        ng2.metric("Received", f"{recv_mb:.1f} MB")
        ng3,ng4 = st.columns(2)
        ng3.metric("Pkts sent",   f"{net.get('packets_sent',0):,}")
        ng4.metric("Pkts recv",   f"{net.get('packets_recv',0):,}")

        fig_net = go.Figure()
        fig_net.add_trace(go.Bar(name="Sent",     x=[sent_mb], y=["Net"],
            orientation="h", marker_color="#4c9fff",
            text=[f"↑ {sent_mb:.1f} MB"], textposition="inside"))
        fig_net.add_trace(go.Bar(name="Received", x=[recv_mb], y=["Net"],
            orientation="h", marker_color="#a78bfa",
            text=[f"↓ {recv_mb:.1f} MB"], textposition="inside"))
        fig_net.update_layout(height=70, barmode="stack", template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
            margin=dict(l=0,r=0,t=0,b=0), showlegend=True,
            legend=dict(orientation="h", y=1.5),
            xaxis=dict(showticklabels=False), yaxis=dict(showticklabels=False))
        st.plotly_chart(fig_net, use_container_width=True)

        # Errors
        errin  = net.get("errin",  0)
        errout = net.get("errout", 0)
        dropin = net.get("dropin", 0)
        if errin or errout or dropin:
            st.warning(f"Network errors — in:{errin} out:{errout} dropped:{dropin}")
        else:
            st.success("No network errors or dropped packets")

        st.divider()
        # Throughput bar chart if we have packets_per_s from bridge
        if pps > 0:
            st.metric("Live capture rate", f"{pps} pkt/s")
            bps = ws.get("bytes_per_s", 0)
            st.metric("Live bandwidth",    f"{bps:,.0f} B/s")

    st.divider()

    # ── API process stats ─────────────────────────────────────────────────────
    st.subheader("API server process")
    p1,p2,p3,p4,p5 = st.columns(5)
    p1.metric("PID",         proc.get("pid", 0))
    p2.metric("RAM (RSS)",   f"{proc.get('rss_mb',0):.1f} MB")
    p3.metric("Virtual mem", f"{proc.get('vms_mb',0):.1f} MB")
    p4.metric("CPU (proc)",  f"{proc.get('cpu_pct',0):.1f}%")
    p5.metric("Threads",     proc.get("threads", 0))

    st.divider()

    # ── Health summary table ──────────────────────────────────────────────────
    st.subheader("System health summary")
    health = []
    for resource, pct, warn_at, crit_at, notes in [
        ("CPU",    cpu_pct,  60, 80,  "High CPU may slow ML inference"),
        ("Memory", mem_pct,  70, 85,  "High RAM may cause OOM errors"),
        ("Disk",   disk_pct, 70, 85,  "Full disk = logs stop writing"),
    ]:
        if pct >= crit_at:
            status, color = "❌ Critical", "#ff4b4b"
        elif pct >= warn_at:
            status, color = "⚠️ Elevated", "#ffaa00"
        else:
            status, color = "✅ Normal",   "#00cc88"
        health.append({
            "Resource": resource,
            "Usage":    f"{pct:.1f}%",
            "Status":   status,
            "Note":     notes,
        })
    st.dataframe(pd.DataFrame(health), use_container_width=True, hide_index=True)

# ════════════════════════════════════════════════════════════════════════════════
# PAGE: Settings
# ════════════════════════════════════════════════════════════════════════════════
elif page == "⚙️ Settings":
    st.subheader("User settings")
    sl, sr = st.columns(2)

    with sl:
        with st.container(border=True):
            st.markdown("**Detection thresholds**")
            nt = st.slider("Detection threshold", 0.0, 1.0,
                           float(S["threshold"]), 0.01, key="st_thresh")
            nb = st.slider("Auto-block threshold", 0.0, 1.0,
                           float(S["block_threshold"]), 0.01, key="st_block")
            na = st.slider("Alert-only threshold", 0.0, 1.0,
                           float(S["alert_threshold"]), 0.01, key="st_alert")

        with st.container(border=True):
            st.markdown("**Display**")
            nr   = st.slider("Refresh (s)", 1, 15, int(S["refresh_rate"]), key="st_rr")
            nh   = st.selectbox("History limit", [50,100,200,500], index=2, key="st_nh")
            nben = st.toggle("Show benign windows", value=bool(S["show_benign"]), key="st_ben")

    with sr:
        with st.container(border=True):
            st.markdown("**Threshold reference**")
            st.dataframe(pd.DataFrame({
                "Threshold": ["0.50","0.65","0.75","0.85","0.90"],
                "Level":     ["Very sensitive","Default","Balanced",
                               "Conservative","Very conservative"],
                "FP risk":   ["High","Medium","Low-medium","Low","Very low"],
            }), use_container_width=True, hide_index=True)

        with st.container(border=True):
            st.markdown("**System info**")
            dbg = api_get("/auth/debug", {}) or {}
            st.caption(f"Mode: {'DEMO' if dbg.get('demo_mode') else 'FULL ML'}")
            st.caption(f"JWT: {'enabled' if dbg.get('jwt_available') else 'fallback'}")
            st.caption(f"API uptime: {int(h.get('uptime_s',0))}s")
            for fname, exists in (dbg.get("models_found",{}) or {}).items():
                st.caption(f"{'✅' if exists else '❌'} {fname}")

        with st.container(border=True):
            st.markdown("**Monitoring agent**")
            ms = mon_status
            running = ms.get("is_running", False)
            mode    = ms.get("mode", "offline")
            last_ts_m = ms.get("last_window_ts")
            last_s_m  = (datetime.fromtimestamp(last_ts_m).strftime("%H:%M:%S")
                         if last_ts_m else "—")
            if running and mode == "live":
                st.success(f"LIVE · {ms.get('interface','?')}")
            elif running:
                st.info(f"Simulator · {ms.get('windows_sent',0)} windows")
            else:
                st.error("Offline")
            st.caption(f"Last window: {last_s_m}")
            st.caption(f"Packets last win: {ms.get('packets_last_window',0):,}")
            if not running:
                st.code("python simulate_traffic_api.py --mode mixed", language="bash")

        with st.container(border=True):
            st.markdown("**Quick actions**")
            qa1, qa2 = st.columns(2)
            with qa1:
                if is_admin and st.button("Clear packet buffer", use_container_width=True):
                    api_delete("/wireshark/clear")
                    st.success("Cleared")
            with qa2:
                if st.button("Test connection", use_container_width=True):
                    hh = api_get("/health", {}) or {}
                    if hh.get("status") == "ok":
                        st.success(f"OK v{hh.get('version','?')}")
                    else:
                        st.error("API not responding")

    st.divider()
    cs, cr2, _ = st.columns([1,1,2])
    with cs:
        if st.button("💾 Save settings", type="primary", use_container_width=True):
            S.update({"threshold": nt, "block_threshold": nb, "alert_threshold": na,
                      "refresh_rate": nr, "max_history": nh, "show_benign": nben})
            st.success("Settings saved!")
            time.sleep(0.3); st.rerun()
    with cr2:
        if st.button("↺ Reset defaults", use_container_width=True):
            st.session_state["settings"] = _DEF.copy(); st.rerun()

    st.info("Settings apply to this session. To make permanent, edit `.env` and restart uvicorn.")

# ════════════════════════════════════════════════════════════════════════════════
# PAGE: How it works
# ════════════════════════════════════════════════════════════════════════════════
elif page == "🧠 How it works":
    st.subheader("How the AI agents identify attacks")

    with st.container(border=True):
        st.markdown("### Agent 1 — Monitoring Agent")
        st.markdown("""
**Role:** Watches the network every 5 seconds and counts traffic patterns.

Every 5 seconds it calculates **76 numbers** from raw packets:
- How many packets arrived (`Flow Packets/s`)
- How many SYN vs ACK vs FIN flags were set
- Average packet size and how uniform the sizes are
- How fast packets arrive (inter-arrival time / IAT)
- How many unique source IPs sent traffic

These 76 numbers = the "fingerprint" of that 5-second window → sent to Agent 2.
        """)

    with st.container(border=True):
        st.markdown("### Agent 2 — Detection Agent (the AI brain)")
        c1, c2 = st.columns(2)
        with c1:
            with st.container(border=True):
                st.markdown("**🔵 CNN (30%)**")
                st.markdown("Looks for spatial patterns — which features spike together. "
                            "SYN flood causes `SYN Flag Count` and `Flow Packets/s` to peak "
                            "simultaneously while `ACK Count` and backward packets stay zero.")
            with st.container(border=True):
                st.markdown("**🟣 LSTM (30%)**")
                st.markdown("Looks at the last 5 windows (25 seconds). Detects build-up "
                            "patterns — traffic ramping 50→200→800→3000 pkt/s over 4 windows "
                            "before the full flood hits.")
        with c2:
            with st.container(border=True):
                st.markdown("**🟢 Random Forest (20%)**")
                st.markdown("200 decision trees each voting independently. Trained on 225,000 "
                            "real CIC-DDoS2019 flows. Very reliable for clear-cut attacks.")
            with st.container(border=True):
                st.markdown("**🟡 XGBoost (20%)**")
                st.markdown("Gradient-boosted trees. Excels at subtle attacks where multiple "
                            "features are slightly abnormal — catches what RF and CNN miss.")

        st.markdown("**Final vote:** `confidence = 0.30×CNN + 0.30×LSTM + 0.20×RF + 0.20×XGBoost`")

    with st.container(border=True):
        st.markdown("### Agent 3 — Mitigation Agent")
        st.markdown("""
**Severity formula:** `score = min(10, confidence × 7.0 × multiplier)`

| Attack type | Multiplier | Why |
|---|---|---|
| SYN Flood   | 1.30× | Exhausts connection tables fastest |
| UDP Flood   | 1.25× | Saturates bandwidth, hard to filter |
| HTTP Flood  | 1.15× | Bypasses simple IP blocking |
| High-Rate   | 1.00× | Generic anomaly |

**Actions:**
- conf ≥ 65% → Log alert, block top 5 source IPs
- conf ≥ 90% → Additionally apply rate limiting
- On Windows: iptables is DRY-RUN (logged, not executed)
        """)

    with st.container(border=True):
        st.markdown("### Detection flow — end to end")
        st.code("""
Packet arrives on your network
  → Npcap captures it (kernel driver)
  → Monitoring Agent: count 76 features over 5 seconds
  → POST /detect (FastAPI, authenticated)
  → Detection Agent: StandardScaler normalizes features
  → CNN:  reshape to (1,76,1) → probability
  → LSTM: last 5 windows as sequence → probability
  → RF:   200 trees vote → probability
  → XGB:  300 boosted trees → probability
  → Ensemble: weighted average
  → confidence ≥ 0.65 → is_attack = True
  → Mitigation: severity score, block IPs, log alert
  → Dashboard polls GET /metrics every 3s → charts update
        """, language="text")

# ── Auto-refresh ──────────────────────────────────────────────────────────────
if S["auto_refresh"]:
    time.sleep(S["refresh_rate"])
    st.rerun()