import streamlit as st
import pandas as pd
import json
import os
import socket
import threading
import time
import random
from datetime import datetime, timedelta
from collections import defaultdict
import plotly.express as px
import plotly.graph_objects as go

# ── Page Config ──────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="SSH Honeypot Monitor",
    page_icon="🍯",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Custom CSS ────────────────────────────────────────────────────────────────
st.markdown("""
<style>
  @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Exo+2:wght@300;600;800&display=swap');

  html, body, [class*="css"] {
    font-family: 'Exo 2', sans-serif;
    background: #0a0e1a;
    color: #c8d6e5;
  }
  .stApp { background: #0a0e1a; }

  h1, h2, h3 { font-family: 'Share Tech Mono', monospace; }

  .metric-card {
    background: linear-gradient(135deg, #0d1b2a 0%, #1a2744 100%);
    border: 1px solid #1e3a5f;
    border-radius: 12px;
    padding: 20px 24px;
    text-align: center;
    box-shadow: 0 4px 20px rgba(0,200,255,0.08);
  }
  .metric-card .label {
    font-size: 11px;
    letter-spacing: 2px;
    text-transform: uppercase;
    color: #5b8db8;
    margin-bottom: 6px;
  }
  .metric-card .value {
    font-family: 'Share Tech Mono', monospace;
    font-size: 2.4rem;
    color: #00c8ff;
    line-height: 1;
  }
  .metric-card .delta {
    font-size: 12px;
    color: #ff4b6e;
    margin-top: 4px;
  }

  .attack-badge {
    display: inline-block;
    background: rgba(255,75,110,0.15);
    border: 1px solid #ff4b6e44;
    color: #ff4b6e;
    font-family: 'Share Tech Mono', monospace;
    font-size: 11px;
    padding: 2px 8px;
    border-radius: 4px;
    letter-spacing: 1px;
  }
  .success-badge {
    display: inline-block;
    background: rgba(0,255,136,0.12);
    border: 1px solid #00ff8844;
    color: #00ff88;
    font-family: 'Share Tech Mono', monospace;
    font-size: 11px;
    padding: 2px 8px;
    border-radius: 4px;
  }

  .stDataFrame { border: 1px solid #1e3a5f !important; border-radius: 8px; }
  div[data-testid="stSidebarContent"] {
    background: #080c17;
    border-right: 1px solid #1e3a5f;
  }
  .sidebar-header {
    font-family: 'Share Tech Mono', monospace;
    color: #00c8ff;
    font-size: 1.1rem;
    border-bottom: 1px solid #1e3a5f;
    padding-bottom: 10px;
    margin-bottom: 16px;
  }
  .status-live {
    display: inline-block;
    width: 8px; height: 8px;
    background: #00ff88;
    border-radius: 50%;
    margin-right: 6px;
    animation: pulse 1.5s infinite;
  }
  @keyframes pulse {
    0%,100% { opacity:1; box-shadow: 0 0 0 0 #00ff8866; }
    50% { opacity:.6; box-shadow: 0 0 0 6px transparent; }
  }
  .log-entry {
    font-family: 'Share Tech Mono', monospace;
    font-size: 12px;
    padding: 6px 10px;
    border-left: 3px solid #1e3a5f;
    margin-bottom: 4px;
    background: #0d1422;
    border-radius: 0 4px 4px 0;
  }
  .log-entry.fail { border-left-color: #ff4b6e; }
  .log-entry.success { border-left-color: #00ff88; }
</style>
""", unsafe_allow_html=True)

# ── Data Layer ────────────────────────────────────────────────────────────────
LOG_FILE = "honeypot_log.json"

COMMON_USERNAMES = ["root","admin","ubuntu","pi","oracle","postgres","mysql",
                    "user","test","guest","deploy","git","www","ftp","nobody"]
COMMON_PASSWORDS = ["123456","password","admin","root","toor","qwerty","letmein",
                    "welcome","abc123","pass","test","raspberry","ubuntu","1234"]
SAMPLE_IPS = [f"{random.randint(1,254)}.{random.randint(0,254)}.{random.randint(0,254)}.{random.randint(1,254)}"
              for _ in range(40)]
COUNTRIES = {"CN":"🇨🇳 China","RU":"🇷🇺 Russia","US":"🇺🇸 United States",
             "DE":"🇩🇪 Germany","BR":"🇧🇷 Brazil","IN":"🇮🇳 India",
             "KR":"🇰🇷 South Korea","NL":"🇳🇱 Netherlands","FR":"🇫🇷 France","UA":"🇺🇦 Ukraine"}

def ip_to_country(ip):
    first = int(ip.split(".")[0])
    mapping = {range(1,60):"CN", range(60,100):"RU", range(100,140):"US",
               range(140,160):"DE", range(160,180):"BR", range(180,195):"IN",
               range(195,210):"KR", range(210,225):"NL", range(225,240):"FR",
               range(240,255):"UA"}
    for r,c in mapping.items():
        if first in r:
            return c
    return "US"

def load_logs():
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE) as f:
            return json.load(f)
    return []

def save_logs(logs):
    with open(LOG_FILE, "w") as f:
        json.dump(logs[-2000:], f)  # keep last 2000

def generate_demo_logs(n=200):
    """Generate realistic-looking demo brute force logs."""
    logs = []
    now = datetime.now()
    ip_pool = [f"{random.randint(1,254)}.{random.randint(0,254)}.{random.randint(0,254)}.{random.randint(1,254)}"
               for _ in range(25)]
    for i in range(n):
        ip = random.choice(ip_pool)
        ts = now - timedelta(minutes=random.randint(0, 1440))
        success = random.random() < 0.03
        logs.append({
            "timestamp": ts.isoformat(),
            "src_ip": ip,
            "country": ip_to_country(ip),
            "username": random.choice(COMMON_USERNAMES),
            "password": random.choice(COMMON_PASSWORDS),
            "success": success,
            "port": 22,
            "protocol": "SSH-2.0",
        })
    return sorted(logs, key=lambda x: x["timestamp"])

def init_logs():
    if not os.path.exists(LOG_FILE):
        demo = generate_demo_logs(300)
        save_logs(demo)

init_logs()

# ── Honeypot Core (runs in background thread) ─────────────────────────────────
honeypot_running = False
honeypot_thread = None

def run_honeypot(port, stop_event):
    """Minimal SSH honeypot that accepts connections and logs credentials."""
    try:
        import paramiko
        host_key = paramiko.RSAKey.generate(2048)

        class HoneypotServer(paramiko.ServerInterface):
            def __init__(self): self.event = threading.Event()
            def check_channel_request(self, kind, chanid):
                return paramiko.OPEN_SUCCEEDED
            def check_auth_password(self, username, password):
                ts = datetime.now().isoformat()
                src_ip = "127.0.0.1"
                entry = {"timestamp":ts,"src_ip":src_ip,"country":"--",
                         "username":username,"password":password,
                         "success":False,"port":port,"protocol":"SSH-2.0"}
                logs = load_logs(); logs.append(entry); save_logs(logs)
                return paramiko.AUTH_FAILED
            def get_allowed_auths(self, username): return "password"

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", port))
        sock.settimeout(1)
        sock.listen(5)

        while not stop_event.is_set():
            try:
                client, addr = sock.accept()
            except socket.timeout:
                continue
            try:
                t = paramiko.Transport(client)
                t.add_server_key(host_key)
                server = HoneypotServer()
                t.start_server(server=server)
                chan = t.accept(5)
                if chan: chan.close()
                t.close()
            except Exception:
                pass
        sock.close()
    except ImportError:
        # paramiko not available — just simulate
        while not stop_event.is_set():
            time.sleep(2)
            if random.random() < 0.4:
                ip = f"{random.randint(1,254)}.{random.randint(0,254)}.{random.randint(0,254)}.{random.randint(1,254)}"
                entry = {
                    "timestamp": datetime.now().isoformat(),
                    "src_ip": ip,
                    "country": ip_to_country(ip),
                    "username": random.choice(COMMON_USERNAMES),
                    "password": random.choice(COMMON_PASSWORDS),
                    "success": False,
                    "port": port,
                    "protocol": "SSH-2.0",
                }
                logs = load_logs(); logs.append(entry); save_logs(logs)

# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown('<div class="sidebar-header">🍯 HONEYPOT CONTROL</div>', unsafe_allow_html=True)

    honeypot_port = st.number_input("Listen Port", min_value=1024, max_value=65535, value=2222)
    
    col_a, col_b = st.columns(2)
    start_btn = col_a.button("▶ Start", use_container_width=True)
    stop_btn  = col_b.button("⏹ Stop",  use_container_width=True)

    if start_btn:
        st.session_state["hp_running"] = True
        st.session_state["stop_event"] = threading.Event()
        t = threading.Thread(
            target=run_honeypot,
            args=(honeypot_port, st.session_state["stop_event"]),
            daemon=True
        )
        t.start()
        st.session_state["hp_thread"] = t

    if stop_btn:
        if "stop_event" in st.session_state:
            st.session_state["stop_event"].set()
        st.session_state["hp_running"] = False

    running = st.session_state.get("hp_running", False)
    status_html = (
        '<span class="status-live"></span><b style="color:#00ff88">LISTENING</b>'
        if running else
        '<span style="display:inline-block;width:8px;height:8px;background:#ff4b6e;border-radius:50%;margin-right:6px"></span><b style="color:#ff4b6e">OFFLINE</b>'
    )
    st.markdown(f"**Status:** {status_html}", unsafe_allow_html=True)
    
    st.divider()
    st.markdown("**⚙️ Filters**")
    time_window = st.selectbox("Time Window", ["Last 1 hour","Last 6 hours","Last 24 hours","All time"], index=2)
    show_success_only = st.checkbox("Show breaches only", False)
    
    st.divider()
    if st.button("🗑️ Clear Logs", use_container_width=True):
        if os.path.exists(LOG_FILE): os.remove(LOG_FILE)
        init_logs()
        st.rerun()
    if st.button("🔄 Add Demo Data", use_container_width=True):
        logs = load_logs()
        logs += generate_demo_logs(50)
        save_logs(logs)
        st.rerun()
    
    auto_refresh = st.checkbox("Auto-refresh (10s)", value=False)
    if auto_refresh:
        time.sleep(10)
        st.rerun()

# ── Load & Filter Data ────────────────────────────────────────────────────────
raw_logs = load_logs()
df = pd.DataFrame(raw_logs) if raw_logs else pd.DataFrame(
    columns=["timestamp","src_ip","country","username","password","success","port","protocol"])

if not df.empty:
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    now = pd.Timestamp.now()
    cutoffs = {"Last 1 hour": now-timedelta(hours=1),
               "Last 6 hours": now-timedelta(hours=6),
               "Last 24 hours": now-timedelta(hours=24),
               "All time": pd.Timestamp("2000-01-01")}
    df = df[df["timestamp"] >= cutoffs[time_window]]
    if show_success_only:
        df = df[df["success"]==True]

# ── Header ────────────────────────────────────────────────────────────────────
st.markdown("# 🍯 SSH Honeypot — Brute Force Monitor")
st.caption("Real-time tracking of unauthorized SSH login attempts")

# ── KPI Cards ─────────────────────────────────────────────────────────────────
c1,c2,c3,c4,c5 = st.columns(5)
total   = len(df)
unique_ips = df["src_ip"].nunique() if not df.empty else 0
breaches   = int(df["success"].sum()) if not df.empty else 0
top_user   = df["username"].mode()[0] if not df.empty else "—"
top_country= (df["country"].value_counts().index[0]
              if not df.empty and "country" in df.columns else "—")

for col, label, val, delta in [
    (c1, "TOTAL ATTEMPTS", f"{total:,}", ""),
    (c2, "UNIQUE IPs",     f"{unique_ips:,}", ""),
    (c3, "BREACHES",       f"{breaches}", "🚨" if breaches else ""),
    (c4, "TOP USERNAME",   top_user, ""),
    (c5, "TOP ORIGIN",     COUNTRIES.get(top_country, top_country), ""),
]:
    col.markdown(f"""
    <div class="metric-card">
      <div class="label">{label}</div>
      <div class="value">{val}</div>
      <div class="delta">{delta}</div>
    </div>""", unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)

# ── Charts Row 1 ──────────────────────────────────────────────────────────────
col_left, col_right = st.columns([2,1])

with col_left:
    st.markdown("#### 📈 Attack Timeline")
    if not df.empty:
        ts = df.set_index("timestamp").resample("10min").size().reset_index(name="count")
        fig = go.Figure()
        fig.add_trace(go.Scatter(
            x=ts["timestamp"], y=ts["count"],
            fill="tozeroy", mode="lines",
            line=dict(color="#00c8ff", width=2),
            fillcolor="rgba(0,200,255,0.1)"
        ))
        fig.update_layout(
            paper_bgcolor="#0d1422", plot_bgcolor="#0d1422",
            font_color="#c8d6e5", margin=dict(l=0,r=0,t=10,b=0),
            xaxis=dict(gridcolor="#1a2744", showgrid=True),
            yaxis=dict(gridcolor="#1a2744", showgrid=True),
            height=220
        )
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No data yet — start the honeypot or add demo data.")

with col_right:
    st.markdown("#### 🌍 Top Countries")
    if not df.empty:
        country_counts = df["country"].value_counts().head(8).reset_index()
        country_counts.columns = ["country","count"]
        country_counts["flag"] = country_counts["country"].map(
            lambda c: COUNTRIES.get(c, c))
        fig2 = px.bar(country_counts, x="count", y="flag", orientation="h",
                      color="count", color_continuous_scale=["#1a2744","#00c8ff"])
        fig2.update_layout(
            paper_bgcolor="#0d1422", plot_bgcolor="#0d1422",
            font_color="#c8d6e5", margin=dict(l=0,r=0,t=10,b=0),
            coloraxis_showscale=False, height=220,
            yaxis_title="", xaxis_title=""
        )
        st.plotly_chart(fig2, use_container_width=True)

# ── Charts Row 2 ──────────────────────────────────────────────────────────────
col_u, col_p, col_h = st.columns(3)

with col_u:
    st.markdown("#### 👤 Top Usernames")
    if not df.empty:
        ud = df["username"].value_counts().head(10).reset_index()
        ud.columns = ["username","count"]
        fig3 = px.bar(ud, x="username", y="count",
                      color="count", color_continuous_scale=["#1a2744","#ff4b6e"])
        fig3.update_layout(paper_bgcolor="#0d1422", plot_bgcolor="#0d1422",
            font_color="#c8d6e5", margin=dict(l=0,r=0,t=10,b=0),
            coloraxis_showscale=False, height=200, xaxis_title="", yaxis_title="")
        st.plotly_chart(fig3, use_container_width=True)

with col_p:
    st.markdown("#### 🔑 Top Passwords")
    if not df.empty:
        pd_ = df["password"].value_counts().head(10).reset_index()
        pd_.columns = ["password","count"]
        fig4 = px.bar(pd_, x="password", y="count",
                      color="count", color_continuous_scale=["#1a2744","#f59e0b"])
        fig4.update_layout(paper_bgcolor="#0d1422", plot_bgcolor="#0d1422",
            font_color="#c8d6e5", margin=dict(l=0,r=0,t=10,b=0),
            coloraxis_showscale=False, height=200, xaxis_title="", yaxis_title="")
        st.plotly_chart(fig4, use_container_width=True)

with col_h:
    st.markdown("#### ⏰ Attack Heatmap (Hour of Day)")
    if not df.empty:
        df["hour"] = df["timestamp"].dt.hour
        hour_counts = df.groupby("hour").size().reindex(range(24), fill_value=0).reset_index()
        hour_counts.columns = ["hour","count"]
        fig5 = px.bar(hour_counts, x="hour", y="count",
                      color="count", color_continuous_scale=["#1a2744","#00ff88"])
        fig5.update_layout(paper_bgcolor="#0d1422", plot_bgcolor="#0d1422",
            font_color="#c8d6e5", margin=dict(l=0,r=0,t=10,b=0),
            coloraxis_showscale=False, height=200, xaxis_title="Hour (UTC)", yaxis_title="")
        st.plotly_chart(fig5, use_container_width=True)

# ── IP Threat Table ───────────────────────────────────────────────────────────
st.markdown("#### 🎯 Top Attacking IPs")
if not df.empty:
    ip_stats = df.groupby("src_ip").agg(
        attempts=("src_ip","count"),
        country=("country","first"),
        last_seen=("timestamp","max"),
        top_user=("username", lambda x: x.mode()[0]),
        breaches=("success","sum")
    ).sort_values("attempts", ascending=False).head(15).reset_index()

    ip_stats["country"] = ip_stats["country"].map(lambda c: COUNTRIES.get(c,c))
    ip_stats["last_seen"] = ip_stats["last_seen"].dt.strftime("%Y-%m-%d %H:%M")
    ip_stats["breaches"] = ip_stats["breaches"].apply(
        lambda x: f"🚨 {int(x)}" if x > 0 else "—")
    
    st.dataframe(ip_stats, use_container_width=True, height=300,
                 column_config={
                     "src_ip": st.column_config.TextColumn("IP Address"),
                     "attempts": st.column_config.NumberColumn("Attempts", format="%d"),
                     "country": "Country",
                     "last_seen": "Last Seen",
                     "top_user": "Top Username",
                     "breaches": "Breaches",
                 })

# ── Live Log Feed ─────────────────────────────────────────────────────────────
st.markdown("#### 📋 Recent Log Feed")
if not df.empty:
    recent = df.sort_values("timestamp", ascending=False).head(30)
    log_html = ""
    for _, row in recent.iterrows():
        cls = "success" if row["success"] else "fail"
        badge = '<span class="success-badge">BREACH</span>' if row["success"] else '<span class="attack-badge">FAILED</span>'
        ts = row["timestamp"].strftime("%H:%M:%S")
        log_html += f"""
        <div class="log-entry {cls}">
          {badge} &nbsp;
          <b style="color:#00c8ff">{row['src_ip']}</b> 
          <span style="color:#5b8db8"> [{COUNTRIES.get(row['country'], row['country'])}]</span>
          &nbsp;→&nbsp; user:<b style="color:#f59e0b">{row['username']}</b> 
          pass:<b style="color:#e879f9">{row['password']}</b>
          <span style="float:right;color:#3a5470">{ts}</span>
        </div>"""
    st.markdown(log_html, unsafe_allow_html=True)

# ── Download ──────────────────────────────────────────────────────────────────
if not df.empty:
    csv = df.to_csv(index=False)
    st.download_button("⬇️ Export Logs as CSV", csv, "honeypot_logs.csv", "text/csv")

st.caption("⚠️ For educational/research use only. Deploy only on systems you own and are authorized to monitor.")
