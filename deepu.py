import streamlit as st
import pandas as pd
from scapy.all import sniff
import threading
import queue
import time
import socket

# Queue to store packets
packet_queue = queue.Queue()
stop_sniffing = threading.Event()

# Known unsafe patterns (keywords & hostnames)
UNSAFE_KEYWORDS = {
    "youtube": "Not Safe",
    "ytimg": "Not Safe",
    "whatsapp": "Not Safe",
    "wa.me": "Not Safe",
    "www.youtube.com": "Not Safe",
    "googleusercontent.com": "Not Safe"  # Matches 8.124.139.34.bc.googleusercontent.com
}

# Mask IP address for privacy
def mask_ip(ip):
    try:
        parts = ip.split(".")
        if len(parts) == 4:  # IPv4
            return f"{parts[0]}.{parts[1]}.***.***"
        else:  # IPv6 or other
            return ip[:6] + ":****"
    except:
        return ip

# Resolve IP to hostname/device name
def resolve_name(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return "Unknown"

# Convert bytes to KB/MB for readability
def readable_size(num_bytes):
    if num_bytes < 1024:
        return f"{num_bytes} B"
    elif num_bytes < 1024**2:
        return f"{num_bytes/1024:.2f} KB"
    else:
        return f"{num_bytes/(1024**2):.2f} MB"

# Check if a packet is unsafe (checks payload + hostnames)
def check_safety(packet, src_name, dst_name):
    try:
        payload = str(packet.summary()).lower()
        for keyword, status in UNSAFE_KEYWORDS.items():
            if (
                keyword in payload
                or keyword in src_name.lower()
                or keyword in dst_name.lower()
            ):
                return status
    except:
        pass
    return "Safe"

# Callback for each captured packet
def packet_callback(packet):
    try:
        src = packet[0][1].src if hasattr(packet[0][1], "src") else "Unknown"
        dst = packet[0][1].dst if hasattr(packet[0][1], "dst") else "Unknown"
        proto = packet[0][1].name if hasattr(packet[0][1], "name") else packet[0].name
        size = readable_size(len(packet))  # Human-readable size

        src_name = resolve_name(src) if src != "Unknown" else "Unknown"
        dst_name = resolve_name(dst) if dst != "Unknown" else "Unknown"

        status = check_safety(packet, src_name, dst_name)

        packet_queue.put({
            "Source": mask_ip(src),
            "Source Name": src_name,
            "Destination": mask_ip(dst),
            "Destination Name": dst_name,
            "Protocol": proto,
            "Packet Size": size,
            "Safety": status
        })
    except:
        pass

# Start sniffing packets
def start_sniffing():
    sniff(prn=packet_callback, store=False, stop_filter=lambda _: stop_sniffing.is_set())

# Streamlit UI setup
st.set_page_config(page_title="Live Packet Monitor", layout="wide")
st.markdown("<h1 style='text-align:center;'>🌐 Live Packet Monitor</h1>", unsafe_allow_html=True)
st.markdown("<p style='text-align:center;'>Real-time packet capture with hostname lookup, packet size, and unsafe traffic detection 🚦</p>", unsafe_allow_html=True)

# Session state for capture control
if "capturing" not in st.session_state:
    st.session_state.capturing = False
if "packet_data" not in st.session_state:
    st.session_state.packet_data = []

col1, col2, col3 = st.columns([1, 1, 1])
start_btn = col1.button("▶ Start Capture", disabled=st.session_state.capturing)
stop_btn = col2.button("⏹ Stop Capture", disabled=not st.session_state.capturing)
clear_btn = col3.button("🗑 Clear Data")

if start_btn:
    st.session_state.capturing = True
    stop_sniffing.clear()
    threading.Thread(target=start_sniffing, daemon=True).start()

if stop_btn:
    stop_sniffing.set()
    st.session_state.capturing = False

if clear_btn:
    st.session_state.packet_data = []
    st.success("Packet data cleared ✅")

# Search filter
search_term = st.text_input("🔍 Search packets (by IP, hostname, protocol, safety status):").lower()

# Live table display
data_placeholder = st.empty()

while st.session_state.capturing:
    while not packet_queue.empty():
        st.session_state.packet_data.append(packet_queue.get())

    if st.session_state.packet_data:
        df = pd.DataFrame(st.session_state.packet_data)

        # Apply search filter
        if search_term:
            df = df[df.apply(lambda row: search_term in row.to_string().lower(), axis=1)]

        # Color unsafe rows red
        def highlight_unsafe(val):
            color = 'red' if val == "Not Safe" else 'green'
            return f'color: {color}; font-weight: bold;'

        data_placeholder.dataframe(df.style.applymap(highlight_unsafe, subset=["Safety"]), use_container_width=True)

    time.sleep(0.5)  # refresh every 0.5s

# Show final table after stop
if st.session_state.packet_data:
    df = pd.DataFrame(st.session_state.packet_data)
    if search_term:
        df = df[df.apply(lambda row: search_term in row.to_string().lower(), axis=1)]
    def highlight_unsafe(val):
        color = 'red' if val == "Not Safe" else 'green'
        return f'color: {color}; font-weight: bold;'
    data_placeholder.dataframe(df.style.applymap(highlight_unsafe, subset=["Safety"]), use_container_width=True)
