import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt

from pathlib import Path
from scapy.all import get_if_list

from live_capture import start_capture, stop_capture


# ==========================================
# PROJECT CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent
DATA_FILE = BASE_DIR / "data" / "captured_traffic.csv"

LARGE_PACKET_THRESHOLD = 1200
HIGH_TRAFFIC_THRESHOLD = 30


# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="Network Traffic Analyzer",
    page_icon="🌐",
    layout="wide"
)


# ==========================================
# CUSTOM CSS
# ==========================================

st.markdown(
    """
    <style>
    .stMetric {
        background-color: #262730;
        padding: 18px;
        border-radius: 12px;
        border: 1px solid #444;
    }

    [data-testid="stMetricLabel"] {
        color: white !important;
    }

    [data-testid="stMetricValue"] {
        color: white !important;
    }

    h1 {
        color: #4DA8DA;
    }
    </style>
    """,
    unsafe_allow_html=True
)


# ==========================================
# LOAD DATA
# ==========================================

@st.cache_data
def load_data():

    if not DATA_FILE.exists():
        return pd.DataFrame()

    return pd.read_csv(DATA_FILE)


df = load_data()


# ==========================================
# HEADER
# ==========================================

st.title("🌐 Network Traffic Analyzer")

st.write(
    "Monitor, analyze and visualize network traffic "
    "with live packet capture and anomaly detection."
)

st.divider()


# ==========================================
# SIDEBAR NAVIGATION
# ==========================================

st.sidebar.title("Navigation")

page = st.sidebar.radio(
    "Select Dashboard Section",
    [
        "Overview",
        "Live Capture",
        "Protocol Analysis",
        "IP Analysis",
        "Packet Analysis",
        "Anomaly Detection",
        "Captured Traffic"
    ]
)

if st.sidebar.button("🔄 Refresh Data"):

    st.cache_data.clear()
    st.rerun()


# ==========================================
# LIVE CAPTURE PAGE
# ==========================================

if page == "Live Capture":

    st.header("📡 Live Network Packet Capture")

    st.write(
        "Capture network packets directly from your "
        "authorized network interface."
    )

    # Initialize session state

    if "sniffer" not in st.session_state:
        st.session_state.sniffer = None

    if "capture_running" not in st.session_state:
        st.session_state.capture_running = False

    # Get network interfaces

    interfaces = get_if_list()

    if not interfaces:

        st.error("No network interfaces found.")

        st.stop()

    selected_interface = st.selectbox(
        "Select Network Interface",
        interfaces
    )

    st.info(
        "Select your active Wi-Fi adapter. "
        "Only capture traffic you are authorized to monitor."
    )

    col1, col2 = st.columns(2)

    with col1:

        if st.button(
            "▶ Start Capture",
            disabled=st.session_state.capture_running,
            use_container_width=True
        ):

            try:

                st.session_state.sniffer = start_capture(
                    selected_interface
                )

                st.session_state.capture_running = True

                st.success("Live packet capture started.")

            except Exception as error:

                st.error(f"Capture failed: {error}")

    with col2:

        if st.button(
            "⏹ Stop Capture",
            disabled=not st.session_state.capture_running,
            use_container_width=True
        ):

            try:

                stop_capture(st.session_state.sniffer)

                st.session_state.sniffer = None

                st.session_state.capture_running = False

                st.cache_data.clear()

                st.success("Capture stopped and data saved.")

                st.rerun()

            except Exception as error:

                st.error(f"Could not stop capture: {error}")

    st.divider()

    if st.session_state.capture_running:

        st.warning("🟢 Capture is currently running.")

    else:

        st.info("⚪ Capture is currently stopped.")

    st.subheader("Stored Traffic Information")

    current_df = load_data()

    if not current_df.empty:

        st.metric(
            "Total Stored Packets",
            len(current_df)
        )

        st.dataframe(
            current_df.tail(10),
            use_container_width=True
        )

    else:

        st.warning("No captured traffic is available yet.")


# ==========================================
# CHECK DATA FOR OTHER PAGES
# ==========================================

elif df.empty:

    st.warning(
        "No traffic data found. "
        "Start capturing packets first."
    )

    st.stop()


# ==========================================
# COMMON STATISTICS
# ==========================================

if not df.empty:

    total_packets = len(df)

    total_bytes = df["Packet Size"].sum()

    average_size = df["Packet Size"].mean()

    maximum_size = df["Packet Size"].max()

    protocol_counts = df["Protocol"].value_counts()


# ==========================================
# OVERVIEW
# ==========================================

if page == "Overview":

    st.header("Network Overview")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Packets", total_packets)

    col2.metric(
        "Total Data",
        f"{total_bytes / 1024:.2f} KB"
    )

    col3.metric(
        "Average Packet Size",
        f"{average_size:.2f} Bytes"
    )

    col4.metric(
        "Protocols Detected",
        len(protocol_counts)
    )

    st.divider()

    st.subheader("Protocol Distribution")

    fig, ax = plt.subplots()

    protocol_counts.plot(kind="bar", ax=ax)

    ax.set_xlabel("Protocol")
    ax.set_ylabel("Number of Packets")
    ax.set_title("Network Protocol Distribution")

    st.pyplot(fig)
    plt.close(fig)

    st.subheader("Recent Network Traffic")

    st.dataframe(
        df.tail(10),
        use_container_width=True
    )


# ==========================================
# PROTOCOL ANALYSIS
# ==========================================

elif page == "Protocol Analysis":

    st.header("Protocol Analysis")

    col1, col2 = st.columns(2)

    with col1:

        st.subheader("Protocol Counts")

        st.dataframe(
            protocol_counts.rename("Packet Count"),
            use_container_width=True
        )

    with col2:

        st.subheader("Protocol Distribution")

        fig, ax = plt.subplots()

        protocol_counts.plot(
            kind="pie",
            autopct="%1.1f%%",
            ax=ax
        )

        ax.set_ylabel("")

        st.pyplot(fig)
        plt.close(fig)


# ==========================================
# IP ANALYSIS
# ==========================================

elif page == "IP Analysis":

    st.header("IP Address Analysis")

    col1, col2 = st.columns(2)

    with col1:

        st.subheader("Top Source IPs")

        source_ips = df["Source IP"].value_counts().head(10)

        st.bar_chart(source_ips)

        st.dataframe(
            source_ips.rename("Packet Count"),
            use_container_width=True
        )

    with col2:

        st.subheader("Top Destination IPs")

        destination_ips = (
            df["Destination IP"].value_counts().head(10)
        )

        st.bar_chart(destination_ips)

        st.dataframe(
            destination_ips.rename("Packet Count"),
            use_container_width=True
        )


# ==========================================
# PACKET ANALYSIS
# ==========================================

elif page == "Packet Analysis":

    st.header("Packet Size Analysis")

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Minimum Packet Size",
        f"{df['Packet Size'].min()} Bytes"
    )

    col2.metric(
        "Average Packet Size",
        f"{average_size:.2f} Bytes"
    )

    col3.metric(
        "Maximum Packet Size",
        f"{maximum_size} Bytes"
    )

    fig, ax = plt.subplots()

    ax.hist(
        df["Packet Size"],
        bins=15,
        edgecolor="black"
    )

    ax.set_xlabel("Packet Size (Bytes)")
    ax.set_ylabel("Frequency")
    ax.set_title("Packet Size Distribution")

    st.pyplot(fig)
    plt.close(fig)

    st.subheader("Statistical Summary")

    st.write(df["Packet Size"].describe())


# ==========================================
# ANOMALY DETECTION
# ==========================================

elif page == "Anomaly Detection":

    st.header("Network Anomaly Detection")

    large_packets = df[
        df["Packet Size"] > LARGE_PACKET_THRESHOLD
    ]

    high_traffic = df["Source IP"].value_counts()

    high_traffic = high_traffic[
        high_traffic > HIGH_TRAFFIC_THRESHOLD
    ]

    col1, col2 = st.columns(2)

    col1.metric(
        "Large Packets",
        len(large_packets)
    )

    col2.metric(
        "High Traffic IPs",
        len(high_traffic)
    )

    st.divider()

    st.subheader("Large Packet Alerts")

    if large_packets.empty:

        st.success("No large packets detected.")

    else:

        st.warning(
            f"{len(large_packets)} packets exceed "
            f"{LARGE_PACKET_THRESHOLD} bytes."
        )

        st.dataframe(
            large_packets[
                ["Source IP", "Destination IP", "Packet Size"]
            ],
            use_container_width=True
        )

    st.subheader("High Traffic IP Alerts")

    if high_traffic.empty:

        st.success("No high-traffic IPs detected.")

    else:

        st.warning("Potential high-traffic IPs detected.")

        st.dataframe(
            high_traffic.rename("Packet Count"),
            use_container_width=True
        )

    st.info(
        "These are heuristic alerts, not proof of malicious activity."
    )


# ==========================================
# CAPTURED TRAFFIC
# ==========================================

elif page == "Captured Traffic":

    st.header("Captured Network Traffic")

    st.dataframe(
        df,
        use_container_width=True,
        height=500
    )

    csv_data = df.to_csv(index=False).encode("utf-8")

    st.download_button(
        "Download Captured Traffic CSV",
        data=csv_data,
        file_name="captured_traffic.csv",
        mime="text/csv"
    )


# ==========================================
# FOOTER
# ==========================================

st.divider()

st.caption(
    "Network Traffic Analyzer | Python | Scapy | "
    "Pandas | Matplotlib | Streamlit"
)