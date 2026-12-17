import pandas as pd
from pathlib import Path


DATA_FILE = (
    Path(__file__).resolve().parent
    / "data"
    / "captured_traffic.csv"
)

# Detection thresholds
LARGE_PACKET_THRESHOLD = 1200
HIGH_TRAFFIC_THRESHOLD = 30

# Common service ports
COMMON_PORTS = {
    20, 21, 22, 25, 53, 80, 110,
    123, 143, 443, 465, 587, 993,
    995, 3306, 3389, 5432, 8080
}

# Windows dynamic/private port range
EPHEMERAL_PORT_START = 49152
EPHEMERAL_PORT_END = 65535


def load_data():

    if not DATA_FILE.exists():
        print("ERROR: Traffic data not found.")
        return None

    df = pd.read_csv(DATA_FILE)

    if df.empty:
        print("No traffic data available.")
        return None

    return df


def detect_large_packets(df):

    print("\n========== LARGE PACKET DETECTION ==========")

    suspicious = df[
        df["Packet Size"] > LARGE_PACKET_THRESHOLD
    ]

    if suspicious.empty:
        print("No large packets detected.")

    else:
        print(f"Large packets detected: {len(suspicious)}")

        print(
            suspicious[
                ["Source IP", "Destination IP", "Packet Size"]
            ].head(10).to_string(index=False)
        )

        print("Note: Large packets are not necessarily malicious.")


def detect_high_traffic_ips(df):

    print("\n========== HIGH TRAFFIC IP DETECTION ==========")

    traffic_counts = df["Source IP"].value_counts()

    suspicious_ips = traffic_counts[
        traffic_counts > HIGH_TRAFFIC_THRESHOLD
    ]

    if suspicious_ips.empty:
        print("No high-traffic IP addresses detected.")

    else:
        print("High-traffic IP addresses detected:")
        print(suspicious_ips)


def detect_unusual_ports(df):

    print("\n========== UNUSUAL PORT DETECTION ==========")

    source_ports = pd.to_numeric(
        df["Source Port"], errors="coerce"
    )

    destination_ports = pd.to_numeric(
        df["Destination Port"], errors="coerce"
    )

    # Check both ports for known service ports.
    known_service = (
        source_ports.isin(COMMON_PORTS)
        | destination_ports.isin(COMMON_PORTS)
    )

    # Ignore normal Windows ephemeral ports.
    ephemeral = (
        source_ports.between(
            EPHEMERAL_PORT_START, EPHEMERAL_PORT_END
        )
        | destination_ports.between(
            EPHEMERAL_PORT_START, EPHEMERAL_PORT_END
        )
    )

    # Only flag ports that are neither known services
    # nor Windows ephemeral ports.
    suspicious = df[
        ~known_service & ~ephemeral
        & (source_ports.notna() | destination_ports.notna())
    ]

    if suspicious.empty:
        print("No unusual port activity detected.")

    else:
        print(f"Potentially unusual port activity: {len(suspicious)}")

        print(
            suspicious[
                ["Source IP", "Destination IP",
                 "Source Port", "Destination Port"]
            ].head(10).to_string(index=False)
        )

        print("Note: Verify the connection before treating it as suspicious.")


def run_anomaly_detection():

    df = load_data()

    if df is None:
        return

    print("\n===================================")
    print("       NETWORK ANOMALY DETECTOR")
    print("===================================")

    detect_large_packets(df)

    detect_high_traffic_ips(df)

    detect_unusual_ports(df)

    print("\n===================================")
    print("       DETECTION COMPLETED")
    print("===================================")


if __name__ == "__main__":

    run_anomaly_detection()