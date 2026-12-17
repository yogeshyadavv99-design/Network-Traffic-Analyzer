import pandas as pd
from pathlib import Path


# CSV file location
DATA_FILE = (
    Path(__file__).resolve().parent
    / "data"
    / "captured_traffic.csv"
)


def load_traffic_data():

    if not DATA_FILE.exists():
        print("ERROR: Traffic data file not found.")
        return None

    df = pd.read_csv(DATA_FILE)

    if df.empty:
        print("No traffic data available.")
        return None

    return df


def analyze_traffic():

    df = load_traffic_data()

    if df is None:
        return

    print("\n===================================")
    print("       NETWORK TRAFFIC ANALYSIS")
    print("===================================")

    # 1. Total packets
    total_packets = len(df)

    print("\nTotal Packets Captured:", total_packets)

    # 2. Protocol statistics
    print("\n========== PROTOCOL STATISTICS ==========")

    protocol_stats = df["Protocol"].value_counts()

    print(protocol_stats)

    # 3. Protocol percentages
    print("\n========== PROTOCOL PERCENTAGES ==========")

    protocol_percentages = (
        df["Protocol"].value_counts(normalize=True) * 100
    )

    print(protocol_percentages.round(2))

    # 4. Top source IP addresses
    print("\n========== TOP SOURCE IP ADDRESSES ==========")

    top_sources = df["Source IP"].value_counts().head(5)

    print(top_sources)

    # 5. Top destination IP addresses
    print("\n========== TOP DESTINATION IP ADDRESSES ==========")

    top_destinations = (
        df["Destination IP"].value_counts().head(5)
    )

    print(top_destinations)

    # 6. Average packet size
    print("\n========== PACKET SIZE ANALYSIS ==========")

    average_size = df["Packet Size"].mean()

    maximum_size = df["Packet Size"].max()

    minimum_size = df["Packet Size"].min()

    print("Average Packet Size:", round(average_size, 2), "bytes")
    print("Maximum Packet Size:", maximum_size, "bytes")
    print("Minimum Packet Size:", minimum_size, "bytes")

    # 7. Total captured data
    total_bytes = df["Packet Size"].sum()

    print("\nTotal Captured Data:", total_bytes, "bytes")

    print(
        "Total Captured Data:",
        round(total_bytes / 1024, 2),
        "KB"
    )

    print("\n===================================")
    print("       ANALYSIS COMPLETED")
    print("===================================")


if __name__ == "__main__":

    analyze_traffic()