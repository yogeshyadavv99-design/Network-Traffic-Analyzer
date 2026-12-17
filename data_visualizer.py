import pandas as pd
import matplotlib.pyplot as plt
from pathlib import Path


# CSV file location
DATA_FILE = (
    Path(__file__).resolve().parent
    / "data"
    / "captured_traffic.csv"
)

# Chart output folder
CHART_FOLDER = (
    Path(__file__).resolve().parent
    / "reports"
)

CHART_FOLDER.mkdir(exist_ok=True)


def load_data():

    if not DATA_FILE.exists():
        print("ERROR: Traffic data not found.")
        return None

    df = pd.read_csv(DATA_FILE)

    if df.empty:
        print("No traffic data available.")
        return None

    return df


def generate_protocol_chart(df):

    protocol_counts = df["Protocol"].value_counts()

    plt.figure(figsize=(8, 5))

    plt.bar(
        protocol_counts.index,
        protocol_counts.values
    )

    plt.title("Network Protocol Distribution")
    plt.xlabel("Protocol")
    plt.ylabel("Number of Packets")

    plt.tight_layout()

    plt.savefig(CHART_FOLDER / "protocol_distribution.png")

    plt.close()


def generate_ip_chart(df):

    source_counts = df["Source IP"].value_counts().head(5)

    plt.figure(figsize=(9, 5))

    plt.bar(
        source_counts.index,
        source_counts.values
    )

    plt.title("Top Source IP Addresses")
    plt.xlabel("Source IP")
    plt.ylabel("Number of Packets")

    plt.xticks(rotation=30)

    plt.tight_layout()

    plt.savefig(CHART_FOLDER / "top_source_ips.png")

    plt.close()


def generate_packet_size_chart(df):

    plt.figure(figsize=(9, 5))

    plt.hist(
        df["Packet Size"],
        bins=10,
        edgecolor="black"
    )

    plt.title("Packet Size Distribution")
    plt.xlabel("Packet Size (Bytes)")
    plt.ylabel("Frequency")

    plt.tight_layout()

    plt.savefig(CHART_FOLDER / "packet_size_distribution.png")

    plt.close()


def generate_all_charts():

    df = load_data()

    if df is None:
        return

    print("\n===================================")
    print("    NETWORK TRAFFIC VISUALIZATION")
    print("===================================")

    generate_protocol_chart(df)

    print("Protocol chart generated.")

    generate_ip_chart(df)

    print("Source IP chart generated.")

    generate_packet_size_chart(df)

    print("Packet size chart generated.")

    print("\nAll charts saved successfully!")

    print("Chart location:", CHART_FOLDER)


if __name__ == "__main__":

    generate_all_charts()