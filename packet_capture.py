from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS
from datetime import datetime
import pandas as pd
from pathlib import Path


# Active Wi-Fi interface
NETWORK_INTERFACE = r"\Device\NPF_{D4413BE9-29CF-4D68-959F-3928F57DBFE1}"

# Number of packets to capture
PACKET_COUNT = 50

# Store captured packet information
captured_packets = []


def identify_protocol(packet):

    if DNS in packet:
        return "DNS"

    elif TCP in packet:
        return "TCP"

    elif UDP in packet:
        return "UDP"

    elif ICMP in packet:
        return "ICMP"

    else:
        return "OTHER"


def process_packet(packet):

    if IP not in packet:
        return

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst

    protocol = identify_protocol(packet)

    packet_size = len(packet)

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    source_port = "-"
    destination_port = "-"

    if TCP in packet:
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

    elif UDP in packet:
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    # Store packet information
    packet_data = {
        "Timestamp": timestamp,
        "Source IP": source_ip,
        "Destination IP": destination_ip,
        "Protocol": protocol,
        "Source Port": source_port,
        "Destination Port": destination_port,
        "Packet Size": packet_size
    }

    captured_packets.append(packet_data)

    # Display packet information
    print("\n-----------------------------------")
    print("Timestamp:", timestamp)
    print("Source IP:", source_ip)
    print("Destination IP:", destination_ip)
    print("Protocol:", protocol)
    print("Source Port:", source_port)
    print("Destination Port:", destination_port)
    print("Packet Size:", packet_size, "bytes")
    print("-----------------------------------")


def start_capture():

    global captured_packets

    captured_packets = []

    print("\n===================================")
    print("     NETWORK TRAFFIC ANALYZER")
    print("===================================")

    print("\nStarting packet capture...")
    print("Interface:", NETWORK_INTERFACE)
    print("Packets to capture:", PACKET_COUNT)

    try:

        sniff(
            iface=NETWORK_INTERFACE,
            prn=process_packet,
            count=PACKET_COUNT,
            store=False,
            filter="ip"
        )

        print("\n===================================")
        print("Packet capturing completed!")
        print("===================================")

        # Convert captured packets into DataFrame
        df = pd.DataFrame(captured_packets)

        # Create data folder
        data_folder = Path(__file__).resolve().parent / "data"
        data_folder.mkdir(exist_ok=True)

        # Save captured traffic as CSV
        csv_path = data_folder / "captured_traffic.csv"

        df.to_csv(csv_path, index=False)

        print("\nTotal packets captured:", len(df))
        print("Data saved successfully!")
        print("CSV Location:", csv_path)

        return df

    except PermissionError:

        print("\nERROR: Administrator privileges required.")

    except Exception as error:

        print("\nERROR:", error)

    return pd.DataFrame()


if __name__ == "__main__":

    traffic_data = start_capture()

    if not traffic_data.empty:

        print("\n========== DATAFRAME PREVIEW ==========")

        print(traffic_data.head())

        print("\n========== PROTOCOL SUMMARY ==========")

        print(traffic_data["Protocol"].value_counts())