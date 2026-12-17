import pandas as pd

from pathlib import Path
from datetime import datetime
from scapy.all import AsyncSniffer, IP, TCP, UDP, DNS, ICMP, get_if_list


# ==========================================
# CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "data"

DATA_FILE = DATA_DIR / "captured_traffic.csv"

DATA_DIR.mkdir(exist_ok=True)

COLUMNS = [
    "Timestamp",
    "Source IP",
    "Destination IP",
    "Protocol",
    "Source Port",
    "Destination Port",
    "Packet Size"
]


# ==========================================
# PACKET PROCESSING
# ==========================================

def process_packet(packet):

    if IP not in packet:
        return None

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst

    protocol = "OTHER"

    source_port = None
    destination_port = None

    if DNS in packet:
        protocol = "DNS"

    elif TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    elif ICMP in packet:
        protocol = "ICMP"

    return {
        "Timestamp": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),
        "Source IP": source_ip,
        "Destination IP": destination_ip,
        "Protocol": protocol,
        "Source Port": source_port,
        "Destination Port": destination_port,
        "Packet Size": len(packet)
    }


# ==========================================
# CAPTURE INTERFACES
# ==========================================

def show_interfaces():

    interfaces = get_if_list()

    print("\nAVAILABLE NETWORK INTERFACES")

    for index, interface in enumerate(interfaces):

        print(f"{index}: {interface}")

    return interfaces


# ==========================================
# START LIVE CAPTURE
# ==========================================

def start_capture(interface):

    sniffer = AsyncSniffer(
        iface=interface,
        filter="ip",
        prn=None,
        store=True
    )

    sniffer.start()

    print("\nLive packet capture started.")

    return sniffer


# ==========================================
# STOP CAPTURE AND SAVE DATA
# ==========================================

def stop_capture(sniffer):

    packets = sniffer.stop()

    rows = []

    for packet in packets:

        result = process_packet(packet)

        if result is not None:
            rows.append(result)

    if not rows:

        print("\nNo IP packets captured.")

        return

    new_data = pd.DataFrame(rows, columns=COLUMNS)

    if DATA_FILE.exists():

        old_data = pd.read_csv(DATA_FILE)

        combined_data = pd.concat(
            [old_data, new_data],
            ignore_index=True
        )

    else:

        combined_data = new_data

    combined_data.to_csv(DATA_FILE, index=False)

    print("\n===================================")
    print("       LIVE CAPTURE COMPLETED")
    print("===================================")

    print(f"New packets captured: {len(new_data)}")

    print(f"Total packets stored: {len(combined_data)}")

    print(f"Data saved to: {DATA_FILE}")

    print("\nProtocol Summary:")

    print(new_data["Protocol"].value_counts())


# ==========================================
# MAIN PROGRAM
# ==========================================

if __name__ == "__main__":

    interfaces = show_interfaces()

    try:

        choice = int(input("\nSelect interface number: "))

        if choice < 0 or choice >= len(interfaces):
            raise ValueError

        selected_interface = interfaces[choice]

        duration = int(
            input("Enter capture duration in seconds: ")
        )

        if duration <= 0:
            raise ValueError

    except ValueError:

        print("Invalid interface selection or duration.")

        raise SystemExit

    sniffer = start_capture(selected_interface)

    try:

        import time

        time.sleep(duration)

        stop_capture(sniffer)

    except KeyboardInterrupt:

        print("\nStopping capture...")

        stop_capture(sniffer)