# Network Traffic Analyzer

A Python-based network traffic monitoring and analysis application that captures live network packets, analyzes traffic patterns, visualizes network statistics, and detects potentially unusual network activity.

## Project Overview

The Network Traffic Analyzer is designed to help users understand network traffic through packet capture, statistical analysis, interactive visualizations, and heuristic anomaly detection.

It uses Scapy to capture packet metadata and Streamlit to provide an interactive dashboard.

## Features

- **Packet Capture:** Capture network packets using Scapy.
- **Live Packet Capture:** Start and stop live network monitoring.
- **Packet Analysis:** Analyze packet counts, protocols, IP addresses, and packet sizes.
- **Data Visualization:** Generate charts for protocol distribution, top source IPs, and packet sizes.
- **Anomaly Detection:** Identify potentially unusual traffic using heuristic rules.
- **Interactive Dashboard:** Explore network statistics through a Streamlit interface.
- **CSV Export:** Save captured packet metadata for further analysis.

## Technologies Used

- Python
- Scapy
- Streamlit
- Pandas
- Matplotlib
- Npcap

## Project Structure

```text
Network-Traffic-Analyzer/
│
├── app.py
├── packet_capture.py
├── live_capture.py
├── packet_analyzer.py
├── data_visualizer.py
├── anomaly_detector.py
├── requirements.txt
├── .gitignore
│
├── data/
│   └── captured_traffic.csv
│
└── reports/
    ├── protocol_distribution.png
    ├── top_source_ips.png
    └── packet_size_distribution.png
```

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/yogeshyadavv99-design/Network-Traffic-Analyzer.git
cd Network-Traffic-Analyzer
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

### 3. Activate the virtual environment

Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Install Npcap

Install Npcap on Windows and enable WinPcap API-compatible mode.

## Run the Application

Start the Streamlit dashboard:

```bash
streamlit run app.py
```

The application will open in your browser.

## Anomaly Detection

The application uses heuristic rules to flag potentially unusual network activity, including:

- Large packets.
- High packet activity from an IP address.
- Traffic involving unusual ports.

These alerts are indicators for further investigation and do not independently establish malicious activity.

## Privacy and Security

- The application focuses on packet metadata rather than collecting packet payload contents.
- Captured traffic may contain sensitive IP address information.
- Capture data is excluded from Git tracking by default.
- Only monitor networks and devices for which you have authorization.

## Future Improvements

- Advanced anomaly detection using machine learning.
- Protocol-specific traffic analysis.
- Real-time traffic statistics.
- Exportable PDF analysis reports.
- Improved network monitoring and filtering.

## Author

**Yogesh Yadav**

B.Tech Computer Science and Engineering

GitHub: https://github.com/yogeshyadavv99-design