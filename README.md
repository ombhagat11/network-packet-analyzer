# Network Packet Analyzer

A polished Flask-based cybersecurity dashboard for analyzing Wireshark CSV exports, visualizing network activity, and surfacing suspicious traffic patterns.

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python" alt="Python" />
  <img src="https://img.shields.io/badge/Flask-3.1.3-000000?style=for-the-badge&logo=flask" alt="Flask" />
  <img src="https://img.shields.io/badge/Pandas-3.0.3-150458?style=for-the-badge&logo=pandas" alt="Pandas" />
  <img src="https://img.shields.io/badge/Bootstrap-5-7952B3?style=for-the-badge&logo=bootstrap" alt="Bootstrap 5" />
  <img src="https://img.shields.io/badge/Chart.js-4-FF6384?style=for-the-badge&logo=chartdotjs" alt="Chart.js" />
</p>

## Overview

Network Packet Analyzer is a locally hosted network traffic analysis tool designed to help users inspect packet flow data from Wireshark CSV exports. The application combines backend data processing with a modern dark SOC-style dashboard to present packet statistics, traffic patterns, and security findings in a clear, professional interface.

This project was built to demonstrate practical full-stack Python development, data analytics, dashboard UI design, and cybersecurity-oriented workflow thinking in one compact application.

## Why this Project Stands Out

- Built with a production-style Flask route structure
- Transforms raw packet exports into actionable security insights
- Presents analysis in a recruiter-friendly, modern dashboard layout
- Keeps the workflow local and easy to run on a development machine
- Uses real packet data processing with Pandas, Chart.js, and HTML/CSS/JS

## Key Features

- Upload and validate Wireshark CSV files
- Normalize packet fields for consistent analysis
- Generate traffic statistics and protocol summaries
- Visualize:
  - protocol distribution
  - top source IPs
  - top destination IPs
  - packet size trends
- Detect suspicious behavior including:
  - port scan patterns
  - large packet anomalies
  - DNS spikes
  - unusual or unsupported protocols
  - single high-traffic talkers
- Export analysis results as CSV or JSON
- Use a built-in sample CSV for quick demo runs

## Technology Stack

- Python
- Flask
- Pandas
- Bootstrap 5
- Chart.js
- HTML / CSS / JavaScript

## Project Structure

```text
app.py                 # Flask entry point and route handlers
analyzer.py            # Packet parsing and analysis logic
config.py              # Project constants and upload configuration
static/                # CSS and JavaScript assets
templates/             # Landing page and dashboard templates
sample_csv/            # Sample Wireshark CSV dataset
Network_Data.csv       # User-uploaded or demo packet data file
requirements.txt       # Required Python dependencies
```

## Run Locally

### Option 1: Use the bundled virtual environment

```bash
cd "C:\Users\PC\Documents\Network Packet"
.
\pkts\Scripts\python.exe app.py
```

### Option 2: Create your own environment

```bash
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Then open:

```text
http://127.0.0.1:5000/
```

## How It Works

1. Upload a Wireshark CSV export from the landing page.
2. The application validates the required packet columns.
3. Analysis is computed using Pandas and security heuristics.
4. The dashboard renders protocol charts, packet insights, and findings.
5. Results can be downloaded in CSV or JSON format.

## Example Security Insights

The analyzer is designed to flag suspicious patterns such as:

- repeated large packet bursts
- abnormal DNS concentration
- one source generating disproportionate traffic
- unusual protocol usage
- possible port scanning activity

## Screenshots

The project includes a modern dark dashboard experience with a cyber-security-inspired layout, making it suitable for portfolio and recruiter presentation.

## Professional Summary

This project demonstrates strong fundamentals in:

- Python application development
- Flask web app architecture
- data ingestion and validation
- network/security analytics
- dashboard UI construction
- end-to-end file-processing workflows

## Future Enhancements

- Real-time packet stream ingestion
- More advanced anomaly scoring
- Per-protocol drill-down views
- User authentication and saved reports
- Exported PDF report generation

## License

This project is provided for educational and portfolio use.
