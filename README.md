# Network Packet Analyzer

A lightweight Flask application for analyzing Wireshark-exported CSV files and highlighting suspicious network activity.

## Project Overview

The Network Packet Analyzer lets users upload a Wireshark CSV file, inspect packet-level statistics, review charts, and view automated security findings such as port scanning, oversized packets, DNS spikes, and unknown protocols.

## Features

- Upload and validate Wireshark CSV files
- Analyze packet traffic statistics
- Display charts for protocols, top sources, top destinations, and packet sizes
- Highlight suspicious network activity
- Download the finished analysis as CSV or JSON
- Run fully locally with Flask and Pandas

## Technology Stack

- Python
- Flask
- Pandas
- Bootstrap 5
- Chart.js
- HTML, CSS, and Vanilla JavaScript

## Folder Structure

- `app.py` — Flask routes and application startup
- `analyzer.py` — CSV loading and analysis logic
- `config.py` — project constants and paths
- `static/` — CSS and JavaScript assets
- `templates/` — landing page and dashboard templates
- `sample_csv/` — sample Wireshark CSV data

## Installation

```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Then open the browser at http://127.0.0.1:5000.

## Usage

1. Open the home page.
2. Upload a CSV file exported from Wireshark.
3. The app redirects you to a professional dashboard.
4. Review the statistics, charts, tables, and security findings.
5. Download the generated CSV or JSON report from the dashboard.

## Dashboard Images Placeholder

Add screenshots here later.

## Future Improvements

- Add packet-level anomaly scoring
- Add per-protocol drill-down filters
- Improve visual export layout

## Screenshots Placeholder

Add screenshots here later.

## Resume Description

This project demonstrates end-to-end Python and Flask development with data analysis, dashboard UI design, file upload handling, and security-focused network traffic reporting.
