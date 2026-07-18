from __future__ import annotations

import json
import sys
import uuid
from io import BytesIO, StringIO
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
VENV_LIB = PROJECT_ROOT / "pkts" / "Lib"
VENV_SITE_PACKAGES = VENV_LIB / "site-packages"

for candidate in (VENV_SITE_PACKAGES, VENV_LIB):
    if candidate.exists() and str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

from flask import Flask, Response, render_template, request, redirect, send_file, session, url_for
from werkzeug.utils import secure_filename

from analyzer import (
    calculate_statistics,
    detect_dns_spike,
    detect_large_packets,
    detect_port_scan,
    detect_top_talker,
    detect_unusual_protocols,
    generate_csv,
    generate_summary,
    generate_json,
    load_csv,
    load_sample_csv,
    packet_size_stats,
    protocol_distribution,
    top_destination_ips,
    top_source_ips,
    validate_csv,
)
from config import ALLOWED_EXTENSIONS, BASE_DIR, EXPORT_FOLDER, MAX_UPLOAD_SIZE, REQUIRED_COLUMNS, SAMPLE_CSV, UPLOAD_FOLDER

app = Flask(__name__)
app.config["SECRET_KEY"] = "network-packet-analyzer-secret-key"
app.config["UPLOAD_FOLDER"] = str(UPLOAD_FOLDER)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_SIZE

UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
EXPORT_FOLDER.mkdir(parents=True, exist_ok=True)


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def build_dashboard_payload(frame) -> dict:
    stats = calculate_statistics(frame)
    payload = {
        "statistics": stats,
        "protocol_distribution": protocol_distribution(frame),
        "top_source_ips": top_source_ips(frame),
        "top_destination_ips": top_destination_ips(frame),
        "packet_size_distribution": packet_size_stats(frame),
        "summary": generate_summary(frame),
        "security_findings": detect_port_scan(frame)
        + detect_large_packets(frame)
        + detect_dns_spike(frame)
        + detect_top_talker(frame)
        + detect_unusual_protocols(frame),
        "packet_details": frame.to_dict(orient="records"),
        "largest_packets": frame.nlargest(10, "Length").to_dict(orient="records"),
        "conversation_summary": frame.groupby(["Source", "Destination"]).size().reset_index(name="packet_count").sort_values("packet_count", ascending=False).head(10).to_dict(orient="records"),
        "protocol_statistics": frame.groupby("Protocol").agg(packet_count=("Protocol", "size")).reset_index().sort_values("packet_count", ascending=False).to_dict(orient="records"),
    }
    return payload


def _persist_payload_bundle(filename: str, frame, payload: dict) -> tuple[Path, Path, Path]:
    report_id = f"{secure_filename(Path(filename).stem)}_{uuid.uuid4().hex}"
    report_dir = EXPORT_FOLDER / report_id
    report_dir.mkdir(parents=True, exist_ok=True)

    json_path = report_dir / "report.json"
    csv_path = report_dir / "report.csv"

    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    frame.to_csv(csv_path, index=False)
    return report_dir, json_path, csv_path


def _load_payload_bundle() -> tuple[dict | None, str | None, str | None]:
    analysis_key = session.get("analysis_key")
    if not analysis_key:
        return None, None, None

    report_dir = EXPORT_FOLDER / analysis_key
    json_path = report_dir / "report.json"
    csv_path = report_dir / "report.csv"

    if not json_path.exists() or not csv_path.exists():
        return None, None, None

    analysis_data = json.loads(json_path.read_text(encoding="utf-8"))
    csv_text = csv_path.read_text(encoding="utf-8")
    return analysis_data, csv_text, json.dumps(analysis_data, indent=2)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/upload", methods=["POST"])
def upload():
    if "file" not in request.files:
        return render_template("error.html", error_message="No file was provided in the upload request."), 400

    uploaded_file = request.files["file"]
    if uploaded_file.filename == "":
        return render_template("error.html", error_message="Please choose a CSV file before uploading."), 400

    if not allowed_file(uploaded_file.filename):
        return render_template("error.html", error_message="Only CSV files are supported. Please upload a Wireshark CSV export."), 400

    filename = secure_filename(uploaded_file.filename)
    save_path = UPLOAD_FOLDER / filename
    uploaded_file.save(save_path)

    try:
        frame = load_csv(save_path)
    except Exception as error:
        return render_template("error.html", error_message=str(error)), 400

    valid, message = validate_csv(frame)
    if not valid:
        return render_template("error.html", error_message=message), 400

    payload = build_dashboard_payload(frame)
    report_dir, json_path, csv_path = _persist_payload_bundle(filename, frame, payload)
    session["analysis_key"] = report_dir.name
    session["upload_name"] = filename
    return redirect(url_for("dashboard"))


@app.route("/dashboard")
def dashboard():
    analysis_data, csv_text, json_text = _load_payload_bundle()
    if not analysis_data:
        sample_frame = load_sample_csv()
        payload = build_dashboard_payload(sample_frame)
        report_dir, json_path, csv_path = _persist_payload_bundle(SAMPLE_CSV.name, sample_frame, payload)
        session["analysis_key"] = report_dir.name
        session["upload_name"] = SAMPLE_CSV.name
        analysis_data = payload

    return render_template("dashboard.html", analysis=analysis_data)


@app.route("/download/csv")
def download_csv():
    analysis_data, csv_text, json_text = _load_payload_bundle()
    if not csv_text:
        return render_template("error.html", error_message="No report is available for download."), 400

    csv_buffer = BytesIO(csv_text.encode("utf-8"))
    return send_file(csv_buffer, download_name="network_packet_report.csv", as_attachment=True, mimetype="text/csv")


@app.route("/download/json")
def download_json():
    analysis_data, csv_text, json_text = _load_payload_bundle()
    if not json_text:
        return render_template("error.html", error_message="No JSON report is available for download."), 400

    json_buffer = BytesIO(json_text.encode("utf-8"))
    return send_file(json_buffer, download_name="network_packet_report.json", as_attachment=True, mimetype="application/json")


@app.errorhandler(404)
def page_not_found(error):
    return render_template("error.html", error_message="The requested page could not be found."), 404


@app.errorhandler(500)
def internal_error(error):
    return render_template("error.html", error_message="A server error occurred while processing the request."), 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)