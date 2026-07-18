from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_FOLDER = BASE_DIR / "uploads"
EXPORT_FOLDER = BASE_DIR / "exports"
SAMPLE_CSV = BASE_DIR / "sample_csv" / "sample.csv"
MAX_UPLOAD_SIZE = 20 * 1024 * 1024
ALLOWED_EXTENSIONS = {"csv"}
REQUIRED_COLUMNS = ["Time", "Source", "Destination", "Protocol", "Length", "Info"]
