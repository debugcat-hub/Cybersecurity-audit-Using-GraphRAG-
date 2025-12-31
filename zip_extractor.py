import zipfile
import shutil
from pathlib import Path

# -----------------------------
# CONFIG
# -----------------------------
WORKSPACE_DIR = Path("../workspace")
EXTRACT_DIR = WORKSPACE_DIR / "extracted"

XML_DIR = EXTRACT_DIR / "xml"
JSON_DIR = EXTRACT_DIR / "json"
CONTEXT_DIR = EXTRACT_DIR / "context"
OTHER_DIR = EXTRACT_DIR / "other"


# -----------------------------
# SETUP DIRECTORIES
# -----------------------------
def setup_dirs():
    for d in [XML_DIR, JSON_DIR, CONTEXT_DIR, OTHER_DIR]:
        d.mkdir(parents=True, exist_ok=True)


# -----------------------------
# ZIP EXTRACTION
# -----------------------------
def extract_zip(zip_path: Path):
    if not zip_path.exists():
        raise FileNotFoundError("ZIP file not found")

    with zipfile.ZipFile(zip_path, 'r') as zip_ref:
        zip_ref.extractall(EXTRACT_DIR)

    print(f"[+] ZIP extracted to {EXTRACT_DIR}")


# -----------------------------
# FILE CLASSIFICATION
# -----------------------------
def classify_files():
    for file in EXTRACT_DIR.rglob("*"):
        if file.is_dir():
            continue

        suffix = file.suffix.lower()

        if suffix == ".xml":
            shutil.move(str(file), XML_DIR / file.name)

        elif suffix == ".json":
            shutil.move(str(file), JSON_DIR / file.name)

        elif file.name.lower().startswith("context"):
            shutil.move(str(file), CONTEXT_DIR / file.name)

        else:
            shutil.move(str(file), OTHER_DIR / file.name)

    print("[+] Files classified successfully")


# -----------------------------
# MAIN ENTRY
# -----------------------------
def run(zip_path):
    setup_dirs()
    extract_zip(zip_path)
    classify_files()


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        print("Usage: python zip_ingestor.py <input_zip>")
        sys.exit(1)

    run(Path(sys.argv[1]))
