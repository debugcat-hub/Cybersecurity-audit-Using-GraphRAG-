import sqlite3
import numpy as np
import faiss
import requests
from pathlib import Path

DB_PATH = Path("../workspace/audit_findings.db")
INDEX_PATH = Path("../workspace/faiss.index")

LMSTUDIO_EMBED_URL = "http://127.0.0.1:1234/v1/embeddings"
EMBED_MODEL = "text-embedding-nomic-embed-text-v1.5"


# -----------------------------
# LOAD FINDINGS FROM SQLITE
# -----------------------------
def load_findings():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute("""
        SELECT id, finding_id, title, severity, description, evidence
        FROM findings
    """)

    rows = cur.fetchall()
    conn.close()
    return rows


# -----------------------------
# BUILD EMBEDDING TEXT
# -----------------------------
def build_embedding_text(row):
    _, fid, title, severity, desc, evidence = row
    return (
        f"Finding ID: {fid}\n"
        f"Title: {title}\n"
        f"Severity: {severity}\n"
        f"Description: {desc}\n"
        f"Evidence: {evidence}"
    )


# -----------------------------
# CALL LM STUDIO EMBEDDINGS API
# -----------------------------
def embed_texts(texts):
    response = requests.post(
        LMSTUDIO_EMBED_URL,
        headers={"Content-Type": "application/json"},
        json={
            "model": EMBED_MODEL,
            "input": texts
        },
        timeout=120
    )

    response.raise_for_status()
    payload = response.json()

    if "data" not in payload or not payload["data"]:
        raise RuntimeError("LM Studio returned no embeddings")

    return np.array([item["embedding"] for item in payload["data"]])


# -----------------------------
# BUILD FAISS INDEX
# -----------------------------
def build_faiss_index():
    print("[*] Loading findings from SQLite")
    rows = load_findings()

    if not rows:
        print("[!] No findings found. Aborting.")
        return

    texts = [build_embedding_text(r) for r in rows]

    print("[*] Generating embeddings via LM Studio (CPU)")
    embeddings = embed_texts(texts)

    dim = embeddings.shape[1]
    index = faiss.IndexFlatL2(dim)

    index.add(embeddings)
    faiss.write_index(index, str(INDEX_PATH))

    print(f"[✓] FAISS index created with {index.ntotal} vectors")
    print(f"[✓] Index saved to {INDEX_PATH}")


# -----------------------------
# ENTRY POINT
# -----------------------------
if __name__ == "__main__":
    build_faiss_index()
