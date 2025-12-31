from pathlib import Path

# Step 0: ZIP ingestion & classification
from zip_extractor import run as ingest_zip

# Step 1: Parsing
from parsers import parse_all

# Step 2: Whitening
from whitener import whiten_finding

# Step 3: Database
from db_ingestor import init_db, insert_findings

from knowledge_graph import build_knowledge_graph, analyze_graph_connections
from graph_rag import GraphRAG
def main(zip_path: str):
    print("[*] Starting ingestion pipeline")

    # -----------------------------
    # 1. ZIP Extraction & Classification
    # -----------------------------
    print("[1] Extracting and classifying ZIP contents")
    ingest_zip(Path(zip_path))

    # -----------------------------
    # 2. Parse High & Critical Findings
    # -----------------------------
    print("[2] Parsing XML and JSON scan files")
    findings = parse_all(
        xml_dir="../workspace/extracted/xml",
        json_dir="../workspace/extracted/json"
    )

    if not findings:
        print("[!] No High or Critical findings found. Exiting.")
        return

    print(f"[+] Parsed {len(findings)} valid findings")

    # -----------------------------
    # 3. Data Whitening
    # -----------------------------
    print("[3] Whitening sensitive data")
    whitened_findings = [whiten_finding(f) for f in findings]

    # -----------------------------
    # 4. Store in Embedded DB
    # -----------------------------
    print("[4] Initializing database and storing findings")
    init_db()
    insert_findings(whitened_findings)

    print("[✓] Ingestion pipeline completed successfully")
    print("[5] Building knowledge graph")
    build_knowledge_graph()
    print("[6] Analyzing graph connections")
    analysis = analyze_graph_connections()
    print(f"[+] Found {len(analysis['critical_assets'])} critical assets")

    # Initialize Graph RAG
    print("[7] Initializing Graph RAG")
    rag = GraphRAG()

    # Example: Get connected findings for the first finding
    if whitened_findings:
        first_finding_id = whitened_findings[0]['finding_id']
        connection_report = rag.get_connected_findings_report(first_finding_id)
        print(f"[+] First finding has {connection_report['connection_count']} connected findings")

if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        print("Usage: python main.py <input_zip_file>")
        sys.exit(1)

    main(sys.argv[1])
