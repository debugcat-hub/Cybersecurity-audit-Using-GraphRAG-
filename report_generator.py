import faiss
import sqlite3
import requests
import json
from pathlib import Path
from typing import List

# -----------------------------
# CONFIG
# -----------------------------
DB_PATH = Path("../workspace/audit_findings.db")
FAISS_INDEX_PATH = Path("../workspace/faiss.index")
GRAPH_PATH = Path("../workspace/knowledge_graph.graphml")

LMSTUDIO_API_BASE = "http://127.0.0.1:1234/v1"
LLM_MODEL = "mistralai/mistral-7b-instruct-v0.3"


# -----------------------------
# GRAPH RAG CLASS (Embedded version)
# -----------------------------
class GraphRAG:
    def __init__(self):
        try:
            # Load FAISS index
            self.index = faiss.read_index(str(FAISS_INDEX_PATH))

            # Load knowledge graph if exists
            if GRAPH_PATH.exists():
                import networkx as nx
                self.graph = nx.read_graphml(GRAPH_PATH)
            else:
                self.graph = None
                print("[!] Warning: Knowledge graph not found. Running without graph context.")

            # Database connection
            self.conn = sqlite3.connect(DB_PATH)
            print("[✓] Graph RAG initialized")

        except Exception as e:
            print(f"[!] Error initializing Graph RAG: {e}")
            self.graph = None
            self.conn = None

    def calculate_contextual_risk(self, finding_ids):
        """Calculate risk scores considering graph connections."""
        if not self.graph or not self.conn:
            # Return default scores if graph not available
            return {fid: 1.0 for fid in finding_ids}

        risk_scores = {}
        cur = self.conn.cursor()

        for fid in finding_ids:
            finding_node = f"FINDING_{fid}"

            if finding_node not in self.graph:
                risk_scores[fid] = 1.0  # Default
                continue

            # Get severity from database
            cur.execute("""
                SELECT severity FROM findings WHERE finding_id = ?
            """, (fid,))
            row = cur.fetchone()
            severity = row[0] if row else "Low"

            # Base severity weight
            base_weight = self.severity_to_weight(severity)

            # Get connected assets
            connected_assets = [n for n in self.graph.successors(finding_node)
                                if self.graph.nodes[n].get('type') == 'asset']

            # Calculate connectivity multiplier
            connectivity_score = 0
            for asset in connected_assets:
                # Count other findings on same asset
                other_findings = [n for n in self.graph.successors(asset)
                                  if n != finding_node and
                                  self.graph.nodes[n].get('type') == 'finding']

                # Add severity of other findings
                for of in other_findings:
                    of_severity = self.graph.nodes[of].get('severity', 'Low')
                    connectivity_score += self.severity_to_weight(of_severity)

            # Calculate final risk score (1-10 scale)
            risk_score = base_weight * (1 + 0.5 * min(connectivity_score, 3))  # Cap connectivity influence
            risk_scores[fid] = min(max(risk_score, 1.0), 10.0)

        return risk_scores

    def severity_to_weight(self, severity):
        """Convert severity to numeric weight."""
        severity = str(severity).strip().title()
        weights = {
            "Critical": 4.0,
            "High": 3.0,
            "Medium": 2.0,
            "Low": 1.0
        }
        return weights.get(severity, 1.0)

    def close(self):
        """Close database connection."""
        if self.conn:
            self.conn.close()


# -----------------------------
# LOAD FINDINGS FROM SQLITE
# -----------------------------
def load_documents():
    """Load findings from SQLite database."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute("""
        SELECT finding_id, title, severity, asset, source_tool, description, evidence
        FROM findings
        ORDER BY 
            CASE severity 
                WHEN 'Critical' THEN 1
                WHEN 'High' THEN 2
                WHEN 'Medium' THEN 3
                WHEN 'Low' THEN 4
                ELSE 5
            END
    """)

    rows = cur.fetchall()
    conn.close()

    documents = []
    for fid, title, sev, asset, tool, desc, ev in rows:
        content = (
            f"Finding ID: {fid}\n"
            f"Title: {title}\n"
            f"Severity: {sev}\n"
            f"Asset: {asset}\n"
            f"Source Tool: {tool}\n"
            f"Description: {desc}\n"
            f"Evidence: {ev}"
        )
        documents.append({
            "content": content,
            "finding_id": fid,
            "title": title,
            "severity": sev,
            "asset": asset,
            "source_tool": tool,
            "description": desc,
            "evidence": ev
        })

    return documents

# -----------------------------
# LOAD BUSINESS CONTEXT
# -----------------------------
def load_business_context():
    """Load organization-specific context from company.txt."""
    context_path = Path("workspace/company.txt")
    if not context_path.exists():
        return "No specific business context provided."

    with open(context_path, 'r', encoding='utf-8') as f:
        return f.read()


# -----------------------------
# LOCAL LLM CALL (LM Studio/Ollama compatible)
# -----------------------------
def call_local_llm(prompt: str, temperature: float = 0.1) -> str:
    """
    Call local LLM via LM Studio/Ollama compatible API.
    """
    try:
        # Try LM Studio format first
        headers = {"Content-Type": "application/json"}
        payload = {
            "model": LLM_MODEL,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": temperature,
            "max_tokens": 8000,  # Increased from -1 (unlimited) to 8000
            "stream": False
        }

        response = requests.post(
            f"{LMSTUDIO_API_BASE}/chat/completions",
            headers=headers,
            data=json.dumps(payload),
            timeout=300  # Increased timeout for longer responses
        )

        if response.status_code == 200:
            result = response.json()
            return result["choices"][0]["message"]["content"]
        else:
            # Fallback to Ollama format
            print(f"[!] LM Studio failed ({response.status_code}), trying Ollama format...")

            ollama_payload = {
                "model": LLM_MODEL.split("/")[-1],
                "prompt": prompt,
                "stream": False,
                "options": {"temperature": temperature}
            }

            response = requests.post(
                "http://127.0.0.1:11434/api/generate",
                headers=headers,
                data=json.dumps(ollama_payload),
                timeout=300
            )

            if response.status_code == 200:
                return response.json()["response"]
            else:
                raise Exception(f"Both LM Studio and Ollama failed: {response.text}")

    except requests.exceptions.ConnectionError:
        raise Exception("Cannot connect to local LLM. Make sure LM Studio or Ollama is running.")
    except Exception as e:
        raise Exception(f"Error calling local LLM: {str(e)}")

# -----------------------------
# BUILD STRICT PROMPT WITH GRAPH CONTEXT
# -----------------------------
def build_report_prompt(findings: List[dict], business_context: str) -> str:
    """Build a strict prompt to generate the required report format."""

    # Format findings for the technical scoring table
    findings_table_data = "\n".join([
        f"- Finding ID: {f['finding_id']}, Title: '{f['title']}', "
        f"Severity: {f['severity']}, Contextual Risk: {f.get('contextual_risk', 1.0):.2f}/10, "
        f"Asset: {f.get('asset', 'N/A')}, Source Tool: {f.get('source_tool', 'N/A')}"
        for f in findings
    ])

    return f"""You are a cybersecurity auditor generating a formal security audit report.

CRITICAL INSTRUCTIONS - FOLLOW EXACTLY:
1. Generate ONLY the 3 required sections: Executive Summary, Technical Scoring Table, Findings Details with Recommendations.
2. DO NOT add any other sections, headers, or content.
3. Use markdown formatting throughout.
4. Base ALL content ONLY on the findings data provided below.
5. Do NOT invent any vulnerabilities, CVEs, or technical details.
6. Include the Contextual Risk Score in your analysis.
7. Reference the business context when relevant.

BUSINESS CONTEXT:
{business_context}

FINDINGS DATA:
{findings_table_data}

REPORT STRUCTURE - GENERATE EXACTLY THIS:

# Security Audit Report

## 1. Executive Summary

[Write a 3-4 paragraph executive summary here. Include:
- Overall security posture assessment
- Key risks identified (mention findings with highest contextual risk scores)
- Business impact analysis based on the context above
- Urgency level and priority actions]

## 2. Technical Scoring Table

[Create a markdown table with EXACTLY these columns:
| Finding ID | Title | Severity | Contextual Risk Score (1-10) | Asset Affected | Source Tool | Business Impact Level (Low/Medium/High/Critical) |

Populate the table with ALL findings from the data above.
Sort by Contextual Risk Score (highest first).]

## 3. Findings Details & Recommendations

[For EACH finding from the table above, create a subsection with this exact format:

### Finding ID: [FINDING_ID] - [TITLE]

**Severity:** [SEVERITY]  
**Contextual Risk Score:** [SCORE]/10  
**Asset:** [ASSET]  
**Source Tool:** [TOOL]

**Description:**
[Brief description based on the finding data]

**Why This is Risky for [ORGANIZATION]:**
[Explain specifically why this finding is dangerous for THIS organization based on business context]

**Evidence Summary:**
[Summarize the key evidence from the finding]

**Recommendations:**
1. [Specific, actionable recommendation 1]
2. [Specific, actionable recommendation 2]
3. [Specific, actionable recommendation 3]

--- (separator between findings)
]

END OF REPORT - DO NOT ADD ANYTHING ELSE."""

# -----------------------------
# GENERATE REPORT WITH GRAPH RAG
# -----------------------------
def generate_report():
    print("[*] Loading findings from SQLite...")
    documents = load_documents()

    if not documents:
        print("[!] No findings found in database")
        return

    print(f"[*] Loaded {len(documents)} findings")

    # Load Graph RAG for contextual analysis
    print("[*] Loading Graph RAG for contextual analysis...")
    rag = GraphRAG()

    # Calculate contextual risk scores
    print("[*] Calculating contextual risk scores...")
    finding_ids = [d['finding_id'] for d in documents]
    risk_scores = rag.calculate_contextual_risk(finding_ids)

    # Add risk scores to documents
    for doc in documents:
        doc['contextual_risk'] = risk_scores.get(doc['finding_id'], 1.0)

    # Sort by contextual risk score (highest first)
    documents.sort(key=lambda x: x.get('contextual_risk', 1.0), reverse=True)

    print("[*] Contextual risk scores calculated:")
    for doc in documents:
        print(f"  - {doc['finding_id']}: {doc['title'][:50]}... (Risk: {doc['contextual_risk']:.2f})")

    rag.close()

    print("[*] Loading business context...")
    business_context = load_business_context()
    print(f"[*] Business context loaded ({len(business_context)} chars)")

    print("[*] Building enhanced prompt with Graph RAG context...")
    prompt = build_report_prompt(documents, business_context)

    print("[*] Generating report via local LLM...")
    try:
        report_text = call_local_llm(prompt, temperature=0.1)

        # DEBUG: Print first 500 chars of response
        print(f"[*] LLM response received: {len(report_text)} characters")
        print(f"[*] First 500 chars: {report_text[:500]}...")

        # Save the raw response first for debugging
        raw_path = Path("../workspace/llm_raw_response.txt")
        raw_path.write_text(report_text, encoding="utf-8")
        print(f"[✓] Raw response saved to: {raw_path}")

        # Clean up the response if needed
        # Sometimes LM Studio adds JSON wrapper, extract content if so
        if report_text.startswith('{') and '"content":' in report_text:
            print("[!] Detected JSON response, extracting content...")
            try:
                import json
                data = json.loads(report_text)
                if "choices" in data and len(data["choices"]) > 0:
                    report_text = data["choices"][0]["message"]["content"]
                elif "content" in data:
                    report_text = data["content"]
            except json.JSONDecodeError:
                pass  # Not JSON after all

        # Remove any trailing JSON or metadata
        report_text = report_text.split('```')[0] if '```' in report_text else report_text

        # Save the clean report
        report_path = Path("../workspace/report.md")
        report_path.write_text(report_text, encoding="utf-8")

        print(f"\n[✓] Report successfully saved to: {report_path}")
        print(f"[✓] Report size: {len(report_text)} characters")
        print(f"[✓] File size: {report_path.stat().st_size} bytes")

        # Also create a PDF version if requested
        try:
            from md2pdf import md2pdf
            pdf_path = Path("../workspace/report.pdf")
            md2pdf(str(pdf_path), report_text)
            print(f"[✓] PDF version created: {pdf_path}")
        except ImportError:
            print("[!] Install 'md2pdf' for PDF generation: pip install md2pdf")
        except Exception as e:
            print(f"[!] Could not create PDF: {e}")

        # Print a preview
        print("\n" + "=" * 80)
        print("REPORT PREVIEW:")
        print("=" * 80)
        lines = report_text.split('\n')
        for i, line in enumerate(lines[:30]):  # Show first 30 lines
            print(line)
        if len(lines) > 30:
            print(f"... ({len(lines) - 30} more lines)")
        print("=" * 80)

    except Exception as e:
        print(f"[!] Error generating report: {str(e)}")
        import traceback
        traceback.print_exc()

# -----------------------------
# ENTRY POINT
# -----------------------------
if __name__ == "__main__":
    # Check if database exists
    if not DB_PATH.exists():
        print(f"[!] Database not found at {DB_PATH}")
        print("[!] Please run the data ingestion pipeline first")
        exit(1)

    # Check if FAISS index exists
    if not FAISS_INDEX_PATH.exists():
        print(f"[!] FAISS index not found at {FAISS_INDEX_PATH}")
        print("[!] Please run the embedding generation first")
        exit(1)

    generate_report()