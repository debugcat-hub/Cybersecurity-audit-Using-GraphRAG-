import faiss
import numpy as np
import networkx as nx
from pathlib import Path
import sqlite3
import requests
import json

DB_PATH = Path("../workspace/audit_findings.db")
FAISS_INDEX_PATH = Path("../workspace/faiss.index")
GRAPH_PATH = Path("../workspace/knowledge_graph.graphml")

LMSTUDIO_EMBED_URL = "http://127.0.0.1:1234/v1/embeddings"
EMBED_MODEL = "text-embedding-nomic-embed-text-v1.5"


class GraphRAG:
    def __init__(self):
        self.index = faiss.read_index(str(FAISS_INDEX_PATH))
        self.graph = nx.read_graphml(GRAPH_PATH)
        self.conn = sqlite3.connect(DB_PATH)

    def query_findings(self, query_text, k=5):
        """Find relevant findings using FAISS similarity."""
        # Get query embedding
        response = requests.post(
            LMSTUDIO_EMBED_URL,
            headers={"Content-Type": "application/json"},
            json={
                "model": EMBED_MODEL,
                "input": [query_text]
            },
            timeout=120
        )

        query_embedding = np.array([response.json()["data"][0]["embedding"]])

        # Search FAISS
        distances, indices = self.index.search(query_embedding, k)

        # Get corresponding findings from DB
        cur = self.conn.cursor()
        finding_ids = []
        for idx in indices[0]:
            cur.execute("""
                SELECT finding_id, title, severity, asset, description
                FROM findings 
                WHERE id = ?
            """, (int(idx) + 1,))  # Assuming id starts at 1

            row = cur.fetchone()
            if row:
                finding_ids.append(row[0])

        return finding_ids, distances[0]

    def expand_with_graph_context(self, finding_ids):
        """Expand query results with graph-connected findings."""
        expanded_results = set(finding_ids)

        for fid in finding_ids:
            finding_node = f"FINDING_{fid}"

            if finding_node in self.graph:
                # Get connected assets
                assets = [n for n in self.graph.successors(finding_node)
                          if self.graph.nodes[n].get('type') == 'asset']

                for asset in assets:
                    # Get all findings for this asset
                    asset_findings = [n for n in self.graph.successors(asset)
                                      if self.graph.nodes[n].get('type') == 'finding']

                    for af in asset_findings:
                        expanded_results.add(af.replace("FINDING_", ""))

        return list(expanded_results)

    def calculate_contextual_risk(self, finding_ids):
        """Calculate risk scores considering graph connections."""
        risk_scores = {}

        for fid in finding_ids:
            finding_node = f"FINDING_{fid}"

            if finding_node not in self.graph:
                risk_scores[fid] = 1.0  # Default
                continue

            # Base severity weight
            severity = self.graph.nodes[finding_node].get('severity', 'Low')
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

            # Calculate final risk score
            risk_score = base_weight * (1 + 0.5 * connectivity_score)
            risk_scores[fid] = min(risk_score, 10.0)  # Cap at 10

        return risk_scores

    def severity_to_weight(self, severity):
        weights = {
            "Critical": 5.0,
            "High": 3.0,
            "Medium": 2.0,
            "Low": 1.0
        }
        return weights.get(severity, 1.0)

    def get_connected_findings_report(self, primary_finding_id):
        """Generate a report of connected findings."""
        finding_node = f"FINDING_{primary_finding_id}"

        if finding_node not in self.graph:
            return {"error": "Finding not found in graph"}

        # Get the finding details from DB
        cur = self.conn.cursor()
        cur.execute("""
            SELECT finding_id, title, severity, asset, description, evidence
            FROM findings WHERE finding_id = ?
        """, (primary_finding_id,))

        primary = cur.fetchone()
        if not primary:
            return {"error": "Finding not found in database"}

        # Get connected assets
        assets = [n for n in self.graph.successors(finding_node)
                  if self.graph.nodes[n].get('type') == 'asset']

        connected_findings = []
        for asset in assets:
            asset_findings = [n for n in self.graph.successors(asset)
                              if self.graph.nodes[n].get('type') == 'finding' and
                              n != finding_node]

            for af in asset_findings:
                af_id = af.replace("FINDING_", "")
                cur.execute("""
                    SELECT finding_id, title, severity, asset, description
                    FROM findings WHERE finding_id = ?
                """, (af_id,))

                row = cur.fetchone()
                if row:
                    connected_findings.append({
                        'finding_id': row[0],
                        'title': row[1],
                        'severity': row[2],
                        'asset': row[3],
                        'connection': f"Shared asset: {asset}"
                    })

        return {
            'primary_finding': {
                'id': primary[0],
                'title': primary[1],
                'severity': primary[2],
                'asset': primary[3]
            },
            'connected_findings': connected_findings,
            'connection_count': len(connected_findings),
            'risk_amplification': len(connected_findings) > 0
        }

    def close(self):
        self.conn.close()


if __name__ == "__main__":
    # Test the Graph RAG
    rag = GraphRAG()

    # Example query
    query = "SQL injection vulnerability"
    finding_ids, distances = rag.query_findings(query)

    print(f"Query: {query}")
    print(f"Found {len(finding_ids)} relevant findings")

    # Expand with graph context
    expanded = rag.expand_with_graph_context(finding_ids)
    print(f"Expanded to {len(expanded)} findings with graph context")

    # Calculate risk scores
    risk_scores = rag.calculate_contextual_risk(expanded)
    print("Risk scores:", risk_scores)

    rag.close()