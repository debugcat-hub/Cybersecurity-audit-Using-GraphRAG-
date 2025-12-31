import sqlite3
import networkx as nx
from pathlib import Path
import json

DB_PATH = Path("../workspace/audit_findings.db")
GRAPH_PATH = Path("../workspace/knowledge_graph.graphml")


def extract_relationships():
    """Extract asset-to-asset relationships from findings."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # Get all findings with assets
    cur.execute("""
        SELECT finding_id, asset, source_tool, severity, title 
        FROM findings
    """)

    rows = cur.fetchall()
    conn.close()

    return rows


def build_knowledge_graph():
    """Build a knowledge graph from findings data."""
    print("[*] Building knowledge graph...")

    # Create directed graph
    G = nx.DiGraph()

    findings = extract_relationships()

    # Extract unique assets
    assets = set()
    for finding in findings:
        if finding[1]:  # asset field
            assets.add(finding[1])

    # Add asset nodes
    for asset in assets:
        G.add_node(asset, type="asset", label=f"Asset: {asset}")

    # Add finding nodes and relationships
    for fid, asset, tool, severity, title in findings:
        if not asset:
            continue

        # Create finding node ID
        finding_node_id = f"FINDING_{fid}"
        G.add_node(finding_node_id,
                   type="finding",
                   tool=tool,
                   severity=severity,
                   title=title,
                   label=f"Finding: {title}")

        # Connect finding to asset
        G.add_edge(finding_node_id, asset,
                   relationship="affects",
                   weight=severity_weight(severity))

        # Connect asset to finding (for traversal)
        G.add_edge(asset, finding_node_id,
                   relationship="has_finding",
                   weight=severity_weight(severity))

    # Save graph
    nx.write_graphml(G, GRAPH_PATH)
    print(f"[✓] Knowledge graph saved: {GRAPH_PATH}")
    print(f"[✓] Nodes: {G.number_of_nodes()}, Edges: {G.number_of_edges()}")

    return G


def severity_weight(severity):
    """Convert severity to numeric weight."""
    weights = {
        "Critical": 1.0,
        "High": 0.8,
        "Medium": 0.5,
        "Low": 0.2
    }
    return weights.get(severity, 0.1)


def analyze_graph_connections():
    """Analyze the graph for connected risks."""
    if not GRAPH_PATH.exists():
        build_knowledge_graph()

    G = nx.read_graphml(GRAPH_PATH)

    # Find highly connected assets (multiple findings)
    asset_connections = {}
    for node in G.nodes():
        if G.nodes[node].get('type') == 'asset':
            # Count findings connected to this asset
            connected_findings = [n for n in G.successors(node)
                                  if G.nodes[n].get('type') == 'finding']
            asset_connections[node] = {
                'findings_count': len(connected_findings),
                'max_severity': max([G.nodes[f].get('severity', 'Low')
                                     for f in connected_findings],
                                    default='Low'),
                'tools': list(set([G.nodes[f].get('tool', 'Unknown')
                                   for f in connected_findings]))
            }

    # Find critical paths
    critical_assets = {k: v for k, v in asset_connections.items()
                       if v['findings_count'] >= 2}

    return {
        'graph_stats': {
            'nodes': G.number_of_nodes(),
            'edges': G.number_of_edges(),
            'assets': len([n for n in G.nodes()
                           if G.nodes[n].get('type') == 'asset']),
            'findings': len([n for n in G.nodes()
                             if G.nodes[n].get('type') == 'finding'])
        },
        'critical_assets': critical_assets,
        'connection_analysis': asset_connections
    }


if __name__ == "__main__":
    graph = build_knowledge_graph()
    analysis = analyze_graph_connections()
    print(json.dumps(analysis, indent=2))