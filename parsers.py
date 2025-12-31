import json
import xml.etree.ElementTree as ET
from pathlib import Path

ALLOWED_SEVERITIES = {"High", "Critical"}


# -----------------------------
# JSON PARSERS
# -----------------------------
def parse_zap_json(file_path):
    findings = []

    with open(file_path) as f:
        data = json.load(f)

    for item in data.get("findings", []):
        if item.get("severity") in ALLOWED_SEVERITIES:
            findings.append({
                "finding_id": item.get("id"),
                "source_tool": "OWASP ZAP",
                "title": item.get("title"),
                "severity": item.get("severity"),
                "asset": item.get("asset"),
                "description": item.get("description"),
                "evidence": item.get("evidence")
            })

    return findings


def parse_network_json(file_path):
    findings = []

    with open(file_path) as f:
        data = json.load(f)

    for obs in data.get("observations", []):
        if obs.get("severity") in ALLOWED_SEVERITIES:
            findings.append({
                "finding_id": obs.get("id"),
                "source_tool": "Network Traffic Analyzer",
                "title": obs.get("description"),
                "severity": obs.get("severity"),
                "asset": obs.get("asset"),
                "description": obs.get("description"),
                "evidence": obs.get("evidence")
            })

    return findings


# -----------------------------
# XML PARSER (NESSUS)
# -----------------------------
def parse_nessus_xml(file_path):
    findings = []

    tree = ET.parse(file_path)
    root = tree.getroot()

    for vuln in root.findall(".//vulnerability"):
        severity = vuln.findtext("severity")

        if severity in ALLOWED_SEVERITIES:
            findings.append({
                "finding_id": vuln.findtext("id"),
                "source_tool": "Nessus",
                "title": vuln.findtext("name"),
                "severity": severity,
                "asset": vuln.findtext("asset"),
                "description": vuln.findtext("description"),
                "evidence": vuln.findtext("evidence")
            })

    return findings


# -----------------------------
# MAIN PARSE FUNCTION
# -----------------------------
def parse_all(xml_dir, json_dir):
    all_findings = []

    for json_file in Path(json_dir).glob("*.json"):
        if "zap" in json_file.name.lower():
            all_findings.extend(parse_zap_json(json_file))
        else:
            all_findings.extend(parse_network_json(json_file))

    for xml_file in Path(xml_dir).glob("*.xml"):
        all_findings.extend(parse_nessus_xml(xml_file))

    return all_findings
