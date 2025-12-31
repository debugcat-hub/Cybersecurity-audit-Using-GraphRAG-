import hashlib
import re

# -----------------------------
# HASH UTILITY
# -----------------------------
def stable_hash(value: str, prefix: str):
    digest = hashlib.sha256(value.encode()).hexdigest()[:8]
    return f"{prefix}-{digest}"


# -----------------------------
# ASSET WHITENING
# -----------------------------
def whiten_asset(asset: str):
    if not asset:
        return asset

    # IP address
    if re.match(r"\d+\.\d+\.\d+\.\d+", asset):
        return stable_hash(asset, "ASSET")

    # Hostname / domain
    return stable_hash(asset, "HOST")


# -----------------------------
# EVIDENCE SANITIZATION
# -----------------------------
def sanitize_evidence(evidence: str):
    if not evidence:
        return evidence

    # Mask tokens / secrets
    evidence = re.sub(
        r"(token|apikey|authorization)[^\s]+",
        "[REDACTED]",
        evidence,
        flags=re.IGNORECASE
    )

    # Mask full URLs (keep path)
    evidence = re.sub(
        r"https?://[^/]+",
        "https://[REDACTED_HOST]",
        evidence
    )

    return evidence


# -----------------------------
# MAIN WHITENING FUNCTION
# -----------------------------
def whiten_finding(finding: dict):
    finding["asset"] = whiten_asset(finding.get("asset"))
    finding["evidence"] = sanitize_evidence(finding.get("evidence"))
    return finding
