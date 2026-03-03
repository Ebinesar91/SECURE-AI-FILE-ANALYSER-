"""
parser.py - Document Parsing Module

This module is responsible for loading and extracting relevant data from
various file formats, primarily XML and JSON, packaged inside ZIP archives.

Responsibilities:
- Extracting ZIP archives to a temporary working directory.
- Recursively scanning for XML and JSON files inside the extracted folder.
- Normalising vulnerability records from both file formats into a common dict schema.
- Filtering results so only High/Critical severity findings are returned.

Separation of Concerns:
- Handles ONLY data extraction and normalisation.
- Returns a structured list of dicts that can be consumed by llm_engine.
- No AI calls, no PDF generation, no UI interaction.

Expected vulnerability dict schema:
    {
        "name":        str,   # Vulnerability / finding name
        "severity":    str,   # "High" | "Critical"
        "description": str,   # Free-text description
        "evidence":    str,   # Proof-of-concept / evidence snippet
        "cvss_score":  float | None,  # CVSS v3 base score, or None if absent
        "source_file": str,   # Absolute path of the originating file
    }
"""

import os
import json
import zipfile
import tempfile
import logging
import xml.etree.ElementTree as ET
from typing import Optional

# ---------------------------------------------------------------------------
# Module-level logger
# ---------------------------------------------------------------------------
logger = logging.getLogger(__name__)

# Severity levels we care about (case-insensitive comparison is applied later)
TARGET_SEVERITIES = {"high", "critical"}


# ===========================================================================
# 1. ZIP Extraction
# ===========================================================================

def extract_zip(zip_path: str, extract_to: str) -> str:
    """
    Extracts a ZIP file to the specified destination directory.

    Args:
        zip_path  (str): Absolute path to the source ZIP archive.
        extract_to (str): Destination directory where contents will be placed.
                          The directory is created if it does not exist.

    Returns:
        str: The absolute path of the extraction directory (same as extract_to).

    Raises:
        FileNotFoundError: If zip_path does not exist.
        zipfile.BadZipFile: If the archive is corrupted or not a valid ZIP.
        PermissionError:   If the process lacks write access to extract_to.
    """
    if not os.path.isfile(zip_path):
        raise FileNotFoundError(f"ZIP file not found: {zip_path}")

    os.makedirs(extract_to, exist_ok=True)

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            # Safety check: guard against path-traversal attacks ("zip-slip")
            for member in zf.namelist():
                member_path = os.path.realpath(os.path.join(extract_to, member))
                if not member_path.startswith(os.path.realpath(extract_to)):
                    raise ValueError(
                        f"Unsafe path detected in ZIP archive: {member}"
                    )
            zf.extractall(extract_to)
            logger.info("Extracted %d entries to: %s", len(zf.namelist()), extract_to)
    except zipfile.BadZipFile as exc:
        logger.error("Failed to open ZIP archive '%s': %s", zip_path, exc)
        raise

    return extract_to


# ===========================================================================
# 2. XML Parsing
# ===========================================================================

def _is_target_severity(severity: Optional[str]) -> bool:
    """Returns True if the severity string is High or Critical (case-insensitive)."""
    return bool(severity) and severity.strip().lower() in TARGET_SEVERITIES


def _safe_find_text(element: ET.Element, *tag_candidates: str) -> str:
    """
    Tries multiple tag name candidates on an XML element and returns the first
    non-empty text found.  Useful for handling different tool report schemas.

    Args:
        element         : Parent XML element.
        *tag_candidates : One or more tag names to try in order.

    Returns:
        str: Text content, or empty string if none found.
    """
    for tag in tag_candidates:
        node = element.find(tag)
        if node is not None and node.text:
            return node.text.strip()
    return ""


def _parse_single_xml(file_path: str) -> list[dict]:
    """
    Parses one XML file and extracts all vulnerability records.

    The function is intentionally lenient about tag names so it can handle
    common security-tool output formats (Nessus, OpenVAS, OWASP ZAP, Burp, etc.).

    Args:
        file_path (str): Absolute path to the XML file.

    Returns:
        list[dict]: All extracted vulnerability records (unfiltered by severity).
    """
    findings = []
    try:
        tree = ET.parse(file_path)
        root = tree.getroot()
    except ET.ParseError as exc:
        logger.warning("Could not parse XML file '%s': %s", file_path, exc)
        return findings

    # Common container tag patterns across different report formats
    vuln_tags = [
        "vulnerability", "Vulnerability",
        "issue", "Issue",
        "ReportItem", "finding", "Finding",
        "item", "Item",
    ]

    # Collect all matching elements anywhere in the tree
    candidates = []
    for tag in vuln_tags:
        candidates.extend(root.iter(tag))

    # De-duplicate by element identity (iter can return duplicates if tag list overlaps)
    seen_ids = set()
    unique_candidates = []
    for elem in candidates:
        eid = id(elem)
        if eid not in seen_ids:
            seen_ids.add(eid)
            unique_candidates.append(elem)

    for vuln in unique_candidates:
        # --- Name ---
        name = (
            vuln.get("pluginName")          # Nessus style
            or vuln.get("name")             # Generic
            or _safe_find_text(vuln, "name", "Name", "title", "Title", "pluginName")
            or "Unknown"
        )

        # --- Severity ---
        severity = (
            vuln.get("severity")
            or vuln.get("risk")
            or _safe_find_text(vuln, "severity", "Severity", "risk", "Risk",
                               "riskfactor", "RiskFactor")
        )

        # --- Description ---
        description = _safe_find_text(
            vuln, "description", "Description", "synopsis", "Synopsis",
            "detail", "Detail", "pluginOutput"
        )

        # --- Evidence ---
        evidence = _safe_find_text(
            vuln, "evidence", "Evidence", "proof", "Proof",
            "output", "Output", "pluginOutput", "seeAlso"
        )

        # --- CVSS Score ---
        cvss_raw = (
            vuln.get("cvss_base_score")
            or vuln.get("cvss3_base_score")
            or _safe_find_text(vuln, "cvss_base_score", "cvss3_base_score",
                               "CVSSBaseScore", "cvssScore", "baseScore")
        )
        cvss_score: Optional[float] = None
        if cvss_raw:
            try:
                cvss_score = float(cvss_raw)
            except ValueError:
                logger.debug("Could not convert CVSS value '%s' to float.", cvss_raw)

        # --- Risk Score ---
        risk_weight = 5 if _is_target_severity(severity.strip().lower() if severity else "") and severity.strip().lower() == "critical" else 3
        risk_score = None
        if cvss_score is not None:
            risk_score = round(risk_weight * cvss_score, 2)

        findings.append({
            "name":        name,
            "severity":    severity or "Unknown",
            "description": description,
            "evidence":    evidence,
            "cvss_score":  cvss_score,
            "risk_score":  risk_score,
            "source_file": file_path,
        })

    return findings


def parse_xml_files(folder_path: str) -> list[dict]:
    """
    Recursively scans folder_path for XML files, parses each one, and
    returns only findings with severity 'High' or 'Critical'.

    Args:
        folder_path (str): Root directory to scan for XML files.

    Returns:
        list[dict]: Filtered High/Critical findings extracted from all XML files.

    Raises:
        NotADirectoryError: If folder_path is not a valid directory.
    """
    if not os.path.isdir(folder_path):
        raise NotADirectoryError(f"Not a valid directory: {folder_path}")

    all_findings: list[dict] = []

    for dirpath, _dirnames, filenames in os.walk(folder_path):
        for filename in filenames:
            if filename.lower().endswith(".xml"):
                full_path = os.path.join(dirpath, filename)
                logger.info("Parsing XML file: %s", full_path)
                findings = _parse_single_xml(full_path)
                all_findings.extend(findings)

    # Filter to High/Critical only
    filtered = [f for f in all_findings if _is_target_severity(f.get("severity"))]
    logger.info(
        "XML scan complete. Total: %d, High/Critical: %d", len(all_findings), len(filtered)
    )
    return filtered


# ===========================================================================
# 3. JSON Parsing
# ===========================================================================

def _parse_single_json(file_path: str) -> list[dict]:
    """
    Parses one JSON file and extracts all vulnerability records.

    Handles two common JSON shapes:
      - A top-level list of vulnerability objects.
      - A top-level dict with a 'vulnerabilities' / 'findings' / 'issues' key
        whose value is a list.

    Args:
        file_path (str): Absolute path to the JSON file.

    Returns:
        list[dict]: All extracted vulnerability records (unfiltered by severity).
    """
    findings = []
    try:
        with open(file_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (json.JSONDecodeError, OSError) as exc:
        logger.warning("Could not read JSON file '%s': %s", file_path, exc)
        return findings

    # Normalise to a flat list of raw records
    raw_records: list[dict] = []
    if isinstance(data, list):
        raw_records = data
    elif isinstance(data, dict):
        for key in ("vulnerabilities", "findings", "issues", "results", "items"):
            if isinstance(data.get(key), list):
                raw_records = data[key]
                break
        else:
            # Treat the whole dict as a single record
            raw_records = [data]
    else:
        logger.debug("Unexpected JSON root type in '%s': %s", file_path, type(data))
        return findings

    for record in raw_records:
        if not isinstance(record, dict):
            continue

        # --- Name ---
        name = (
            record.get("name")
            or record.get("title")
            or record.get("vulnerability")
            or record.get("plugin_name")
            or "Unknown"
        )

        # --- Severity ---
        severity = (
            record.get("severity")
            or record.get("risk")
            or record.get("riskLevel")
            or record.get("risk_level")
        )

        # --- Description ---
        description = (
            record.get("description")
            or record.get("detail")
            or record.get("synopsis")
            or ""
        )

        # --- Evidence ---
        evidence = (
            record.get("evidence")
            or record.get("proof")
            or record.get("output")
            or record.get("pluginOutput")
            or ""
        )

        # --- CVSS Score ---
        cvss_score: Optional[float] = None
        for cvss_key in ("cvss_score", "cvss3_score", "cvss_base_score",
                         "cvss3_base_score", "baseScore"):
            raw = record.get(cvss_key)
            if raw is not None:
                try:
                    cvss_score = float(raw)
                    break
                except (TypeError, ValueError):
                    pass

        # --- Risk Score ---
        # Weights: Critical=5, High=3
        severity_lower = str(severity).strip().lower() if severity else ""
        risk_weight = 5 if severity_lower == "critical" else 3
        risk_score = None
        if cvss_score is not None:
            risk_score = round(risk_weight * cvss_score, 2)

        findings.append({
            "name":        str(name),
            "severity":    str(severity) if severity else "Unknown",
            "description": str(description),
            "evidence":    str(evidence),
            "cvss_score":  cvss_score,
            "risk_score":  risk_score,
            "source_file": file_path,
        })

    return findings


def parse_json_files(folder_path: str) -> list[dict]:
    """
    Recursively scans folder_path for JSON files, parses each one, and
    returns only findings with severity 'High' or 'Critical'.

    Args:
        folder_path (str): Root directory to scan for JSON files.

    Returns:
        list[dict]: Filtered High/Critical findings extracted from all JSON files.

    Raises:
        NotADirectoryError: If folder_path is not a valid directory.
    """
    if not os.path.isdir(folder_path):
        raise NotADirectoryError(f"Not a valid directory: {folder_path}")

    all_findings: list[dict] = []

    for dirpath, _dirnames, filenames in os.walk(folder_path):
        for filename in filenames:
            if filename.lower().endswith(".json"):
                full_path = os.path.join(dirpath, filename)
                logger.info("Parsing JSON file: %s", full_path)
                findings = _parse_single_json(full_path)
                all_findings.extend(findings)

    # Filter to High/Critical only
    filtered = [f for f in all_findings if _is_target_severity(f.get("severity"))]
    logger.info(
        "JSON scan complete. Total: %d, High/Critical: %d", len(all_findings), len(filtered)
    )
    return filtered


# ===========================================================================
# 4. Top-level Orchestrator
# ===========================================================================

def get_high_critical_findings(input_path: str) -> list[dict]:
    """
    End-to-end orchestrator: 
    1. Detects input type (ZIP vs Single File).
    2. Runs the Normalization Layer (detects XML, JSON, TXT, and raw logs).
    3. Filters for High/Critical findings and calculates risk scores.
    """
    import normalizer  # Late import to prevent circular dependency
    
    findings: list[dict] = []
    raw_standardized_findings = []

    if input_path.lower().endswith(".zip"):
        # Scenario: ZIP Archive - Extract and normalize directory
        with tempfile.TemporaryDirectory(prefix="secure_auditor_") as tmp_dir:
            logger.info("Using temporary extraction directory: %s", tmp_dir)
            try:
                extract_zip(input_path, tmp_dir)
                raw_standardized_findings = normalizer.normalize_directory(tmp_dir)
            except (FileNotFoundError, zipfile.BadZipFile, ValueError) as exc:
                logger.error("Extraction failed: %s", exc)
                raise
    else:
        # Scenario: Single File - Normalize directly
        logger.info("Processing as single file: %s", input_path)
        raw_standardized_findings = normalizer.normalize_file(input_path)

    # --- Layer 2: Parser (Filter High/Critical + Calculate Risk) ---
    for f in raw_standardized_findings:
            severity = str(f.get("severity", "")).strip().lower()
            
            if _is_target_severity(severity):
                # Map standardized keys back to internal scoring schema
                cvss_val = f.get("cvss")
                cvss_score = None
                if cvss_val and str(cvss_val).strip():
                    try:
                        cvss_score = float(cvss_val)
                    except ValueError:
                        pass
                
                # Risk calculation
                risk_weight = 5 if severity == "critical" else 3
                risk_score = None
                if cvss_score is not None:
                    risk_score = round(risk_weight * cvss_score, 2)
                
                findings.append({
                    "name":        f.get("name", "Unknown"),
                    "severity":    f.get("severity", "Unknown"),
                    "description": f.get("description", ""),
                    "evidence":    f.get("evidence", ""),
                    "cvss_score":  cvss_score,
                    "risk_score":  risk_score,
                    "source_file": f.get("source_file", "Unknown"),
                })

    logger.info("Total High/Critical findings returned: %d", len(findings))
    return findings


# ===========================================================================
# Legacy stubs (kept for backward-compatibility with earlier placeholder calls)
# ===========================================================================

def parse_json(file_path: str) -> dict:
    """(Legacy stub) Parse a single JSON file. Use parse_json_files() instead."""
    results = _parse_single_json(file_path)
    return {"findings": results}


def parse_xml(file_path: str) -> dict:
    """(Legacy stub) Parse a single XML file. Use parse_xml_files() instead."""
    results = _parse_single_xml(file_path)
    return {"findings": results}


def route_parsing(file_path: str) -> dict:
    """(Legacy stub) Route to correct parser by extension."""
    ext = os.path.splitext(file_path)[1].lower()
    if ext == ".xml":
        return parse_xml(file_path)
    if ext == ".json":
        return parse_json(file_path)
    logger.warning("Unsupported file extension '%s' for file: %s", ext, file_path)
    return {}
