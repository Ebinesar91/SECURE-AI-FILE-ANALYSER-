import os
import re
import json
import logging
import subprocess
from typing import List, Dict

logger = logging.getLogger(__name__)

# Standard JSON Schema Template for Vulnerabilities
# {
#   "vulnerabilities": [
#     {
#       "name": "",
#       "severity": "",
#       "description": "",
#       "evidence": "",
#       "cvss": ""
#     }
#   ]
# }

def run_ollama_extraction(text_content: str) -> List[Dict]:
    """
    Fallback extraction using local Ollama llama3.
    """
    if not text_content.strip():
        return []

    prompt = f"""
    You are a security log parser. Extract security vulnerabilities from the provided log text.
    Return ONLY a JSON object with a "vulnerabilities" array. 
    Each vulerability MUST follow this schema strictly:
    {{
        "name": "Name of finding",
        "severity": "Critical/High/Medium/Low/Info",
        "description": "Short description",
        "evidence": "Snippet from log as proof",
        "cvss": "Numeric score if found, else null"
    }}

    STRICT RULES:
    1. Do NOT invent vulnerabilities.
    2. Only extract what is EXPLICITLY mentioned.
    3. If no vulnerabilities found, return {{"vulnerabilities": []}}.
    4. Return valid JSON only. No explanation.

    LOG TEXT:
    {text_content[:4000]}  # Limit context for local LLM
    """

    try:
        from llm_engine import _check_ollama_installed
        ollama_path = _check_ollama_installed()
        
        # We call ollama run llama3 directly using resolved path
        result = subprocess.run(
            [ollama_path, "run", "llama3"],
            input=prompt,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False
        )

        if result.returncode != 0:
            logger.error(f"Ollama extraction failed: {result.stderr}")
            return []

        # Attempt to parse JSON from response
        # Sometimes models wrap in triple backticks
        output = result.stdout.strip()
        json_match = re.search(r"\{.*\}", output, re.DOTALL)
        if json_match:
            data = json.loads(json_match.group(0))
            return data.get("vulnerabilities", [])
        
    except Exception as e:
        logger.error(f"Error during Ollama log extraction: {e}")
    
    return []

def rule_based_extraction(text_content: str) -> List[Dict]:
    """
    Attempt to extract vulnerabilities using common regex patterns for logs.
    """
    findings = []
    
    # Simple heuristic: Split by lines and look for keywords
    # Often logs have lines like: [CRITICAL] SQL Injection detected in...
    # Or: Found High severity issue: XSS
    
    severity_pattern = r"(?i)(critical|high|medium|low|info)"
    cvss_pattern = r"(?i)(?:cvss|score)[:\s]+([0-9.]+)"
    
    # This is a very basic "line-by-line" fallback
    lines = text_content.splitlines()
    for i, line in enumerate(lines):
        sev_match = re.search(severity_pattern, line)
        if sev_match:
            severity = sev_match.group(1).capitalize()
            # Try to get a name from the context of the line
            name = line.strip()[:100] # Use the line itself as a tentative name
            
            # Look for CVSS in the same line or next
            cvss = ""
            cvss_match = re.search(cvss_pattern, line)
            if cvss_match:
                cvss = cvss_match.group(1)
            elif i + 1 < len(lines):
                cvss_match = re.search(cvss_pattern, lines[i+1])
                if cvss_match:
                    cvss = cvss_match.group(1)
            
            findings.append({
                "name": name,
                "severity": severity,
                "description": "Extracted from raw log via rule-based matching.",
                "evidence": line.strip(),
                "cvss": cvss
            })
            
    return findings

def normalize_text_log(file_path: str) -> List[Dict]:
    """
    Processes .txt or raw log files into standard JSON.
    """
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except Exception as e:
        logger.error(f"Failed to read log file {file_path}: {e}")
        return []

    # 1. Try Rule-based
    findings = rule_based_extraction(content)
    
    # 2. If nothing found or structured text seems complex, fallback to LLM
    if not findings or len(content) > 200:
        logger.info(f"Rule-based parsing yielded {len(findings)} results for {file_path}. Attempting LLM extraction.")
        llm_findings = run_ollama_extraction(content)
        if llm_findings:
            # Prefer LLM findings if they are better structured
            return llm_findings
            
    return findings

def _normalize_single_path(path: str) -> List[Dict]:
    """Helper to normalize a single file path based on its extension."""
    import parser  # Late import
    ext = path.lower().split('.')[-1]
    file_findings = []
    
    if ext == "xml":
        raw_xml_findings = parser._parse_single_xml(path)
        for f in raw_xml_findings:
            file_findings.append({
                "name": f.get("name", "Unknown"),
                "severity": f.get("severity", "Unknown"),
                "description": f.get("description", ""),
                "evidence": f.get("evidence", ""),
                "cvss": str(f.get("cvss_score", ""))
            })
    elif ext == "json":
        raw_json_findings = parser._parse_single_json(path)
        for f in raw_json_findings:
            file_findings.append({
                "name": f.get("name", "Unknown"),
                "severity": f.get("severity", "Unknown"),
                "description": f.get("description", ""),
                "evidence": f.get("evidence", ""),
                "cvss": str(f.get("cvss_score", ""))
            })
    elif ext in ["txt", "log"] or ext == "":
        file_findings = normalize_text_log(path)
    else:
        logger.warning(f"Unsupported file type: {path}. Skipping.")
        return []

    # Tag findings with source file for traceability
    for f in file_findings:
        f["source_file"] = path
    
    return file_findings

def normalize_file(path: str) -> List[Dict]:
    """Normalizes a single input file into standard JSON."""
    logger.info(f"Normalizing single file: {path}")
    return _normalize_single_path(path)

def normalize_directory(extracted_dir: str) -> List[Dict]:
    """
    Walks the directory and normalizes ALL files into a single list of findings.
    """
    all_standardized_findings = []

    for root, _, files in os.walk(extracted_dir):
        for filename in files:
            path = os.path.join(root, filename)
            try:
                file_findings = _normalize_single_path(path)
                all_standardized_findings.extend(file_findings)
            except Exception as e:
                logger.error(f"Error normalizing {filename}: {e}")

    logger.info(f"Normalization layer complete. Total standardized findings: {len(all_standardized_findings)}")
    return all_standardized_findings
