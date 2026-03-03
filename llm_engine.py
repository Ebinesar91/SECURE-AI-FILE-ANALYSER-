"""
llm_engine.py - Local LLM Engine Interface

This module manages the interaction with the local Ollama instance. It constructs
enterprise-grade prompts using the parsed findings data and will retrieve AI-generated
audit analysis from the local model.

Responsibilities:
- Prompt engineering: Constructing structured, instruction-constrained prompts.
- (Future) Sending prompts to the local Ollama REST API and returning responses.
- Managing model selection, temperature, and other inference parameters.

Separation of Concerns:
- Handles ONLY prompt construction and LLM API communication.
- Does NOT parse files, render PDFs, or interact with the GUI.
"""

import logging
import shutil
import subprocess
from datetime import datetime
from typing import Optional

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Severity → numeric risk weight used in the scoring table
SEVERITY_WEIGHT: dict[str, int] = {
    "critical": 10,
    "high":     7,
}

# Fallback text when a field is empty or missing
MISSING = "Insufficient data"


# ===========================================================================
# Helper Utilities
# ===========================================================================

def _coerce_str(value, fallback: str = MISSING) -> str:
    """Returns a stripped string or the fallback if value is falsy."""
    return str(value).strip() if value and str(value).strip() else fallback


def _format_cvss(cvss_score) -> str:
    """Formats a CVSS score as a string, or returns MISSING."""
    try:
        score = float(cvss_score)
        return f"{score:.1f} / 10.0"
    except (TypeError, ValueError):
        return MISSING


def _build_findings_block(findings: list[dict]) -> str:
    """
    Renders each finding as a clearly labelled, structured bullet block.

    Each finding occupies its own numbered section so the model can reference
    individual items without ambiguity.

    Args:
        findings (list[dict]): The High/Critical findings from parser.py.

    Returns:
        str: A multi-line string ready to be embedded in the prompt.
    """
    if not findings:
        return "  [No findings supplied]\n"

    sections = []
    for idx, finding in enumerate(findings, start=1):
        name        = _coerce_str(finding.get("name"))
        severity    = _coerce_str(finding.get("severity"))
        description = _coerce_str(finding.get("description"))
        evidence    = _coerce_str(finding.get("evidence"))
        cvss        = _format_cvss(finding.get("cvss_score"))
        source      = _coerce_str(finding.get("source_file"))

        block = (
            f"  FINDING #{idx}\n"
            f"  {'─' * 50}\n"
            f"  • Name        : {name}\n"
            f"  • Severity    : {severity.upper()}\n"
            f"  • CVSS Score  : {cvss}\n"
            f"  • Description : {description}\n"
            f"  • Evidence    : {evidence}\n"
            f"  • Source File : {source}\n"
        )
        sections.append(block)

    return "\n".join(sections)


# ===========================================================================
# Core: Prompt Builder
# ===========================================================================

def build_prompt(findings: list[dict], organization_context: str = "") -> str:
    """
    Constructs a structured, enterprise-grade security audit prompt for a
    local language model.

    The prompt explicitly constrains the model to:
      1. Use ONLY the findings supplied — no hallucination of new vulnerabilities.
      2. Clearly state "Insufficient data" when a field is missing.
      3. Produce four distinct sections: Executive Summary, Scoring Table,
         Detailed Findings, and Recommendations.

    Args:
        findings (list[dict]): High/Critical vulnerability records from parser.py.
                               Each dict must contain keys: name, severity,
                               description, evidence, cvss_score, source_file.
        organization_context (str): Optional background about the target organisation
                                    (e.g. industry, compliance framework, asset type).
                                    Leave empty if not available.

    Returns:
        str: A fully constructed prompt string ready to be sent to the LLM.
    """
    if not isinstance(findings, list):
        raise TypeError(f"findings must be a list, got {type(findings).__name__}")

    # --- Derived metrics for the prompt header ---
    total_findings  = len(findings)
    critical_count  = sum(1 for f in findings
                          if str(f.get("severity", "")).strip().lower() == "critical")
    high_count      = sum(1 for f in findings
                          if str(f.get("severity", "")).strip().lower() == "high")
    audit_timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

    org_context_block = (
        f"ORGANISATION CONTEXT:\n  {organization_context.strip()}\n"
        if organization_context and organization_context.strip()
        else "ORGANISATION CONTEXT:\n  Not provided.\n"
    )

    findings_block = _build_findings_block(findings)

    # -----------------------------------------------------------------------
    # Prompt Assembly
    # -----------------------------------------------------------------------
    prompt = f"""
╔══════════════════════════════════════════════════════════════════════════════╗
║           SECURE LOCAL AI AUDITOR — AUTOMATED SECURITY AUDIT PROMPT         ║
╚══════════════════════════════════════════════════════════════════════════════╝

AUDIT METADATA
──────────────
  Generated At   : {audit_timestamp}
  Total Findings : {total_findings}  (Critical: {critical_count}  |  High: {high_count})

{org_context_block}
═══════════════════════════════════════════════════════════════════════════════
STRICT OPERATING INSTRUCTIONS — READ CAREFULLY BEFORE RESPONDING
═══════════════════════════════════════════════════════════════════════════════

You are an expert cybersecurity auditor and technical writer producing a formal
security audit report. You MUST follow all rules below without exception:

  [RULE 1] SCOPE CONSTRAINT
            You MUST base your entire analysis EXCLUSIVELY on the vulnerability
            data provided in the "INPUT FINDINGS" section below.
            Do NOT invent, assume, or extrapolate any vulnerabilities that are
            not explicitly listed in the input. Doing so constitutes a critical
            reporting error.

  [RULE 2] MISSING DATA HANDLING
            If any field for a finding is absent, empty, or cannot be determined
            from the provided data, you MUST write exactly:
              >> Insufficient data
            Do NOT guess, speculate, or fabricate values for missing fields.

  [RULE 3] SEVERITY FIDELITY
            Use the severity labels exactly as provided (HIGH / CRITICAL).
            Do NOT re-rate or modify severity levels.

  [RULE 4] PROFESSIONAL TONE
            Write in formal, technical English suitable for a C-suite executive
            audience on the summary sections, and a security engineering audience
            on the technical sections.

  [RULE 5] COMPLETENESS
            Every finding supplied MUST appear in your response.
            Do NOT silently omit any finding from the input list.

═══════════════════════════════════════════════════════════════════════════════
INPUT FINDINGS  (Source-of-Truth — Do NOT alter this data)
═══════════════════════════════════════════════════════════════════════════════

{findings_block}
═══════════════════════════════════════════════════════════════════════════════
REQUIRED REPORT STRUCTURE
═══════════════════════════════════════════════════════════════════════════════

Produce a formal security audit report with EXACTLY the following four sections.
Each section must be separated by a visible horizontal rule (───).

──────────────────────────────────────────────────────────────────────────────
SECTION 1 — EXECUTIVE SUMMARY
──────────────────────────────────────────────────────────────────────────────
  Write a concise (3–5 paragraph) executive summary suitable for a non-technical
  audience. It must include:
    • The overall security posture based ONLY on the provided findings.
    • The total number of High and Critical vulnerabilities identified.
    • The most significant risks and their potential business impact.
    • A brief statement on recommended immediate actions.
  If there are no findings, state that "No High or Critical vulnerabilities were
  identified in the supplied report data" and do NOT add further analysis.

──────────────────────────────────────────────────────────────────────────────
SECTION 2 — TECHNICAL SCORING TABLE
──────────────────────────────────────────────────────────────────────────────
  Produce a structured table with the following columns:
    | # | Vulnerability Name | Severity | CVSS Score | Risk Weight | Status |

  Rules for this table:
    • List ALL findings from the input, one row per finding.
    • "CVSS Score" — use the value from the input; write "Insufficient data"
      if not available.
    • "Risk Weight" — assign 10 for Critical, 7 for High.
    • "Status" — always write "Open" (we do not have remediation data).
    • Sort rows: Critical first, then High; alphabetical by name within each group.

──────────────────────────────────────────────────────────────────────────────
SECTION 3 — DETAILED FINDINGS
──────────────────────────────────────────────────────────────────────────────
  For EACH finding in the input, produce a sub-section with this exact structure:

    3.X  [SEVERITY] Vulnerability Name
    ─────────────────────────────────
    Description  : <text from input, or "Insufficient data">
    Evidence     : <text from input, or "Insufficient data">
    CVSS Score   : <score from input, or "Insufficient data">
    Source File  : <source_file from input>
    Business Impact:
        <1–2 sentences describing realistic business/operational impact based
         SOLELY on the type of vulnerability as described — do NOT invent
         technical details not present in the input>
    Exploitation Likelihood:
        <One of: Low | Medium | High — justify in one sentence using ONLY the
         provided severity and CVSS score>

──────────────────────────────────────────────────────────────────────────────
SECTION 4 — RECOMMENDATIONS
──────────────────────────────────────────────────────────────────────────────
  Produce a numbered list of actionable remediation recommendations.
  Rules:
    • Address EVERY finding from the input with at least one recommendation.
    • Prioritise Critical items first, then High.
    • Each recommendation must be specific and reference the finding by name.
    • Where applicable, suggest industry-standard remediation approaches
      (e.g. patch, configuration change, WAF rule, network segmentation).
    • Do NOT recommend steps unrelated to the provided findings.
    • Close with a "Quick-Win vs Long-Term" classification for each item.

═══════════════════════════════════════════════════════════════════════════════
END OF PROMPT — BEGIN REPORT BELOW THIS LINE
═══════════════════════════════════════════════════════════════════════════════
""".strip()

    logger.debug(
        "Prompt built successfully. Findings: %d, Prompt length: %d chars.",
        total_findings, len(prompt)
    )
    return prompt


# ===========================================================================
# Ollama Subprocess Runner
# ===========================================================================

# Maximum time (seconds) to wait for the model to finish responding.
# Large reports can take longer; increase this value for slow hardware.
LLM_TIMEOUT_SECONDS: int = 300

# Default Ollama model to use if none is specified
DEFAULT_MODEL: str = "llama3"


class OllamaNotFoundError(EnvironmentError):
    """Raised when the 'ollama' binary cannot be located on PATH."""


class OllamaModelError(RuntimeError):
    """Raised when the requested model is not available locally."""


class OllamaTimeoutError(TimeoutError):
    """Raised when Ollama does not respond within LLM_TIMEOUT_SECONDS."""


class OllamaRuntimeError(RuntimeError):
    """Raised when Ollama exits with a non-zero return code."""


def _check_ollama_installed() -> str:
    """
    Resolves the absolute path of the 'ollama' executable.

    Returns:
        str: Absolute path to the ollama binary.

    Raises:
        OllamaNotFoundError: If ollama is not found on the system PATH.
    """
    ollama_path = shutil.which("ollama")
    if not ollama_path:
        raise OllamaNotFoundError(
            "The 'ollama' executable was not found on your system PATH.\n"
            "Please install Ollama from https://ollama.com and ensure it is "
            "added to PATH before running this application."
        )
    logger.debug("Ollama binary located at: %s", ollama_path)
    return ollama_path


def _check_model_available(model_name: str) -> None:
    """
    Verifies that a given model has been pulled to the local Ollama store.

    Internally runs: ollama list
    and checks whether model_name appears in the output.

    Args:
        model_name (str): The model tag to verify (e.g. 'llama3', 'mistral').

    Raises:
        OllamaNotFoundError: If the ollama binary is missing.
        OllamaModelError:    If the model is not found in the local store.
        OllamaRuntimeError:  If 'ollama list' exits with an error.
    """
    ollama_path = _check_ollama_installed()

    try:
        result = subprocess.run(
            [ollama_path, "list"],
            capture_output=True,
            text=True,
            timeout=30,          # 'ollama list' should be near-instant
            check=False,         # We inspect returncode manually
        )
    except subprocess.TimeoutExpired:
        raise OllamaRuntimeError(
            "'ollama list' timed out after 30 seconds. "
            "The Ollama service may not be running."
        )

    if result.returncode != 0:
        stderr_msg = result.stderr.strip() or "(no stderr output)"
        raise OllamaRuntimeError(
            f"'ollama list' exited with code {result.returncode}: {stderr_msg}"
        )

    # The list output contains lines like: "llama3:latest  ..."
    # We match loosely — check if model_name appears anywhere in the output.
    if model_name.lower() not in result.stdout.lower():
        raise OllamaModelError(
            f"Model '{model_name}' was not found in the local Ollama model store.\n"
            f"Pull it first by running:  ollama pull {model_name}\n"
            f"Available models:\n{result.stdout.strip() or '(none)'}"
        )

    logger.info("Model '%s' is available locally.", model_name)


def run_local_llm(
    prompt: str,
    model_name: str = DEFAULT_MODEL,
    timeout: int = LLM_TIMEOUT_SECONDS,
) -> str:
    """
    Runs the local Ollama model as a subprocess, passes the prompt via stdin,
    and returns the model's response via stdout.

    This function is fully offline — it does NOT make any network calls.
    Communication happens entirely through the local Ollama daemon process.

    Pipeline:
        prompt (str) → stdin → [ollama run <model>] → stdout → response (str)

    Args:
        prompt     (str) : The fully constructed prompt string (from build_prompt).
        model_name (str) : The local Ollama model tag to invoke.
                           Defaults to DEFAULT_MODEL ('llama3').
        timeout    (int) : Maximum seconds to wait for a response before raising
                           OllamaTimeoutError. Defaults to LLM_TIMEOUT_SECONDS.

    Returns:
        str: The raw text response from the local model, stripped of leading/
             trailing whitespace.

    Raises:
        OllamaNotFoundError  : 'ollama' binary is not installed / not on PATH.
        OllamaModelError     : The requested model is not pulled locally.
        OllamaTimeoutError   : Model did not respond within the timeout window.
        OllamaRuntimeError   : The Ollama process exited with a non-zero code.
        ValueError           : If the prompt string is empty.
    """
    # --- Input validation ---
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("prompt must be a non-empty string.")

    # --- Pre-flight checks (fast-fail before spawning a process) ---
    ollama_path = _check_ollama_installed()
    _check_model_available(model_name)

    prompt_bytes = prompt.encode("utf-8")
    logger.info(
        "Invoking Ollama model '%s' with prompt (%d bytes). Timeout: %ds.",
        model_name, len(prompt_bytes), timeout
    )

    try:
        process = subprocess.run(
            # Use the resolved absolute path — never pass a bare string to avoid
            # shell injection (shell=False is the default and is explicitly kept).
            [ollama_path, "run", model_name],
            input=prompt_bytes,          # Pass prompt as raw bytes via stdin
            capture_output=True,         # Capture stdout and stderr separately
            timeout=timeout,
            shell=False,                 # SECURITY: never set to True
            check=False,                 # Inspect returncode manually
        )
    except FileNotFoundError:
        # Should not reach here after _check_ollama_installed(), but guard anyway
        raise OllamaNotFoundError(
            f"Ollama binary disappeared unexpectedly at path: {ollama_path}"
        )
    except subprocess.TimeoutExpired:
        raise OllamaTimeoutError(
            f"Ollama model '{model_name}' did not respond within {timeout} seconds.\n"
            "Consider increasing LLM_TIMEOUT_SECONDS for large prompts or slow hardware."
        )

    # --- Decode stdout safely (replace undecodeable bytes rather than crashing) ---
    stdout = process.stdout.decode("utf-8", errors="replace").strip()
    stderr = process.stderr.decode("utf-8", errors="replace").strip()

    if process.returncode != 0:
        logger.error(
            "Ollama exited with code %d. stderr: %s",
            process.returncode, stderr or "(empty)"
        )
        raise OllamaRuntimeError(
            f"Ollama process exited with code {process.returncode}.\n"
            f"stderr: {stderr or '(no output)'}"
        )

    if not stdout:
        logger.warning(
            "Ollama returned an empty response. stderr: %s",
            stderr or "(empty)"
        )
        return "[No response received from the local model. Check Ollama logs.]"

    logger.info(
        "Ollama response received. Length: %d chars.", len(stdout)
    )
    return stdout


# ===========================================================================
# High-level Orchestration Functions
# ===========================================================================

def initialize_llm(model_name: str = DEFAULT_MODEL) -> None:
    """
    Pre-flight check: verifies Ollama is installed and the model is available.

    Call this once at application startup to surface configuration issues early,
    before the user initiates an audit scan.

    Args:
        model_name (str): The Ollama model tag to verify (e.g. 'llama3', 'mistral').

    Raises:
        OllamaNotFoundError: If the ollama binary is missing.
        OllamaModelError:    If the model is not pulled locally.
        OllamaRuntimeError:  If 'ollama list' fails.
    """
    logger.info("Running LLM pre-flight checks for model: %s", model_name)
    _check_ollama_installed()
    _check_model_available(model_name)
    logger.info("LLM pre-flight checks passed. Ready to audit.")


def analyze_data(
    parsed_data: dict,
    context: str = "",
    model_name: str = DEFAULT_MODEL,
) -> str:
    """
    End-to-end orchestrator: builds the audit prompt from parsed findings and
    runs it against the local Ollama model.

    Args:
        parsed_data (dict) : Output from parser.py. Must contain a 'findings' key
                             whose value is a list of vulnerability dicts.
        context     (str)  : Optional organisation context for the prompt.
        model_name  (str)  : The local Ollama model to invoke.

    Returns:
        str: The full audit report text generated by the local LLM.

    Raises:
        KeyError:            If 'findings' key is absent from parsed_data.
        OllamaNotFoundError: If ollama is not installed.
        OllamaModelError:    If the model is not available locally.
        OllamaTimeoutError:  If the model times out.
        OllamaRuntimeError:  If Ollama exits with an error.
    """
    findings: list[dict] = parsed_data.get("findings", [])
    if not isinstance(findings, list):
        raise TypeError(
            f"'findings' in parsed_data must be a list, got {type(findings).__name__}"
        )

    logger.info("Building audit prompt for %d findings...", len(findings))
    prompt = build_prompt(findings, organization_context=context)

    logger.info("Sending prompt to local LLM ('%s')...", model_name)
    response = run_local_llm(prompt, model_name=model_name)

    return response
