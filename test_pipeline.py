import parser
import llm_engine
import report_generator
import os

def test_full_pipeline():
    zip_path = "vulnerability_sample.zip"
    output_pdf = "test_audit_report.pdf"

    print(f"--- Step 1: Parsing ZIP ({zip_path}) ---")
    findings = parser.get_high_critical_findings(zip_path)
    print(f"Found {len(findings)} findings.")
    for f in findings:
        print(f" - [{f['severity']}] {f['name']} (Risk: {f['risk_score']})")

    if not findings:
        print("No findings. Test aborted.")
        return

    print("\n--- Step 2: Building Prompt ---")
    prompt = llm_engine.build_prompt(findings, organization_context="Test Corp")
    print(f"Prompt length: {len(prompt)} chars.")

    print("\n--- Step 3: Running AI (Ollama) ---")
    # Note: This requires Ollama running with llama3 pulled.
    try:
        report_text = llm_engine.run_local_llm(prompt)
        print("Report text received.")
    except Exception as e:
        print(f"AI Step Failed: {e}")
        return

    print("\n--- Step 4: Generating PDF ---")
    success = report_generator.generate_pdf(report_text, output_pdf)
    if success:
        print(f"Success! Report generated at {os.path.abspath(output_pdf)}")
    else:
        print("PDF generation failed.")

if __name__ == "__main__":
    test_full_pipeline()
