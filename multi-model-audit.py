#!/usr/bin/env python3
"""
Multi-Model Security Audit
Uses Claude, OpenAI, and Gemini to independently review code for security issues.
"""

import os
import json
import sys
from pathlib import Path

def read_project_files(project_path: str) -> dict:
    """Read all text files from the project."""
    project = Path(project_path)
    files_content = {}

    for file_path in project.rglob('*'):
        if file_path.is_file() and not any(part.startswith('.git') for part in file_path.parts):
            # Skip binary and large files
            if file_path.stat().st_size > 1_000_000:  # 1MB limit
                continue

            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                    # Skip if it looks binary
                    if '\0' not in content:
                        rel_path = str(file_path.relative_to(project))
                        files_content[rel_path] = content
            except:
                continue

    return files_content

def create_audit_prompt(files_content: dict) -> str:
    """Create the audit prompt for AI models."""
    files_list = "\n".join([f"- {path}" for path in files_content.keys()])

    full_content = ""
    for path, content in files_content.items():
        full_content += f"\n{'='*80}\n"
        full_content += f"FILE: {path}\n"
        full_content += f"{'='*80}\n"
        full_content += content
        full_content += "\n"

    prompt = f"""You are conducting a security audit of a software project that will be published publicly on GitHub.

**CRITICAL CONCERNS:**
1. **Private Data Leakage**: Check for any personal information, API keys, tokens, passwords, or file paths that reveal user information
2. **Security Vulnerabilities**: Look for common vulnerabilities like code injection, XSS, SQL injection, insecure patterns
3. **Data Exposure**: Ensure no references to private notebooks (Obsidian), personal directories, or sensitive user data
4. **Code Execution Risks**: Check if any code could be exploited to access unauthorized data or systems

**PROJECT FILES:**
{files_list}

**FULL PROJECT CONTENT:**
{full_content}

**AUDIT REQUIREMENTS:**
Please provide a comprehensive security audit with:

1. **RISK ASSESSMENT** (0-100 score where 0 is safe, 100 is critical):
   - Overall risk score
   - Risk level (SAFE/LOW/MEDIUM/HIGH/CRITICAL)

2. **SECURITY FINDINGS**:
   - List each security issue found with severity (CRITICAL/HIGH/MEDIUM/LOW)
   - Explain the risk in plain English
   - Specify the file and location

3. **PRIVATE DATA CHECK**:
   - Explicitly confirm if any private data was found (YES/NO)
   - List any personal information, API keys, file paths, or user-specific data

4. **PUBLISH RECOMMENDATION**:
   - Is it SAFE to publish this project publicly? (YES/NO/WITH_FIXES)
   - What fixes are needed before publishing?

5. **PLAIN ENGLISH SUMMARY**:
   - Explain the findings in simple terms anyone can understand
   - What are the risks of publishing this code as-is?

Format your response as JSON:
{{
  "risk_score": <0-100>,
  "risk_level": "<SAFE|LOW|MEDIUM|HIGH|CRITICAL>",
  "findings": [
    {{
      "severity": "<CRITICAL|HIGH|MEDIUM|LOW>",
      "issue": "description",
      "file": "filename",
      "explanation": "plain English explanation"
    }}
  ],
  "private_data_found": "<YES|NO>",
  "private_data_details": ["list of any private data found"],
  "publish_safe": "<YES|NO|WITH_FIXES>",
  "required_fixes": ["list of fixes needed"],
  "plain_english_summary": "simple explanation of audit results"
}}
"""

    return prompt

def audit_with_openrouter(prompt: str, model: str) -> dict:
    """Run audit using OpenRouter API."""
    try:
        import requests
    except ImportError:
        return {"error": "requests library not installed. Run: pip install requests"}

    api_key = os.environ.get('OPENROUTER_API_KEY')
    if not api_key:
        return {"error": "OPENROUTER_API_KEY not set"}

    try:
        response = requests.post(
            "https://openrouter.ai/api/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json"
            },
            json={
                "model": model,
                "messages": [
                    {
                        "role": "user",
                        "content": prompt
                    }
                ]
            },
            timeout=120
        )

        if response.status_code == 200:
            result = response.json()
            content = result['choices'][0]['message']['content']

            # Try to extract JSON from markdown code blocks if present
            if '```json' in content:
                content = content.split('```json')[1].split('```')[0].strip()
            elif '```' in content:
                content = content.split('```')[1].split('```')[0].strip()

            return json.loads(content)
        else:
            return {"error": f"API error: {response.status_code} - {response.text}"}

    except Exception as e:
        return {"error": str(e)}

def run_multi_model_audit(project_path: str) -> dict:
    """Run audit with multiple AI models."""
    print("🔍 Reading project files...")
    files_content = read_project_files(project_path)
    print(f"📄 Found {len(files_content)} files to audit\n")

    if not files_content:
        print("❌ No files found to audit")
        return {}

    prompt = create_audit_prompt(files_content)

    results = {}

    # Model configurations
    models = {
        "claude": "anthropic/claude-3.5-sonnet",
        "gpt4": "openai/gpt-4-turbo",
        "gemini": "google/gemini-pro-1.5"
    }

    for name, model in models.items():
        print(f"🤖 Running audit with {name.upper()}...")
        result = audit_with_openrouter(prompt, model)
        results[name] = result

        if "error" in result:
            print(f"   ⚠️  Error: {result['error']}")
        else:
            print(f"   ✅ Complete - Risk: {result.get('risk_level', 'UNKNOWN')}")
        print()

    return results

def generate_consensus_report(results: dict) -> dict:
    """Generate a consensus report from all model results."""
    valid_results = {k: v for k, v in results.items() if "error" not in v}

    if not valid_results:
        return {"error": "No valid audit results"}

    # Calculate consensus risk score
    risk_scores = [r.get('risk_score', 0) for r in valid_results.values()]
    consensus_risk_score = max(risk_scores) if risk_scores else 0  # Use maximum (most conservative)

    # Check if any model found private data
    private_data_found = any(r.get('private_data_found') == 'YES' for r in valid_results.values())

    # Check if all models agree it's safe to publish
    publish_recommendations = [r.get('publish_safe') for r in valid_results.values()]
    consensus_publish = "YES" if all(rec == "YES" for rec in publish_recommendations) else "NO" if any(rec == "NO" for rec in publish_recommendations) else "WITH_FIXES"

    # Collect all findings
    all_findings = []
    for model_name, result in valid_results.items():
        for finding in result.get('findings', []):
            finding['detected_by'] = model_name
            all_findings.append(finding)

    # Determine consensus risk level
    if consensus_risk_score >= 80:
        consensus_risk_level = "CRITICAL"
    elif consensus_risk_score >= 50:
        consensus_risk_level = "HIGH"
    elif consensus_risk_score >= 20:
        consensus_risk_level = "MEDIUM"
    elif consensus_risk_score > 0:
        consensus_risk_level = "LOW"
    else:
        consensus_risk_level = "SAFE"

    return {
        "consensus_risk_score": consensus_risk_score,
        "consensus_risk_level": consensus_risk_level,
        "private_data_found": private_data_found,
        "consensus_publish_recommendation": consensus_publish,
        "all_findings": all_findings,
        "model_results": valid_results,
        "models_audited": list(valid_results.keys())
    }

def print_consensus_report(consensus: dict):
    """Print the consensus audit report."""
    print("\n" + "="*80)
    print("🎯 MULTI-MODEL CONSENSUS AUDIT REPORT")
    print("="*80 + "\n")

    if "error" in consensus:
        print(f"❌ Error: {consensus['error']}")
        return

    print(f"🤖 Models Audited: {', '.join(consensus['models_audited']).upper()}\n")

    # Risk Assessment
    risk_emoji = {
        "CRITICAL": "🔴",
        "HIGH": "🟠",
        "MEDIUM": "🟡",
        "LOW": "🟢",
        "SAFE": "✅"
    }

    print("="*80)
    print("⚠️  CONSENSUS RISK ASSESSMENT")
    print("="*80)
    print(f"Risk Level: {risk_emoji.get(consensus['consensus_risk_level'], '❓')} {consensus['consensus_risk_level']}")
    print(f"Risk Score: {consensus['consensus_risk_score']}/100 (using most conservative estimate)")
    print(f"Private Data Found: {'🔴 YES' if consensus['private_data_found'] else '✅ NO'}")
    print(f"Safe to Publish: {consensus['consensus_publish_recommendation']}\n")

    # Individual Model Results
    print("="*80)
    print("📊 INDIVIDUAL MODEL ASSESSMENTS")
    print("="*80)

    for model_name, result in consensus['model_results'].items():
        print(f"\n🤖 {model_name.upper()}:")
        print(f"   Risk Score: {result.get('risk_score', 'N/A')}/100")
        print(f"   Risk Level: {result.get('risk_level', 'N/A')}")
        print(f"   Private Data: {result.get('private_data_found', 'N/A')}")
        print(f"   Publish Safe: {result.get('publish_safe', 'N/A')}")
        if result.get('plain_english_summary'):
            print(f"   Summary: {result['plain_english_summary'][:150]}...")

    # All Findings
    if consensus['all_findings']:
        print("\n" + "="*80)
        print("📋 ALL FINDINGS ACROSS MODELS")
        print("="*80)

        for i, finding in enumerate(consensus['all_findings'], 1):
            severity_emoji = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}
            emoji = severity_emoji.get(finding.get('severity', ''), '❓')

            print(f"\n{i}. {emoji} {finding.get('severity', 'UNKNOWN')} - {finding.get('issue', 'No description')}")
            print(f"   Detected by: {finding.get('detected_by', 'unknown').upper()}")
            print(f"   File: {finding.get('file', 'unknown')}")
            print(f"   Explanation: {finding.get('explanation', 'No explanation')}")
    else:
        print("\n✅ No security issues found by any model!\n")

    print("\n" + "="*80)
    print("✨ MULTI-MODEL AUDIT COMPLETE")
    print("="*80 + "\n")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python multi-model-audit.py <project_path>")
        sys.exit(1)

    project_path = sys.argv[1]

    if not os.path.exists(project_path):
        print(f"Error: Project path '{project_path}' does not exist")
        sys.exit(1)

    # Check for API key
    if not os.environ.get('OPENROUTER_API_KEY'):
        print("❌ Error: OPENROUTER_API_KEY environment variable not set")
        print("Set it with: export OPENROUTER_API_KEY='your_key_here'")
        sys.exit(1)

    # Run multi-model audit
    results = run_multi_model_audit(project_path)

    # Generate and print consensus
    consensus = generate_consensus_report(results)
    print_consensus_report(consensus)

    # Save detailed report
    report_path = os.path.join(project_path, "multi-model-audit-report.json")
    full_report = {
        "consensus": consensus,
        "raw_results": results
    }

    with open(report_path, 'w') as f:
        json.dump(full_report, f, indent=2)

    print(f"📄 Detailed report saved to: {report_path}\n")
