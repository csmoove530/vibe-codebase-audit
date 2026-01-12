#!/usr/bin/env python3
"""
Vibe Code Project Audit Tool
Scans projects for security vulnerabilities, private data leakage, and code quality issues.
"""

import os
import re
import json
import hashlib
from pathlib import Path
from typing import Dict, List, Any, Tuple

class ProjectAuditor:
    def __init__(self, project_path: str):
        self.project_path = Path(project_path)
        self.findings = {
            "critical": [],
            "high": [],
            "medium": [],
            "low": [],
            "info": []
        }
        self.scanned_files = []

    def scan(self) -> Dict[str, Any]:
        """Run complete security audit."""
        print(f"🔍 Scanning project: {self.project_path}")

        # Collect all files
        files = self._get_files_to_scan()
        print(f"📄 Found {len(files)} files to scan\n")

        for file_path in files:
            self._scan_file(file_path)

        return self._generate_report()

    def _get_files_to_scan(self) -> List[Path]:
        """Get all files that should be scanned."""
        files = []
        ignore_patterns = {'.git', '__pycache__', 'node_modules', '.DS_Store', '*.pyc', 'venv', '.venv', 'dist', 'build'}

        for root, dirs, filenames in os.walk(self.project_path):
            # Remove ignored directories
            dirs[:] = [d for d in dirs if d not in ignore_patterns]

            for filename in filenames:
                if not any(filename.endswith(pattern.replace('*', '')) for pattern in ignore_patterns if '*' in pattern):
                    files.append(Path(root) / filename)

        return files

    def _scan_file(self, file_path: Path):
        """Scan a single file for issues."""
        try:
            # Skip binary files
            if self._is_binary(file_path):
                return

            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                self.scanned_files.append(str(file_path.relative_to(self.project_path)))

                # Run all checks
                self._check_secrets(file_path, content)
                self._check_personal_data(file_path, content)
                self._check_file_paths(file_path, content)
                self._check_security_patterns(file_path, content)
                self._check_code_quality(file_path, content)

        except Exception as e:
            self.findings["info"].append({
                "file": str(file_path.relative_to(self.project_path)),
                "issue": f"Could not scan file: {str(e)}"
            })

    def _is_binary(self, file_path: Path) -> bool:
        """Check if file is binary."""
        try:
            with open(file_path, 'rb') as f:
                chunk = f.read(1024)
                return b'\0' in chunk
        except:
            return True

    def _check_secrets(self, file_path: Path, content: str):
        """Check for hardcoded secrets and API keys."""
        patterns = {
            "API Key": r'(?i)(api[_-]?key|apikey)\s*[:=]\s*["\']([^"\']{20,})["\']',
            "Secret Key": r'(?i)(secret[_-]?key|secretkey)\s*[:=]\s*["\']([^"\']{20,})["\']',
            "AWS Key": r'AKIA[0-9A-Z]{16}',
            "GitHub Token": r'ghp_[a-zA-Z0-9]{36}',
            "Slack Token": r'xox[baprs]-[0-9a-zA-Z]{10,48}',
            "Private Key": r'-----BEGIN (RSA |DSA |EC )?PRIVATE KEY-----',
            "Bearer Token": r'(?i)bearer\s+[a-zA-Z0-9\-._~+/]{20,}',
            "Password": r'(?i)password\s*[:=]\s*["\']([^"\']{3,})["\']',
            "Anthropic API Key": r'sk-ant-api03-[a-zA-Z0-9\-_]{95}',
            "OpenAI API Key": r'sk-[a-zA-Z0-9]{20,}',
            "OpenRouter Key": r'sk-or-v1-[a-zA-Z0-9]{64}',
            "Generic Secret": r'(?i)(secret|token|key|password|auth)\s*[:=]\s*["\']([a-zA-Z0-9+/=]{32,})["\']',
        }

        for secret_type, pattern in patterns.items():
            matches = re.finditer(pattern, content)
            for match in matches:
                # Check if it's in a comment or example
                line_start = content.rfind('\n', 0, match.start()) + 1
                line = content[line_start:content.find('\n', match.start())]

                severity = "critical"
                issue = f"Potential {secret_type} found"

                # Reduce severity if it looks like an example
                if any(word in line.lower() for word in ['example', 'placeholder', 'your_', 'xxx', 'TODO', 'REPLACE', 'INSERT']):
                    severity = "low"
                    issue += " (appears to be placeholder)"

                self.findings[severity].append({
                    "file": str(file_path.relative_to(self.project_path)),
                    "issue": issue,
                    "line": line.strip(),
                    "match": match.group(0)[:50] + "..." if len(match.group(0)) > 50 else match.group(0)
                })

    def _check_personal_data(self, file_path: Path, content: str):
        """Check for personal information."""
        patterns = {
            "Email": r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            "Phone": r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b',
            "SSN": r'\b\d{3}-\d{2}-\d{4}\b',
            "Credit Card": r'\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b',
        }

        for data_type, pattern in patterns.items():
            matches = re.finditer(pattern, content)
            for match in matches:
                # Skip common false positives
                if data_type == "Email" and any(domain in match.group(0).lower() for domain in
                    ['example.com', 'test.com', 'localhost', 'anthropic.com', 'noreply@', 'users.noreply.github.com']):
                    continue

                line_start = content.rfind('\n', 0, match.start()) + 1
                line = content[line_start:content.find('\n', match.start())]

                self.findings["high"].append({
                    "file": str(file_path.relative_to(self.project_path)),
                    "issue": f"Potential {data_type} found",
                    "line": line.strip()
                })

    def _check_file_paths(self, file_path: Path, content: str):
        """Check for exposed file system paths."""
        # Look for absolute paths that might reveal user information
        patterns = [
            (r'/Users/[^/\s,\'"]+', "macOS user path"),
            (r'/home/[^/\s,\'"]+', "Linux user path"),
            (r'C:\\Users\\[^\\s,\'"]+', "Windows user path"),
            (r'(?i)obsidian[/\\][^/\\\s,\'"]+', "Obsidian vault path"),
            (r'/Documents/[^/\s,\'"]+/[^/\s,\'"]+', "Personal documents path"),
        ]

        for pattern, description in patterns:
            matches = re.finditer(pattern, content)
            for match in matches:
                line_start = content.rfind('\n', 0, match.start()) + 1
                line = content[line_start:content.find('\n', match.start())]

                self.findings["medium"].append({
                    "file": str(file_path.relative_to(self.project_path)),
                    "issue": f"Exposed {description}",
                    "line": line.strip(),
                    "path": match.group(0)
                })

    def _check_security_patterns(self, file_path: Path, content: str):
        """Check for common security vulnerabilities."""
        # Only check code files
        if not any(str(file_path).endswith(ext) for ext in ['.js', '.py', '.ts', '.jsx', '.tsx', '.go', '.rs', '.php', '.java']):
            return

        security_patterns = {
            "Command Injection": r'(exec|system|shell_exec|passthru|eval)\s*\(',
            "SQL Injection": r'(execute|query|exec)\s*\([^)]*[\+\$]',
            "Path Traversal": r'\.\.[/\\]',
            "Unsafe Deserialization": r'(pickle\.loads|yaml\.load|unserialize)\s*\(',
            "Weak Crypto": r'(md5|sha1)\s*\(',
            "Debug Mode": r'(?i)(debug\s*[:=]\s*true|debug:\s*true)',
        }

        for vuln_type, pattern in security_patterns.items():
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                line_start = content.rfind('\n', 0, match.start()) + 1
                line = content[line_start:content.find('\n', match.start())]

                self.findings["high"].append({
                    "file": str(file_path.relative_to(self.project_path)),
                    "issue": f"Potential {vuln_type} vulnerability",
                    "line": line.strip()
                })

    def _check_code_quality(self, file_path: Path, content: str):
        """Check for code quality issues."""
        # Check for TODOs and FIXMEs that might indicate incomplete security
        patterns = {
            "TODO": r'(?i)TODO:?\s*(.+)',
            "FIXME": r'(?i)FIXME:?\s*(.+)',
            "HACK": r'(?i)HACK:?\s*(.+)',
        }

        for marker_type, pattern in patterns.items():
            matches = re.finditer(pattern, content)
            for match in matches:
                comment = match.group(1) if len(match.groups()) > 0 else ""
                if any(word in comment.lower() for word in ['security', 'auth', 'secure', 'validate', 'sanitize']):
                    self.findings["medium"].append({
                        "file": str(file_path.relative_to(self.project_path)),
                        "issue": f"{marker_type} comment related to security",
                        "comment": comment.strip()
                    })

    def _generate_report(self) -> Dict[str, Any]:
        """Generate the final audit report."""
        total_findings = sum(len(v) for v in self.findings.values() if isinstance(v, list))

        # Calculate risk score (0-100)
        risk_score = min(100, (
            len(self.findings["critical"]) * 20 +
            len(self.findings["high"]) * 10 +
            len(self.findings["medium"]) * 5 +
            len(self.findings["low"]) * 2
        ))

        # Determine risk level
        if risk_score >= 80:
            risk_level = "CRITICAL"
        elif risk_score >= 50:
            risk_level = "HIGH"
        elif risk_score >= 20:
            risk_level = "MEDIUM"
        elif risk_score > 0:
            risk_level = "LOW"
        else:
            risk_level = "SAFE"

        return {
            "project": str(self.project_path),
            "files_scanned": len(self.scanned_files),
            "risk_score": risk_score,
            "risk_level": risk_level,
            "total_findings": total_findings,
            "findings_by_severity": {
                "critical": len(self.findings["critical"]),
                "high": len(self.findings["high"]),
                "medium": len(self.findings["medium"]),
                "low": len(self.findings["low"]),
                "info": len(self.findings["info"])
            },
            "findings": self.findings,
            "scanned_files": self.scanned_files
        }

def print_report(report: Dict[str, Any]):
    """Print a formatted audit report."""
    print("\n" + "="*80)
    print("🔒 VIBE CODE PROJECT AUDIT REPORT")
    print("="*80 + "\n")

    print(f"📁 Project: {report['project']}")
    print(f"📄 Files Scanned: {report['files_scanned']}\n")

    # Risk Assessment
    risk_emoji = {
        "CRITICAL": "🔴",
        "HIGH": "🟠",
        "MEDIUM": "🟡",
        "LOW": "🟢",
        "SAFE": "✅"
    }

    print("="*80)
    print(f"⚠️  RISK ASSESSMENT")
    print("="*80)
    print(f"Risk Level: {risk_emoji.get(report['risk_level'], '❓')} {report['risk_level']}")
    print(f"Risk Score: {report['risk_score']}/100")
    print(f"Total Findings: {report['total_findings']}\n")

    # Findings Summary
    print("📊 Findings by Severity:")
    print(f"  🔴 Critical: {report['findings_by_severity']['critical']}")
    print(f"  🟠 High:     {report['findings_by_severity']['high']}")
    print(f"  🟡 Medium:   {report['findings_by_severity']['medium']}")
    print(f"  🟢 Low:      {report['findings_by_severity']['low']}")
    print(f"  ℹ️  Info:     {report['findings_by_severity']['info']}\n")

    # Detailed Findings
    if report['total_findings'] > 0:
        print("="*80)
        print("📋 DETAILED FINDINGS")
        print("="*80 + "\n")

        for severity in ["critical", "high", "medium", "low", "info"]:
            findings = report['findings'][severity]
            if findings:
                emoji = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "info": "ℹ️"}
                print(f"\n{emoji[severity]} {severity.upper()} SEVERITY ({len(findings)} findings):")
                print("-" * 80)

                for i, finding in enumerate(findings, 1):
                    print(f"\n{i}. {finding['issue']}")
                    print(f"   File: {finding['file']}")
                    if 'line' in finding:
                        print(f"   Line: {finding['line'][:100]}")
                    if 'path' in finding:
                        print(f"   Path: {finding['path']}")
                    if 'comment' in finding:
                        print(f"   Comment: {finding['comment']}")
    else:
        print("✅ No security issues or private data found!\n")

    print("\n" + "="*80)
    print("✨ AUDIT COMPLETE")
    print("="*80 + "\n")

if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python audit-tool.py <project_path>")
        sys.exit(1)

    project_path = sys.argv[1]

    if not os.path.exists(project_path):
        print(f"Error: Project path '{project_path}' does not exist")
        sys.exit(1)

    auditor = ProjectAuditor(project_path)
    report = auditor.scan()
    print_report(report)

    # Save JSON report
    report_path = os.path.join(project_path, "audit-report.json")
    with open(report_path, 'w') as f:
        json.dump(report, f, indent=2)
    print(f"📄 Detailed report saved to: {report_path}\n")
