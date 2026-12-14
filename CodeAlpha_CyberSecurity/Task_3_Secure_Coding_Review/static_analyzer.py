"""
CodeAlpha Cybersecurity Internship - Task 3: Secure Coding Review
AUTOMATED STATIC CODE SECURITY ANALYZER (SAST Tool)
Author: CodeAlpha Intern
Description: Scans Python source code files using AST and Pattern Matching to detect
             OWASP Top 10 security vulnerabilities.
"""

import ast
import os
import sys
import re
import json
import argparse


class SecurityAnalyzer(ast.NodeVisitor):
    def __init__(self, filename, lines):
        self.filename = filename
        self.lines = lines
        self.findings = []

    def add_finding(self, lineno, issue_type, severity, description, snippet=""):
        self.findings.append({
            "file": self.filename,
            "line": lineno,
            "issue": issue_type,
            "severity": severity,
            "description": description,
            "snippet": snippet.strip()
        })

    def visit_Call(self, node):
        # Detect os.system, os.popen, subprocess call with shell=True
        func_name = self._get_func_name(node.func)

        if func_name in ["os.system", "os.popen", "subprocess.Popen", "subprocess.run", "subprocess.call"]:
            # Check for shell=True or string concatenation inside command
            has_shell_true = False
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    has_shell_true = True
            
            if func_name in ["os.system", "os.popen"] or has_shell_true:
                snippet = self.lines[node.lineno - 1] if node.lineno <= len(self.lines) else ""
                self.add_finding(
                    node.lineno,
                    "Command Injection Risk",
                    "HIGH",
                    f"Use of insecure execution function '{func_name}' which can lead to OS Command Injection.",
                    snippet
                )

        # Detect MD5 / SHA1 weak hashes
        if func_name in ["hashlib.md5", "hashlib.sha1"]:
            snippet = self.lines[node.lineno - 1] if node.lineno <= len(self.lines) else ""
            self.add_finding(
                node.lineno,
                "Weak Cryptographic Hashing Algorithm",
                "MEDIUM",
                f"Use of broken/weak cryptographic hash function '{func_name}'. Use SHA-256 or PBKDF2/bcrypt instead.",
                snippet
            )

        # Detect eval() / exec()
        if func_name in ["eval", "exec"]:
            snippet = self.lines[node.lineno - 1] if node.lineno <= len(self.lines) else ""
            self.add_finding(
                node.lineno,
                "Dynamic Code Execution (eval/exec)",
                "CRITICAL",
                f"Use of dangerous dynamic execution function '{func_name}'.",
                snippet
            )

        self.generic_visit(node)

    def visit_Assign(self, node):
        # Detect Hardcoded API Keys / Passwords
        for target in node.targets:
            if isinstance(target, ast.Name):
                var_name = target.id.upper()
                if any(secret_kw in var_name for secret_kw in ["PASSWORD", "SECRET", "API_KEY", "PRIVATE_KEY", "AWS_KEY"]):
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        snippet = self.lines[node.lineno - 1] if node.lineno <= len(self.lines) else ""
                        self.add_finding(
                            node.lineno,
                            "Hardcoded Secret / Credential",
                            "HIGH",
                            f"Hardcoded sensitive secret found in variable '{target.id}'. Use environment variables instead.",
                            snippet
                        )
        self.generic_visit(node)

    def _get_func_name(self, node):
        if isinstance(node, ast.Name):
            return node.id
        elif isinstance(node, ast.Attribute):
            return f"{self._get_func_name(node.value)}.{node.attr}"
        return ""


def run_regex_scans(filename, lines):
    findings = []
    sql_patterns = [
        r"SELECT\s+.*\s+FROM\s+.*WHERE\s+.*=\s*['\"].*f['\"]",
        r"execute\s*\(\s*f[\"'].*SELECT.*[\"']",
        r"execute\s*\(\s*[\"'].*SELECT.*%s"
    ]

    for idx, line in enumerate(lines, 1):
        for pattern in sql_patterns:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append({
                    "file": filename,
                    "line": idx,
                    "issue": "SQL Injection Flaw",
                    "severity": "CRITICAL",
                    "description": "Potential SQL Injection detected via unescaped string formatting in database query.",
                    "snippet": line.strip()
                })

        if "open(" in line and ("user_" in line or "filename" in line or "path" in line) and "resolve()" not in line and "abspath" not in line:
            findings.append({
                "file": filename,
                "line": idx,
                "issue": "Path Traversal Risk",
                "severity": "MEDIUM",
                "description": "File access call using potentially unvalidated input without canonical path resolution.",
                "snippet": line.strip()
            })

    return findings


def scan_file(filepath):
    if not os.path.exists(filepath):
        print(f"[!] File not found: {filepath}")
        return []

    with open(filepath, "r", encoding="utf-8") as f:
        content = f.read()
        lines = content.splitlines()

    findings = []
    try:
        tree = ast.parse(content, filename=filepath)
        analyzer = SecurityAnalyzer(filepath, lines)
        analyzer.visit(tree)
        findings.extend(analyzer.findings)
    except SyntaxError as e:
        print(f"[!] Syntax error analyzing AST for {filepath}: {e}")

    # Combine with regex scans
    regex_findings = run_regex_scans(filepath, lines)
    findings.extend(regex_findings)

    return findings


def main():
    parser = argparse.ArgumentParser(description="CodeAlpha Automated Static Code Analyzer (SAST)")
    parser.add_argument("target", help="Python file or directory to scan for security vulnerabilities")
    parser.add_argument("-o", "--output", help="Output JSON report file path")
    args = parser.parse_args()

    files_to_scan = []
    if os.path.isfile(args.target):
        files_to_scan.append(args.target)
    elif os.path.isdir(args.target):
        for root, _, files in os.walk(args.target):
            for file in files:
                if file.endswith(".py"):
                    files_to_scan.append(os.path.join(root, file))

    all_findings = []
    print("=" * 70)
    print("           CODEALPHA STATIC APPLICATION SECURITY TESTING (SAST)           ")
    print("=" * 70)
    print(f"[*] Scanning Target: {args.target}")
    print(f"[*] Files Found   : {len(files_to_scan)}")
    print("-" * 70)

    for filepath in files_to_scan:
        findings = scan_file(filepath)
        all_findings.extend(findings)

    # Display Findings
    if not all_findings:
        print("\n[+] Clean Audit! No security vulnerabilities identified.")
    else:
        print(f"\n[!] Identified {len(all_findings)} Security Issue(s):\n")
        for idx, item in enumerate(all_findings, 1):
            sev_tag = "[CRITICAL]" if item["severity"] == "CRITICAL" else f"[{item['severity']}]"
            print(f"{idx}. {sev_tag} {item['issue']}")
            print(f"   Location   : {item['file']}:{item['line']}")
            print(f"   Description: {item['description']}")
            if item['snippet']:
                print(f"   Code Snippet: {item['snippet']}")
            print()

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(all_findings, f, indent=4)
        print(f"[+] Security report exported to '{args.output}'")


if __name__ == "__main__":
    main()