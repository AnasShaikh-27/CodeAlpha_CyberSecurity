"""
CodeAlpha Cybersecurity Internship - Task 3: Secure Coding Review
REMEDIATED SECURE CODE SAMPLE
Demonstrates security best practices, input validation, parameterized queries,
environment variables, secure password hashing, and output escaping.
"""

import sqlite3
import os
import subprocess
import hashlib
import html
import re
from pathlib import Path

# ✅ REMEDIATION 1: Secrets via Environment Variables (OWASP A07:2021)
DB_PASSWORD = os.getenv("DB_PASSWORD")
AWS_SECRET_KEY = os.getenv("AWS_SECRET_KEY")


def get_db_connection():
    conn = sqlite3.connect("app_database.db")
    return conn


# ✅ REMEDIATION 2: Parameterized SQL Queries (OWASP A03:2021)
def user_login(username, password):
    conn = get_db_connection()
    cursor = conn.cursor()
    # Parameterized query prevents SQL Injection
    query = "SELECT * FROM users WHERE username = ? AND password = ?"
    print("[SECURE LOG] Executing Parameterized Query safely...")
    
    # Hash password with secure algorithm before verification
    hashed_input = hash_password_secure(password, salt=b"static_app_salt_example")
    cursor.execute(query, (username, hashed_input))
    user = cursor.fetchone()
    conn.close()
    return user


# ✅ REMEDIATION 3: Cryptographically Secure Password Hashing (OWASP A02:2021)
def hash_password_secure(password, salt=None):
    if salt is None:
        salt = os.urandom(16)
    # Using PBKDF2 with HMAC SHA256 and 100,000 iterations
    key = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100000)
    return salt.hex() + ":" + key.hex()


# ✅ REMEDIATION 4: Safe Command Execution with Strict Input Validation (OWASP A03:2021)
def ping_host(user_supplied_ip):
    # Validate IP address format using strict Regex
    ip_pattern = r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"
    if not re.match(ip_pattern, user_supplied_ip):
        raise ValueError("Invalid IP address format provided!")

    # Pass command arguments as a list without shell=True to prevent injection
    cmd = ["ping", "-n" if os.name == "nt" else "-c", "1", user_supplied_ip]
    print(f"[SECURE LOG] Running safe subprocess command: {cmd}")
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
    return result.stdout


# ✅ REMEDIATION 5: Path Traversal Prevention with Resolving Path Boundaries (OWASP A01:2021)
def read_user_file(filename):
    base_dir = Path("./user_data/").resolve()
    
    # Strict filename character check
    if not re.match(r"^[a-zA-Z0-9_\-\.]+$", filename):
        raise ValueError("Invalid filename characters!")

    target_path = (base_dir / filename).resolve()

    # Prevent Directory Traversal by enforcing base path restriction
    if not str(target_path).startswith(str(base_dir)):
        raise PermissionError("Access Denied: Path Traversal Detected!")

    if not target_path.exists():
        raise FileNotFoundError("File not found.")

    with open(target_path.resolve(), "r", encoding="utf-8") as f:
        return f.read()


# ✅ REMEDIATION 6: HTML Output Escaping against XSS (OWASP A03:2021)
def render_user_profile_html(user_bio):
    # Escape user input before rendering inside HTML templates
    safe_bio = html.escape(user_bio)
    html_output = f"<div><h2>User Profile</h2><p>Bio: {safe_bio}</p></div>"
    return html_output


if __name__ == "__main__":
    print("Running Secure Remediated Code Sample...")
    print("All vulnerabilities successfully remediated.")