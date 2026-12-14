"""
CodeAlpha Cybersecurity Internship - Task 3: Secure Coding Review
VULNERABLE CODE SAMPLE (DO NOT USE IN PRODUCTION)
Demonstrates common OWASP Top 10 vulnerabilities for security audit.
"""

import sqlite3
import os
import subprocess
import hashlib

# 🚨 VULNERABILITY 1: Hardcoded Sensitive Credentials & API Keys (OWASP A07:2021)
DB_PASSWORD = "SuperSecretAdminPassword123!"
AWS_SECRET_KEY = "AKIAIOSFODNN7EXAMPLE_SECRET_KEY_HARDCODED"


def get_db_connection():
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    cursor.execute("INSERT INTO users (username, password) VALUES ('admin', 'Password123')")
    conn.commit()
    return conn


# 🚨 VULNERABILITY 2: SQL Injection (OWASP A03:2021)
def user_login(username, password):
    conn = get_db_connection()
    cursor = conn.cursor()
    # Flaw: String concatenation in SQL query allowing ' OR 1=1 --
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    print(f"[VULNERABLE LOG] Executing Query: {query}")
    cursor.execute(query)
    user = cursor.fetchone()
    conn.close()
    return user


# 🚨 VULNERABILITY 3: Weak Hashing Algorithm (OWASP A02:2021)
def hash_password_insecure(password):
    # Flaw: MD5 is cryptographically broken and prone to collision attacks & rainbow tables
    return hashlib.md5(password.encode()).hexdigest()


# 🚨 VULNERABILITY 4: Command Injection (OWASP A03:2021)
def ping_host(user_supplied_ip):
    # Flaw: Passing unsanitized input directly into shell execution
    command = f"ping -c 1 {user_supplied_ip}"
    print(f"[VULNERABLE LOG] Running command: {command}")
    # User input like "127.0.0.1; cat /etc/passwd" will execute extra commands
    output = os.popen(command).read()
    return output


# 🚨 VULNERABILITY 5: Path Traversal / Arbitrary File Read (OWASP A01:2021)
def read_user_file(filename):
    # Flaw: User can pass "../../etc/passwd" or "../windows/win.ini"
    file_path = os.path.join("./user_data/", filename)
    print(f"[VULNERABLE LOG] Accessing file path: {file_path}")
    with open(file_path, "r") as f:
        return f.read()


# 🚨 VULNERABILITY 6: Reflected Cross-Site Scripting (XSS) (OWASP A03:2021)
def render_user_profile_html(user_bio):
    # Flaw: Unescaped HTML output allows script injection <script>alert(1)</script>
    html_output = f"<div><h2>User Profile</h2><p>Bio: {user_bio}</p></div>"
    return html_output


if __name__ == "__main__":
    print("Running Vulnerable Code Sample...")
    # Demo SQL Injection
    user_login("admin' OR '1'='1", "anything")
    # Demo Command Injection
    ping_host("127.0.0.1 & echo VULNERABLE")