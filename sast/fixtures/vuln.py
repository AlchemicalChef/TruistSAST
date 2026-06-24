"""INTENTIONALLY VULNERABLE — SAST self-test fixture. Not real code.
Excluded from real scans by sast/config.yml. Remove that exclusion to confirm
bandit / semgrep / gitleaks + the vuln-triager and secret-validator agents.
"""
import os
import pickle
import subprocess

# CWE-798: hardcoded credential. AKIAIOSFODNN7EXAMPLE is AWS's published, non-functional
# example key — safe to commit, and secret scanners flag its shape.
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


def run_user_code(expr: str):
    # CWE-94: code injection via eval on untrusted input.
    return eval(expr)  # noqa: S307


def ping(host: str):
    # CWE-78: OS command injection via shell=True + string interpolation.
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)


def load(data: bytes):
    # CWE-502: insecure deserialization of untrusted data.
    return pickle.loads(data)


if __name__ == "__main__":
    run_user_code(os.environ.get("EXPR", "1+1"))
    ping(os.environ.get("HOST", "localhost"))
