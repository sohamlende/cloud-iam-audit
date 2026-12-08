import csv
import json
from datetime import datetime, date

# CIS AWS Foundations Benchmark controls for each finding
CIS = {
    "no MFA": "CIS 1.10 - MFA for all console users",
    "access key older than 90 days": "CIS 1.14 - Rotate access keys every 90 days",
    "unused for 90+ days": "CIS 1.12 - Disable unused credentials",
    "full admin": "CIS 1.16 - No full '*:*' admin policies",
}

def severity(user, issue):
    if issue.startswith("full admin"):
        return "CRITICAL"
    if user == "<root_account>":
        return "CRITICAL"
    if issue == "no MFA":
        return "HIGH"
    return "MEDIUM"

def cis_control(user, issue):
    if user == "<root_account>" and issue == "no MFA":
        return "CIS 1.5 - MFA on the root account"
    if user == "<root_account>" and issue.startswith("access key"):
        return "CIS 1.4 - No access keys on the root account"
    for key in CIS:
        if issue.startswith(key):
            return CIS[key]
    return ""

def days_since(text):
    return (date.today() - datetime.strptime(text, "%Y-%m-%d").date()).days

findings = []

with open("credential_report.csv") as f:
    for row in csv.DictReader(f):
        user = row["user"]
        if row["password_enabled"] == "true" and row["mfa_active"] == "false":
            findings.append((user, "no MFA"))
        if row["access_key_1_active"] == "true" and days_since(row["access_key_1_last_rotated"]) > 90:
            findings.append((user, "access key older than 90 days"))
        if row["password_last_used"] != "N/A" and days_since(row["password_last_used"]) > 90:
            findings.append((user, "unused for 90+ days"))

with open("policies.json") as f:
    policies = json.load(f)

for p in policies:
    if p["Action"] == "*" and p["Resource"] == "*":
        findings.append((p["user"], "full admin policy (" + p["policy"] + ")"))

# print to screen
for user, issue in findings:
    print(f"[{severity(user, issue)}] {user}: {issue} | {cis_control(user, issue)}")

# save the report
with open("audit_report.csv", "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["severity", "user", "finding", "cis_control"])
    for user, issue in findings:
        writer.writerow([severity(user, issue), user, issue, cis_control(user, issue)])

print(f"\n{len(findings)} findings saved to audit_report.csv")