import csv
from datetime import datetime, date

def severity(user, issue):
    if user == "<root_account>":
        return "CRITICAL"
    if issue == "no MFA":
        return "HIGH"
    return "MEDIUM"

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

for user, issue in findings:
    print(f"[{severity(user, issue)}] {user}: {issue}")