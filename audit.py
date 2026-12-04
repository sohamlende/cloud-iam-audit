import csv

with open("credential_report.csv") as f:
    reader = csv.DictReader(f)
    for row in reader:
            if row["password_enabled"] == "true" and row["mfa_active"] == "false":
                print(row["user"], "has NO MFA")