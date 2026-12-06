import csv
from datetime import datetime, date

with open("credential_report.csv") as f:
    reader = csv.DictReader(f)
    for row in reader:
        if row["password_enabled"] == "true" and row["mfa_active"] == "false":
            print(row["user"], "has NO MFA")

with open("credential_report.csv") as f:
    reader = csv.DictReader(f)
    for row in reader:
        if row["access_key_1_active"] == "true":
            rotated = datetime.strptime(row["access_key_1_last_rotated"], "%Y-%m-%d").date()
            age = (date.today() - rotated).days
            if age > 90:
                print(row["user"], "has an access key", age, "days old")