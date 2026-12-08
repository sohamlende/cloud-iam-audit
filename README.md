# Cloud IAM Audit

A Python tool that audits an AWS account's identities for risky access and maps every finding to the **CIS AWS Foundations Benchmark**.

It reads an AWS IAM **credential report** and a set of **IAM policies**, flags the accounts an attacker would go after first, ranks each finding by severity and saves the results as a CSV report a team can work from.

![Audit output](images/audit-output.png)

## What it checks

| Check | Why it matters | CIS control |
|---|---|---|
| Console users without MFA | A stolen password is enough to log in | 1.10 |
| Root account without MFA | Root can do anything in the account | 1.5 |
| Access keys on the root account | Root keys should not exist at all | 1.4 |
| Active access keys older than 90 days | Old keys are more likely to have leaked | 1.14 |
| Accounts unused for 90+ days | Forgotten accounts are easy to abuse quietly | 1.12 |
| Policies allowing `"Action": "*"` on `"Resource": "*"` | Full admin: one compromised user owns the account | 1.16 |

Service accounts with no console password (like `svc-backup`) are skipped for the MFA check, so they don't create false positives.

## Severity

| Severity | Rule |
|---|---|
| CRITICAL | Anything on the root account, or a full admin policy |
| HIGH | Console user without MFA |
| MEDIUM | Old access keys, unused accounts |

## Results on the sample data

12 findings: 4 Critical, 3 High, 5 Medium.

The most serious case is `dave.contractor`: he hasn't logged in for almost 300 days, still has an active access key over 500 days old, **and** has a full admin policy. This is the classic leaver who was never offboarded, and the first account I'd escalate.

The root account also has no MFA and an active access key, which breaks two CIS controls on its own.

## How to run

```
python audit.py
```

Requirements: Python 3.10+, standard library only (`csv`, `json`, `datetime`).

Output:
- findings printed to the terminal, each with its severity and CIS control
- `audit_report.csv` with the columns `severity, user, finding, cis_control`

## Files

| File | What it is |
|---|---|
| `audit.py` | The audit script |
| `credential_report.csv` | Sample AWS IAM credential report (same columns AWS uses) |
| `policies.json` | Sample IAM policies attached to users |
| `audit_report.csv` | The generated report |

## What I learned

- How AWS credential reports are structured and what each column tells a security team
- Turning text dates into real dates with `datetime` to measure key age and inactivity
- Reading IAM policies as JSON and spotting dangerous wildcards
- Mapping findings to CIS controls so the report speaks the language auditors use
- Avoiding false positives by excluding accounts a rule doesn't apply to

## Next steps

- Pull the credential report live from AWS with `boto3` instead of a sample file
- Check `access_key_2` as well as `access_key_1`
- Use CIS's 45-day threshold for unused credentials as an option
- Read real policy documents with multiple statements
