# Impact and exploitability scores per check, based on CVSS-style reasoning.
# impact: how bad if exploited | exploitability: how easy to exploit
RISK_PROFILES = {
    "CIS-1.5": {
        "impact": 100, "exploitability": 60,
        "title": "Root account has no MFA",
        "attacker_impact": "Full account takeover if root credentials are ever leaked or phished — no second factor to stop it.",
        "mitre": "T1078 (Valid Accounts)"
    },
    "CIS-2.1": {
        "impact": 90, "exploitability": 95,
        "title": "S3 bucket is publicly readable",
        "attacker_impact": "Anyone on the internet can read bucket contents without authentication — reconnaissance, data exposure, possible credential leakage.",
        "mitre": "T1530 (Data from Cloud Storage Object)"
    },
    "CIS-4.1": {
        "impact": 75, "exploitability": 85,
        "title": "Security group allows SSH from 0.0.0.0/0",
        "attacker_impact": "Server is open to brute-force and credential-stuffing attacks against SSH from anywhere on the internet.",
        "mitre": "T1110 (Brute Force)"
    },
    "CIS-1.14": {
        "impact": 50, "exploitability": 30,
        "title": "IAM access key older than 90 days",
        "attacker_impact": "Extended exposure window — if this key was ever leaked, it remains valid far longer than best practice allows.",
        "mitre": "T1552 (Unsecured Credentials)"
    },
    "CIS-1.16": {
        "impact": 85, "exploitability": 40,
        "title": "AdministratorAccess attached directly to user",
        "attacker_impact": "If this user's credentials are compromised, the attacker has full administrative control over the AWS account.",
        "mitre": "T1078.004 (Valid Accounts: Cloud Accounts)"
    },
    "CIS-2.2": {
        "impact": 55, "exploitability": 20,
        "title": "S3 bucket versioning disabled",
        "attacker_impact": "An attacker (or accident) that deletes or overwrites objects leaves no recovery path — supports ransomware-style destructive attacks.",
        "mitre": "T1485 (Data Destruction)"
    },
    "CIS-2.1.1": {
        "impact": 65, "exploitability": 35,
        "title": "S3 bucket not encrypted at rest",
        "attacker_impact": "If storage-layer access controls ever fail, unencrypted data is immediately readable with no additional barrier.",
        "mitre": "T1530 (Data from Cloud Storage Object)"
    },
    "CIS-2.1.2": {
        "impact": 90, "exploitability": 90,
        "title": "S3 bucket policy allows wildcard principal",
        "attacker_impact": "Bucket policy explicitly grants access to anyone on the internet — a more deliberate exposure than a missing access block.",
        "mitre": "T1530 (Data from Cloud Storage Object)"
    },
    "CIS-4.2": {
        "impact": 75, "exploitability": 80,
        "title": "Security group allows RDP from 0.0.0.0/0",
        "attacker_impact": "Windows hosts are exposed to brute-force and known RDP exploits (e.g. BlueKeep-class vulnerabilities) from the entire internet.",
        "mitre": "T1110 (Brute Force)"
    },
    "CIS-4.3": {
        "impact": 95, "exploitability": 90,
        "title": "Security group allows ALL traffic from 0.0.0.0/0",
        "attacker_impact": "Every port and protocol on the instance is reachable from the internet — the most severe network exposure possible short of disabling the firewall entirely.",
        "mitre": "T1190 (Exploit Public-Facing Application)"
    },
    "CIS-1.8": {
        "impact": 45, "exploitability": 40,
        "title": "IAM account password policy is weak or missing",
        "attacker_impact": "Weak password requirements make credential-stuffing and brute-force attacks against IAM console users significantly more effective.",
        "mitre": "T1110 (Brute Force)"
    },
    "CIS-1.10": {
        "impact": 85, "exploitability": 55,
        "title": "IAM user has console access without MFA",
        "attacker_impact": "A phished or leaked password alone is enough to fully compromise this user's console access.",
        "mitre": "T1078 (Valid Accounts)"
    },
    "CIS-1.15": {
        "impact": 40, "exploitability": 15,
        "title": "IAM user has inline policies",
        "attacker_impact": "Inline policies are invisible to centralized policy audits, making privilege creep harder to detect over time.",
        "mitre": "T1078.004 (Valid Accounts: Cloud Accounts)"
    },
    "CIS-1.12": {
        "impact": 50, "exploitability": 25,
        "title": "Active IAM access key requires last-used verification",
        "attacker_impact": "Unused but active credentials are a silent risk — if ever leaked, there's no usage baseline to detect anomalous activity against.",
        "mitre": "T1552 (Unsecured Credentials)"
    },
    "CIS-4.4": {
        "impact": 80, "exploitability": 85,
        "title": "EC2 instance has public IP with permissive security group",
        "attacker_impact": "The instance is directly reachable from the internet with no effective network-layer restriction — a primary initial-access vector.",
        "mitre": "T1190 (Exploit Public-Facing Application)"
    },
}


def calculate_risk_score(check_id):
    """Returns (score, severity_label) for a given check ID."""
    profile = RISK_PROFILES.get(check_id)
    if not profile:
        return 0, "UNKNOWN"

    score = round((profile["impact"] * 0.6) + (profile["exploitability"] * 0.4))

    if score >= 80:
        severity = "CRITICAL"
    elif score >= 60:
        severity = "HIGH"
    elif score >= 40:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return score, severity


def get_risk_profile(check_id):
    return RISK_PROFILES.get(check_id, {})


if __name__ == "__main__":
    print(f"{'CHECK ID':<10} {'SCORE':<8} {'SEVERITY':<10} TITLE")
    print("-" * 70)
    for check_id in RISK_PROFILES:
        score, severity = calculate_risk_score(check_id)
        title = RISK_PROFILES[check_id]["title"]
        print(f"{check_id:<10} {score:<8} {severity:<10} {title}")