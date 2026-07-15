from checks import run_all_checks
from risk_scoring import calculate_risk_score, get_risk_profile


# Remediation commands per check - the exact fix for each finding
REMEDIATION = {
    "CIS-1.5": "aws iam create-virtual-mfa-device --virtual-mfa-device-name root-mfa\n  # Then enable it via the AWS Console under root account security credentials",
    "CIS-2.1": "aws s3api put-public-access-block --bucket {resource} \\\n  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
    "CIS-4.1": "aws ec2 revoke-security-group-ingress --group-id {resource} \\\n  --protocol tcp --port 22 --cidr 0.0.0.0/0",
    "CIS-1.14": "aws iam create-access-key --user-name {user}\n  aws iam delete-access-key --user-name {user} --access-key-id {resource}",
    "CIS-1.16": "aws iam detach-user-policy --user-name {resource} \\\n  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess\n  # Then attach a least-privilege group/policy instead",
    "CIS-2.2": "aws s3api put-bucket-versioning --bucket {resource} \\\n  --versioning-configuration Status=Enabled",
    "CIS-2.1.1": "aws s3api put-bucket-encryption --bucket {resource} \\\n  --server-side-encryption-configuration '{{\"Rules\":[{{\"ApplyServerSideEncryptionByDefault\":{{\"SSEAlgorithm\":\"AES256\"}}}}]}}'",
    "CIS-2.1.2": "aws s3api delete-bucket-policy --bucket {resource}\n  # Then reapply a scoped policy that does not use Principal: \"*\"",
    "CIS-4.2": "aws ec2 revoke-security-group-ingress --group-id {resource} \\\n  --protocol tcp --port 3389 --cidr 0.0.0.0/0",
    "CIS-4.3": "aws ec2 revoke-security-group-ingress --group-id {resource} \\\n  --protocol all --cidr 0.0.0.0/0\n  # Then add specific, scoped ingress rules only for required ports",
    "CIS-1.8": "aws iam update-account-password-policy \\\n  --minimum-password-length 14 --require-symbols --require-numbers \\\n  --require-uppercase-characters --require-lowercase-characters",
    "CIS-1.10": "aws iam enable-mfa-device --user-name {resource} \\\n  --serial-number <device-arn> --authentication-code-1 <code1> --authentication-code-2 <code2>\n  # Or require MFA enrollment before next console login via IAM policy",
    "CIS-1.15": "aws iam list-user-policies --user-name {user}\n  # Convert inline policy to a managed policy, then:\n  aws iam delete-user-policy --user-name {user} --policy-name <inline-policy-name>",
    "CIS-1.12": "aws iam get-access-key-last-used --access-key-id {resource}\n  # If unused: aws iam delete-access-key --user-name {user} --access-key-id {resource}",
    "CIS-4.4": "aws ec2 modify-instance-attribute --instance-id {resource} --no-associate-public-ip-address\n  # Or restrict the attached security group to specific known IP ranges only",
}

AWS_DOCS = {
    "CIS-1.5": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa_enable_virtual.html",
    "CIS-2.1": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
    "CIS-4.1": "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-security-groups.html",
    "CIS-1.14": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
    "CIS-1.16": "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
    "CIS-2.2": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html",
    "CIS-2.1.1": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-encryption.html",
    "CIS-2.1.2": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-policy-language-overview.html",
    "CIS-4.2": "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-security-groups.html",
    "CIS-4.3": "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-security-groups.html",
    "CIS-1.8": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_passwords_account-policy.html",
    "CIS-1.10": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa_enable_virtual.html",
    "CIS-1.15": "https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-vs-inline.html",
    "CIS-1.12": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
    "CIS-4.4": "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-addressing.html",
}


def build_remediation(check_id, resource_id):
    template = REMEDIATION.get(check_id, "No remediation defined.")
    user = resource_id.split("/")[0] if "/" in resource_id else resource_id
    return template.format(resource=resource_id, user=user)


def enrich_findings():
    """Takes raw check results and attaches risk score, MITRE mapping,
    attacker narrative, and remediation to every FAIL."""
    raw_results = run_all_checks()
    enriched = []

    for result in raw_results:
        if result["status"] != "FAIL":
            continue  # only enrich actual findings, not PASS/NOT_APPLICABLE

        check_id = result["check_id"]
        score, severity = calculate_risk_score(check_id)
        profile = get_risk_profile(check_id)

        enriched.append({
            "check_id": check_id,
            "title": profile.get("title", "Unknown finding"),
            "resource_id": result["resource_id"],
            "severity": severity,
            "risk_score": score,
            "why_it_matters": result["reason"],
            "attacker_impact": profile.get("attacker_impact", ""),
            "mitre": profile.get("mitre", ""),
            "remediation": build_remediation(check_id, result["resource_id"]),
            "reference": AWS_DOCS.get(check_id, "")
        })

    # Sort by risk score, highest first - most critical findings shown first
    enriched.sort(key=lambda f: f["risk_score"], reverse=True)
    return enriched


def print_finding(f):
    print("=" * 80)
    print(f"FINDING: {f['title']} — \"{f['resource_id']}\"")
    print(f"Severity: {f['severity']} | Risk Score: {f['risk_score']}/100")
    print(f"CIS Control: {f['check_id']}")
    print(f"\nWhy it matters:\n  {f['why_it_matters']}")
    print(f"\nAttacker impact:\n  {f['attacker_impact']}")
    print(f"\nMITRE: {f['mitre']}")
    print(f"\nRemediation:\n  {f['remediation']}")
    print(f"\nReference:\n  {f['reference']}")
    print()


if __name__ == "__main__":
    findings = enrich_findings()
    print(f"\n{len(findings)} finding(s) requiring attention:\n")
    for f in findings:
        print_finding(f)