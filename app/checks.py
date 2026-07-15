import sqlite3
import json
from datetime import datetime, timezone
from database import DB_PATH


def get_resources(cursor, resource_type):
    cursor.execute(
        "SELECT resource_id, raw_data FROM resources WHERE resource_type = ?",
        (resource_type,)
    )
    return [(row[0], json.loads(row[1])) for row in cursor.fetchall()]


def check_root_mfa(cursor):
    return [{
        "check_id": "CIS-1.5",
        "resource_id": "root-account",
        "status": "NOT_APPLICABLE",
        "reason": "Root account MFA status is not emulated by moto. Requires real AWS account."
    }]


def check_s3_public_buckets(cursor):
    results = []
    for bucket_name, data in get_resources(cursor, "s3_bucket"):
        public_access_block = data.get("public_access_block")
        if public_access_block is None:
            status, reason = "FAIL", "No public access block configuration found - bucket may be publicly accessible."
        else:
            config = public_access_block.get("PublicAccessBlockConfiguration", {})
            all_blocked = all([
                config.get("BlockPublicAcls", False),
                config.get("IgnorePublicAcls", False),
                config.get("BlockPublicPolicy", False),
                config.get("RestrictPublicBuckets", False)
            ])
            status = "PASS" if all_blocked else "FAIL"
            reason = "All public access blocked." if all_blocked else "Public access block is incomplete."
        results.append({"check_id": "CIS-2.1", "resource_id": bucket_name, "status": status, "reason": reason})
    return results


def check_open_ssh(cursor):
    results = []
    for sg_id, sg in get_resources(cursor, "security_group"):
        open_ssh_found = False
        for rule in sg.get("IpPermissions", []):
            from_port, to_port = rule.get("FromPort"), rule.get("ToPort")
            if from_port is not None and to_port is not None and from_port <= 22 <= to_port:
                for ip_range in rule.get("IpRanges", []):
                    if ip_range.get("CidrIp") == "0.0.0.0/0":
                        open_ssh_found = True
        status = "FAIL" if open_ssh_found else "PASS"
        reason = "SSH (port 22) is open to the internet (0.0.0.0/0)." if open_ssh_found else "SSH is not open to 0.0.0.0/0."
        results.append({"check_id": "CIS-4.1", "resource_id": sg_id, "status": status, "reason": reason})
    return results


def check_old_access_keys(cursor):
    results = []
    for username, data in get_resources(cursor, "iam_user"):
        for key in data.get("access_keys", []):
            create_date_str = key.get("CreateDate")
            key_id = key.get("AccessKeyId")
            if create_date_str:
                create_date = datetime.fromisoformat(create_date_str.replace("Z", "+00:00")) if isinstance(create_date_str, str) else create_date_str
                if create_date.tzinfo is None:
                    create_date = create_date.replace(tzinfo=timezone.utc)
                age_days = (datetime.now(timezone.utc) - create_date).days
            else:
                age_days = 0
            status = "FAIL" if age_days > 90 else "PASS"
            reason = f"Access key is {age_days} days old." if age_days > 90 else f"Access key is {age_days} days old (within limit)."
            results.append({"check_id": "CIS-1.14", "resource_id": f"{username}/{key_id}", "status": status, "reason": reason})
    return results


def check_direct_admin_access(cursor):
    results = []
    for username, data in get_resources(cursor, "iam_user"):
        attached_policies = data.get("attached_policies", [])
        has_admin = any(policy.get("PolicyName") == "AdministratorAccess" for policy in attached_policies)
        status = "FAIL" if has_admin else "PASS"
        reason = "AdministratorAccess is attached directly to this user." if has_admin else "No direct AdministratorAccess policy found."
        results.append({"check_id": "CIS-1.16", "resource_id": username, "status": status, "reason": reason})
    return results


def check_s3_versioning(cursor):
    results = []
    for bucket_name, data in get_resources(cursor, "s3_bucket"):
        status = "PASS" if data.get("versioning_status") == "Enabled" else "FAIL"
        reason = "Versioning is enabled." if status == "PASS" else "Versioning is not enabled - accidental deletions/overwrites are unrecoverable."
        results.append({"check_id": "CIS-2.2", "resource_id": bucket_name, "status": status, "reason": reason})
    return results


def check_s3_encryption(cursor):
    results = []
    for bucket_name, data in get_resources(cursor, "s3_bucket"):
        status = "PASS" if data.get("encryption") else "FAIL"
        reason = "Server-side encryption is configured." if status == "PASS" else "No server-side encryption configured - data at rest is unencrypted."
        results.append({"check_id": "CIS-2.1.1", "resource_id": bucket_name, "status": status, "reason": reason})
    return results


def check_s3_wildcard_policy(cursor):
    results = []
    for bucket_name, data in get_resources(cursor, "s3_bucket"):
        policy = data.get("bucket_policy")
        has_wildcard = False
        if policy:
            for statement in policy.get("Statement", []):
                principal = statement.get("Principal")
                if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
                    has_wildcard = True
        status = "FAIL" if has_wildcard else "PASS"
        reason = "Bucket policy grants access to Principal: * (anyone)." if has_wildcard else "No wildcard principal found in bucket policy."
        results.append({"check_id": "CIS-2.1.2", "resource_id": bucket_name, "status": status, "reason": reason})
    return results


def check_open_rdp(cursor):
    results = []
    for sg_id, sg in get_resources(cursor, "security_group"):
        open_rdp = False
        for rule in sg.get("IpPermissions", []):
            from_port, to_port = rule.get("FromPort"), rule.get("ToPort")
            if from_port is not None and to_port is not None and from_port <= 3389 <= to_port:
                for ip_range in rule.get("IpRanges", []):
                    if ip_range.get("CidrIp") == "0.0.0.0/0":
                        open_rdp = True
        status = "FAIL" if open_rdp else "PASS"
        reason = "RDP (port 3389) is open to the internet (0.0.0.0/0)." if open_rdp else "RDP is not open to 0.0.0.0/0."
        results.append({"check_id": "CIS-4.2", "resource_id": sg_id, "status": status, "reason": reason})
    return results


def check_all_traffic_open(cursor):
    results = []
    for sg_id, sg in get_resources(cursor, "security_group"):
        all_open = False
        for rule in sg.get("IpPermissions", []):
            if rule.get("IpProtocol") == "-1":
                for ip_range in rule.get("IpRanges", []):
                    if ip_range.get("CidrIp") == "0.0.0.0/0":
                        all_open = True
        status = "FAIL" if all_open else "PASS"
        reason = "ALL traffic (all ports/protocols) is open to the internet." if all_open else "No unrestricted all-traffic rule found."
        results.append({"check_id": "CIS-4.3", "resource_id": sg_id, "status": status, "reason": reason})
    return results


def check_password_policy(cursor):
    results = []
    for resource_id, data in get_resources(cursor, "password_policy"):
        policy = data.get("policy")
        if not policy:
            status, reason = "FAIL", "No account password policy is configured."
        else:
            min_length = policy.get("MinimumPasswordLength", 0)
            status = "PASS" if min_length >= 14 else "FAIL"
            reason = f"Minimum password length is {min_length} (meets 14-char best practice)." if status == "PASS" else f"Minimum password length is {min_length}, below recommended 14 characters."
        results.append({"check_id": "CIS-1.8", "resource_id": "account", "status": status, "reason": reason})
    return results


def check_console_no_mfa(cursor):
    results = []
    for username, data in get_resources(cursor, "iam_user"):
        has_console = data.get("has_console_access", False)
        mfa_devices = data.get("mfa_devices", [])
        if has_console and not mfa_devices:
            status, reason = "FAIL", "User has console (password) access but no MFA device registered."
        else:
            status, reason = "PASS", "No console access without MFA."
        results.append({"check_id": "CIS-1.10", "resource_id": username, "status": status, "reason": reason})
    return results


def check_inline_policies(cursor):
    results = []
    for username, data in get_resources(cursor, "iam_user"):
        inline_policies = data.get("inline_policy_names", [])
        status = "FAIL" if inline_policies else "PASS"
        reason = f"User has {len(inline_policies)} inline polic(ies) - harder to audit than managed policies." if status == "FAIL" else "No inline policies attached."
        results.append({"check_id": "CIS-1.15", "resource_id": username, "status": status, "reason": reason})
    return results


def check_unused_access_keys(cursor):
    results = []
    for username, data in get_resources(cursor, "iam_user"):
        for key in data.get("access_keys", []):
            status_field = key.get("Status", "Active")
            key_id = key.get("AccessKeyId")
            status = "FAIL" if status_field == "Active" else "PASS"
            reason = "Active access key - verify it is still in use (recommend get_access_key_last_used in production)." if status == "FAIL" else "Key is inactive."
            results.append({"check_id": "CIS-1.12", "resource_id": f"{username}/{key_id}", "status": status, "reason": reason})
    return results


def check_public_ec2_instances(cursor):
    results = []
    sg_lookup = {sg_id: sg for sg_id, sg in get_resources(cursor, "security_group")}
    for instance_id, instance in get_resources(cursor, "ec2_instance"):
        has_public_ip = bool(instance.get("PublicIpAddress"))
        instance_sg_ids = [sg["GroupId"] for sg in instance.get("SecurityGroups", [])]
        is_wide_open = False
        for sg_id in instance_sg_ids:
            sg = sg_lookup.get(sg_id, {})
            for rule in sg.get("IpPermissions", []):
                if rule.get("IpProtocol") == "-1":
                    for ip_range in rule.get("IpRanges", []):
                        if ip_range.get("CidrIp") == "0.0.0.0/0":
                            is_wide_open = True
        if has_public_ip and is_wide_open:
            status, reason = "FAIL", "Instance has a public IP and is attached to a security group allowing all traffic from the internet."
        elif has_public_ip:
            status, reason = "PASS", "Instance has a public IP but security groups appear restrictive."
        else:
            status, reason = "PASS", "Instance has no public IP."
        results.append({"check_id": "CIS-4.4", "resource_id": instance_id, "status": status, "reason": reason})
    return results


def run_all_checks():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    all_results = []
    all_results.extend(check_root_mfa(cursor))
    all_results.extend(check_s3_public_buckets(cursor))
    all_results.extend(check_open_ssh(cursor))
    all_results.extend(check_old_access_keys(cursor))
    all_results.extend(check_direct_admin_access(cursor))
    all_results.extend(check_s3_versioning(cursor))
    all_results.extend(check_s3_encryption(cursor))
    all_results.extend(check_s3_wildcard_policy(cursor))
    all_results.extend(check_open_rdp(cursor))
    all_results.extend(check_all_traffic_open(cursor))
    all_results.extend(check_password_policy(cursor))
    all_results.extend(check_console_no_mfa(cursor))
    all_results.extend(check_inline_policies(cursor))
    all_results.extend(check_unused_access_keys(cursor))
    all_results.extend(check_public_ec2_instances(cursor))

    conn.close()
    return all_results


if __name__ == "__main__":
    results = run_all_checks()
    print(f"\n{'CHECK ID':<10} {'RESOURCE':<35} {'STATUS':<10} REASON")
    print("-" * 100)
    for r in results:
        print(f"{r['check_id']:<10} {r['resource_id']:<35} {r['status']:<10} {r['reason']}")

    fail_count = sum(1 for r in results if r['status'] == 'FAIL')
    pass_count = sum(1 for r in results if r['status'] == 'PASS')
    print(f"\nSummary: {pass_count} PASS, {fail_count} FAIL, {len(results) - pass_count - fail_count} other")