import boto3
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from moto import mock_aws
from database import DB_PATH, init_db, clear_resources
from database import DB_PATH, init_db


def save_resource(cursor, resource_type, resource_id, raw_data):
    cursor.execute(
        """
        INSERT INTO resources (resource_type, resource_id, raw_data, scanned_at)
        VALUES (?, ?, ?, ?)
        """,
        (resource_type, resource_id, json.dumps(raw_data, default=str), datetime.now(timezone.utc).isoformat())
    )


def collect_iam_users(cursor, iam_client):
    print("Collecting IAM users...")
    users = iam_client.list_users()["Users"]
    for user in users:
        username = user["UserName"]

        attached_policies = iam_client.list_attached_user_policies(UserName=username)["AttachedPolicies"]
        access_keys = iam_client.list_access_keys(UserName=username)["AccessKeyMetadata"]

        # NEW: inline policies (check #13)
        inline_policy_names = iam_client.list_user_policies(UserName=username)["PolicyNames"]

        # NEW: login profile = console access (check #12)
        has_console_access = False
        try:
            iam_client.get_login_profile(UserName=username)
            has_console_access = True
        except iam_client.exceptions.NoSuchEntityException:
            has_console_access = False

        # NEW: MFA devices attached to user (check #12)
        mfa_devices = iam_client.list_mfa_devices(UserName=username)["MFADevices"]

        user_data = {
            "user": user,
            "attached_policies": attached_policies,
            "access_keys": access_keys,
            "inline_policy_names": inline_policy_names,
            "has_console_access": has_console_access,
            "mfa_devices": mfa_devices
        }
        save_resource(cursor, "iam_user", username, user_data)
    print(f"  -> {len(users)} IAM user(s) collected.")


def collect_password_policy(cursor, iam_client):
    print("Collecting IAM password policy...")
    try:
        policy = iam_client.get_account_password_policy()["PasswordPolicy"]
    except iam_client.exceptions.NoSuchEntityException:
        policy = None  # no password policy set at all

    save_resource(cursor, "password_policy", "account", {"policy": policy})
    print("  -> Password policy collected.")


def collect_s3_buckets(cursor, s3_client):
    print("Collecting S3 buckets...")
    buckets = s3_client.list_buckets()["Buckets"]
    for bucket in buckets:
        bucket_name = bucket["Name"]

        try:
            public_access_block = s3_client.get_public_access_block(Bucket=bucket_name)
        except s3_client.exceptions.ClientError:
            public_access_block = None

        # NEW: versioning status (check #6)
        versioning = s3_client.get_bucket_versioning(Bucket=bucket_name)
        versioning_status = versioning.get("Status", "Disabled")

        # NEW: encryption config (check #7)
        try:
            encryption = s3_client.get_bucket_encryption(Bucket=bucket_name)
        except s3_client.exceptions.ClientError:
            encryption = None

        # NEW: bucket policy (check #8)
        try:
            policy_response = s3_client.get_bucket_policy(Bucket=bucket_name)
            bucket_policy = json.loads(policy_response["Policy"])
        except s3_client.exceptions.ClientError:
            bucket_policy = None

        bucket_data = {
            "bucket": bucket,
            "public_access_block": public_access_block,
            "versioning_status": versioning_status,
            "encryption": encryption,
            "bucket_policy": bucket_policy
        }
        save_resource(cursor, "s3_bucket", bucket_name, bucket_data)
    print(f"  -> {len(buckets)} S3 bucket(s) collected.")


def collect_security_groups(cursor, ec2_client):
    print("Collecting EC2 security groups...")
    security_groups = ec2_client.describe_security_groups()["SecurityGroups"]
    for sg in security_groups:
        sg_id = sg["GroupId"]
        save_resource(cursor, "security_group", sg_id, sg)
    print(f"  -> {len(security_groups)} security group(s) collected.")


def collect_ec2_instances(cursor, ec2_client):
    print("Collecting EC2 instances...")
    reservations = ec2_client.describe_instances()["Reservations"]
    count = 0
    for reservation in reservations:
        for instance in reservation["Instances"]:
            instance_id = instance["InstanceId"]
            save_resource(cursor, "ec2_instance", instance_id, instance)
            count += 1
    print(f"  -> {count} EC2 instance(s) collected.")


@mock_aws
def run_collector():
    """Runs the full collection cycle against a mocked AWS environment."""
    init_db()
    clear_resources()
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    region = "ap-south-1"
    iam_client = boto3.client("iam", region_name=region)
    s3_client = boto3.client("s3", region_name=region)
    ec2_client = boto3.client("ec2", region_name=region)

    # ============================================
    # FAKE RESOURCE SETUP (simulates a real AWS account with mixed good/bad config)
    # ============================================

    # --- IAM: one user with bad config (admin access, old key, inline policy, console+no MFA) ---
    iam_client.create_user(UserName="test-admin")
    key_response = iam_client.create_access_key(UserName="test-admin")
    admin_policy = iam_client.create_policy(
        PolicyName="AdministratorAccess",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
        })
    )
    iam_client.attach_user_policy(
        UserName="test-admin",
        PolicyArn=admin_policy["Policy"]["Arn"]
    )
    iam_client.put_user_policy(
        UserName="test-admin",
        PolicyName="test-inline-policy",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
        })
    )
    iam_client.create_login_profile(UserName="test-admin", Password="TempPassword123!")
    # No MFA device added -> triggers check #12 (console access, no MFA)

    # --- IAM: a second, clean user for contrast (no admin, no console access) ---
    iam_client.create_user(UserName="test-readonly")

    # NOTE: password policy intentionally left unset -> triggers check #11

    # --- S3: insecure bucket (no versioning, no encryption, public, wildcard policy) ---
    s3_client.create_bucket(
        Bucket="cloudsentinel-demo-bucket",
        CreateBucketConfiguration={"LocationConstraint": region}
    )
    s3_client.put_bucket_policy(
        Bucket="cloudsentinel-demo-bucket",
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::cloudsentinel-demo-bucket/*"
            }]
        })
    )

    # --- S3: a secure bucket for contrast (versioned, encrypted) ---
    s3_client.create_bucket(
        Bucket="cloudsentinel-secure-bucket",
        CreateBucketConfiguration={"LocationConstraint": region}
    )
    s3_client.put_bucket_versioning(
        Bucket="cloudsentinel-secure-bucket",
        VersioningConfiguration={"Status": "Enabled"}
    )
    s3_client.put_bucket_encryption(
        Bucket="cloudsentinel-secure-bucket",
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        }
    )

    # --- EC2: insecure security group (SSH + RDP + all-traffic open to internet) ---
    sg_response = ec2_client.create_security_group(
        GroupName="test-insecure-sg",
        Description="Intentionally insecure test security group"
    )
    insecure_sg_id = sg_response["GroupId"]
    ec2_client.authorize_security_group_ingress(
        GroupId=insecure_sg_id,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},  # all traffic, all ports
        ]
    )

    # --- EC2: a secure security group for contrast ---
    ec2_client.create_security_group(
        GroupName="test-secure-sg",
        Description="Locked-down test security group"
    )

    # --- EC2: an instance with a public IP, using the insecure security group ---
    ec2_client.run_instances(
        ImageId="ami-12345678",
        MinCount=1,
        MaxCount=1,
        InstanceType="t2.micro",
        SecurityGroupIds=[insecure_sg_id]
    )

    # ============================================
    # END FAKE SETUP - collection begins below
    # ============================================

    collect_iam_users(cursor, iam_client)
    collect_password_policy(cursor, iam_client)
    collect_s3_buckets(cursor, s3_client)
    collect_security_groups(cursor, ec2_client)
    collect_ec2_instances(cursor, ec2_client)

    conn.commit()
    conn.close()
    print("\nCollection complete. Data saved to", DB_PATH)


if __name__ == "__main__":
    run_collector()