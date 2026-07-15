"""
Validation script: proves CloudSentinel correctly detects a misconfiguration
and correctly clears it once fixed - the "before/after" proof for CIS-2.1
(S3 bucket is publicly readable).
"""
import boto3
from moto import mock_aws
from checks import check_s3_public_buckets
from database import DB_PATH, init_db, clear_resources
import sqlite3
from collector import save_resource


@mock_aws
def validate_s3_public_check():
    region = "ap-south-1"
    s3_client = boto3.client("s3", region_name=region)

    init_db()
    clear_resources()
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    bucket_name = "validation-test-bucket"
    s3_client.create_bucket(
        Bucket=bucket_name,
        CreateBucketConfiguration={"LocationConstraint": region}
    )

    # --- BEFORE: no public access block set (insecure) ---
    print("=" * 60)
    print("BEFORE FIX: bucket has no public access block configured")
    print("=" * 60)
    save_resource(cursor, "s3_bucket", bucket_name, {
        "bucket": {"Name": bucket_name},
        "public_access_block": None
    })
    conn.commit()

    results_before = check_s3_public_buckets(cursor)
    for r in results_before:
        if r["resource_id"] == bucket_name:
            print(f"Check result: {r['status']} - {r['reason']}")

    # --- Apply the fix ---
    print("\nApplying fix: put_public_access_block...")
    s3_client.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True
        }
    )

    # --- AFTER: re-collect and re-check ---
    print("\n" + "=" * 60)
    print("AFTER FIX: bucket now has public access fully blocked")
    print("=" * 60)

    clear_resources()
    public_access_block = s3_client.get_public_access_block(Bucket=bucket_name)
    save_resource(cursor, "s3_bucket", bucket_name, {
        "bucket": {"Name": bucket_name},
        "public_access_block": public_access_block
    })
    conn.commit()

    results_after = check_s3_public_buckets(cursor)
    for r in results_after:
        if r["resource_id"] == bucket_name:
            print(f"Check result: {r['status']} - {r['reason']}")

    conn.close()

    print("\n" + "=" * 60)
    print("VALIDATION SUMMARY")
    print("=" * 60)
    before_status = next(r["status"] for r in results_before if r["resource_id"] == bucket_name)
    after_status = next(r["status"] for r in results_after if r["resource_id"] == bucket_name)
    if before_status == "FAIL" and after_status == "PASS":
        print("PASS: CloudSentinel correctly detected the misconfiguration and correctly")
        print("      confirmed remediation after the fix was applied.")
    else:
        print("UNEXPECTED RESULT - review check logic.")


if __name__ == "__main__":
    validate_s3_public_check()