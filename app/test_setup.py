from moto import mock_aws
import boto3

@mock_aws
def test_s3_connection():
    # Create a fake S3 client (moto intercepts this - no real AWS call)
    s3 = boto3.client('s3', region_name='ap-south-1')
    
    # Create a test bucket
    s3.create_bucket(
        Bucket='cloudsentinel-test-bucket',
        CreateBucketConfiguration={'LocationConstraint': 'ap-south-1'}
    )
    
    # List buckets to confirm it exists
    response = s3.list_buckets()
    bucket_names = [b['Name'] for b in response['Buckets']]
    
    print("Buckets found:", bucket_names)
    
    if 'cloudsentinel-test-bucket' in bucket_names:
        print("SUCCESS: moto + boto3 are working correctly.")
    else:
        print("FAILED: bucket not found.")

if __name__ == "__main__":
    test_s3_connection()