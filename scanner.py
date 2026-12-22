"""AWS FinOps scanner: report idle/untagged resources, never delete."""
import argparse
import json
import random
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone

import boto3
from botocore.exceptions import ClientError

REQUIRED_TAGS = ("Owner", "Environment", "CostCenter")
# Rough monthly estimates (USD) used only to rank findings by impact.
EBS_GB_MONTH = 0.10
SNAPSHOT_GB_MONTH = 0.05
IDLE_INSTANCE_MONTH = 30.0


@dataclass
class Finding:
    region: str
    resource_type: str
    resource_id: str
    reason: str
    estimated_monthly_usd: float
    missing_tags: list = field(default_factory=list)


def missing_tags(tags):
    """Return required tags absent from a boto3-style tag list."""
    present = {t.get("Key") for t in (tags or []) if t.get("Value")}
    return [t for t in REQUIRED_TAGS if t not in present]


def estimate_ebs_monthly(size_gb):
    return round(size_gb * EBS_GB_MONTH, 2)


def estimate_snapshot_monthly(size_gb):
    return round(size_gb * SNAPSHOT_GB_MONTH, 2)


def with_retry(fn, attempts=4):
    """Exponential backoff with jitter for throttling/transient errors."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code not in ("Throttling", "RequestLimitExceeded", "ServiceUnavailable") or attempt == attempts - 1:
                raise
            time.sleep((2 ** attempt) + random.uniform(0, 1))


def scan_region(session, region, stale_snapshot_days=90):
    ec2 = session.client("ec2", region_name=region)
    findings = []
    paginator = ec2.get_paginator("describe_instances")
    for page in with_retry(lambda: list(paginator.paginate())):
        for reservation in page.get("Reservations", []):
            for inst in reservation.get("Instances", []):
                if inst.get("State", {}).get("Name") != "running":
                    continue
                absent = missing_tags(inst.get("Tags"))
                if absent:
                    findings.append(Finding(region, "ec2_instance", inst["InstanceId"], "untagged running instance", IDLE_INSTANCE_MONTH, absent))
    volumes = with_retry(lambda: ec2.describe_volumes(Filters=[{"Name": "status", "Values": ["available"]}]))
    for vol in volumes.get("Volumes", []):
        findings.append(Finding(region, "ebs_volume", vol["VolumeId"], "unattached EBS volume", estimate_ebs_monthly(vol.get("Size", 0)), missing_tags(vol.get("Tags"))))
    cutoff = datetime.now(timezone.utc) - timedelta(days=stale_snapshot_days)
    snaps = with_retry(lambda: ec2.describe_snapshots(OwnerIds=["self"]))
    for snap in snaps.get("Snapshots", []):
        if snap.get("StartTime") and snap["StartTime"] < cutoff:
            findings.append(Finding(region, "ebs_snapshot", snap["SnapshotId"], f"snapshot older than {stale_snapshot_days} days", estimate_snapshot_monthly(snap.get("VolumeSize", 0)), missing_tags(snap.get("Tags"))))
    return findings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile")
    parser.add_argument("--role-arn", help="Assume this (read-only) role before scanning")
    parser.add_argument("--regions", nargs="+", default=["us-east-1"])
    parser.add_argument("--stale-snapshot-days", type=int, default=90)
    args = parser.parse_args()
    session = boto3.Session(profile_name=args.profile)
    if args.role_arn:
        sts = session.client("sts")
        creds = sts.assume_role(RoleArn=args.role_arn, RoleSessionName="finops-scanner")["Credentials"]
        session = boto3.Session(aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"], aws_session_token=creds["SessionToken"])
    findings = []
    # I/O-bound API calls: threads help, the GIL is not the bottleneck.
    with ThreadPoolExecutor(max_workers=min(8, len(args.regions))) as pool:
        futures = {pool.submit(scan_region, session, r, args.stale_snapshot_days): r for r in args.regions}
        for future in as_completed(futures):
            findings.extend(future.result())
    findings.sort(key=lambda f: f.estimated_monthly_usd, reverse=True)
    print(json.dumps({"findings": [asdict(f) for f in findings], "estimated_monthly_usd": round(sum(f.estimated_monthly_usd for f in findings), 2)}, indent=2))


if __name__ == "__main__":
    main()
