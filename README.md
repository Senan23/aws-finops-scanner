# AWS FinOps Scanner

A Python tool that finds common sources of AWS waste and governance drift:

- Idle EC2 instances
- Unattached EBS volumes
- Old EBS snapshots
- Untagged resources

The scanner is **human-in-the-loop**: it reports findings with evidence and
estimated monthly cost, and never deletes or modifies anything.

## Usage

```bash
pip install boto3
python scanner.py --profile my-profile --regions us-east-1 eu-west-1
python scanner.py --role-arn arn:aws:iam::123456789012:role/FinOpsReadOnly --regions us-east-1
```

Output is JSON, suitable for piping into a ticket or dashboard.

## Design notes

- **Concurrency:** regions are scanned in parallel with `ThreadPoolExecutor`.
  The work is I/O-bound (AWS API calls), so the GIL is not the bottleneck.
- **Pagination:** list APIs are consumed through boto3 paginators where
  available, so large accounts are not silently truncated.
- **Retries:** transient throttling is retried with exponential backoff and
  jitter.
- **Cost attribution:** every finding carries an estimated monthly cost so
  findings can be ranked by impact, not just counted.
- **Read-only IAM:** the scanner only needs read/describe permissions; assume
  a read-only role with `--role-arn` for cross-account scans.

## Tests

```bash
pytest
```
