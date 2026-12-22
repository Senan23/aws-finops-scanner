import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scanner import estimate_ebs_monthly, estimate_snapshot_monthly, missing_tags


def test_missing_tags_all_present():
    tags = [{"Key": "Owner", "Value": "team"}, {"Key": "Environment", "Value": "prod"}, {"Key": "CostCenter", "Value": "cc-1"}]
    assert missing_tags(tags) == []


def test_missing_tags_detects_absent_and_empty():
    tags = [{"Key": "Owner", "Value": ""}]
    assert missing_tags(tags) == ["Owner", "Environment", "CostCenter"]
    assert missing_tags(None) == ["Owner", "Environment", "CostCenter"]


def test_estimates_positive():
    assert estimate_ebs_monthly(100) > 0
    assert estimate_snapshot_monthly(100) > 0
    assert estimate_ebs_monthly(0) == 0
