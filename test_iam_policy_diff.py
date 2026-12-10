import json
import os
import tempfile
import unittest

from iam_policy_diff import (
    allow_pairs,
    compare,
    is_wildcard_action,
    load_statements,
    severity_for,
)

ALLOW_S3_READ = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject",
         "Resource": "arn:aws:s3:::reports/*"},
    ],
}


def statements(*items):
    return [{"Effect": "Allow", "Action": a, "Resource": r} for a, r in items]


class NormalizationTests(unittest.TestCase):
    def test_string_action_and_resource_become_pairs(self):
        pairs = allow_pairs(statements(("s3:GetObject", "arn:aws:s3:::b/*")))
        self.assertEqual(pairs, {("s3:getobject", "arn:aws:s3:::b/*")})

    def test_list_action_and_resource_expand(self):
        policy = [{"Effect": "Allow",
                   "Action": ["s3:GetObject", "s3:PutObject"],
                   "Resource": ["arn:aws:s3:::a/*", "arn:aws:s3:::b/*"]}]
        self.assertEqual(len(allow_pairs(policy)), 4)

    def test_deny_statements_ignored(self):
        policy = [{"Effect": "Deny", "Action": "s3:*", "Resource": "*"}]
        self.assertEqual(allow_pairs(policy), set())

    def test_missing_resource_defaults_to_star(self):
        policy = [{"Effect": "Allow", "Action": "ec2:DescribeInstances"}]
        self.assertEqual(allow_pairs(policy), {("ec2:describeinstances", "*")})


class SeverityTests(unittest.TestCase):
    def test_wildcard_action_is_high(self):
        self.assertEqual(severity_for("s3:*", "arn:aws:s3:::b/*"), "high")
        self.assertEqual(severity_for("*", "*"), "high")

    def test_escalation_action_is_high(self):
        self.assertEqual(severity_for("iam:passrole", "arn:aws:iam::1:role/x"),
                         "high")

    def test_star_resource_without_wildcard_is_medium(self):
        self.assertEqual(severity_for("s3:getobject", "*"), "medium")

    def test_scoped_permission_is_low(self):
        self.assertEqual(severity_for("s3:getobject", "arn:aws:s3:::b/x"), "low")

    def test_wildcard_detection(self):
        self.assertTrue(is_wildcard_action("s3:*"))
        self.assertFalse(is_wildcard_action("s3:getobject"))


class CompareTests(unittest.TestCase):
    def test_added_permission_reported(self):
        old = statements(("s3:GetObject", "arn:aws:s3:::b/*"))
        new = statements(("s3:GetObject", "arn:aws:s3:::b/*"),
                         ("s3:PutObject", "arn:aws:s3:::b/*"))
        report = compare(old, new)
        self.assertEqual(report["added"],
                         [{"action": "s3:putobject",
                           "resource": "arn:aws:s3:::b/*"}])
        self.assertEqual(report["removed"], [])

    def test_removed_permission_reported_low(self):
        old = statements(("s3:GetObject", "arn:aws:s3:::b/*"),
                         ("s3:DeleteObject", "arn:aws:s3:::b/*"))
        new = statements(("s3:GetObject", "arn:aws:s3:::b/*"))
        report = compare(old, new)
        removed = [f for f in report["findings"]
                   if f["type"] == "permission-removed"]
        self.assertEqual(len(removed), 1)
        self.assertEqual(removed[0]["severity"], "low")

    def test_identical_policies_produce_no_findings(self):
        old = statements(("s3:GetObject", "arn:aws:s3:::b/*"))
        report = compare(old, list(old))
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["added"], [])

    def test_wildcard_addition_flagged_high(self):
        old = statements(("s3:GetObject", "arn:aws:s3:::b/*"))
        new = statements(("s3:GetObject", "arn:aws:s3:::b/*"),
                         ("s3:*", "*"))
        report = compare(old, new)
        wildcard = [f for f in report["findings"]
                    if f["type"] == "wildcard-action-added"]
        self.assertEqual(len(wildcard), 1)
        self.assertEqual(wildcard[0]["severity"], "high")

    def test_escalation_addition_flagged(self):
        old = statements(("ec2:DescribeInstances", "*"))
        new = statements(("ec2:DescribeInstances", "*"),
                         ("iam:PassRole", "arn:aws:iam::1:role/deploy"))
        report = compare(old, new)
        escalation = [f for f in report["findings"]
                      if f["type"] == "privilege-escalation-action-added"]
        self.assertEqual(len(escalation), 1)
        self.assertEqual(escalation[0]["severity"], "high")

    def test_deny_count_surfaced(self):
        new = [{"Effect": "Deny", "Action": "s3:*", "Resource": "*"},
               {"Effect": "Allow", "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::b/*"}]
        report = compare([], new)
        self.assertEqual(report["skipped_deny_statements"], 1)


class FileTests(unittest.TestCase):
    def test_load_statements_accepts_single_statement_object(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "policy.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump({"Statement": {"Effect": "Allow", "Action": "*",
                                         "Resource": "*"}}, handle)
            loaded = load_statements(path)
        self.assertEqual(len(loaded), 1)

    def test_load_statements_rejects_policy_without_statements(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "policy.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(ALLOW_S3_READ | {"Statement": "nope"}, handle)
            with self.assertRaises(ValueError):
                load_statements(path)


if __name__ == "__main__":
    unittest.main()
