"""Offline diff of two IAM policy documents, for learning permission-review basics.

Compares an old and a new policy JSON file and reports which permissions were
added or removed, flagging wildcard grants and known privilege-escalation
actions. It never calls AWS; it reads two files you give it.

This is an educational review aid, not an IAM analyzer or a safety check.
"""
import argparse
import json
import sys

ESCALATION_ACTIONS = {
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:passrole",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:putgrouppolicy",
    "iam:createaccesskey",
    "iam:createuser",
    "iam:createpolicy",
    "iam:addusertogroup",
    "iam:updateroleassumerolepolicy",
    "iam:updateassumerolepolicy",
    "sts:assumerole",
}

HIGH = "high"
MEDIUM = "medium"
LOW = "low"


def as_list(value):
    """Normalize a policy field that may be a string or a list."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return list(value)


def load_statements(path):
    """Load a policy file and return its statement list."""
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    statements = document.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        raise ValueError("%s: policy has no Statement list" % path)
    return statements


def allow_pairs(statements):
    """Return the set of (action, resource) pairs granted by Allow statements.

    Deny statements are ignored: this tool reviews what a policy grants, not
    how denies interact with other policies.
    """
    pairs = set()
    for statement in statements:
        if str(statement.get("Effect", "")).lower() != "allow":
            continue
        resources = as_list(statement.get("Resource")) or ["*"]
        for action in as_list(statement.get("Action")):
            for resource in resources:
                pairs.add((action.lower(), resource))
    return pairs


def count_denies(statements):
    return sum(1 for s in statements
               if str(s.get("Effect", "")).lower() == "deny")


def is_wildcard_action(action):
    return "*" in action


def severity_for(action, resource):
    if is_wildcard_action(action) or action in ESCALATION_ACTIONS:
        return HIGH
    if resource == "*":
        return MEDIUM
    return LOW


def compare(old_statements, new_statements):
    """Compare two statement lists and return a report dict."""
    old_pairs = allow_pairs(old_statements)
    new_pairs = allow_pairs(new_statements)
    added = sorted(new_pairs - old_pairs)
    removed = sorted(old_pairs - new_pairs)
    findings = []
    for action, resource in added:
        severity = severity_for(action, resource)
        if is_wildcard_action(action):
            kind = "wildcard-action-added"
        elif action in ESCALATION_ACTIONS:
            kind = "privilege-escalation-action-added"
        elif resource == "*":
            kind = "broad-resource-added"
        else:
            kind = "permission-added"
        findings.append({
            "type": kind,
            "severity": severity,
            "detail": "%s on %s" % (action, resource),
        })
    for action, resource in removed:
        findings.append({
            "type": "permission-removed",
            "severity": LOW,
            "detail": "%s on %s" % (action, resource),
        })
    return {
        "added": [{"action": a, "resource": r} for a, r in added],
        "removed": [{"action": a, "resource": r} for a, r in removed],
        "findings": findings,
        "skipped_deny_statements": count_denies(new_statements),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", help="policy JSON before the change")
    parser.add_argument("new", help="policy JSON after the change")
    args = parser.parse_args(argv)
    try:
        old_statements = load_statements(args.old)
        new_statements = load_statements(args.new)
    except (OSError, ValueError) as error:
        sys.stderr.write("error: %s\n" % error)
        return 2
    report = compare(old_statements, new_statements)
    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    has_high = any(f["severity"] == HIGH for f in report["findings"])
    return 1 if has_high else 0


if __name__ == "__main__":
    sys.exit(main())
