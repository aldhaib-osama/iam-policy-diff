# iam-policy-diff

Offline diff of two IAM policy documents, for learning permission-review basics.

You give it a policy JSON file before a change and the same policy after the change. It reports which permissions were added and which were removed, and flags the additions that deserve a second look: wildcard actions, grants on `*` resources, and known privilege-escalation actions such as `iam:PassRole` or `iam:CreatePolicyVersion`.

## What it is

- An offline educational reviewer. It reads two JSON files and prints a report.
- A way to make permission changes visible in a code review, the way you would review any other diff.

## What it is NOT

- Not an IAM analyzer. It does not resolve `NotAction`, conditions, groups, boundaries, SCPs, or which identity a policy is attached to.
- Not a risk score. The escalation list is a short, opinionated starting set, not a complete catalogue.
- It never calls AWS; it reads files you give it.

## Usage

```
python iam_policy_diff.py old-policy.json new-policy.json
```

`old-policy.json` and `new-policy.json` are fictional and intentionally bad on the new side, so you can see every finding type. Exit code is 1 when any high-severity finding exists, 0 otherwise, so it can sit in a pipeline in front of `aws iam put-role-policy`.

## Output

```json
{
  "added": [{"action": "s3:*", "resource": "*"}],
  "removed": [],
  "findings": [{"type": "wildcard-action-added", "severity": "high",
                "detail": "s3:* on *"}],
  "skipped_deny_statements": 1
}
```

`Deny` statements are counted but not evaluated, because this tool reviews what a policy grants on its own.

## Tests

```
python -m unittest -v
```

[VERIFY: run the tests yourself before citing the count in an interview.]

## Provenance

Initial code was AI-assisted. [TO FILL: Dahab's own review notes.]
