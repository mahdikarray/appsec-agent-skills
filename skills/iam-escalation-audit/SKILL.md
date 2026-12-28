---
name: iam-escalation-audit
description: Audit AWS/cloud IAM policies, Terraform IAM modules, and RBAC definitions for privilege-escalation paths (wildcard actions/resources, unconstrained iam:PassRole, open STS AssumeRole trust policies, and IAM mutation permissions). Use when reviewing cloud policies, IaC PRs, service roles, or CI/CD deploy permissions.
---

# IAM Privilege-Escalation Audit

Review IAM JSON policies, CloudFormation/SAM YAML, and Terraform HCL for direct and transitive privilege-escalation vectors before shipping.

## Rules Covered

| Rule ID | Severity | CWE | Check |
| :--- | :--- | :--- | :--- |
| `IAM-001` | Critical | CWE-269 | Wildcard `"Action": "*"` paired with `"Resource": "*"` (or Terraform equivalent) |
| `IAM-002` | High | CWE-269 | `iam:PassRole` on wildcard `"Resource": "*"` without service/role scoping |
| `IAM-003` | High | CWE-284 | `sts:AssumeRole` trust policy with `"Principal": "*"` and no `Condition` |
| `IAM-004` | High | CWE-269 | Direct IAM policy mutation actions (`PutRolePolicy`, `AttachRolePolicy`, `CreatePolicyVersion`, etc.) on `"Resource": "*"` |

## Audit Workflow

1. **Map trust boundaries first.** Separate human roles, CI/CD deploy roles, and runtime workload roles. Inspect every `AssumeRolePolicyDocument` for cross-account principals, missing `sts:ExternalId`, or overly broad OIDC `sub` claims (e.g., `repo:org/*`).
2. **Check transitive escalation chains.** Flag principals that can both:
   - Pass a more privileged role (`iam:PassRole`) AND launch compute (`lambda:CreateFunction`, `ecs:RunTask`, `ec2:RunInstances`, `glue:CreateJob`).
   - Mutate inline/managed policies or default policy versions (`iam:PutRolePolicy`, `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion`, `iam:AttachUserPolicy`).
   - Modify trust policies (`iam:UpdateAssumeRolePolicy`) on privileged roles.
3. **Verify guardrails.** Confirm CI/CD and platform roles attach **permission boundaries** and restrict `iam:PassedToService`, regions, and resource tags via `Condition` blocks.
4. **Run the deterministic verifier:**
   ```bash
   npx appsec-agent-skills scan <path> --skill iam-escalation-audit --fail-on high
   ```

## Remediation Patterns

- Replace `"Action": "*"` and `"Resource": "*"` with explicit actions and ARN prefixes scoped to account, region, and service name.
- Restrict `iam:PassRole` to specific role ARNs and require `Condition.StringEquals["iam:PassedToService"]`.
- Lock OIDC/federated trust policies with exact `aud` and `sub` string conditions (never wildcard `"Principal": "*"` without a condition).
- Add explicit `Deny` statements in SCPs or permission boundaries to block removing the boundary itself.

## False-Positive Notes

- Read-only `Describe*` / `List*` actions that AWS requires on `"Resource": "*"` do not trigger `IAM-001`.
- Documented break-glass policies can suppress a single reviewed line using `# appsec-ignore: IAM-001` (YAML/TF) or a ticket reference in PR review notes.
