# ---------------------------------------------------------
# CloudGuard-OAP AWS Policy Engine
# Supports EC2 policies + real S3 policies
# ---------------------------------------------------------

import json
from pathlib import Path


BASE_DIR = Path(__file__).parent


EC2_POLICY_FILE = (
    BASE_DIR
    / "policies"
    / "aws"
    / "ec2.instance.modify.v1.json"
)


S3_POLICY_FILE = (
    BASE_DIR
    / "policies"
    / "aws"
    / "s3.object.access.v1.json"
)


def load_policy(policy_file: Path) -> dict:

    return json.loads(
        policy_file.read_text()
    )


def evaluate_aws_action(
    action: str,
    resource: str
) -> dict:

    # =====================================================
    # S3 POLICY
    # =====================================================

    if action.startswith("s3."):

        if not S3_POLICY_FILE.exists():

            return {
                "allow": False,
                "approval_required": False,
                "decision": "DENY",
                "code": "oap.policy_missing",
                "message": (
                    "S3 policy file is missing."
                ),
                "action": action,
                "resource": resource,
                "execution": "NOT_EXECUTED"
            }

        policy = load_policy(
            S3_POLICY_FILE
        )

    # =====================================================
    # EXISTING EC2 POLICY
    # =====================================================

    else:

        if not EC2_POLICY_FILE.exists():

            return {
                "allow": False,
                "approval_required": False,
                "decision": "DENY",
                "code": "oap.policy_missing",
                "message": (
                    "AWS EC2 policy file is missing."
                ),
                "action": action,
                "resource": resource,
                "execution": "NOT_EXECUTED"
            }

        policy = load_policy(
            EC2_POLICY_FILE
        )

    limits = policy["limits"]

    # =====================================================
    # 1. ALLOWED ACTION
    # =====================================================

    if action in limits["allowed_actions"]:

        return {
            "allow": True,
            "approval_required": False,
            "decision": "ALLOW",
            "code": "oap.allowed",
            "message": (
                f"AWS action '{action}' is allowed."
            ),
            "action": action,
            "resource": resource,
            "execution": (
                "REAL"
                if action.startswith("s3.")
                else "SIMULATED"
            )
        }

    # =====================================================
    # 2. HUMAN APPROVAL REQUIRED
    # =====================================================

    if action in limits["approval_required_actions"]:

        return {
            "allow": False,
            "approval_required": True,
            "decision": "HUMAN_APPROVAL",
            "code": "oap.human_approval_required",
            "message": (
                f"AWS action '{action}' "
                "requires human approval."
            ),
            "action": action,
            "resource": resource,
            "execution": (
                "REAL"
                if action.startswith("s3.")
                else "SIMULATED"
            )
        }

    # =====================================================
    # 3. BLOCKED ACTION
    # =====================================================

    if action in limits["blocked_actions"]:

        return {
            "allow": False,
            "approval_required": False,
            "decision": "DENY",
            "code": "oap.aws_action_blocked",
            "message": (
                f"AWS action '{action}' "
                "is blocked by CloudGuard."
            ),
            "action": action,
            "resource": resource,
            "execution": "NOT_EXECUTED"
        }

    # =====================================================
    # 4. UNKNOWN ACTION
    # =====================================================

    return {
        "allow": False,
        "approval_required": False,
        "decision": "DENY",
        "code": "oap.aws_action_not_allowed",
        "message": (
            f"AWS action '{action}' "
            "is not allowed by policy."
        ),
        "action": action,
        "resource": resource,
        "execution": "NOT_EXECUTED"
    }