import json
from pathlib import Path


POLICY_FILE = (
    Path(__file__).parent
    / "policies"
    / "kubernetes"
    / "deployment.modify.v1.json"
)


def evaluate_kubernetes_action(
    action: str,
    resource: str
) -> dict:

    policy = json.loads(
        POLICY_FILE.read_text()
    )

    limits = policy["limits"]

    # ---------------------------------------------
    # ALLOWED ACTION
    # ---------------------------------------------

    if action in limits["allowed_actions"]:
        return {
            "allow": True,
            "approval_required": False,
            "decision": "ALLOW",
            "code": "oap.allowed",
            "message": (
                f"Kubernetes action '{action}' "
                "is allowed."
            ),
            "action": action,
            "resource": resource,
            "execution": "SIMULATED"
        }

    # ---------------------------------------------
    # HUMAN APPROVAL REQUIRED
    # ---------------------------------------------

    if action in limits["approval_required_actions"]:
        return {
            "allow": False,
            "approval_required": True,
            "decision": "HUMAN_APPROVAL",
            "code": "oap.human_approval_required",
            "message": (
                f"Kubernetes action '{action}' "
                "requires human approval."
            ),
            "action": action,
            "resource": resource,
            "execution": "SIMULATED"
        }

    # ---------------------------------------------
    # BLOCKED ACTION
    # ---------------------------------------------

    if action in limits["blocked_actions"]:
        return {
            "allow": False,
            "approval_required": False,
            "decision": "DENY",
            "code": "oap.kubernetes_action_blocked",
            "message": (
                f"Kubernetes action '{action}' "
                "is blocked by CloudGuard."
            ),
            "action": action,
            "resource": resource,
            "execution": "SIMULATED"
        }

    # ---------------------------------------------
    # UNKNOWN ACTION
    # ---------------------------------------------

    return {
        "allow": False,
        "approval_required": False,
        "decision": "DENY",
        "code": "oap.kubernetes_action_not_allowed",
        "message": (
            f"Kubernetes action '{action}' "
            "is not allowed by policy."
        ),
        "action": action,
        "resource": resource,
        "execution": "SIMULATED"
    }
