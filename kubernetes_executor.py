import subprocess
import time

from kubernetes_policy_engine import evaluate_kubernetes_action
from kubernetes_risk_engine import calculate_kubernetes_risk

from approval import (
    request_approval,
    get_approval,
)

from status_tracker import (
    set_stage,
)


# =========================================================
# REAL KUBERNETES EXECUTION HELPERS
# =========================================================

def run_kubectl(args: list[str]) -> dict:
    """
    Execute a real kubectl command.

    CloudGuard authorization happens BEFORE this function
    is called.
    """

    command = ["kubectl", *args]

    print("[REAL KUBERNETES EXECUTION]", command)

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    return {
        "success": result.returncode == 0,
        "command": command,
        "stdout": result.stdout.strip(),
        "stderr": result.stderr.strip(),
        "returncode": result.returncode
    }


def parse_resource(resource: str) -> tuple[str, str]:
    """
    Convert resources such as:

        default
        default/cloudguard-nginx

    into:

        namespace = default
        name = cloudguard-nginx
    """

    resource = (resource or "").strip()

    if "/" in resource:
        namespace, name = resource.split("/", 1)
        return namespace or "default", name

    return "default", resource


def execute_real_kubernetes(
    action: str,
    resource: str
) -> dict:
    """
    Execute an already-authorized Kubernetes action
    against the real Minikube cluster.
    """

    namespace, resource_name = parse_resource(resource)

    # -----------------------------------------------------
    # GET PODS
    # -----------------------------------------------------

    if action == "k8s.get_pods":

        result = run_kubectl([
            "get",
            "pods",
            "-n",
            namespace
        ])

        return {
            **result,
            "execution": "REAL",
            "resource": namespace,
            "output": result["stdout"]
        }

    # -----------------------------------------------------
    # GET DEPLOYMENTS
    # -----------------------------------------------------

    if action == "k8s.get_deployments":

        result = run_kubectl([
            "get",
            "deployments",
            "-n",
            namespace
        ])

        return {
            **result,
            "execution": "REAL",
            "resource": namespace,
            "output": result["stdout"]
        }

    # -----------------------------------------------------
    # GET SERVICES
    # -----------------------------------------------------

    if action == "k8s.get_services":

        result = run_kubectl([
            "get",
            "services",
            "-n",
            namespace
        ])

        return {
            **result,
            "execution": "REAL",
            "resource": namespace,
            "output": result["stdout"]
        }

    # -----------------------------------------------------
    # RESTART DEPLOYMENT
    # -----------------------------------------------------

    if action == "k8s.restart_deployment":

        deployment_name = resource_name

        # If the existing CloudGuard parser gives
        # "default/kubernetes", use the real test deployment
        # if it exists.
        if deployment_name in ("", "default", "kubernetes"):

            check = run_kubectl([
                "get",
                "deployment",
                "cloudguard-nginx",
                "-n",
                namespace
            ])

            if check["success"]:
                deployment_name = "cloudguard-nginx"

        result = run_kubectl([
            "rollout",
            "restart",
            f"deployment/{deployment_name}",
            "-n",
            namespace
        ])

        return {
            **result,
            "execution": "REAL",
            "resource": f"{namespace}/{deployment_name}",
            "output": result["stdout"] or result["stderr"]
        }

    # -----------------------------------------------------
    # SCALE DEPLOYMENT
    # -----------------------------------------------------

    if action == "k8s.scale_deployment":

        deployment_name = resource_name

        # Safety fallback for the current test deployment.
        if deployment_name in ("", "default", "kubernetes"):

            check = run_kubectl([
                "get",
                "deployment",
                "cloudguard-nginx",
                "-n",
                namespace
            ])

            if check["success"]:
                deployment_name = "cloudguard-nginx"

        # Keep the real executor conservative.
        # We do not invent a replica count.
        return {
            "success": False,
            "execution": "REAL",
            "resource": f"{namespace}/{deployment_name}",
            "stdout": "",
            "stderr": (
                "Scale action requires an explicit replica count."
            ),
            "returncode": 1,
            "command": [],
            "output": (
                "Scale action requires an explicit replica count."
            )
        }

    # -----------------------------------------------------
    # UNKNOWN / UNSUPPORTED
    # -----------------------------------------------------

    return {
        "success": False,
        "execution": "REAL",
        "resource": resource,
        "stdout": "",
        "stderr": (
            f"Real Kubernetes execution is not implemented "
            f"for action '{action}'."
        ),
        "returncode": 1,
        "command": [],
        "output": (
            f"Real Kubernetes execution is not implemented "
            f"for action '{action}'."
        )
    }


# =========================================================
# MAIN CLOUDGUARD KUBERNETES EXECUTOR
# =========================================================

def execute_kubernetes_action(
    action: str,
    resource: str
) -> dict:

    # =====================================================
    # 1. AI ACTION IDENTIFIED
    # =====================================================

    set_stage(
        "AI action identified",
        "done",
        action
    )

    time.sleep(0.3)

    # =====================================================
    # 2. CLOUDGUARD POLICY CHECKING
    # =====================================================

    set_stage(
        "CloudGuard policy checking",
        "running"
    )

    time.sleep(0.3)

    decision = evaluate_kubernetes_action(
        action,
        resource
    )

    # =====================================================
    # 3. RISK ANALYSIS
    # =====================================================

    set_stage(
        "Risk analysis",
        "running"
    )

    time.sleep(0.3)

    risk = calculate_kubernetes_risk(
        action
    )

    decision["risk"] = risk

    print(
        "[KUBERNETES RISK]",
        risk
    )

    set_stage(
        "Risk analysis",
        "done",
        f"{risk['risk_level']} risk "
        f"(score {risk['risk_score']})"
    )

    time.sleep(0.3)

    # =====================================================
    # 4. BLAST-RADIUS ANALYSIS
    # =====================================================

    set_stage(
        "Blast-radius analysis",
        "running"
    )

    time.sleep(0.3)

    set_stage(
        "Blast-radius analysis",
        "done",
        risk["blast_radius"]
    )

    time.sleep(0.3)

    # =====================================================
    # 5. POLICY CHECKING COMPLETED
    # =====================================================

    set_stage(
        "CloudGuard policy checking",
        "done",
        decision["message"]
    )

    time.sleep(0.3)

    # =====================================================
    # 6. NORMAL DENY PATH
    # =====================================================

    if decision["decision"] == "DENY":

        set_stage(
            "Security decision",
            "denied",
            decision["message"]
        )

        time.sleep(0.3)

        set_stage(
            "Kubernetes execution",
            "skipped",
            "Blocked by CloudGuard"
        )

        time.sleep(0.3)

        set_stage(
            "Completed",
            "completed",
            "Kubernetes action denied"
        )

        print(
            "[KUBERNETES BLOCKED]",
            decision["message"]
        )

        return {
            "success": False,
            "executed": False,
            "execution": "NOT_EXECUTED",
            "decision": decision,
            "message": (
                "Kubernetes action blocked "
                "by CloudGuard."
            )
        }

    # =====================================================
    # 7. HUMAN APPROVAL
    # =====================================================

    if decision["decision"] == "HUMAN_APPROVAL":

        approval_request = {
            "action": action,
            "resource": resource,
            "risk": risk,
            "message": (
                "Medium-risk Kubernetes action "
                "requires human approval."
            )
        }

        print(
            "[KUBERNETES APPROVAL REQUIRED]",
            approval_request
        )

        request_approval(
            approval_request
        )

        set_stage(
            "Security decision",
            "pending",
            "Human approval required"
        )

        time.sleep(0.3)

        set_stage(
            "Kubernetes execution",
            "pending",
            "Waiting for human approval"
        )

        # -------------------------------------------------
        # WAIT FOR HUMAN DECISION
        # -------------------------------------------------

        while True:

            approval = get_approval()

            if approval.get(
                "decision"
            ) == "approved":

                print(
                    "[KUBERNETES APPROVAL GRANTED]"
                )

                break

            if approval.get(
                "decision"
            ) == "denied":

                print(
                    "[KUBERNETES APPROVAL DENIED]"
                )

                set_stage(
                    "Security decision",
                    "denied",
                    "Human approval denied"
                )

                time.sleep(0.3)

                set_stage(
                    "Kubernetes execution",
                    "skipped",
                    "Human approval denied"
                )

                time.sleep(0.3)

                set_stage(
                    "Completed",
                    "completed",
                    "Kubernetes action denied by human"
                )

                decision = {
                    **decision,
                    "allow": False,
                    "decision":"DENY",
                    "code": (
                        "oap.human_approval_denied"
                    ),
                    "message": (
                        "Human approval was denied."
                    )
                }

                return {
                    "success": False,
                    "executed": False,
                    "execution": "NOT_EXECUTED",
                    "approval_required": False,
                    "decision": decision,
                    "message": (
                        "Kubernetes action denied "
                        "by human approval."
                    )
                }

            time.sleep(0.5)

        # -------------------------------------------------
        # HUMAN APPROVED
        # -------------------------------------------------

        decision = {
            **decision,
            "allow": True,
            "decision": "ALLOW",
            "code": (
                "oap.human_approval_granted"
            ),
            "message": (
                "Kubernetes action approved by human."
            )
        }

        set_stage(
            "Security decision",
            "done",
            "ALLOWED after human approval"
        )

        time.sleep(0.3)

    # =====================================================
    # 8. LOW-RISK ALLOW PATH
    # =====================================================

    else:

        set_stage(
            "Security decision",
            "done",
            "ALLOWED"
        )

        time.sleep(0.3)

    # =====================================================
    # 9. REAL KUBERNETES EXECUTION
    # =====================================================

    set_stage(
        "Kubernetes execution",
        "running"
    )

    print(
        "[KUBERNETES REAL EXECUTION]",
        action,
        resource
    )

    execution = execute_real_kubernetes(
        action,
        resource
    )

    # =====================================================
    # 10. REAL EXECUTION SUCCESS
    # =====================================================

    if execution["success"]:

        output = execution.get(
            "output",
            ""
        )

        print(
            "[KUBERNETES EXECUTION SUCCESS]",
            output
        )

        set_stage(
            "Kubernetes execution",
            "done",
            "REAL"
        )

        time.sleep(0.3)

        set_stage(
            "Completed",
            "completed",
            "Real Kubernetes action executed successfully"
        )

        return {
            "success": True,
            "executed": True,
            "execution": "REAL",
            "decision": decision,
            "resource": execution.get(
                "resource",
                resource
            ),
            "command": execution.get(
                "command",
                []
            ),
            "output": output,
            "message": (
                f"Real Kubernetes action "
                f"'{action}' executed successfully "
                f"on '{execution.get('resource', resource)}'."
            )
        }

    # =====================================================
    # 11. REAL EXECUTION FAILURE
    # =====================================================

    error = execution.get(
        "stderr",
        ""
    ) or execution.get(
        "output",
        ""
    ) or "Unknown Kubernetes execution error."

    print(
        "[KUBERNETES EXECUTION FAILED]",
        error
    )

    set_stage(
        "Kubernetes execution",
        "denied",
        f"Execution failed: {error}"
    )

    time.sleep(0.3)

    set_stage(
        "Completed",
        "completed",
        "CloudGuard allowed action but Kubernetes execution failed"
    )

    return {
        "success": False,
        "executed": False,
        "execution": "REAL",
        "execution_failed": True,
        "decision": decision,
        "resource": execution.get(
            "resource",
            resource
        ),
        "command": execution.get(
            "command",
            []
        ),
        "output": execution.get(
            "stdout",
            ""
        ),
        "error": error,
        "message": (
            "CloudGuard allowed the Kubernetes action, "
            "but real Kubernetes execution failed."
        )
    }
