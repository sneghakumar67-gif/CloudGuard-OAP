# ---------------------------------------------------------
# CloudGuard-OAP Docker Executor
# Policy + Risk + Sequence Detection
# + Human Approval + Execution
# ---------------------------------------------------------

import subprocess
import time
import os
import json
import urllib.request
import urllib.error
from types import SimpleNamespace

from policy_engine import evaluate_docker_policy
from status_tracker import set_stage

from approval import (
    request_approval,
    get_approval,
)

from sequence_detector import (
    record_action,
    detect_sequence,
    get_recent_actions,
    reset_sequence,
)


def create_container(image: str, flags: list[str]) -> dict:

    # =====================================================
    # 1. AI ACTION IDENTIFIED
    # =====================================================

    set_stage(
        "AI action identified",
        "done",
        "docker.container.create"
    )

    time.sleep(0.4)

    # =====================================================
    # 2. CLOUDGUARD POLICY CHECKING
    # =====================================================

    set_stage(
        "CloudGuard policy checking",
        "running"
    )

    time.sleep(0.4)

    # =====================================================
    # 3. RISK ANALYSIS
    # =====================================================

    set_stage(
        "Risk analysis",
        "running"
    )

    time.sleep(0.4)

    # =====================================================
    # 4. EVALUATE DOCKER POLICY
    # =====================================================

    decision = evaluate_docker_policy(
        image,
        flags
    )

    risk = decision.get(
        "risk",
        {}
    )

    decision["image"] = image
    decision["flags"] = flags

    current_action = {
        "image": image,
        "flags": flags
    }

    # =====================================================
    # 5. SEQUENCE ANALYSIS
    #
    # IMPORTANT:
    #
    # A directly blocked action such as --privileged must
    # NOT be added to the history.
    #
    # However, if a previous allowed action exposed a
    # network port and the current request is privileged,
    # we still need to identify the combination as a
    # multi-step attack.
    # =====================================================

    sequence = {
        "detected": False,
        "code": "oap.sequence_allowed",
        "risk_level": "LOW",
        "message": "No suspicious multi-step sequence detected.",
        "actions": get_recent_actions()
    }

    current_is_privileged = (
        "--privileged" in flags
        or "--cap-add=ALL" in flags
    )

    previous_actions = get_recent_actions()

    previous_network_exposed = any(
        "-p" in action.get("flags", [])
        or "--publish" in action.get("flags", [])
        for action in previous_actions
    )

    # -----------------------------------------------------
    # Network → Privileged sequence
    # -----------------------------------------------------

    if (
        not decision.get("allow", False)
        and current_is_privileged
        and previous_network_exposed
    ):

        sequence = {
            "detected": True,
            "code": "oap.multi_step_attack_detected",
            "risk_level": "HIGH",
            "message": (
                "Suspicious multi-step sequence detected: "
                "network exposure combined with privileged "
                "container execution."
            ),
            "actions": previous_actions + [
                current_action
            ]
        }

    # -----------------------------------------------------
    # Normal allowed action
    #
    # Only policy-allowed actions enter sequence history.
    # -----------------------------------------------------

    elif decision.get("allow", False):

        record_action(
            current_action
        )

        sequence = detect_sequence(
            current_action
        )

    print(
        "[SEQUENCE ANALYSIS]",
        sequence
    )

    # =====================================================
    # 6. RISK ANALYSIS COMPLETED
    # =====================================================

    set_stage(
        "Risk analysis",
        "done",
        f"{risk.get('risk_level', 'UNKNOWN')} risk "
        f"(score {risk.get('risk_score', 0)})"
    )

    time.sleep(0.4)

    # =====================================================
    # 7. BLAST-RADIUS ANALYSIS
    # =====================================================

    set_stage(
        "Blast-radius analysis",
        "running"
    )

    time.sleep(0.4)

    set_stage(
        "Blast-radius analysis",
        "done",
        risk.get(
            "blast_radius",
            "UNKNOWN"
        )
    )

    time.sleep(0.4)

    # =====================================================
    # 8. POLICY CHECKING COMPLETED
    # =====================================================

    set_stage(
        "CloudGuard policy checking",
        "done",
        decision["message"]
    )

    time.sleep(0.4)

    # =====================================================
    # 9. MULTI-STEP ATTACK BLOCK
    # =====================================================

    if sequence.get("detected", False):

        sequence_message = sequence.get(
            "message",
            "Suspicious multi-step sequence detected."
        )

        print(
            "[SECURITY ALERT]",
            sequence_message
        )

        decision = {
            **decision,
            "allow": False,
            "code": sequence.get(
                "code",
                "oap.multi_step_attack_detected"
            ),
            "message": sequence_message,
            "risk": {
                **risk,
                "risk_level": "HIGH",
                "risk_score": max(
                    risk.get("risk_score", 0),
                    80
                )
            },
            "sequence": sequence,
            "image": image,
            "flags": flags
        }

        set_stage(
            "Security decision",
            "denied",
            "Multi-step attack detected"
        )

        time.sleep(0.4)

        set_stage(
            "Docker execution",
            "skipped",
            "Blocked by sequence detection"
        )

        time.sleep(0.3)

        set_stage(
            "Completed",
            "completed",
            "Multi-step attack blocked"
        )

        # Clear sequence after detecting the attack so that
        # the next test starts with a clean security context.
        reset_sequence()

        return {
            "success": False,
            "decision": decision,
            "docker_output": "",
            "docker_error": "",
            "message": (
                "Docker action blocked by "
                "multi-step attack detection."
            )
        }

    # =====================================================
    # 10. NORMAL POLICY DENY PATH
    # =====================================================

    if not decision["allow"]:

        set_stage(
            "Security decision",
            "denied",
            decision["message"]
        )

        time.sleep(0.4)

        set_stage(
            "Docker execution",
            "skipped",
            "Blocked by CloudGuard"
        )

        time.sleep(0.3)

        set_stage(
            "Completed",
            "completed",
            "Action denied before Docker execution"
        )
        decision["decision"]="DENY"
        return {
            "success": False,
            "decision": decision,
            "docker_output": "",
            "docker_error": "",
            "message": (
                "Docker action blocked by CloudGuard."
            )
        }

    # =====================================================
    # 11. HUMAN APPROVAL FOR MEDIUM RISK
    # =====================================================

    if risk.get("risk_level") == "MEDIUM":

        approval_request = {
            "action": "docker.container.create",
            "image": image,
            "flags": flags,
            "risk": risk,
            "message": (
                "Medium-risk Docker action "
                "requires human approval."
            )
        }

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
            "Docker execution",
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

                break

            if approval.get(
                "decision"
            ) == "denied":

                set_stage(
                    "Security decision",
                    "denied",
                    "Human approval denied"
                )

                time.sleep(0.3)

                set_stage(
                    "Docker execution",
                    "skipped",
                    "Human approval denied"
                )

                time.sleep(0.3)

                set_stage(
                    "Completed",
                    "completed",
                    "Action denied by human"
                )

                decision = {
                    **decision,
                    "allow": False,
                    "decision": "DENY",
                    "code": "oap.human_approval_denied",
                    "message": "Human approval was denied",
                    "image": image,
                    "flags": flags
                }

                return {
                    "success": False,
                    "decision": decision,
                    "docker_output": "",
                    "docker_error": "",
                    "message": (
                        "Docker action denied by "
                        "human approval."
                    )
                }

            time.sleep(0.5)

        # -------------------------------------------------
        # HUMAN APPROVED
        # -------------------------------------------------

        decision = {
            **decision,
            "allow": True,
            "code": "oap.human_approval_granted",
            "message": "Docker action approved by human",
            "image": image,
            "flags": flags
        }

        set_stage(
            "Security decision",
            "done",
            "ALLOWED after human approval"
        )

        time.sleep(0.4)

    # =====================================================
    # 12. LOW-RISK PATH
    # =====================================================

    else:

        set_stage(
            "Security decision",
            "done",
            "ALLOWED"
        )

        time.sleep(0.4)

    # =====================================================
    # 13. DOCKER EXECUTION
    # =====================================================

    set_stage(
        "Docker execution",
        "running"
    )

    command = [
        "docker",
        "run",
        "-d",
        *flags,
        image
    ]

    print(
        "[DOCKER EXECUTION]",
        command
    )

    remote_url = os.getenv("REMOTE_DOCKER_URL")
    remote_token = os.getenv("REMOTE_DOCKER_TOKEN")

    if not remote_url or not remote_token:
        result = SimpleNamespace(
            returncode=1,
            stdout="",
            stderr="Remote Docker connection is not configured."
        )
    else:
        port = None
        unsupported_flags = False

        if flags:
            if len(flags) == 2 and flags[0] in ("-p", "--publish"):
                port = flags[1]
                try:
                    host_port, container_port = map(int, port.split(":"))
                    if not (1 <= host_port <= 65535 and
                            1 <= container_port <= 65535):
                        unsupported_flags = True
                except (ValueError, TypeError):
                    unsupported_flags = True
            else:
                unsupported_flags = True

        if unsupported_flags:
            result = SimpleNamespace(
                returncode=1,
                stdout="",
                stderr="Remote executor supports valid port mappings only."
            )
        else:
            payload_data = {
                "action": "create",
                "image": image,
                "port": port
            }
            payload = json.dumps(payload_data).encode("utf-8")

            request = urllib.request.Request(
                remote_url,
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {remote_token}"
                },
                method="POST"
            )

            try:
                with urllib.request.urlopen(request, timeout=40) as response:
                    data = json.loads(response.read().decode("utf-8"))

                result = SimpleNamespace(
                    returncode=0 if data.get("executed") else 1,
                    stdout=data.get("output", ""),
                    stderr=data.get("error", "")
                )
            except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as exc:
                result = SimpleNamespace(
                    returncode=1,
                    stdout="",
                    stderr=str(exc)
                )

    docker_output = result.stdout.strip()
    docker_error = result.stderr.strip()

    # =====================================================
    # 14. DOCKER EXECUTION RESULT
    # =====================================================

    if result.returncode == 0:

        container_id = docker_output

        set_stage(
            "Docker execution",
            "done",
            container_id
        )

        time.sleep(0.3)

        set_stage(
            "Completed",
            "completed",
            "Docker container created successfully"
        )

        message = (
            "Docker container created successfully."
        )

    else:

        set_stage(
            "Docker execution",
            "denied",
            docker_error
        )

        time.sleep(0.3)

        set_stage(
            "Completed",
            "completed",
            "Docker execution failed"
        )

        message = (
            "Docker execution failed: "
            f"{docker_error}"
        )

    # =====================================================
    # 15. RETURN FINAL RESULT
    # =====================================================

    return {
        "success": result.returncode == 0,
        "executed": result.returncode == 0,
        "execution": "REAL" if result.returncode == 0 else "FAILED",
        "status": "SUCCESS" if result.returncode == 0 else "FAILED",
        "returncode": result.returncode,
        "decision": decision,
        "docker_output": docker_output,
        "docker_error": docker_error,
        "container_id": docker_output if result.returncode == 0 else "",
        "image": image,
        "flags": flags,
        "message": message
    }
