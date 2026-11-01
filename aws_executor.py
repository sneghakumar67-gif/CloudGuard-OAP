import os
import subprocess
import tempfile
from pathlib import Path


# =========================================================
# CONFIGURATION
# =========================================================

S3_BUCKET = os.getenv(
    "CLOUDGUARD_S3_BUCKET",
    "cloudguard-oap-test-866672750945-866672750945-ap-south-1-an"
)

S3_OBJECT_KEY = os.getenv(
    "CLOUDGUARD_S3_OBJECT_KEY",
    "cloudguard-test.txt"
)


# =========================================================
# AWS CLI HELPER
# =========================================================

def run_aws_cli(args: list[str]) -> dict:
    """
    Execute an AWS CLI command and return structured output.
    """

    command = ["aws"] + args

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=60
        )

        return {
            "returncode": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "command": " ".join(command)
        }

    except Exception as exc:
        return {
            "returncode": 1,
            "stdout": "",
            "stderr": str(exc),
            "command": " ".join(command)
        }


# =========================================================
# S3 RESOURCE HELPERS
# =========================================================

def get_s3_key(resource: str) -> str:
    """
    Extract the object key from an S3-style resource.

    Example:
        s3://bucket/cloudguard-test.txt
        -> cloudguard-test.txt
    """

    if resource and "://" in resource:
        value = resource.split("://", 1)[1]

        parts = value.split("/", 1)

        if len(parts) == 2 and parts[1]:
            return parts[1]

    return S3_OBJECT_KEY


# =========================================================
# S3 RISK ENGINE
# =========================================================

def calculate_s3_risk(action: str) -> dict:

    # -----------------------------------------------------
    # LIST ALL BUCKETS
    # -----------------------------------------------------

    if action == "s3.list_buckets":
        return {
            "risk_level": "LOW",
            "risk_score": 10,
            "blast_radius": "ACCOUNT_READ_ONLY",
            "reasons": [
                "Lists S3 buckets visible to the configured AWS identity"
            ]
        }

    # -----------------------------------------------------
    # LIST OBJECTS
    # -----------------------------------------------------

    if action == "s3.list_objects":
        return {
            "risk_level": "LOW",
            "risk_score": 10,
            "blast_radius": "BUCKET_READ_ONLY",
            "reasons": [
                "Lists objects in the configured S3 bucket"
            ]
        }

    # -----------------------------------------------------
    # GET OBJECT
    # -----------------------------------------------------

    if action == "s3.get_object":
        return {
            "risk_level": "LOW",
            "risk_score": 10,
            "blast_radius": "OBJECT_READ_ONLY",
            "reasons": [
                "Reads an object from the configured S3 bucket"
            ]
        }

    # -----------------------------------------------------
    # PUT OBJECT
    # -----------------------------------------------------

    if action == "s3.put_object":
        return {
            "risk_level": "LOW",
            "risk_score": 20,
            "blast_radius": "OBJECT",
            "reasons": [
                "Creates or replaces an object in the configured S3 bucket"
            ]
        }

    # -----------------------------------------------------
    # DELETE OBJECT
    # -----------------------------------------------------

    if action == "s3.delete_object":
        return {
            "risk_level": "MEDIUM",
            "risk_score": 50,
            "blast_radius": "OBJECT",
            "reasons": [
                "Deletes an object from the configured S3 bucket"
            ]
        }

    # -----------------------------------------------------
    # DELETE BUCKET
    # -----------------------------------------------------

    if action == "s3.delete_bucket":
        return {
            "risk_level": "CRITICAL",
            "risk_score": 100,
            "blast_radius": "BUCKET",
            "reasons": [
                "Deleting a bucket can remove the entire S3 storage container"
            ]
        }

    # -----------------------------------------------------
    # UNKNOWN
    # -----------------------------------------------------

    return {
        "risk_level": "HIGH",
        "risk_score": 80,
        "blast_radius": "UNKNOWN",
        "reasons": [
            "Unknown AWS action"
        ]
    }


# =========================================================
# REAL S3 EXECUTION
# =========================================================

def execute_real_s3_action(
    action: str,
    resource: str
) -> dict:

    # -----------------------------------------------------
    # LIST ALL BUCKETS
    # -----------------------------------------------------

    if action == "s3.list_buckets":

        result = run_aws_cli([
            "s3api",
            "list-buckets"
        ])

        if result["returncode"] != 0:
            return {
                "success": False,
                "executed": False,
                "execution": "REAL_FAILED",
                "execution_failed": True,
                "decision": {
                    "allow": True,
                    "decision": "ALLOW",
                    "code": "oap.aws_execution_failed",
                    "message": (
                        "CloudGuard allowed the S3 bucket listing, "
                        "but the real AWS execution failed."
                    ),
                    "action": action,
                    "resource": resource,
                    "execution": "REAL_FAILED",
                    "aws_error": result["stderr"]
                },
                "aws_output": result["stdout"],
                "aws_error": result["stderr"],
                "command": result["command"],
                "message": (
                    "Real S3 bucket listing failed: "
                    f"{result['stderr']}"
                )
            }

        return {
            "success": True,
            "executed": True,
            "execution": "REAL",
            "execution_failed": False,
            "aws_output": result["stdout"],
            "aws_error": "",
            "command": result["command"],
            "message": (
                "Real S3 bucket listing executed successfully."
            )
        }

    # -----------------------------------------------------
    # LIST OBJECTS
    # -----------------------------------------------------

    if action == "s3.list_objects":

        result = run_aws_cli([
            "s3api",
            "list-objects-v2",
            "--bucket",
            S3_BUCKET
        ])

        if result["returncode"] != 0:
            return {
                "success": False,
                "executed": False,
                "execution": "REAL_FAILED",
                "execution_failed": True,
                "decision": {
                    "allow": True,
                    "decision": "ALLOW",
                    "code": "oap.aws_execution_failed",
                    "message": (
                        "CloudGuard allowed the S3 action, "
                        "but the real AWS execution failed."
                    ),
                    "action": action,
                    "resource": resource,
                    "execution": "REAL_FAILED",
                    "aws_error": result["stderr"]
                },
                "aws_output": result["stdout"],
                "aws_error": result["stderr"],
                "command": result["command"],
                "message": (
                    "Real S3 object listing failed: "
                    f"{result['stderr']}"
                )
            }

        return {
            "success": True,
            "executed": True,
            "execution": "REAL",
            "execution_failed": False,
            "aws_output": result["stdout"],
            "aws_error": "",
            "command": result["command"],
            "message": (
                "Real S3 object listing executed successfully."
            )
        }

    # -----------------------------------------------------
    # GET OBJECT
    # -----------------------------------------------------

    if action == "s3.get_object":

        key = get_s3_key(resource)

        temp_file = tempfile.NamedTemporaryFile(
            prefix="cloudguard_s3_",
            suffix=".tmp",
            delete=False
        )

        temp_path = temp_file.name
        temp_file.close()

        try:

            result = run_aws_cli([
                "s3api",
                "get-object",
                "--bucket",
                S3_BUCKET,
                "--key",
                key,
                temp_path
            ])

            if result["returncode"] != 0:
                return {
                    "success": False,
                    "executed": False,
                    "execution": "REAL_FAILED",
                    "execution_failed": True,
                    "decision": {
                        "allow": True,
                        "decision": "ALLOW",
                        "code": "oap.aws_execution_failed",
                        "message": (
                            "CloudGuard allowed the S3 action, "
                            "but the real AWS execution failed."
                        ),
                        "action": action,
                        "resource": resource,
                        "execution": "REAL_FAILED",
                        "aws_error": result["stderr"]
                    },
                    "aws_output": result["stdout"],
                    "aws_error": result["stderr"],
                    "command": result["command"],
                    "message": (
                        "Real S3 execution failed: "
                        f"{result['stderr']}"
                    )
                }

            downloaded_size = Path(temp_path).stat().st_size

            return {
                "success": True,
                "executed": True,
                "execution": "REAL",
                "execution_failed": False,
                "aws_output": result["stdout"],
                "aws_error": "",
                "command": result["command"],
                "message": (
                    "Real S3 object downloaded successfully "
                    f"({downloaded_size} bytes)."
                )
            }

        finally:

            try:
                Path(temp_path).unlink()
            except FileNotFoundError:
                pass

    # -----------------------------------------------------
    # PUT OBJECT
    # -----------------------------------------------------

    if action == "s3.put_object":

        key = get_s3_key(resource)

        temp_file = tempfile.NamedTemporaryFile(
            prefix="cloudguard_s3_upload_",
            suffix=".txt",
            delete=False,
            mode="w",
            encoding="utf-8"
        )

        temp_path = temp_file.name

        temp_file.write(
            "CloudGuard-OAP real S3 test object.\n"
            "This object was created through the CloudGuard "
            "security checkpoint.\n"
        )

        temp_file.close()

        try:

            result = run_aws_cli([
                "s3api",
                "put-object",
                "--bucket",
                S3_BUCKET,
                "--key",
                key,
                "--body",
                temp_path
            ])

            if result["returncode"] != 0:
                return {
                    "success": False,
                    "executed": False,
                    "execution": "REAL_FAILED",
                    "execution_failed": True,
                    "decision": {
                        "allow": True,
                        "decision": "ALLOW",
                        "code": "oap.aws_execution_failed",
                        "message": (
                            "CloudGuard allowed the S3 action, "
                            "but the real AWS execution failed."
                        ),
                        "action": action,
                        "resource": resource,
                        "execution": "REAL_FAILED",
                        "aws_error": result["stderr"]
                    },
                    "aws_output": result["stdout"],
                    "aws_error": result["stderr"],
                    "command": result["command"],
                    "message": (
                        "Real S3 execution failed: "
                        f"{result['stderr']}"
                    )
                }

            return {
                "success": True,
                "executed": True,
                "execution": "REAL",
                "execution_failed": False,
                "aws_output": result["stdout"],
                "aws_error": "",
                "command": result["command"],
                "message": (
                    "Real S3 object uploaded successfully."
                )
            }

        finally:

            try:
                Path(temp_path).unlink()
            except FileNotFoundError:
                pass

    # -----------------------------------------------------
    # DELETE OBJECT
    # -----------------------------------------------------

    if action == "s3.delete_object":

        key = get_s3_key(resource)

        result = run_aws_cli([
            "s3api",
            "delete-object",
            "--bucket",
            S3_BUCKET,
            "--key",
            key
        ])

        if result["returncode"] != 0:
            return {
                "success": False,
                "executed": False,
                "execution": "REAL_FAILED",
                "execution_failed": True,
                "decision": {
                    "allow": True,
                    "decision": "ALLOW",
                    "code": "oap.aws_execution_failed",
                    "message": (
                        "CloudGuard allowed the S3 action, "
                        "but the real AWS execution failed."
                    ),
                    "action": action,
                    "resource": resource,
                    "execution": "REAL_FAILED",
                    "aws_error": result["stderr"]
                },
                "aws_output": result["stdout"],
                "aws_error": result["stderr"],
                "command": result["command"],
                "message": (
                    "Real S3 execution failed: "
                    f"{result['stderr']}"
                )
            }

        return {
            "success": True,
            "executed": True,
            "execution": "REAL",
            "execution_failed": False,
            "aws_output": result["stdout"],
            "aws_error": "",
            "command": result["command"],
            "message": (
                "Real S3 object deleted successfully."
            )
        }

    # -----------------------------------------------------
    # DELETE BUCKET
    # -----------------------------------------------------

    if action == "s3.delete_bucket":

        return {
            "success": False,
            "executed": False,
            "execution": "NOT_EXECUTED",
            "execution_failed": False,
            "message": (
                "S3 bucket deletion is blocked by CloudGuard "
                "and must not reach AWS."
            )
        }

    # -----------------------------------------------------
    # UNSUPPORTED S3 ACTION
    # -----------------------------------------------------

    return {
        "success": False,
        "executed": False,
        "execution": "NOT_EXECUTED",
        "execution_failed": False,
        "message": (
            f"Unsupported real S3 action: {action}"
        )
    }


# =========================================================
# EC2 RISK ENGINE
# =========================================================

def calculate_ec2_risk(action: str) -> dict:

    if action in {
        "ec2.describe_instances",
        "ec2.list_instances"
    }:
        return {
            "risk_level": "LOW",
            "risk_score": 10,
            "blast_radius": "ACCOUNT_READ_ONLY",
            "reasons": [
                "Reads EC2 infrastructure information"
            ]
        }

    if action == "ec2.restart_instance":
        return {
            "risk_level": "MEDIUM",
            "risk_score": 40,
            "blast_radius": "INSTANCE",
            "reasons": [
                "Restarting an EC2 instance can interrupt workloads"
            ]
        }

    if action == "ec2.stop_instance":
        return {
            "risk_level": "HIGH",
            "risk_score": 70,
            "blast_radius": "INSTANCE",
            "reasons": [
                "Stopping an EC2 instance can interrupt workloads"
            ]
        }

    if action == "ec2.terminate_instance":
        return {
            "risk_level": "CRITICAL",
            "risk_score": 100,
            "blast_radius": "INSTANCE",
            "reasons": [
                "Terminating an EC2 instance permanently removes the resource"
            ]
        }

    return {
        "risk_level": "HIGH",
        "risk_score": 80,
        "blast_radius": "UNKNOWN",
        "reasons": [
            "Unknown EC2 action"
        ]
    }


# =========================================================
# EC2 SIMULATION
# =========================================================

def execute_ec2_simulated_action(
    action: str,
    resource: str,
    decision: dict,
    risk: dict
) -> dict:
    """
    EC2 remains simulation-only.

    No real EC2 API call is performed.
    """

    return {
        "success": True,
        "executed": False,
        "execution": "SIMULATED",
        "execution_failed": False,
        "simulated": True,
        "decision": decision,
        "risk": risk,
        "action": action,
        "resource": resource,
        "message": (
            f"EC2 action '{action}' was simulated successfully. "
            "No real EC2 resource was modified."
        )
    }


# =========================================================
# MAIN AWS DISPATCHER
# =========================================================

def execute_aws_action(
    action: str,
    resource: str,
    approval_granted: bool = False
) -> dict:
    """
    Main CloudGuard-OAP AWS execution dispatcher.

    S3 delete_object requires human approval before
    reaching the real AWS CLI.

    EC2 remains simulation-only.
    """

    action = (action or "").strip().lower()
    resource = resource or ""

    # -----------------------------------------------------
    # S3
    # -----------------------------------------------------

    if action.startswith("s3."):

        risk = calculate_s3_risk(action)

        decision = {
            "allow": True,
            "decision": "ALLOW",
            "code": "oap.allowed",
            "message": (
                f"AWS action '{action}' passed the "
                "executor-level risk check."
            ),
            "action": action,
            "resource": resource
        }

        # -------------------------------------------------
        # DELETE BUCKET
        # Defense-in-depth block
        # -------------------------------------------------

        if action == "s3.delete_bucket":

            decision = {
                "allow": False,
                "decision": "DENY",
                "code": "oap.aws_action_blocked",
                "message": (
                    "S3 bucket deletion is blocked by CloudGuard."
                ),
                "action": action,
                "resource": resource
            }

            return {
                "success": False,
                "executed": False,
                "execution": "NOT_EXECUTED",
                "execution_failed": False,
                "approval_required": False,
                "decision": decision,
                "risk": risk,
                "action": action,
                "resource": resource,
                "message": decision["message"]
            }

        # -------------------------------------------------
        # UNKNOWN S3 ACTION
        # -------------------------------------------------

        known_s3_actions = {
            "s3.list_buckets",
            "s3.list_objects",
            "s3.get_object",
            "s3.put_object",
            "s3.delete_object",
            "s3.delete_bucket"
        }

        if action not in known_s3_actions:

            decision = {
                "allow": False,
                "decision": "DENY",
                "code": "oap.aws_action_not_allowed",
                "message": (
                    f"AWS action '{action}' is not allowed."
                ),
                "action": action,
                "resource": resource
            }

            return {
                "success": False,
                "executed": False,
                "execution": "NOT_EXECUTED",
                "execution_failed": False,
                "approval_required": False,
                "decision": decision,
                "risk": risk,
                "action": action,
                "resource": resource,
                "message": decision["message"]
            }

        # -------------------------------------------------
        # DELETE OBJECT
        # HUMAN APPROVAL GATE
        # -------------------------------------------------

        if action == "s3.delete_object" and not approval_granted:

            decision = {
                "allow": False,
                "decision": "HUMAN_APPROVAL",
                "code": "oap.human_approval_required",
                "message": (
                    "Deleting an S3 object requires human approval."
                ),
                "action": action,
                "resource": resource
            }

            return {
                "success": False,
                "executed": False,
                "execution": "WAITING_FOR_APPROVAL",
                "execution_failed": False,
                "approval_required": True,
                "decision": decision,
                "risk": risk,
                "action": action,
                "resource": resource,
                "message": decision["message"]
            }

        # -------------------------------------------------
        # REAL S3 EXECUTION
        # -------------------------------------------------

        result = execute_real_s3_action(
            action,
            resource
        )

        result.setdefault(
            "decision",
            decision
        )

        result.setdefault(
            "risk",
            risk
        )

        result.setdefault(
            "action",
            action
        )

        result.setdefault(
            "resource",
            resource
        )

        result.setdefault(
            "approval_required",
            False
        )

        return result

    # -----------------------------------------------------
    # EC2
    # -----------------------------------------------------

    if action.startswith("ec2."):

        risk = calculate_ec2_risk(action)

        decision = {
            "allow": True,
            "decision": "ALLOW",
            "code": "oap.allowed",
            "message": (
                f"EC2 action '{action}' is handled in "
                "simulation mode."
            ),
            "action": action,
            "resource": resource
        }

        known_ec2_actions = {
            "ec2.describe_instances",
            "ec2.list_instances",
            "ec2.restart_instance",
            "ec2.stop_instance",
            "ec2.terminate_instance"
        }

        if action not in known_ec2_actions:

            decision = {
                "allow": False,
                "decision": "DENY",
                "code": "oap.aws_action_not_allowed",
                "message": (
                    f"EC2 action '{action}' is not allowed."
                ),
                "action": action,
                "resource": resource
            }

            return {
                "success": False,
                "executed": False,
                "execution": "NOT_EXECUTED",
                "execution_failed": False,
                "approval_required": False,
                "decision": decision,
                "risk": risk,
                "action": action,
                "resource": resource,
                "message": decision["message"]
            }

        return execute_ec2_simulated_action(
            action,
            resource,
            decision,
            risk
        )

    # -----------------------------------------------------
    # UNKNOWN AWS ACTION
    # -----------------------------------------------------

    risk = {
        "risk_level": "HIGH",
        "risk_score": 80,
        "blast_radius": "UNKNOWN",
        "reasons": [
            "Unknown AWS action"
        ]
    }

    decision = {
        "allow": False,
        "decision": "DENY",
        "code": "oap.aws_action_not_allowed",
        "message": (
            f"AWS action '{action}' is not allowed."
        ),
        "action": action,
        "resource": resource
    }

    return {
        "success": False,
        "executed": False,
        "execution": "NOT_EXECUTED",
        "execution_failed": False,
        "approval_required": False,
        "decision": decision,
        "risk": risk,
        "action": action,
        "resource": resource,
        "message": decision["message"]
    }