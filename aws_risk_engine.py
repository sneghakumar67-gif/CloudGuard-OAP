# ---------------------------------------------------------
# CloudGuard-OAP AWS Risk + Blast Radius Engine
# ---------------------------------------------------------

def calculate_aws_risk(action: str) -> dict:

    # Read-only AWS actions
    if action.startswith("ec2.describe_"):
        return {
            "risk_level": "LOW",
            "risk_score": 10,
            "blast_radius": "ACCOUNT_READ_ONLY",
            "reasons": [
                "Read-only AWS operation"
            ]
        }

    # Instance reboot
    if action == "ec2.reboot_instance":
        return {
            "risk_level": "MEDIUM",
            "risk_score": 40,
            "blast_radius": "EC2_INSTANCE",
            "reasons": [
                "EC2 instance state will be changed",
                "Application running on the instance may be interrupted"
            ]
        }

    # Instance stop
    if action == "ec2.stop_instance":
        return {
            "risk_level": "MEDIUM",
            "risk_score": 50,
            "blast_radius": "EC2_INSTANCE",
            "reasons": [
                "EC2 instance will be stopped",
                "Applications running on the instance may become unavailable"
            ]
        }

    # Instance termination
    if action == "ec2.terminate_instance":
        return {
            "risk_level": "HIGH",
            "risk_score": 90,
            "blast_radius": "EC2_INSTANCE",
            "reasons": [
                "EC2 instance termination is destructive",
                "Infrastructure and workloads may be permanently lost"
            ]
        }

    # Unknown AWS action
    return {
        "risk_level": "HIGH",
        "risk_score": 80,
        "blast_radius": "UNKNOWN",
        "reasons": [
            "Unknown AWS action"
        ]
    }
