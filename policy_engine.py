import json
from pathlib import Path

from risk_engine import calculate_risk


POLICY_FILE = Path(__file__).parent / "policies" / "docker.container.create.v1.json"


def evaluate_docker_policy(image: str, flags: list[str]) -> dict:
    policy = json.loads(POLICY_FILE.read_text())

    limits = policy["limits"]

    # 1. Calculate infrastructure risk
    risk = calculate_risk(image, flags)

    # 2. Check whether the image is allowed
    if image not in limits["allowed_images"]:
        return {
            "allow": False,
            "code": "oap.image_not_allowed",
            "message": f"Image '{image}' is not in the allowed list",
            "risk": risk
        }

    # 3. Check explicitly blocked flags
    for flag in flags:
        if flag in limits["blocked_flags"]:
            return {
                "allow": False,
                "code": "oap.blocked_flag",
                "message": f"Flag '{flag}' is blocked for security reasons",
                "risk": risk
            }

    # 4. Check allowed Docker options.
    # Some Docker options, such as -p, take a value.
    i = 0

    while i < len(flags):
        flag = flags[i]

        if flag in limits["allowed_flags"]:
            # -p and --publish require the next item as their value.
            if flag in ["-p", "--publish"]:
                if i + 1 >= len(flags):
                    return {
                        "allow": False,
                        "code": "oap.missing_flag_value",
                        "message": f"Flag '{flag}' requires a value",
                        "risk": risk
                    }

                i += 2
                continue

            i += 1
            continue

        return {
            "allow": False,
            "code": "oap.flag_not_allowed",
            "message": f"Flag '{flag}' is not in the allowed list",
            "risk": risk
        }

    # 5. All policy checks passed
    return {
        "allow": True,
        "code": "oap.allowed",
        "message": "All Docker policy checks passed",
        "risk": risk
    }
