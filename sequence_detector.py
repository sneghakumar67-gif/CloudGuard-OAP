# ---------------------------------------------------------
# CloudGuard-OAP Multi-Step Attack Detector
# ---------------------------------------------------------

import time


# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------

SEQUENCE_WINDOW_SECONDS = 60

RECENT_ACTIONS = []


# ---------------------------------------------------------
# Record Action
# ---------------------------------------------------------

def record_action(action: dict) -> None:
    """
    Store a Docker action for short-term sequence analysis.
    """

    action_copy = {
        **action,
        "timestamp": time.time()
    }

    RECENT_ACTIONS.append(action_copy)

    _remove_expired_actions()

    if len(RECENT_ACTIONS) > 10:
        RECENT_ACTIONS.pop(0)


# ---------------------------------------------------------
# Remove Expired Actions
# ---------------------------------------------------------

def _remove_expired_actions() -> None:
    """
    Remove actions outside the active sequence window.
    """

    current_time = time.time()

    RECENT_ACTIONS[:] = [
        action
        for action in RECENT_ACTIONS
        if current_time - action.get(
            "timestamp",
            current_time
        ) <= SEQUENCE_WINDOW_SECONDS
    ]


# ---------------------------------------------------------
# Get Recent Actions
# ---------------------------------------------------------

def get_recent_actions() -> list:
    """
    Return recent actions without internal timestamps.
    """

    _remove_expired_actions()

    return [
        {
            "image": action.get("image"),
            "flags": action.get("flags", [])
        }
        for action in RECENT_ACTIONS
    ]


# ---------------------------------------------------------
# Detect Sequence
# ---------------------------------------------------------

def detect_sequence(current_action: dict | None = None) -> dict:
    """
    Detect suspicious Docker action sequences.

    Primary rule:

        Network exposure
              ↓
        Privileged container
              ↓
        Multi-step attack

    The current action is important because we only want
    to trigger the attack when the privileged action is
    the current step.
    """

    _remove_expired_actions()

    # -----------------------------------------------------
    # If no current action was supplied
    # -----------------------------------------------------

    if current_action is None:

        return {
            "detected": False,
            "code": "oap.sequence_allowed",
            "risk_level": "LOW",
            "message": (
                "No suspicious multi-step sequence detected."
            ),
            "actions": get_recent_actions()
        }

    current_flags = current_action.get(
        "flags",
        []
    )

    # -----------------------------------------------------
    # Determine whether CURRENT action is privileged
    # -----------------------------------------------------

    current_is_privileged = (
        "--privileged" in current_flags
        or "--cap-add=ALL" in current_flags
    )

    # -----------------------------------------------------
    # Determine whether a PREVIOUS action exposed
    # a network port.
    #
    # We intentionally look at previous actions only.
    # -----------------------------------------------------

    previous_actions = RECENT_ACTIONS[:-1]

    previous_network_exposed = any(
        "-p" in action.get("flags", [])
        or "--publish" in action.get("flags", [])
        for action in previous_actions
    )

    # -----------------------------------------------------
    # Detection rule 1:
    #
    # Previous network exposure
    # +
    # Current privileged execution
    # -----------------------------------------------------

    if (
        previous_network_exposed
        and current_is_privileged
    ):

        return {
            "detected": True,
            "code": "oap.multi_step_attack_detected",
            "risk_level": "HIGH",
            "message": (
                "Suspicious multi-step sequence detected: "
                "network exposure combined with privileged "
                "container execution."
            ),
            "actions": get_recent_actions()
        }

    # -----------------------------------------------------
    # Detection rule 2:
    #
    # Three identical actions in the active window.
    #
    # The current action must be part of the repetition.
    # -----------------------------------------------------

    if len(RECENT_ACTIONS) >= 3:

        recent_three = RECENT_ACTIONS[-3:]

        first_action = {
            "image": recent_three[0].get("image"),
            "flags": recent_three[0].get("flags", [])
        }

        identical_repetition = all(
            {
                "image": action.get("image"),
                "flags": action.get("flags", [])
            }
            == first_action
            for action in recent_three
        )

        if identical_repetition:

            return {
                "detected": True,
                "code": "oap.repeated_container_actions",
                "risk_level": "HIGH",
                "message": (
                    "The same Docker container action "
                    "was requested repeatedly in a short sequence."
                ),
                "actions": get_recent_actions()
            }

    # -----------------------------------------------------
    # No suspicious sequence
    # -----------------------------------------------------

    return {
        "detected": False,
        "code": "oap.sequence_allowed",
        "risk_level": "LOW",
        "message": (
            "No suspicious multi-step sequence detected."
        ),
        "actions": get_recent_actions()
    }


# ---------------------------------------------------------
# Reset Sequence
# ---------------------------------------------------------

def reset_sequence() -> None:
    """
    Clear the current sequence history.
    """

    RECENT_ACTIONS.clear()

    print(
        "[SEQUENCE RESET] "
        "Recent Docker sequence cleared."
    )