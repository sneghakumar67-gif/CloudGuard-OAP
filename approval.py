# ---------------------------------------------------------
# CloudGuard-OAP Human Approval
# ---------------------------------------------------------

APPROVAL = {
    "pending": False,
    "request": None,
    "decision": None
}


def request_approval(request: dict) -> None:
    APPROVAL["pending"] = True
    APPROVAL["request"] = request
    APPROVAL["decision"] = None


def approve() -> None:
    APPROVAL["decision"] = "approved"
    APPROVAL["pending"] = False


def deny() -> None:
    APPROVAL["decision"] = "denied"
    APPROVAL["pending"] = False


def get_approval() -> dict:
    return APPROVAL.copy()


def reset_approval() -> None:
    APPROVAL["pending"] = False
    APPROVAL["request"] = None
    APPROVAL["decision"] = None
