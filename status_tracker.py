# ---------------------------------------------------------
# CloudGuard-OAP Live Pipeline Status
# ---------------------------------------------------------

STATUS = {
    "active": False,
    "stages": []
}


def start_pipeline(execution_type: str = "docker"):
    STATUS["active"] = True

    if execution_type == "aws":
        execution_label = "AWS execution"

    elif execution_type == "kubernetes":
        execution_label = "Kubernetes execution"

    else:
        execution_label = "Docker execution"

    STATUS["stages"] = [
        {
            "label": "Request received",
            "status": "done"
        },
        {
            "label": "AI action identified",
            "status": "pending"
        },
        {
            "label": "CloudGuard policy checking",
            "status": "pending"
        },
        {
            "label": "Risk analysis",
            "status": "pending"
        },
        {
            "label": "Blast-radius analysis",
            "status": "pending"
        },
        {
            "label": "Security decision",
            "status": "pending"
        },
        {
            "label": execution_label,
            "status": "pending"
        },
        {
            "label": "Completed",
            "status": "pending"
        }
    ]


def set_stage(
    label: str,
    status: str,
    detail: str = ""
):
    for stage in STATUS["stages"]:
        if stage["label"] == label:
            stage["status"] = status

            if detail:
                stage["detail"] = detail
            elif "detail" in stage:
                del stage["detail"]

            return

    stage = {
        "label": label,
        "status": status
    }

    if detail:
        stage["detail"] = detail

    STATUS["stages"].append(stage)


def finish_pipeline():
    STATUS["active"] = False


def get_status():
    return {
        "active": STATUS["active"],
        "stages": STATUS["stages"].copy()
    }
