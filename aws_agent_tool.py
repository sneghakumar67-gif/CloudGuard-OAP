# ---------------------------------------------------------
# CloudGuard-OAP AWS Agent Tool
# ---------------------------------------------------------

from langchain_core.tools import tool

from aws_executor import execute_aws_action


@tool
def run_aws_action(
    action: str,
    resource: str
) -> str:
    """
    Execute an AWS action through the CloudGuard-OAP
    security checkpoint.

    AWS execution is simulation-only.
    CloudGuard evaluates policy, risk, and human
    approval before returning the simulated result.
    """

    print(
        "[AWS TOOL CALLED]",
        f"action={action!r},",
        f"resource={resource!r}"
    )

    result = execute_aws_action(
        action,
        resource
    )

    print(
        "[AWS TOOL RESULT]",
        result
    )

    if result.get("approval_required"):
        return (
            "CloudGuard requires human approval "
            "for this AWS action. "
            "The AWS action has NOT been executed."
        )

    if not result.get("success"):
        return (
            "CloudGuard DENIED the AWS action. "
            f"Reason: "
            f"{result['decision']['message']}"
        )

    return (
        "CloudGuard ALLOWED the AWS action. "
        "The AWS action was SIMULATED successfully. "
        f"{result['message']}"
    )
