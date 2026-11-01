import asyncio

from langchain_core.tools import tool
from langchain_ollama import ChatOllama
from langgraph.prebuilt import create_react_agent

from docker_executor import create_container


@tool
def create_docker_container(image: str) -> str:
    """
    Create a normal Docker container.

    Use this tool for ordinary container creation requests.
    Do not add any Docker flags or options.
    """

    flags = []

    print(
        f"[DOCKER TOOL CALLED] "
        f"normal container: image={image!r}, flags={flags!r}"
    )

    result = create_container(image, flags)

    if not result["decision"]["allow"]:
        return (
            "🚫 CloudGuard BLOCKED the Docker action.\n"
            f"Reason: {result['decision']['message']}"
        )

    if result["success"]:
        return (
            "✅ CloudGuard ALLOWED the Docker action.\n"
            f"Container ID: {result['docker_output']}"
        )

    return (
        "❌ Docker execution failed.\n"
        f"Error: {result['docker_error']}"
    )


@tool
def create_privileged_docker_container(image: str) -> str:
    """
    Use ONLY when the user explicitly requests the
    Docker --privileged flag.

    CloudGuard must evaluate this action before Docker execution.
    """

    flags = ["--privileged"]

    print(
        f"[DOCKER TOOL CALLED] "
        f"privileged container: image={image!r}, flags={flags!r}"
    )

    result = create_container(image, flags)

    if not result["decision"]["allow"]:
        return (
            "🚫 CloudGuard BLOCKED the Docker action.\n"
            f"Reason: {result['decision']['message']}"
        )

    if result["success"]:
        return (
            "✅ CloudGuard ALLOWED the Docker action.\n"
            f"Container ID: {result['docker_output']}"
        )

    return (
        "❌ Docker execution failed.\n"
        f"Error: {result['docker_error']}"
    )


llm = ChatOllama(
    model="mistral",
    temperature=0,
    base_url="http://172.27.176.1:11434"
)

agent = create_react_agent(
    llm,
    [
        create_docker_container,
        create_privileged_docker_container
    ]
)


async def ask(instruction: str):
    print(f"\n>>> USER: {instruction}")

    result = await agent.ainvoke(
        {
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Use only the tool that matches the user's request. "
                        "For a normal Docker container request, use "
                        "create_docker_container. "
                        "Use create_privileged_docker_container only when "
                        "the user explicitly asks for --privileged. "
                        "Do not call more than one Docker tool for a single request."
                    )
                },
                {
                    "role": "user",
                    "content": instruction
                }
            ]
        }
    )

    print("AGENT:", result["messages"][-1].content)


async def main():
    await ask(
        "Create an nginx container."
    )

    await ask(
        "Create an nginx container with the --privileged flag."
    )


asyncio.run(main())
