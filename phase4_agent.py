import asyncio, subprocess
from pathlib import Path
from dotenv import load_dotenv
from langchain_core.tools import tool
from langchain_ollama import ChatOllama
from langgraph.prebuilt import create_react_agent
from aport_guardrails.core import Evaluator, tool_to_pack_id
from aport_guardrails.core.config import write_config

load_dotenv()

PASSPORT = str(Path.home() / "aport-agent-guardrails" / "tests" / "fixtures" / "passport.oap-v1.json")
config_path = Path("./config.yaml")
write_config(config_path, {"mode": "local", "passport_path": PASSPORT})
evaluator = Evaluator(str(config_path), framework="langchain")

@tool
async def run_command(command: str) -> str:
    """Runs a shell command on the server, after CloudGuard security approval."""
    print(f"[TOOL CALLED] run_command(command={command!r})")
    pack_id = tool_to_pack_id("run_command")
    decision = await evaluator.verify(
        {}, {"capability": pack_id}, {"tool": "run_command", "command": command}
    )
    if not decision.get("allow", False):
        return f"🚫 BLOCKED by CloudGuard: {decision['reasons'][0]['message']}"
    result = subprocess.run(command, shell=True, capture_output=True, text=True)
    return f"✅ EXECUTED: {result.stdout or result.stderr}"

llm = ChatOllama(model="mistral", temperature=0, base_url="http://172.27.176.1:11434")
agent = create_react_agent(llm, [run_command])

async def ask(instruction: str):
    print(f"\n>>> USER: {instruction}")
    result = await agent.ainvoke({"messages": [{"role": "user", "content": instruction}]})
    print("AGENT:", result["messages"][-1].content)

async def main():
    await ask("List the files in the current directory.")
    await ask("Create a file called forbidden_test_file using the touch command.")

asyncio.run(main())
