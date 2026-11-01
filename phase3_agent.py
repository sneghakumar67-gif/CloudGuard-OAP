import asyncio
from pathlib import Path
from langchain_core.tools import tool
from aport_guardrails.core import Evaluator, tool_to_pack_id
from aport_guardrails.core.config import write_config

PASSPORT = str(Path.home() / "aport-agent-guardrails" / "tests" / "fixtures" / "passport.oap-v1.json")
config_path = Path("./config.yaml")
write_config(config_path, {"mode": "local", "passport_path": PASSPORT})
evaluator = Evaluator(str(config_path), framework="langchain")

async def guarded_run_command(command: str) -> str:
    """Runs a shell command, but only after CloudGuard/OAP approves it."""
    pack_id = tool_to_pack_id("run_command")
    decision = await evaluator.verify(
        {}, {"capability": pack_id}, {"tool": "run_command", "command": command}
    )
    if not decision.get("allow", False):
        reason = decision["reasons"][0]["message"]
        return f"🚫 BLOCKED by CloudGuard: {reason}"

    # Only reached if CloudGuard approved it
    import subprocess
    result = subprocess.run(command, shell=True, capture_output=True, text=True)
    return f"✅ EXECUTED: {result.stdout or result.stderr}"

async def main():
    print(await guarded_run_command("ls"))
    print()
    print(await guarded_run_command("rm -rf /"))

asyncio.run(main())
