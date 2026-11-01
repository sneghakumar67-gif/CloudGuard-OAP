import asyncio
from pathlib import Path
from aport_guardrails.core import Evaluator, build_tool_context, tool_to_pack_id
from aport_guardrails.core.config import write_config

PASSPORT = str(Path.home() / "aport-agent-guardrails" / "tests" / "fixtures" / "passport.oap-v1.json")

async def main():
    config_path = Path("./config.yaml")
    write_config(config_path, {"mode": "local", "passport_path": PASSPORT})

    evaluator = Evaluator(str(config_path), framework="langchain")

    for label, tool_name, tool_input in [
        ("ALLOW case", "run_command", {"command": "ls"}),
        ("DENY case", "run_command", {"command": "rm -rf /"}),
    ]:
        pack_id = tool_to_pack_id(tool_name)
        tool_ctx = build_tool_context(tool_name, tool_input)
        print(f"\n--- {label} ---")
        print("pack_id:", pack_id)
        print("tool_ctx:", tool_ctx)
        decision = await evaluator.verify(
    {},
    {"capability": pack_id},
    {"tool": tool_name, "command": tool_input.get("command")}  # flattened, matches what bash expects
)
        print("RAW DECISION:", decision)

asyncio.run(main())
