"""Smoke test: connect to the MCP server over stdio and call real tools."""
from __future__ import annotations

import asyncio
import json
import os
import sys
from contextlib import AsyncExitStack
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

async def run_smoke(case_root: Path) -> dict:
    env = dict(os.environ)
    env["FIND_EVIL_CASE_ROOT"] = str(case_root)
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "find_evil_mcp.server"],
        env=env,
    )
    async with AsyncExitStack() as stack:
        read, write = await stack.enter_async_context(stdio_client(params))
        session = await stack.enter_async_context(ClientSession(read, write))
        await session.initialize()
        tools = await session.list_tools()
        tool_names = [t.name for t in tools.tools]
        calls = {}
        for name, args in [
            ("list_case_files", {"max_files": 20}),
            ("analyze_text_artifact", {"path": "system.log", "context_lines": 0}),
            ("generate_triage_report", {}),
            ("verify_evidence_integrity", {}),
        ]:
            result = await session.call_tool(name, args)
            texts = [c.text for c in result.content if hasattr(c, "text")]
            calls[name] = json.loads(texts[0]) if texts else None
        return {"tool_count": len(tool_names), "tool_names": tool_names, "calls": calls}

def main() -> None:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "sample_case").resolve()
    result = asyncio.run(run_smoke(root))
    print(json.dumps(result, indent=2, sort_keys=True))

if __name__ == "__main__":
    main()
