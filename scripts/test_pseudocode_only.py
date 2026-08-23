"""Dependency-free regression checks for Monstey pseudocode-only mode."""

from __future__ import annotations

from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from idalocalgameai.config import PluginConfig  # noqa: E402
from idalocalgameai.pseudocode_llm import (  # noqa: E402
    PSEUDOCODE_SYSTEM_PROMPT,
    build_pseudocode_chunk_messages,
    extract_pseudocode_body,
    split_assembly_rows,
    wrap_pseudocode,
)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def main() -> int:
    cfg = PluginConfig.from_dict(
        {
            "provider": "gemini",
            "agent_mode": "Council",
            "auto_rename_after_analysis": True,
            "auto_comment_after_analysis": True,
            "auto_toolchain_scouts": True,
            "show_verbal_summary_popup": True,
            "enable_game_research": True,
        }
    )
    require(cfg.provider == "local", "configuration must force the local provider")
    require(cfg.agent_mode == "Single", "configuration must disable multi-agent analysis")
    require(not cfg.auto_rename_after_analysis, "automatic rename must stay disabled")
    require(not cfg.auto_comment_after_analysis, "automatic AI comments must stay disabled")
    require(not cfg.auto_toolchain_scouts, "automatic semantic sidecars must stay disabled")
    require(not cfg.show_verbal_summary_popup, "function summary popup must stay disabled")
    require(not cfg.enable_game_research, "web/game semantic lookup must stay disabled")

    require("Do not explain what the function does" in PSEUDOCODE_SYSTEM_PROMPT, "prompt must ban role analysis")
    require("suggest names" in PSEUDOCODE_SYSTEM_PROMPT, "prompt must ban naming")

    rows = [
        {"address": "0x140001000", "bytes": "8B 41 04", "mnemonic": "mov", "disasm": "mov eax, [rcx+4]"},
        {"address": "0x140001003", "bytes": "83 F8 03", "mnemonic": "cmp", "disasm": "cmp eax, 3"},
        {"address": "0x140001006", "bytes": "75 08", "mnemonic": "jne", "disasm": "jne short loc_140001010"},
        {"address": "0x140001008", "bytes": "E8 00 00 00 00", "mnemonic": "call", "disasm": "call sub_140002000"},
        {"address": "0x14000100D", "bytes": "C3", "mnemonic": "ret", "disasm": "ret"},
    ]
    chunk_rows = [dict(rows[index % len(rows)], address="0x%X" % (0x140001000 + index * 4)) for index in range(25)]
    chunks = split_assembly_rows(chunk_rows, max_rows=12, max_chars=12000)
    require(len(chunks) == 3, "bounded assembly must split deterministically")
    require(sum(len(chunk) for chunk in chunks) == len(chunk_rows), "chunking must preserve every instruction")

    context = {
        "start_ea": "0x140001000",
        "end_ea": "0x14000100E",
        "assembly": rows,
        "database": {"processor": "metapc"},
    }
    messages = build_pseudocode_chunk_messages(context, chunks[0], 0, len(chunks))
    user_prompt = messages[1]["content"]
    require("xrefs" not in user_prompt.lower(), "translation payload must not inject XREF analysis")
    require("gameplay" not in messages[1]["content"].lower(), "user payload must contain assembly only")

    body = extract_pseudocode_body(
        "Here is the analysis:\n```cpp\n// 0x140001000\neax = MEM32[rcx + 4];\n```\nThis reads state."
    )
    require(body.startswith("// 0x140001000"), "model prose must be removed")
    require("This reads state" not in body, "semantic prose outside the code fence must be removed")
    filtered_body = extract_pseudocode_body(
        "```cpp\n// This function likely handles damage.\n// 0x140001000\neax = MEM32[rcx + 4];\n```"
    )
    require("handles damage" not in filtered_body, "speculative semantic comments must be removed")
    require("0x140001000" in filtered_body, "address comments must survive semantic filtering")

    pseudo = wrap_pseudocode(context, [body], [rows], "local-test-model")
    require("monstey_pseudo_140001000" in pseudo, "wrapper must use an address-only synthetic label")
    require("no behavior classification or rename" in pseudo, "display must state the mechanical-only contract")
    require("0x140001000" in pseudo, "source addresses must remain visible")

    plugin_source = (ROOT / "idalocalgameai_plugin.py").read_text(encoding="utf-8")
    panel_source = (ROOT / "idalocalgameai" / "ui" / "panel.py").read_text(encoding="utf-8")
    require("ACTION_ANALYZE_RENAME" not in plugin_source, "rename action must not be registered")
    require("ACTION_ANALYZE_SELECTION" not in plugin_source, "semantic analysis action must not be registered")
    require("MonsteyAI-Convert ASM/Red to Pseudocode" in plugin_source, "right-click converter must be registered")
    require('self.tabs.addTab(self._build_function_tab()' not in panel_source, "Function analysis tab must not be exposed")
    require('self.tabs.addTab(self._build_action_tab()' not in panel_source, "Action Lab must not be exposed")

    print("Monstey pseudocode-only regression checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
