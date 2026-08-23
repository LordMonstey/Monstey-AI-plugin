"""Small-context local-LLM translation from IDA assembly to pseudo-C."""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List

from .asm_pseudocode import reconstruct_pseudocode_from_context, render_asm_source
from .sanitize import sanitize_prompt_text, sanitize_text


PSEUDOCODE_SYSTEM_PROMPT = """You are a mechanical assembly-to-pseudo-C translator inside IDA Pro.

Translate only the supplied instructions. Your job is representation, not semantic analysis.

Hard rules:
- Return only one fenced cpp code block containing BODY STATEMENTS. Do not emit a function signature.
- Preserve source addresses as comments, especially for calls, branches, labels, and memory writes.
- Preserve unknown values as register names, unknown_arg_N, MEM<bits>[expression], or explicit TODO comments.
- Preserve signed/unsigned uncertainty and operand widths when the assembly does not prove them.
- Keep calls by their exact IDA target label or address. Never invent API, engine, class, gameplay, driver, or domain names.
- Do not explain what the function does. Do not summarize, classify, score confidence, suggest names, hooks, comments, or renames.
- Do not infer intent from strings, xrefs, process names, prior analysis, or common patterns.
- Prefer explicit goto/labels over an attractive but unproven high-level loop or if/else structure.
- Never omit an instruction merely because it looks like compiler boilerplate or obfuscation.
"""

_FENCE_RE = re.compile(r"```(?:c\+\+|cpp|cc|c)?\s*(.*?)```", re.IGNORECASE | re.DOTALL)
_FUNCTION_WRAPPER_RE = re.compile(r"^[^{]*\{(.*)\}\s*$", re.DOTALL)
_CODE_TOKEN_RE = re.compile(
    r"(?:;|\{|\}|\bgoto\b|\breturn\b|\bif\s*\(|\bMEM(?:8|16|32|64|128|256|512|\?)\s*\[|\b(?:r(?:ax|bx|cx|dx|si|di|bp|sp|\d+)|e(?:ax|bx|cx|dx|si|di|bp|sp))\b)",
    re.IGNORECASE,
)
_SEMANTIC_COMMENT_RE = re.compile(
    r"\b(?:this function|the function|appears to|seems to|likely|probably|its purpose|responsible for|used to|handles?|gameplay|player|damage|health|entity|engine role)\b",
    re.IGNORECASE,
)


def _as_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _fmt_ea(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return "0x%X" % int(text, 0)
    except Exception:
        return text


def split_assembly_rows(
    rows: Iterable[Dict[str, Any]],
    max_rows: int = 64,
    max_chars: int = 7200,
) -> List[List[Dict[str, Any]]]:
    """Split instruction rows without requiring a large model context window."""
    chunks: List[List[Dict[str, Any]]] = []
    current: List[Dict[str, Any]] = []
    current_chars = 0
    row_limit = max(12, min(int(max_rows), 96))
    char_limit = max(1800, min(int(max_chars), 12000))

    for item in rows:
        if not isinstance(item, dict):
            continue
        preview = render_asm_source({"assembly": [item]})
        item_chars = len(preview) + 1
        if current and (len(current) >= row_limit or current_chars + item_chars > char_limit):
            chunks.append(current)
            current = []
            current_chars = 0
        current.append(item)
        current_chars += item_chars
    if current:
        chunks.append(current)
    return chunks


def build_pseudocode_chunk_messages(
    context: Dict[str, Any],
    rows: List[Dict[str, Any]],
    chunk_index: int,
    chunk_count: int,
) -> List[Dict[str, str]]:
    start = _fmt_ea((rows[0] if rows else {}).get("address"))
    end = _fmt_ea((rows[-1] if rows else {}).get("address"))
    assembly = sanitize_prompt_text(render_asm_source({"assembly": rows}), 14000)
    user = (
        "Translate instruction chunk %d/%d into conservative pseudo-C body statements.\n"
        "Source range: %s - %s\n"
        "Architecture: %s\n"
        "Keep cross-chunk targets as address-based labels. Output one cpp fence and nothing else.\n\n"
        "ASSEMBLY:\n%s"
        % (
            int(chunk_index) + 1,
            int(chunk_count),
            start or "unknown",
            end or "unknown",
            sanitize_text(
                ((context.get("database") or {}).get("processor") or "IDA current processor"),
                max_chars=80,
                collapse_ws=True,
            ),
            assembly,
        )
    )
    return [
        {"role": "system", "content": PSEUDOCODE_SYSTEM_PROMPT},
        {"role": "user", "content": user},
    ]


def extract_pseudocode_body(raw: str) -> str:
    """Extract code only and discard model prose or a redundant wrapper."""
    text = str(raw or "").replace("\x00", "").replace("\r\n", "\n").strip()
    fenced = [match.strip() for match in _FENCE_RE.findall(text) if match.strip()]
    if fenced:
        text = max(fenced, key=len)
    else:
        lines = text.splitlines()
        while lines and not _CODE_TOKEN_RE.search(lines[0]):
            lines.pop(0)
        while lines:
            tail = lines[-1].strip()
            if _CODE_TOKEN_RE.search(tail) or tail.startswith(("//", "/*", "*", "}")) or re.match(r"^[A-Za-z_.$?@][\w.$?@]*:$", tail):
                break
            lines.pop()
        text = "\n".join(lines).strip()

    wrapper = _FUNCTION_WRAPPER_RE.match(text)
    if wrapper and ("(" in text.split("{", 1)[0] or text.lstrip().startswith("{")):
        text = wrapper.group(1).strip()

    cleaned_lines = []
    for line in text.replace("```", "").splitlines():
        stripped = line.strip()
        if stripped.startswith(("//", "/*", "*")) and _SEMANTIC_COMMENT_RE.search(stripped):
            continue
        cleaned_lines.append(line.rstrip())
    text = "\n".join(cleaned_lines).strip()
    if len(text) > 50000:
        text = text[:50000].rstrip() + "\n/* model output truncated by Monstey */"
    if not text or not _CODE_TOKEN_RE.search(text):
        raise ValueError("Local model response did not contain usable pseudo-C statements")
    return text


def deterministic_chunk_body(context: Dict[str, Any], rows: List[Dict[str, Any]]) -> str:
    chunk_context = dict(context)
    chunk_context["assembly"] = list(rows)
    if rows:
        chunk_context["start_ea"] = rows[0].get("address") or context.get("start_ea")
        chunk_context["end_ea"] = rows[-1].get("address") or context.get("end_ea")
    draft = reconstruct_pseudocode_from_context(chunk_context)
    text = str(draft.get("pseudo") or "").strip()
    if "{" in text and "}" in text:
        text = text.split("{", 1)[1].rsplit("}", 1)[0].strip()
    return text or "/* No pseudo-C could be reconstructed for this chunk. */"


def wrap_pseudocode(
    context: Dict[str, Any],
    bodies: List[str],
    chunk_rows: List[List[Dict[str, Any]]],
    model: str,
) -> str:
    start = _fmt_ea(context.get("start_ea") or context.get("current_ea"))
    end = _fmt_ea(context.get("end_ea"))
    safe_suffix = re.sub(r"[^0-9A-Fa-f]", "", start.replace("0x", "")) or "region"
    out = [
        "/*",
        " MonsteyAI local ASM -> pseudo-C translation.",
        " Mechanical reading aid only: no behavior classification or rename was generated.",
        " Source: %s%s" % (start or "unknown", (" - " + end) if end else ""),
        " Model: %s" % sanitize_text(model or "local", max_chars=120, collapse_ws=True),
        "*/",
        "__int64 __fastcall monstey_pseudo_%s(/* unknown arguments */)" % safe_suffix,
        "{",
    ]
    for index, body in enumerate(bodies):
        rows = chunk_rows[index] if index < len(chunk_rows) else []
        chunk_start = _fmt_ea((rows[0] if rows else {}).get("address"))
        chunk_end = _fmt_ea((rows[-1] if rows else {}).get("address"))
        out.append("    /* chunk %d: %s - %s */" % (index + 1, chunk_start or "?", chunk_end or "?"))
        for line in str(body or "").splitlines():
            out.append("    " + line.rstrip())
    out.append("}")
    return "\n".join(out)


def pseudocode_result(
    context: Dict[str, Any],
    pseudo: str,
    chunk_count: int,
    llm_chunks: int,
    fallback_chunks: int,
    model: str,
    warnings: List[str],
) -> Dict[str, Any]:
    return {
        "available": bool(str(pseudo or "").strip()),
        "kind": "llm_pseudocode" if llm_chunks else "deterministic_pseudocode",
        "pseudo": str(pseudo or ""),
        "lines": str(pseudo or "").splitlines(),
        "line_count": len(str(pseudo or "").splitlines()),
        "instruction_count": len(_as_list(context.get("assembly"))),
        "chunk_count": int(chunk_count),
        "llm_chunk_count": int(llm_chunks),
        "fallback_chunk_count": int(fallback_chunks),
        "source_start": context.get("start_ea") or context.get("current_ea") or "",
        "source_end": context.get("end_ea") or "",
        "model": str(model or "local"),
        "warnings": [str(item)[:500] for item in warnings[:12]],
    }
