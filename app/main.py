from fastapi import FastAPI
from pydantic import BaseModel
from typing import List, Dict, Optional, Any
import re
import json

app = FastAPI(
    title="ABAP Rule 139 — Modernize Type Definition in Declarative Statements",
    version="1.0"
)

# --- Rule description ---
RULE_DESC = (
    "Modernize type definition in declarative statements. "
    "Replaces old style length definitions in declarations by more modern syntax. "
    "Adds a clause TYPE C if no type clause was specified and replaces the "
    "obsolete short-form length definition with a LENGTH clause."
)

# --- Models ---
class Finding(BaseModel):
    pgm_name: Optional[str] = None
    inc_name: Optional[str] = None
    type: Optional[str] = None
    name: Optional[str] = None
    start_line: Optional[int] = None
    end_line: Optional[int] = None
    issue_type: Optional[str] = None
    severity: Optional[str] = None
    line: Optional[int] = None
    message: Optional[str] = None
    suggestion: Optional[str] = None
    snippet: Optional[str] = None
    meta: Optional[Dict[str, Any]] = None


class Unit(BaseModel):
    pgm_name: str
    inc_name: str
    type: str
    name: Optional[str] = ""
    start_line: Optional[int] = 0
    end_line: Optional[int] = 0
    code: Optional[str] = ""
    modernize_findings: Optional[List[Finding]] = None


# --- Regex to detect old-style declarations like DATA var(10). ---
MODERNIZE_TYPE_RE = re.compile(
    r"""
    ^\s*(?P<keyword>DATA|CONSTANTS|STATICS|PARAMETERS)[:]?\s+   # keyword with optional colon
    (?P<var>\w+)\s*                                             # variable name
    \((?P<length>\d+)\)\s*(?:\.|$)                              # (len) ending with . or newline
    """,
    re.IGNORECASE | re.VERBOSE | re.MULTILINE | re.DOTALL
)

# --- Utility functions ---
def line_of_offset(text: str, off: int) -> int:
    return text.count("\n", 0, off) + 1


def snippet_at(text: str, start: int, end: int) -> str:
    s = max(0, start - 60)
    e = min(len(text), end + 60)
    return text[s:e].replace("\n", "\\n")


# --- Suggestion builder ---
def make_generic_suggestion(keyword: str, var: str, length: str) -> str:
    return (
        f"Replace obsolete declaration '{keyword} {var}({length}).' "
        f"with modern syntax '{keyword} {var} TYPE c LENGTH {length}.' "
        f"This adds an explicit TYPE C clause and replaces short-form length with LENGTH."
    )


# --- Core scan logic ---
def scan_unit(unit: Unit) -> Dict[str, Any]:
    src = unit.code or ""
    findings: List[Dict[str, Any]] = []

    for m in MODERNIZE_TYPE_RE.finditer(src):
        keyword = m.group("keyword")
        var = m.group("var")
        length = m.group("length")
        stmt_text = m.group(0)

        finding = {
            "pgm_name": unit.pgm_name,
            "inc_name": unit.inc_name,
            "type": unit.type,
            "name": unit.name,
            "start_line": unit.start_line,
            "end_line": unit.end_line,
            "issue_type": "Rule139_ModernizeTypeDefinition",
            "severity": "warning",
            "line": line_of_offset(src, m.start()),
            "message": (
                f"Old-style length definition found for variable '{var}' "
                f"in {keyword} statement. Replace with modern TYPE/LENGTH syntax."
            ),
            "suggestion": make_generic_suggestion(keyword, var, length),
            "snippet": snippet_at(src, m.start(), m.end()),
            "meta": {
                "rule": 139,
                "original_statement": stmt_text.strip(),
                "replacement_syntax": f"{keyword} {var} TYPE c LENGTH {length}.",
                "note": RULE_DESC,
            },
        }
        findings.append(finding)

    obj = unit.model_dump()
    obj["modernize_findings"] = findings
    return obj


# --- Endpoint ---
@app.post("/remediate-array")
async def scan_modernize_type(units: List[Unit]):
    results = []
    for u in units:
        res = scan_unit(u)
        if res["modernize_findings"]:
            results.append(res)
    return results


@app.get("/health")
async def health():
    return {"ok": True, "rule": 139}
