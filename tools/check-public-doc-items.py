#!/usr/bin/env python3
"""Item 5: every member of every exported record or DU type must have an
<item><term>name</term> entry in the type-level docstring. Exit non-zero
with the violation list."""
import re, sys
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else "/root/Fauli/src")
TYPE_RE = re.compile(r"^type\s+(?!internal\b)(?P<name>[A-Za-z_]\w*)\s*=(?P<rest>.*)$")
ONELINE_RE = re.compile(r"^\s*(?:private\s+)?(?P<name>[A-Z]\w*)(?:\s+of\s+.*)?$")
FIELD_RE = re.compile(r"^\s+(?P<name>[a-zA-Z]\w*)\s*:\s*\S")
CASE_RE = re.compile(r"^\s+\|\s*(?P<name>[A-Z]\w*)")

def module_is_public(lines):
    for l in lines[:10]:
        m = re.match(r"^module\s+(.*)$", l)
        if m:
            return "internal" not in m.group(1)
    return False  # namespace file: only checked if it declares the API

def doc_above(lines, idx):
    doc, j = [], idx - 1
    while j >= 0 and lines[j].strip().startswith("///"):
        doc.append(lines[j].strip())
        j -= 1
    return "\n".join(reversed(doc))

def members_of(lines, idx, rest):
    r = ONELINE_RE.match(rest)
    if r and "|" not in rest:
        return "single", [r.group("name")]
    members, kind, j = [], None, idx + 1
    while j < len(lines):
        line = lines[j]
        if not line.strip():
            j += 1
            continue
        if line.strip().startswith("///"):
            j += 1
            continue
        if kind is None:
            if line.lstrip().startswith("{"):
                kind = "record"
                line = "    " + line.lstrip()[1:]  # drop the brace, keep indent
            elif line.lstrip().startswith("|"):
                kind = "union"
            else:
                break
        if kind == "record":
            if line.lstrip().startswith("}"):
                break
            m = FIELD_RE.match(line)
            if m:
                members.append(m.group("name"))
                # inline closing brace: `field : bool }`
                if line.rstrip().endswith("}"):
                    break
            elif kind and not line.startswith(" "):
                break
            else:
                break
        elif kind == "union":
            m = CASE_RE.match(line)
            if m:
                members.append(m.group("name"))
            elif not line.startswith(" "):
                break
            else:
                break
        j += 1
    return kind, members

violations = 0
checked = 0
for path in sorted(ROOT.rglob("*.fs")):
    lines = path.read_text().split("\n")
    if not module_is_public(lines):
        continue
    for i, line in enumerate(lines):
        t = TYPE_RE.match(line)
        if not t:
            continue
        kind, members = members_of(lines, i, t.group("rest"))
        if not members:
            continue
        checked += 1
        doc = doc_above(lines, i)
        missing = [m for m in members if f"<term>{m}</term>" not in doc]
        if missing:
            violations += len(missing)
            print(f"{path.relative_to(ROOT)}:{i + 1} type {t.group('name')} ({kind}): missing {', '.join(missing)}")
print(f"checked {checked} exported aggregate types, {violations} missing item-terms")
sys.exit(1 if violations else 0)
