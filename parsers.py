"""
Parse dependency files into a list of (name, version_spec).
Version spec can be exact or range; we normalize for lookup.
"""
import re


def parse_requirements(path):
    """requirements.txt: one package per line, optional version."""
    out = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            # strip inline comments
            if " #" in line:
                line = line.split(" #")[0].strip()
            # name only, or name==x, name>=x, etc.
            m = re.match(r"([a-zA-Z0-9_-]+)\s*([=<>!~]+.*)?", line)
            if m:
                name = m.group(1).lower()
                spec = (m.group(2) or "").strip()
                if spec and not re.match(r"[=<>!~]", spec):
                    continue
                out.append((name, _norm_spec(spec)))
    return out


def _norm_spec(spec):
    """Get a single comparable version if possible (e.g. ==2.28.0 -> 2.28.0)."""
    if not spec:
        return None
    spec = spec.lstrip()
    if spec.startswith("=="):
        return spec[2:].strip()
    if spec.startswith("~="):
        # ~=2.28.0 -> 2.28.0
        return spec[2:].strip()
    return None
