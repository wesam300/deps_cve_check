#!/usr/bin/env python3
"""
Scan a requirements.txt (or similar) and report CVEs from NVD.
Usage: python main.py [path/to/requirements.txt]
"""
import argparse
import sys
import json

from parsers import parse_requirements
from nvd import cves_for_package


def run(filepath, json_out=False, max_per_package=20):
    deps = parse_requirements(filepath)
    if not deps:
        print("No dependencies found.", file=sys.stderr)
        return 1

    results = {}
    for name, spec in deps:
        try:
            cves = cves_for_package(name, version=spec, max_results=max_per_package)
            if cves:
                results[f"{name}{'@' + spec if spec else ''}"] = cves
        except Exception as e:
            if json_out:
                results[name] = [{"error": str(e)}]
            else:
                print(f"[{name}] error: {e}", file=sys.stderr)

    if json_out:
        print(json.dumps(results, indent=2))
        return 0

    # plain text
    for pkg, vulns in results.items():
        if vulns and isinstance(vulns[0], dict) and "error" in vulns[0]:
            continue
        print(f"\n{pkg}")
        print("-" * 40)
        for c in vulns:
            sev = c.get("severity", "?")
            desc = (c.get("description") or "")[:200]
            if len((c.get("description") or "")) > 200:
                desc += "..."
            print(f"  {c.get('id', '?')} [{sev}]")
            if desc:
                print(f"    {desc}")

    return 0


def main():
    ap = argparse.ArgumentParser(description="Check dependencies against NVD CVE database.")
    ap.add_argument("file", nargs="?", default="requirements.txt", help="Path to requirements file")
    ap.add_argument("-j", "--json", action="store_true", help="Output JSON")
    ap.add_argument("--max", type=int, default=20, help="Max CVEs per package (default 20)")
    args = ap.parse_args()
    sys.exit(run(args.file, json_out=args.json, max_per_package=args.max))


if __name__ == "__main__":
    main()
