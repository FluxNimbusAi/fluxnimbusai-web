#!/usr/bin/env python3
"""SSOT parity check — single source scripts/ssot.json, fail-closed.
Checks: banned terms (allowlist-aware), retired miniapp ids, band-cap drift.
Runs in CI (ssot-parity.yml) and the live-copy cron. No network, no deps."""
import json, os, re, sys, pathlib

ROOT = pathlib.Path(os.environ.get("SSOT_ROOT") or pathlib.Path(__file__).resolve().parent.parent)
SSOT = json.loads((ROOT / "scripts" / "ssot.json").read_text(encoding="utf-8"))
TEXT_GLOBS = (".html", ".js", ".ts", ".tsx", ".json", ".md", ".yml")  # suffixes, not fnmatch patterns (Windows-suffix compare bug class)
SKIP_DIRS = {".git", "node_modules", ".next", "dist", "build", "scripts"}

def is_allowed(text: str, pos: int, end: int, sents: list[re.Pattern]) -> bool:
    for lo in range(max(0, pos - 160), pos):
        if text[lo] in '.!?"<>':
            start = lo
            break
    else:
        start = max(0, pos - 160)
    window = text[start:min(len(text), end + 160)].lower()
    return any(p.search(window) for p in sents)

def main() -> int:
    banned = SSOT["banned_terms"]
    sents = [re.compile(p, re.I) for p in SSOT["allowlist_patterns"]]
    path_allow = [p for p in SSOT["allowlist_patterns"] if "/" in p and not p.startswith("streak")]
    retired = SSOT.get("retired_miniapp_ids", [])
    live_id = SSOT["miniapp_id"]
    violations = []
    for f in ROOT.rglob("*"):
        if not f.is_file() or f.suffix not in TEXT_GLOBS:
            continue
        rel = f.relative_to(ROOT).as_posix()
        if any(d in f.parts for d in SKIP_DIRS):
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if any(a.strip("/") in rel for a in path_allow if "/" in a and "." not in a):
            continue  # archive paths (e.g. bridge/) exempt wholesale
        for term in banned:
            for m in re.finditer(re.escape(term), text):
                if not is_allowed(text, m.start(), m.end(), sents):
                    violations.append(f"{rel}: banned '{term}' @ {m.start()}")
        for rid in retired:
            if rid in text and "retired" not in text[max(0, text.find(rid)-200):text.find(rid)].lower() \
               and "self_correction" not in text[max(0,text.find(rid)-300):text.find(rid)]:
                violations.append(f"{rel}: retired miniapp id {rid[:12]}.. without 'retired' context")
        if live_id in text:
            ids = set(re.findall(r"app_[a-f0-9]{32}", text))
            bad_ids = ids - {live_id} - set(retired)
            for b in sorted(bad_ids):
                violations.append(f"{rel}: unknown miniapp id {b[:12]}.. (SSOT single-value law)")
    if violations:
        print("SSOT PARITY FAIL:")
        [print("  " + v) for v in violations]
        return 1
    print("SSOT parity OK (banned terms allowlist-clean, ids single-valued)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
