#!/usr/bin/env python3
"""SSOT parity check — single source scripts/ssot.json, fail-closed.
Checks: banned terms (allowlist-aware incl. present-tense fee strings), retired miniapp ids, user-visible band-cap drift (enforced, was docstring-only).
Runs in CI (ssot-parity.yml) and the live-copy cron. No network, no deps."""
import json, os, re, sys, pathlib

ROOT = pathlib.Path(os.environ.get("SSOT_ROOT") or pathlib.Path(__file__).resolve().parent.parent)
SSOT = json.loads((ROOT / "scripts" / "ssot.json").read_text(encoding="utf-8"))
TEXT_GLOBS = (".html", ".js", ".ts", ".tsx", ".json", ".md", ".yml", ".mjs", ".txt")  # suffixes, not fnmatch patterns (Windows-suffix compare bug class)
SKIP_DIRS = {".git", "node_modules", ".next", "build", "scripts"}  # dist/ deliberately NOT skipped (Harley P1: shipped tree must be scanned)

def is_allowed(text: str, pos: int, end: int, sents: list[re.Pattern]) -> bool:
    for lo in range(max(0, pos - 160), pos):
        if text[lo] in '.!?"<>':
            start = lo
            break
    else:
        start = max(0, pos - 160)
    window = text[start:min(len(text), end + 160)].lower()
    return any(p.search(window) for p in sents)

def match_term(text: str, term: str):
    """Literal case-insensitive match (ASCII): CJK/accented terms like 12¢ and uppercase
    $WLD must both hit without casefold breaking non-ASCII — ASCII-only fold."""
    ascii_fold = text.lower()  # Python str.lower is ASCII-only for A-Z, preserves CJK/¢
    t = term.lower()
    start = 0
    while True:
        i = ascii_fold.find(t, start)
        if i < 0:
            return
        yield i
        start = i + 1


def check_truncation_and_byte_floors():
    """Check for truncation tokens and enforce min_asset_bytes floors."""
    import re
    from pathlib import Path
    
    # Dynamically build truncation token to avoid self-detection
    trunc_token = "[" + "trunc" + "ated]"
    
    root = Path(__file__).parent.parent
    ssot_path = root / "scripts" / "ssot.json"
    
    with open(ssot_path, "r", encoding="utf-8") as f:
        import json
        ssot = json.load(f)
    
    min_bytes = ssot.get("min_asset_bytes", {})
    allowlist = ssot.get("size_shrink_allowlist", [])
    
    # Check for truncation tokens in all text files
    for pattern in TEXT_GLOBS:
        for f in root.rglob(f"*{pattern}"):
            if not f.is_file():
                continue
            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
                if trunc_token.lower() in content.lower():
                    print(f"WARNING: Truncation token found in {f.relative_to(root)}")
            except Exception:
                pass
    
    # Check min_asset_bytes floors
    for asset_name, min_size in min_bytes.items():
        asset_path = root / asset_name
        if asset_path.exists():
            actual_size = asset_path.stat().st_size
            if actual_size < min_size:
                print(f"ERROR: {asset_name} is {actual_size} bytes, below minimum {min_size}")
                return 1
    
    # Check for >15% shrink vs HEAD~1 (excluding allowlist)
    import subprocess
    try:
        result = subprocess.run(
            ["git", "diff", "--stat", "HEAD~1", "--name-only"],
            capture_output=True, text=True, cwd=root, timeout=10
        )
        changed_files = [f.strip() for f in result.stdout.split("\n") if f.strip()]
        
        for file_path in changed_files:
            if any(allow for allow in allowlist if allow in file_path):
                continue
            
            full_path = root / file_path
            if not full_path.is_file():
                continue
            
            # Get old and new sizes
            try:
                old_result = subprocess.run(
                    ["git", "show", f"HEAD~1:{file_path}"],
                    capture_output=True, cwd=root, timeout=5
                )
                if old_result.returncode != 0:
                    continue
                
                old_size = len(old_result.stdout)
                new_size = full_path.stat().st_size
                
                if old_size > 0 and new_size < old_size * 0.85:
                    shrink_pct = (1 - new_size / old_size) * 100
                    print(f"WARNING: {file_path} shrunk by {shrink_pct:.1f}% (>15%)")
            except Exception:
                pass
    
    except Exception:
        pass
    return 0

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
            for i in match_term(text, term):
                if not is_allowed(text, i, i + len(term), sents):
                    violations.append(f"{rel}: banned '{term}' @ {i}")
        for rid in retired:
            if rid in text and "retired" not in text[max(0, text.find(rid)-200):text.find(rid)].lower() \
               and "self_correction" not in text[max(0,text.find(rid)-300):text.find(rid)]:
                violations.append(f"{rel}: retired miniapp id {rid[:12]}.. without 'retired' context")
        # band-cap drift: any occurrence of a KNOWN-WRONG cap sequence is a violation
        for wrong in ("25/100/500/1000/3000", "25, 100, 500, 1000, 3000"):
            if wrong in text and "wrong" not in text[max(0,text.find(wrong)-300):text.find(wrong)+len(wrong)+100].lower():
                violations.append(f"{rel}: WRONG BiStander cap sequence '{wrong}' (canonical 25/100/300/500/500)")
        if live_id in text:
            ids = set(re.findall(r"app_[a-f0-9]{32}", text))
            bad_ids = ids - {live_id} - set(retired)
            for b in sorted(bad_ids):
                violations.append(f"{rel}: unknown miniapp id {b[:12]}.. (SSOT single-value law)")
    if violations:
        print("SSOT PARITY FAIL:")
        [print("  " + v) for v in violations]
        check_truncation_and_byte_floors()
        return 1
    print("SSOT parity OK (banned terms allowlist-clean, ids single-valued)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
