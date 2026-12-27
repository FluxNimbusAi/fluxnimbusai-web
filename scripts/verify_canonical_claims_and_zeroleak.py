#!/usr/bin/env python3
"""Canonical claims + zero-leak verification for DML8-FNW-COPY-SHIELD.
Asserts: byte-exact canonical vectors, challenge counts, no workstation path leaks,
no retired strings, no APY/APR in active surfaces (allowlist-aware).
stdlib-only, fail-closed. No network, no deps."""
import hashlib, json, os, re, sys, pathlib

ROOT = pathlib.Path(os.environ.get("CANONICAL_ROOT") or pathlib.Path(__file__).resolve().parent.parent)
errors = []

# --- (a) scripts/pot_poc_v54_vectors.json: 17630 B, SHA-256 ba2...dbc37, 0 CR ---
vp = ROOT / "scripts" / "pot_poc_v54_vectors.json"
if not vp.exists():
    errors.append("MISSING: scripts/pot_poc_v54_vectors.json")
else:
    vb = vp.read_bytes()
    if len(vb) != 17630:
        errors.append(f"pot_poc_v54_vectors.json size={len(vb)} expected=17630")
    actual_sha = hashlib.sha256(vb).hexdigest()
    if actual_sha != "ba04717756a1de7030d2a5cdc9a5c6bfb776e37d37cd8fd9252d048bd61dbc37":
        errors.append(f"pot_poc_v54_vectors.json sha256={actual_sha} expected=ba04717756a1de7030d2a5cdc9a5c6bfb776e37d37cd8fd9252d048bd61dbc37")
    if b'\r' in vb:
        errors.append("pot_poc_v54_vectors.json contains CR bytes")

# --- (b) well-known/kaizen-challenges.json: 17888 B, SHA-256 a4f...dfa, 17+5=22 challenges ---
kp = ROOT / "well-known" / "kaizen-challenges.json"
if not kp.exists():
    errors.append("MISSING: well-known/kaizen-challenges.json")
else:
    kb = kp.read_bytes()
    if len(kb) != 17888:
        errors.append(f"kaizen-challenges.json size={len(kb)} expected=17888")
    actual_ksa = hashlib.sha256(kb).hexdigest()
    if actual_ksa != "a4f68f7b1a4c2dff1b5deb9b4f76dea28d7ee7da2356487cbcbf74d5166d4dfa":
        errors.append(f"kaizen-challenges.json sha256={actual_ksa} expected=a4f68f7b1a4c2dff1b5deb9b4f76dea28d7ee7da2356487cbcbf74d5166d4dfa")
    kd = json.loads(kb)
    total_challenges = 0
    if isinstance(kd, list):
        total_challenges = len(kd)
    elif isinstance(kd, dict):
        for k, v in kd.items():
            if isinstance(v, list):
                total_challenges += len(v)
    if total_challenges != 22:
        errors.append(f"kaizen-challenges.json challenge count={total_challenges} expected=22 (17+5)")

# --- (c) 0 workstation path leaks (dbvis, 45u5ai) across tracked files ---
LEAK_PATTERNS = [b'dbvis', b'45u5ai']
SKIP_DIRS = {'.git', 'node_modules', '.next', 'build'}
TEXT_SUFFIXES = ('.html', '.js', '.ts', '.tsx', '.json', '.md', '.yml', '.mjs', '.txt')
leak_count = 0
for suffix in TEXT_SUFFIXES:
    for f in ROOT.rglob(f'*{suffix}'):
        if not f.is_file():
            continue
        rel = f.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        try:
            content = f.read_bytes()
        except Exception:
            continue
        for pat in LEAK_PATTERNS:
            if pat in content:
                leak_count += 1
                errors.append(f"Path leak '{pat.decode()}' found in {rel}")

# --- (d) 0 retired strings and 0 APY/APR in active surfaces ---
RETIRED_STRINGS = ['175 bps', '365d Jubilee', '8 tools', '8 read-only tools', '3.6.0.tgz']
APY_PATTERN = re.compile(r'\bAPY\b|\bAPR\b')
# Allowlist: compliance.md negation context and scripts/* tests
retired_count = 0
apy_count = 0
for suffix in TEXT_SUFFIXES:
    for f in ROOT.rglob(f'*{suffix}'):
        if not f.is_file():
            continue
        rel = f.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        # Skip scripts/ directory for APY check (test files may reference APY)
        in_scripts = str(rel).startswith('scripts' + os.sep) or str(rel).startswith('scripts/')
        try:
            content = f.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            continue
        # Retired strings check (all files)
        for retired in RETIRED_STRINGS:
            if retired.lower() in content.lower():
                retired_count += 1
                errors.append(f"Retired string '{retired}' found in {rel}")
        # APY/APR check (skip scripts/ and compliance.md negation)
        if not in_scripts and 'compliance.md' not in str(rel):
            for m in APY_PATTERN.finditer(content):
                apy_count += 1
                errors.append(f"APY/APR found in {rel} at pos {m.start()}: ...{content[max(0,m.start()-30):m.end()+30]}...")

if retired_count > 0 or apy_count > 0:
    pass  # errors already appended

# --- Summary ---
if errors:
    print(f"FAIL: {len(errors)} error(s) found:")
    for e in errors:
        print(f"  - {e}")
    sys.exit(1)
else:
    print("PASS: All canonical claims and zero-leak checks passed.")
    sys.exit(0)
