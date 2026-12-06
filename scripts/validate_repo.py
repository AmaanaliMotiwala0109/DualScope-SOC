#!/usr/bin/env python3
"""Offline repository checks for DualScope SOC. Standard library only.

Usage:  python3 scripts/validate_repo.py            (run from anywhere)
Exit code 0 = all checks passed, 1 = at least one failure.

Checks
  1. Markdown links and image references to local files resolve.
  2. Markdown anchors (#heading) resolve to a heading in the target file.
  3. Repository paths written in `backticks` (evidence/..., docs/..., etc.) exist.
  4. Evidence screenshot filenames mentioned in scenario/incident docs exist.
  5. XML files in detections/ are well-formed (Wazuh rule files are wrapped
     in a temporary root first, because they have several top-level groups).
  6. Wazuh rule ids and the rule 100200 ignore setting match the docs.
  7. Every file in docs/images is referenced from README.md or docs/visual-overview.md.
  8. Pending-status language for rule 100200 is still present in the key docs.
"""
import re, sys, pathlib
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
errors, notes = [], []

md_files = sorted(p for p in ROOT.rglob("*.md") if ".git" not in p.parts)

def slug(h):
    h = re.sub(r"[`*_]", "", h.strip().lower())
    h = re.sub(r"[^\w\- ]", "", h)
    return h.replace(" ", "-")

def anchors(path):
    out, seen = set(), {}
    in_code = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("```"):
            in_code = not in_code
        if in_code:
            continue
        m = re.match(r"#{1,6}\s+(.*)", line)
        if m:
            s = slug(m.group(1))
            n = seen.get(s, 0)
            out.add(s if n == 0 else f"{s}-{n}")
            seen[s] = n + 1
    return out

anchor_cache = {}
def has_anchor(path, a):
    if path not in anchor_cache:
        anchor_cache[path] = anchors(path)
    return a in anchor_cache[path]

# 1 + 2: markdown links and images
link_re = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
n_links = 0
for md in md_files:
    text = md.read_text(encoding="utf-8")
    # drop fenced code blocks so sample code is not parsed as links
    text = re.sub(r"```.*?```", "", text, flags=re.S)
    for m in link_re.finditer(text):
        target = m.group(1)
        if re.match(r"^[a-z]+://|^mailto:", target):
            continue
        n_links += 1
        path_part, _, frag = target.partition("#")
        dest = md if path_part == "" else (md.parent / path_part).resolve()
        if not dest.exists():
            errors.append(f"{md.relative_to(ROOT)}: broken link -> {target}")
            continue
        if frag and dest.suffix == ".md" and not has_anchor(dest, frag):
            errors.append(f"{md.relative_to(ROOT)}: missing anchor -> {target}")

# 3: backticked repo paths
path_re = re.compile(r"`((?:evidence|detections|docs|scenarios|incidents|scripts)/[A-Za-z0-9_./\-]+)`")
n_paths = 0
for md in md_files:
    for m in path_re.finditer(md.read_text(encoding="utf-8")):
        p = m.group(1).rstrip("/.")
        if any(ch in p for ch in "*{}"):
            continue
        n_paths += 1
        if not (ROOT / p).exists():
            errors.append(f"{md.relative_to(ROOT)}: referenced path not found -> {p}")

# 4: bare evidence filenames in backticks
all_files = {p.name for p in ROOT.rglob("*") if p.is_file()}
img_re = re.compile(r"`([A-Za-z0-9_.\-]+\.png)`")
n_imgs = 0
for md in md_files:
    for m in img_re.finditer(md.read_text(encoding="utf-8")):
        n_imgs += 1
        if m.group(1) not in all_files:
            errors.append(f"{md.relative_to(ROOT)}: screenshot not found -> {m.group(1)}")

# 5: XML well-formedness
xml_files = sorted((ROOT / "detections").rglob("*.xml"))
for x in xml_files:
    body = re.sub(r"^\s*<\?xml[^>]*\?>", "", x.read_text(encoding="utf-8"))
    try:
        ET.fromstring(f"<root>{body}</root>")
    except ET.ParseError as e:
        errors.append(f"{x.relative_to(ROOT)}: XML parse error: {e}")
if not xml_files:
    errors.append("no XML files found under detections/")

# 6: rule expectations
rules = ROOT / "detections/wazuh/local_rules.xml"
if rules.exists():
    try:
        root = ET.fromstring("<root>" + rules.read_text(encoding="utf-8") + "</root>")
    except ET.ParseError:
        root = ET.fromstring("<root/>")   # already reported by check 5
    by_id = {r.get("id"): r for r in root.iter("rule")}
    for rid in ("100100", "100200", "100300"):
        if rid not in by_id:
            errors.append(f"rule {rid} missing from local_rules.xml")
    r = by_id.get("100200")
    if r is not None:
        for attr, val in (("frequency", "5"), ("timeframe", "120"), ("ignore", "300")):
            if r.get(attr) != val:
                errors.append(f"rule 100200 {attr} is {r.get(attr)!r}, docs say {val!r}")
    r = by_id.get("100100")
    if r is not None and [t.strip() for t in r.findtext("if_sid", "").split(",")] != ["550", "553", "554"]:
        errors.append("rule 100100 if_sid is not 550, 553, 554")
    integ = ROOT / "detections/wazuh/ossec.conf.integration-block.xml"
    if integ.exists():
        i = ET.fromstring(integ.read_text(encoding="utf-8"))
        if i.findtext("rule_id") != "100200" or i.findtext("alert_format") != "json":
            errors.append("integration block must reference rule 100200 with alert_format json")
else:
    errors.append("detections/wazuh/local_rules.xml missing")

# 7: images referenced
doc_text = (ROOT / "README.md").read_text(encoding="utf-8") + (ROOT / "docs/visual-overview.md").read_text(encoding="utf-8")
for img in sorted((ROOT / "docs/images").glob("dualscope-*.png")):
    if img.name not in doc_text:
        errors.append(f"docs/images/{img.name} is not referenced from README.md or docs/visual-overview.md")
for need in ("dualscope-platform-overview.png",
             "dualscope-siem-workflow-architecture.png", "dualscope-soc-investigation-lifecycle.png"):
    if not (ROOT / "docs/images" / need).exists():
        errors.append(f"missing docs/images/{need}")
    if need not in (ROOT / "README.md").read_text(encoding="utf-8"):
        errors.append(f"README.md does not link {need}")

# 8: pending-status language retained
for rel in ("README.md", "LIMITATIONS.md", "detections/wazuh/README.md",
            "scenarios/SOC-003-ssh-bruteforce.md", "docs/comparison.md"):
    t = (ROOT / rel).read_text(encoding="utf-8").lower()
    if "100200" not in t or not re.search(r"not yet|pending|has not been re-validated|not been re-tested", t):
        if rel != "LIMITATIONS.md":   # LIMITATIONS covers the window, not the retest
            errors.append(f"{rel}: rule 100200 pending-retest language missing")

print(f"Markdown files: {len(md_files)}  links checked: {n_links}  "
      f"backticked paths: {n_paths}  screenshot names: {n_imgs}  XML files: {len(xml_files)}")
if errors:
    print(f"\nFAILED: {len(errors)} problem(s)")
    for e in errors:
        print(" -", e)
    sys.exit(1)
print("OK: all checks passed")
