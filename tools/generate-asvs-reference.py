#!/usr/bin/env python3
"""Generate the ASVS requirement reference shipped with each skill.

The reference used to be maintained by hand and drifted from the spec in four
separate releases: fabricated sections (V5.5/V5.6, V9.3, V12.3), whole chapters
shifted by one (V10, V14), mis-mapped topics (V4.2, V15.4, V17), understated
levels, and 14 missing sections. This script removes that failure mode by
deriving everything from the pinned ASVS release.

Outputs, for each skill directory:
  reference/V<n>.md      requirement text, IDs and levels for chapter <n>, L1 and L2
  reference/V<n>-L3.md   the same for the chapter's L3 requirements, when it has any
  reference/README.md    provenance and CC BY-SA 4.0 attribution
and rewrites the section index inside each SKILL.md between the markers
defined in MARKER_BEGIN / MARKER_END.

Usage:
  python3 tools/generate-asvs-reference.py            # write
  python3 tools/generate-asvs-reference.py --check     # exit 1 if outputs drift
  python3 tools/generate-asvs-reference.py --source ../asvs   # use a local checkout
  python3 tools/generate-asvs-reference.py --check-upstream   # exit 1 if a newer ASVS release exists

By default the chapter list comes from the GitHub contents API, which is rate
limited: set GITHUB_TOKEN to authenticate. `--source` reads a local OWASP/ASVS
checkout instead, and refuses one that is not at the pinned commit so the
output's provenance is unchanged either way.

Requires only the standard library so it runs on a bare CI runner.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

# The source is pinned to the commit OWASP tagged as the 5.0.0 release. Upstream,
# `v5.0.0` is a branch, not a tag: it kept receiving commits after the release,
# so pinning to it let the cited text change with no version change. A commit
# SHA cannot move; `--check-upstream` fails if the release tag is ever moved off
# it, and when OWASP publishes a newer release, so adopting one is deliberate.
ASVS_VERSION = "v5.0.0"
ASVS_RELEASE_TAG = f"{ASVS_VERSION}_release"
ASVS_COMMIT = "5cf9b032440be53ce345ab3c130fda46ba1ce7a2"
ASVS_REPO = "OWASP/ASVS"
CHAPTER_DIR = "5.0/en"

RAW_BASE = f"https://raw.githubusercontent.com/{ASVS_REPO}/{ASVS_COMMIT}/{CHAPTER_DIR}"
BLOB_BASE = f"https://github.com/{ASVS_REPO}/blob/{ASVS_RELEASE_TAG}/{CHAPTER_DIR}"
API_BASE = f"https://api.github.com/repos/{ASVS_REPO}"
API_CONTENTS = f"{API_BASE}/contents/{CHAPTER_DIR}?ref={ASVS_COMMIT}"
# Up to 100 refs come back in one page; check_upstream refuses a full page rather
# than silently missing a release on the next one.
API_RELEASE_TAGS = f"{API_BASE}/git/matching-refs/tags/v?per_page=100"
RELEASE_TAG_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)_release$")

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_DIRS = [REPO_ROOT / "skills" / "agent-asvs", REPO_ROOT / "skills" / "agent-asvs-ci"]

MARKER_BEGIN = "<!-- BEGIN GENERATED ASVS REFERENCE -->"
MARKER_END = "<!-- END GENERATED ASVS REFERENCE -->"

# Reference paths in the prompt are written against ${CLAUDE_SKILL_DIR}, the
# directory holding SKILL.md. A bare `reference/V1.md` is relative to the
# working directory, which during an audit is the project being audited, not the
# skill — so the agent could not find the requirement text and fell back to
# section-level citations, exactly the failure the bundled reference exists to
# prevent. Claude Code substitutes this variable for both project skills and
# plugin skills.
REFERENCE_DIR = "${CLAUDE_SKILL_DIR}/reference"

# Requirements up to this level ship in V<n>.md; those above it in V<n>-L3.md.
# The audit's default target is L2 and it does not sweep above its target, so a
# single file per chapter made every L1 or L2 audit load the L3 text, about a
# fifth of the reference, only to skip it.
BASE_MAX_LEVEL = 2

# Expected totals, asserted so a silent parse regression cannot ship.
EXPECTED_CHAPTERS = 17
EXPECTED_SECTIONS = 80
EXPECTED_REQUIREMENTS = 345

CHAPTER_FILE_RE = re.compile(r"^0x\d{2}-V(\d{1,2})-(.+)\.md$")
H1_RE = re.compile(r"^#\s+V(\d{1,2})\s+(.+?)\s*$")
SECTION_RE = re.compile(r"^##\s+V(\d{1,2})\.(\d{1,2})\s+(.+?)\s*$")
REQ_ROW_RE = re.compile(r"^\|\s*\*\*(\d{1,2})\.(\d{1,2})\.(\d{1,2})\*\*\s*\|(.+?)\|\s*([^|]*?)\s*\|\s*$")
TABLE_HEAD_RE = re.compile(r"^\|\s*#\s*\|\s*Description\s*\|\s*Level\s*\|")


class ParseError(RuntimeError):
    pass


def fetch(url: str) -> str:
    headers = {"User-Agent": "asvs-auditor-reference-generator"}
    # Anonymous API calls share a 60-an-hour limit per IP, which a hosted runner
    # shares with every other job on it. The token goes to the API only.
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith(API_BASE):
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        detail = f"HTTP {exc.code} fetching {url}"
        remaining = exc.headers.get("X-RateLimit-Remaining")
        if remaining is not None:
            auth = "authenticated" if "Authorization" in headers else "unauthenticated; set GITHUB_TOKEN"
            detail += f" (rate limit remaining: {remaining}, {auth})"
        raise ParseError(detail) from exc
    except urllib.error.URLError as exc:
        raise ParseError(f"network error fetching {url}: {exc.reason}") from exc


def fetch_json(url: str):
    return json.loads(fetch(url))


def chapter_dir(source: Path) -> Path:
    """Resolve a local ASVS checkout to the directory holding the chapter files."""
    for candidate in (source / CHAPTER_DIR, source):
        if candidate.is_dir() and any(CHAPTER_FILE_RE.match(p.name) for p in candidate.iterdir()):
            return candidate
    raise ParseError(f"no ASVS chapter files under {source} (looked in {CHAPTER_DIR}/ and the path itself)")


def verify_source_revision(source: Path) -> None:
    """Refuse a local checkout that is not at the pinned commit.

    Generating from a pinned commit is the whole provenance argument, so a local
    source has to prove it is that commit rather than whatever the working copy
    happens to be sitting on.
    """
    result = subprocess.run(
        ("git", "-C", str(source), "rev-parse", "HEAD"), capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        detail = result.stderr.strip() or "git command failed"
        raise ParseError(f"{source} is not a usable git checkout: {detail}")
    head = result.stdout.strip()
    if head != ASVS_COMMIT:
        raise ParseError(
            f"{source} is at {head[:12]}, not {ASVS_RELEASE_TAG} ({ASVS_COMMIT[:12]}). "
            f"Run: git -C {source} checkout {ASVS_COMMIT}"
        )


def chapter_text(filename: str, source: Path | None) -> str:
    if source is None:
        return fetch(f"{RAW_BASE}/{filename}")
    return (chapter_dir(source) / filename).read_text(encoding="utf-8")


def chapter_files(source: Path | None = None) -> list[tuple[int, str]]:
    """Return [(chapter_number, filename)] for the pinned commit, chapter order."""
    if source is None:
        names = [e["name"] for e in fetch_json(API_CONTENTS) if e.get("type") == "file"]
    else:
        names = [p.name for p in chapter_dir(source).iterdir() if p.is_file()]

    found: list[tuple[int, str]] = []
    for name in names:
        m = CHAPTER_FILE_RE.match(name)
        if m:
            found.append((int(m.group(1)), name))
    found.sort(key=lambda t: t[0])
    if len(found) != EXPECTED_CHAPTERS:
        raise ParseError(
            f"expected {EXPECTED_CHAPTERS} chapter files at {ASVS_RELEASE_TAG}, found {len(found)}: "
            f"{[f for _, f in found]}"
        )
    numbers = [n for n, _ in found]
    if numbers != list(range(1, EXPECTED_CHAPTERS + 1)):
        raise ParseError(f"chapter numbers are not V1..V{EXPECTED_CHAPTERS}: {numbers}")
    return found


def parse_chapter(number: int, filename: str, text: str) -> dict:
    """Parse one chapter into {number, title, filename, sections:[...]}.

    Raises ParseError on anything unexpected rather than guessing, because a
    silent mis-parse is exactly the failure this script exists to prevent.
    """
    lines = text.splitlines()
    title = None
    sections: list[dict] = []
    current: dict | None = None
    in_table = False

    for lineno, line in enumerate(lines, 1):
        if title is None:
            m = H1_RE.match(line)
            if m:
                if int(m.group(1)) != number:
                    raise ParseError(f"{filename}:{lineno}: H1 says V{m.group(1)}, file says V{number}")
                title = m.group(2).strip()
                continue

        m = SECTION_RE.match(line)
        if m:
            chap, sec, sec_title = int(m.group(1)), int(m.group(2)), m.group(3).strip()
            if chap != number:
                raise ParseError(f"{filename}:{lineno}: section V{chap}.{sec} in chapter V{number}")
            current = {"id": f"V{chap}.{sec}", "number": sec, "title": sec_title, "requirements": []}
            sections.append(current)
            in_table = False
            continue

        if TABLE_HEAD_RE.match(line):
            if current is None:
                raise ParseError(f"{filename}:{lineno}: requirement table before any V{number}.x section")
            in_table = True
            continue

        if line.startswith("|") and in_table:
            if re.match(r"^\|[\s:|-]+\|$", line):  # separator row
                continue
            m = REQ_ROW_RE.match(line)
            if not m:
                raise ParseError(f"{filename}:{lineno}: unparsed table row: {line[:120]}")
            chap, sec, idx = int(m.group(1)), int(m.group(2)), int(m.group(3))
            desc = m.group(4).strip()
            level_raw = m.group(5).strip()
            if current is None or (chap, sec) != (number, current["number"]):
                raise ParseError(
                    f"{filename}:{lineno}: requirement {chap}.{sec}.{idx} is not inside "
                    f"section {current['id'] if current else 'None'}"
                )
            if level_raw not in {"1", "2", "3"}:
                raise ParseError(f"{filename}:{lineno}: level {level_raw!r} for {chap}.{sec}.{idx}")
            expected_idx = len(current["requirements"]) + 1
            if idx != expected_idx:
                raise ParseError(
                    f"{filename}:{lineno}: requirement {chap}.{sec}.{idx} out of sequence, "
                    f"expected {chap}.{sec}.{expected_idx}"
                )
            current["requirements"].append(
                {"id": f"{chap}.{sec}.{idx}", "text": desc, "level": int(level_raw)}
            )
            continue

        if in_table and not line.startswith("|"):
            in_table = False

    if title is None:
        raise ParseError(f"{filename}: no '# V{number} <title>' heading found")
    if not sections:
        raise ParseError(f"{filename}: no V{number}.x sections found")

    numbers = [s["number"] for s in sections]
    if numbers != sorted(numbers):
        raise ParseError(f"{filename}: sections out of order: {numbers}")

    return {"number": number, "title": title, "filename": filename, "sections": sections}


def level_range(levels: list[int]) -> str:
    if not levels:
        return "—"
    lo, hi = min(levels), max(levels)
    return f"L{lo}" if lo == hi else f"L{lo}–L{hi}"


def req_range(reqs: list[dict]) -> str:
    if not reqs:
        return "no requirements"
    if len(reqs) == 1:
        return f"1 requirement ({reqs[0]['id']})"
    return f"{len(reqs)} requirements ({reqs[0]['id']}–{reqs[-1]['id']})"


BASE_LEVELS = level_range(list(range(1, BASE_MAX_LEVEL + 1)))
UPPER_LEVELS = level_range(list(range(BASE_MAX_LEVEL + 1, 4)))


def base_name(number: int) -> str:
    return f"V{number}.md"


def upper_name(number: int) -> str:
    return f"V{number}-{UPPER_LEVELS}.md"


def in_part(reqs: list[dict], upper: bool) -> list[dict]:
    """The requirements that belong in the base file, or in the upper-level file."""
    return [r for r in reqs if (r["level"] > BASE_MAX_LEVEL) == upper]


def chapter_requirements(chapter: dict) -> list[dict]:
    return [r for s in chapter["sections"] for r in s["requirements"]]


def has_upper(chapter: dict) -> bool:
    return bool(in_part(chapter_requirements(chapter), upper=True))


def render_chapter_file(chapter: dict, upper: bool) -> str:
    n, title = chapter["number"], chapter["title"]
    everything = chapter_requirements(chapter)
    base_count = len(in_part(everything, upper=False))
    upper_count = len(in_part(everything, upper=True))
    if upper:
        heading = f"# V{n}: {title} ({UPPER_LEVELS} requirements)"
        split = (
            f"This file holds the {upper_count} at {UPPER_LEVELS}; "
            f"the {base_count} at {BASE_LEVELS} are in `{base_name(n)}`."
        )
    else:
        heading = f"# V{n}: {title}"
        split = f"This file holds the {base_count} at {BASE_LEVELS}; " + (
            f"the {upper_count} at {UPPER_LEVELS} are in `{upper_name(n)}`."
            if upper_count
            else f"the chapter has none at {UPPER_LEVELS}."
        )
    out = [
        heading,
        "",
        f"ASVS {ASVS_VERSION} — {len(chapter['sections'])} sections, {len(everything)} requirements. {split}",
        f"Source: [{chapter['filename']}]({BLOB_BASE}/{chapter['filename']})",
        "",
        "Generated by `tools/generate-asvs-reference.py`. Do not edit by hand.",
        "Requirement text is quoted from OWASP ASVS, licensed CC BY-SA 4.0 — see `README.md` in this directory.",
        "",
    ]
    for s in chapter["sections"]:
        reqs = s["requirements"]
        here = in_part(reqs, upper)
        if reqs and not here:
            continue  # every requirement of this section is in the other file
        out.append(f"## {s['id']} {s['title']}")
        out.append("")
        if not reqs:
            out.append("_No requirements in this section._")
            out.append("")
            continue
        levels = level_range([r["level"] for r in here])
        if len(here) == len(reqs):
            out.append(f"{req_range(reqs)}, {levels}")
        else:
            # IDs are no longer contiguous, so a first-to-last range would mislead.
            out.append(f"{len(here)} of the section's {len(reqs)} requirements, {levels}")
        out.append("")
        out.append("| Requirement | Level | Text |")
        out.append("| :--- | :---: | :--- |")
        for r in here:
            text = r["text"].replace("|", "\\|")
            out.append(f"| **{r['id']}** | L{r['level']} | {text} |")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def render_reference_readme(chapters: list[dict]) -> str:
    total_sections = sum(len(c["sections"]) for c in chapters)
    total_reqs = sum(len(s["requirements"]) for c in chapters for s in c["sections"])

    def row(c: dict) -> str:
        n, everything = c["number"], chapter_requirements(c)
        upper_count = len(in_part(everything, upper=True))
        upper_cell = f"[{upper_name(n)}]({upper_name(n)}) ({upper_count})" if upper_count else "—"
        return (
            f"| [{base_name(n)}]({base_name(n)}) ({len(everything) - upper_count}) | {upper_cell} | "
            f"{c['title']} | {len(c['sections'])} | {len(everything)} |"
        )

    rows = "\n".join(row(c) for c in chapters)
    return f"""# ASVS {ASVS_VERSION} requirement reference

Generated by `tools/generate-asvs-reference.py` from the pinned
[{ASVS_REPO}@{ASVS_RELEASE_TAG}]({BLOB_BASE}) source. **Do not edit these files by hand** —
regenerate them instead, or CI will fail on drift.

{len(chapters)} chapters, {total_sections} sections, {total_reqs} requirements.

Each chapter's {BASE_LEVELS} requirements are in `V<n>.md` and its {UPPER_LEVELS} requirements in
`V<n>-{UPPER_LEVELS}.md`, with the number of requirements in each file in brackets. An audit
targeting {BASE_LEVELS} reads only the first; the split keeps it from loading text it would skip.

| {BASE_LEVELS} file | {UPPER_LEVELS} file | Chapter | Sections | Requirements |
| :--- | :--- | :--- | :---: | :---: |
{rows}

## Why these files exist

The auditor prompt used to carry a hand-written summary of the standard. It drifted
from the spec in four separate releases — fabricated sections, chapters shifted by
one, mis-mapped topics, understated levels, and missing sections — because nothing
checked it against the source. These files are generated, and CI diffs them against
a fresh generation, so that class of error cannot ship again.

Keeping full requirement text here rather than in `SKILL.md` also means it costs no
context until the agent reads the chapter it needs.

## Attribution and licence

Requirement text is quoted from the [OWASP Application Security Verification
Standard](https://github.com/{ASVS_REPO}) version 5.0.0, © OWASP Foundation,
licensed under [Creative Commons Attribution-ShareAlike 4.0 International](https://creativecommons.org/licenses/by-sa/4.0/)
(CC BY-SA 4.0). These generated files are derivative works and carry the same
CC BY-SA 4.0 licence.

The rest of this repository — the prompts, tooling, and documentation — is MIT
licensed; see [LICENSE](../../../LICENSE). The two licences apply to different
files: CC BY-SA 4.0 to the quoted ASVS requirement text in this directory, MIT to
everything else.
"""


def render_index(chapters: list[dict]) -> str:
    """Render the one-line-per-chapter section index spliced into SKILL.md."""
    total_sections = sum(len(c["sections"]) for c in chapters)
    total_reqs = sum(len(s["requirements"]) for c in chapters for s in c["sections"])
    out = [
        MARKER_BEGIN,
        f"<!-- Generated from {ASVS_REPO}@{ASVS_RELEASE_TAG} by tools/generate-asvs-reference.py. Do not edit by hand. -->",
        "",
        f"ASVS {ASVS_VERSION}: {len(chapters)} chapters, {total_sections} sections, {total_reqs} requirements.",
        "",
        f"**Full requirement text for every chapter ships alongside this prompt in "
        f"`{REFERENCE_DIR}/`.** Read the relevant file before citing a requirement "
        f"ID — the index below gives section titles, requirement counts, and level ranges, "
        f"but not the requirement text. Never cite from memory.",
        "",
        f"Each chapter is split by level: `V<n>.md` holds its {BASE_LEVELS} requirements and "
        f"`V<n>-{UPPER_LEVELS}.md` its {UPPER_LEVELS} requirements. Wherever this prompt says to read "
        f"`reference/V<n>.md`, read `V<n>.md`, and read `V<n>-{UPPER_LEVELS}.md` as well only when the "
        f"target level is {UPPER_LEVELS}, or before citing an {UPPER_LEVELS} requirement from that "
        f"chapter. Counts and level ranges in the index cover both files.",
        "",
        f"`${{CLAUDE_SKILL_DIR}}` is the directory this prompt was loaded from. Paths are "
        f"written against it because the working directory during an audit is the project "
        f"being audited, so a bare `reference/V<n>.md` would not resolve. If the variable "
        f"reaches you unsubstituted, read `reference/V<n>.md` relative to this prompt's own "
        f"directory instead.",
        "",
        f"If the reference files are not present (only `SKILL.md` was installed), fetch the "
        f"chapter from {BLOB_BASE}/ instead. If neither is reachable, cite at section level "
        f"(e.g. V1.2) rather than guessing a requirement number.",
        "",
    ]
    for c in chapters:
        n = c["number"]
        creqs = sum(len(s["requirements"]) for s in c["sections"])
        parts = [
            f"{s['id']} {s['title']} ({len(s['requirements'])}, "
            f"{level_range([r['level'] for r in s['requirements']])})"
            for s in c["sections"]
        ]
        files = f"`{REFERENCE_DIR}/{base_name(n)}`"
        if has_upper(c):
            files += f", {UPPER_LEVELS} in `{upper_name(n)}`"
        out.append(f"- **V{n}: {c['title']}** ({creqs} reqs) — " + "; ".join(parts) + f" — {files}")
    out.append(MARKER_END)
    return "\n".join(out).rstrip() + "\n"


def splice_index(skill_md: str, index: str, path: Path) -> str:
    start = skill_md.find(MARKER_BEGIN)
    end = skill_md.find(MARKER_END)
    if start == -1 or end == -1:
        raise ParseError(
            f"{path}: missing {MARKER_BEGIN} / {MARKER_END} markers — add them around the "
            "generated reference section before running this script"
        )
    if end < start:
        raise ParseError(f"{path}: END marker precedes BEGIN marker")
    return skill_md[:start] + index.rstrip("\n") + skill_md[end + len(MARKER_END):]


def build_outputs(chapters: list[dict]) -> dict[Path, str]:
    outputs: dict[Path, str] = {}
    for skill_dir in SKILL_DIRS:
        ref_dir = skill_dir / "reference"
        for c in chapters:
            outputs[ref_dir / base_name(c["number"])] = render_chapter_file(c, upper=False)
            if has_upper(c):
                outputs[ref_dir / upper_name(c["number"])] = render_chapter_file(c, upper=True)
        outputs[ref_dir / "README.md"] = render_reference_readme(chapters)

        skill_md_path = skill_dir / "SKILL.md"
        if not skill_md_path.exists():
            raise ParseError(f"{skill_md_path} not found")
        index = render_index(chapters)
        outputs[skill_md_path] = splice_index(
            skill_md_path.read_text(encoding="utf-8"), index, skill_md_path
        )
    return outputs


def check_upstream() -> int:
    """Compare the pin with OWASP's published releases.

    Returns 1 when a newer `vX.Y.Z_release` tag exists, so adopting it is a
    deliberate change; raises ParseError when the pinned release tag no longer
    resolves to ASVS_COMMIT, because then the citation and the text disagree.
    """
    refs = fetch_json(API_RELEASE_TAGS)
    if len(refs) >= 100:
        raise ParseError(f"{len(refs)} tags returned, the page may be truncated: add pagination")

    releases: dict[tuple[int, ...], dict] = {}
    for ref in refs:
        name = ref["ref"].removeprefix("refs/tags/")
        m = RELEASE_TAG_RE.match(name)
        if m:
            releases[tuple(int(g) for g in m.groups())] = {"name": name, "object": ref["object"]}

    pinned = releases.get(tuple(int(g) for g in RELEASE_TAG_RE.match(ASVS_RELEASE_TAG).groups()))
    if pinned is None:
        raise ParseError(f"{ASVS_RELEASE_TAG} not found in {ASVS_REPO}")
    obj = pinned["object"]
    if obj["type"] == "tag":  # annotated tag: follow it to the commit
        obj = fetch_json(obj["url"])["object"]
    if obj["sha"] != ASVS_COMMIT:
        raise ParseError(
            f"{ASVS_RELEASE_TAG} now points at {obj['sha'][:12]}, not the pinned {ASVS_COMMIT[:12]}. "
            "Review the upstream change before moving the pin."
        )

    newest = releases[max(releases)]["name"]
    if newest != ASVS_RELEASE_TAG:
        print(
            f"error: {ASVS_REPO} has published {newest}; the reference is pinned to {ASVS_RELEASE_TAG}. "
            "Review the new release and move ASVS_VERSION and ASVS_COMMIT deliberately.",
            file=sys.stderr,
        )
        return 1
    print(f"ok: {ASVS_RELEASE_TAG} ({ASVS_COMMIT[:12]}) is the latest {ASVS_REPO} release")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="verify committed files match a fresh generation")
    ap.add_argument(
        "--source",
        type=Path,
        metavar="DIR",
        help=f"local OWASP/ASVS checkout at {ASVS_RELEASE_TAG} to read instead of fetching from GitHub",
    )
    ap.add_argument(
        "--check-upstream",
        action="store_true",
        help=f"fail if OWASP has published a release newer than {ASVS_RELEASE_TAG}, or moved that tag",
    )
    args = ap.parse_args()

    if args.check_upstream:
        try:
            return check_upstream()
        except ParseError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    try:
        if args.source is not None:
            verify_source_revision(args.source)
        chapters = [
            parse_chapter(n, f, chapter_text(f, args.source)) for n, f in chapter_files(args.source)
        ]
    except ParseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: reading the local ASVS source failed: {exc}", file=sys.stderr)
        return 2

    total_sections = sum(len(c["sections"]) for c in chapters)
    total_reqs = sum(len(s["requirements"]) for c in chapters for s in c["sections"])
    problems = []
    if total_sections != EXPECTED_SECTIONS:
        problems.append(f"parsed {total_sections} sections, expected {EXPECTED_SECTIONS}")
    if total_reqs != EXPECTED_REQUIREMENTS:
        problems.append(f"parsed {total_reqs} requirements, expected {EXPECTED_REQUIREMENTS}")
    if problems:
        print("error: " + "; ".join(problems), file=sys.stderr)
        print(
            "If ASVS published a revision, update EXPECTED_SECTIONS/EXPECTED_REQUIREMENTS "
            "deliberately after reviewing the diff.",
            file=sys.stderr,
        )
        return 2

    try:
        outputs = build_outputs(chapters)
    except ParseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.check:
        drifted = []
        for path, content in sorted(outputs.items()):
            current = path.read_text(encoding="utf-8") if path.exists() else ""
            if current != content:
                drifted.append(path)
                rel = path.relative_to(REPO_ROOT).as_posix()
                diff = difflib.unified_diff(
                    current.splitlines(keepends=True),
                    content.splitlines(keepends=True),
                    fromfile=f"a/{rel}",
                    tofile=f"b/{rel}",
                    n=1,
                )
                sys.stdout.writelines(list(diff)[:40])
        if drifted:
            print(
                f"\nerror: {len(drifted)} generated file(s) differ from a fresh generation. "
                "Run: python3 tools/generate-asvs-reference.py",
                file=sys.stderr,
            )
            return 1
        print(f"ok: {len(outputs)} generated files match {ASVS_RELEASE_TAG} "
              f"({len(chapters)} chapters, {total_sections} sections, {total_reqs} requirements)")
        return 0

    for path, content in sorted(outputs.items()):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
    print(f"wrote {len(outputs)} files from {ASVS_REPO}@{ASVS_RELEASE_TAG} "
          f"({len(chapters)} chapters, {total_sections} sections, {total_reqs} requirements)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
