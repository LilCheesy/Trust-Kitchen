#!/usr/bin/env python3
"""Audit pack: evidence handed to an outsider, with hashes they can check without trusting the sender.

WHAT:       `make` copies the chosen evidence files (ledger, SARIF, reports…) into a folder with MANIFEST.json (format,
            commit, date, path, sha256, size, tracked) and SHA256SUMS (readable by `sha256sum -c`). `verify` checks
            a pack: AP-PATH (unsafe path in the manifest or a link in the pack), AP-HASH (content changed), AP-MISSING,
            AP-EXTRA (file not in the manifest), AP-SUMS (SHA256SUMS disagrees with the manifest or the manifest was
            changed), AP-COMMIT (with --root: the commit is unknown, or a tracked file differs from that commit).
WHY:        Code standard spec STD-002 G11b (approved 09/12/2026; Q56: a sha256 table and the commit, signed by the
            user). Evidence that cannot be checked by its reader is only a claim.
RUNS WHEN:  tk-audit-pack: `python .trust-kitchen/scripts/tk_audit_pack.py make --out PACK PATH...` before handing
            evidence over; `... verify PACK [--root REPO]` by whoever receives it.
AFFECTS:    make writes only inside --out (which must be new or empty) and nothing at all when it refuses; verify only
            reads. Exit 0 PASS · 1 BLOCK (a secret in make, a finding in verify) · 2 not run (unsafe or misleading
            request, broken pack).
CAUTION:    Hashes prove the pack is unchanged since it was made, not who made it: the owner signs SHA256SUMS with their
            own key (this script never signs and never holds a key). Without --root the commit is not checked. A file
            committed with a secret inside is refused, not redacted. Secret shapes come from tk_scan.
SECURITY:   A pack comes from someone else: manifest paths are untrusted and are never opened when absolute, climbing
            out (..), using backslashes or a drive letter; links inside a pack are refused, not followed.
TEST:       tests/test_audit_pack.py
CHANGED:    2026-12-09 · LilCheesy · audit pack · new
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tk_scan  # noqa: E402  (secret shapes)

FORMAT = "tk-audit-pack/1"
MANIFEST, SUMS, FILES_DIR = "MANIFEST.json", "SHA256SUMS", "files"
EXIT_PASS, EXIT_BLOCK, EXIT_NOT_RUN = 0, 1, 2
SUMS_LINE = re.compile(r"^(?P<hash>[0-9a-f]{64}) [ *](?P<path>.+)$")
DRIVE = re.compile(r"^[A-Za-z]:")
CHUNK = 1024 * 1024  # read size when hashing
SHORT = 12           # characters of a commit id shown in messages

Finding = Dict[str, Any]


class PackError(ValueError):
    """WHAT:       a request the script refuses (exit 2): unsafe path, edited tracked file, non-empty output, no
                  commit, broken pack.
    WHY:          refusing is safer than a pack whose commit does not describe its files.
    RUNS WHEN:    raised by make() and verify().
    CHANGED:      2026-12-09 · LilCheesy · audit pack · new"""


def _f(rule: str, path: str, why: str, line: Optional[int] = None) -> Finding:
    """WHAT:       one finding.
    WHY:          make and verify report the same fields.
    RUNS WHEN:    every rule.
    PARAMS:       rule: rule id; path: file path; why: reason; line: 1-based line or None.
    RETURNS:      {"rule", "file", "line", "why"}.
    CHANGED:      2026-12-09 · LilCheesy · audit pack · new"""
    return {"rule": rule, "file": path, "line": line, "why": why}


def _git(root: Path, *args: str, raw: bool = False) -> Optional[Any]:
    """WHAT:       run git in root; stdout (text stripped, or bytes when raw), None when git fails.
    WHY:          the pack is tied to a commit; a failure means "cannot prove", never "fine".
    RUNS WHEN:    make(), _commit_findings().
    PARAMS:       root: repository; args: git arguments; raw: return bytes.
    RETURNS:      str | bytes | None.
    AFFECTS:      starts a git process; callers pass read-only commands only (rev-parse, ls-files, diff --quiet,
                  cat-file), so the repository is never changed.
    CHANGED:      2026-12-09 · LilCheesy · audit pack · new"""
    r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=False)
    if r.returncode != 0:
        return None
    return r.stdout if raw else r.stdout.decode("utf-8", errors="replace").strip()


def _safe(rel: str) -> bool:
    """WHAT:       whether a relative path stays inside its folder: not empty, not absolute, no drive, no
                  backslash, no "..".
    WHY:          paths from a request or from someone else's manifest decide which file is read or written.
    RUNS WHEN:    make() for requested paths; verify() for manifest paths.
    PARAMS:       rel: path text.
    RETURNS:      bool.
    SECURITY:     the single gate against path traversal; every path passes here before it is joined to a folder.
    CHANGED:      2026-12-09 · LilCheesy · audit pack · new"""
    p = PurePosixPath(rel)
    return bool(rel) and "\\" not in rel and not p.is_absolute() and not DRIVE.match(rel) and ".." not in p.parts


def _sha(path: Path) -> Tuple[str, int]:
    """WHAT:       sha256 and size of a file.
    WHY:          the manifest and SHA256SUMS record both.
    RUNS WHEN:    make(), _entry_findings().
    PARAMS:       path: file.
    RETURNS:      (hex digest, bytes).
    CHANGED:      2026-12-09 · LilCheesy · audit pack · new"""
    h, size = hashlib.sha256(), 0
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(CHUNK), b""):
            h.update(block)
            size += len(block)
    return h.hexdigest(), size


# --- make ----------------------------------------------------------------------------------------------------------

def _expand(root: Path, paths: List[str]) -> List[str]:
    """WHAT:       the files named by the requested paths (folders walked, .git skipped), relative to root.
    WHY:          spec STD-002 G11b: only regular files inside root are packed; links are refused, not followed.
    RUNS WHEN:    make().
    PARAMS:       root: repository root; paths: requested paths, relative to root.
    RETURNS:      sorted relative paths with "/".
    RAISES:       PackError for an unsafe, missing or linked path.
    CHANGED:      2026-12-09 · LilCheesy · audit pack · new"""
    base, out = root.resolve(), set()
    for rel in paths:
        if not _safe(rel.replace("\\", "/")) or Path(rel).is_absolute():
            raise PackError(f"{rel}: give paths relative to the root, without '..'")
        full = root / rel
        if not full.exists() and not full.is_symlink():
            raise PackError(f"{rel}: not found")
        for p in _walk(full):
            if p.is_symlink() or not p.resolve().is_relative_to(base):
                raise PackError(f"{p.relative_to(root).as_posix()}: links are not packed")
            if p.is_file():
                out.add(p.relative_to(root).as_posix())
    return sorted(out)


def _walk(full: Path) -> List[Path]:
    """WHAT:       a file itself, or every entry under a folder (files and links, .git skipped), without following links.
    WHY:          a link to a folder above the root would make the walk endless or pack files from outside.
    RUNS WHEN:    _expand().
    PARAMS:       full: file or folder.
    RETURNS:      sorted paths; links are returned (and refused by the caller), never entered.
    CHANGED:      2026-12-09 · LilCheesy · audit pack · new"""
    if not full.is_dir() or full.is_symlink():
        return [full]
    found = []
    for here, dirs, files in os.walk(full, followlinks=False):
        dirs[:] = [d for d in dirs if d != ".git"]
        found += [Path(here) / n for n in files] + [Path(here) / d for d in dirs if (Path(here) / d).is_symlink()]
    return sorted(found)


def _secrets(root: Path, rels: List[str]) -> List[Finding]:
    """WHAT:       AP-SECRET for every line of the files that matches a secret shape of tk_scan (value not shown).
    WHY:          spec STD-002 G11b: the pack leaves the team; a key in it is a leak.
    RUNS WHEN:    make(), before anything is written.
    PARAMS:       root: repository root; rels: files to pack.
    RETURNS:      findings, one per line at most.
    CAUTION:      only shapes tk_scan knows are found; a password in prose or a binary file is not. Binary files are
                  hashed but not read.
    SECURITY:     the matched value never enters the finding, only the shape's label.
    CHANGED:      2026-12-09 · LilCheesy · audit pack · new"""
    out: List[Finding] = []
    for rel in rels:
        try:
            text = (root / rel).read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            continue  # binary: hashed, not read
        for no, line in enumerate(text.splitlines(), 1):
            label = next((lab for lab, rx in tk_scan.SECRET_PATTERNS if rx.search(line)), None)
            if label:
                out.append(_f("AP-SECRET", rel, f"{label} shape; remove or rotate it, then pack again", no))
    return out


def _check_output(root: Path, out: Path, paths: List[str]) -> None:
    """WHAT:       refuse an output folder that is not empty or that lies inside a path being packed.
    WHY:          a pack is never written over another, and never packs itself; split out of _check_request (C7).
    RUNS WHEN:    _check_request().
    PARAMS:       root: repository root; out: output folder; paths: requested paths.
    RAISES:       PackError.
    CHANGED:      2026-12-09 · LilCheesy · audit pack · new"""
    if out.exists() and any(out.iterdir()):
        raise PackError(f"{out}: output folder is not empty (a pack is never overwritten)")
    target = out.resolve()
    if any(target.is_relative_to((root / p).resolve()) for p in paths if _safe(p.replace("\\", "/"))):
        raise PackError(f"{out}: output folder is inside a packed path")


def _check_request(root: Path, out: Path, paths: List[str]) -> Tuple[str, List[str], Set[str]]:
    """WHAT:       refuse a misleading or unsafe request; return the commit, the files and the tracked ones.
    WHY:          spec STD-002 G11b-03: the commit must describe the files, and nothing outside root is packed.
    RUNS WHEN:    make().
    PARAMS:       root: repository root; out: output folder; paths: requested paths.
    RETURNS:      (commit, files, tracked files).
    RAISES:       PackError: no commit, output not empty or inside a packed path, unsafe path, edited tracked file.
    CHANGED:      2026-12-09 · LilCheesy · audit pack · new"""
    commit = _git(root, "rev-parse", "--verify", "HEAD")
    if not commit or _git(root, "rev-parse", "--show-prefix") != "":
        raise PackError(f"{root}: not the top folder of a git repository with a commit")
    _check_output(root, out, paths)
    rels = _expand(root, paths)
    tracked = set((_git(root, "ls-files", "-z", "--", *rels) or "").split("\0")) - {""}
    edited = [r for r in rels if r in tracked and _git(root, "diff", "--quiet", "HEAD", "--", r) is None]
    if edited:
        raise PackError(f"tracked files differ from commit {commit[:SHORT]}: {', '.join(edited)}; commit them first")
    return commit, rels, tracked


def make(root: Path, out: Path, paths: List[str], created: Optional[str] = None) -> Dict[str, Any]:
    """WHAT:       build a pack: files under <out>/files/, MANIFEST.json and SHA256SUMS; refuse secrets.
    WHY:          spec STD-002 G11b, Q56.
    RUNS WHEN:    main() make; tests.
    PARAMS:       root: repository root; out: new or empty folder; paths: files or folders relative to root;
                  created: date written in the manifest (default today, ISO).
    RETURNS:      {"verdict": PASS | BLOCK, "findings", "files", "commit"}.
    RAISES:       PackError (see _check_request, _expand).
    AFFECTS:      writes only inside out, and only when the verdict is PASS.
    CAUTION:      the files are copied as they are: personal or customer data in a report leaves with the pack. The
                  manifest proves integrity, not authorship, until the owner signs SHA256SUMS.
    SECURITY:     runs read-only git commands; refuses links, paths outside root and secrets before writing anything.
    TEST:         tests/test_audit_pack.py::test_make_then_verify_passes
    CHANGED:      2026-12-09 · LilCheesy · audit pack · new"""
    commit, rels, tracked = _check_request(root, out, paths)
    found = _secrets(root, rels)
    if found:
        return {"verdict": "BLOCK", "findings": found, "files": 0, "commit": commit}
    entries = []
    for rel in rels:
        dst = out / FILES_DIR / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / rel, dst)
        digest, size = _sha(dst)
        entries.append({"path": rel, "sha256": digest, "bytes": size, "tracked": rel in tracked})
    data = {"format": FORMAT, "commit": commit, "created": created or dt.date.today().isoformat(), "files": entries}
    body = json.dumps(data, indent=1, sort_keys=True).encode("utf-8") + b"\n"
    (out / MANIFEST).write_bytes(body)
    sums = [f"{e['sha256']}  {FILES_DIR}/{e['path']}" for e in entries]
    sums.append(f"{hashlib.sha256(body).hexdigest()}  {MANIFEST}")
    (out / SUMS).write_text("\n".join(sums) + "\n", encoding="utf-8", newline="\n")
    return {"verdict": "PASS", "findings": [], "files": len(entries), "commit": commit}


# --- verify --------------------------------------------------------------------------------------------------------

def _load(pack: Path) -> Tuple[Dict[str, Any], bytes, Dict[str, str], List[Finding]]:
    """WHAT:       the manifest (parsed and raw), the SHA256SUMS table, and AP-SUMS for unreadable sums lines.
    WHY:          a pack that cannot be read is "not run", never PASS.
    RUNS WHEN:    verify().
    PARAMS:       pack: pack folder.
    RETURNS:      (manifest, raw manifest bytes, {path: hash}, findings).
    RAISES:       PackError when the manifest or SHA256SUMS is missing, or the manifest is not this format.
    CHANGED:      2026-12-09 · LilCheesy · audit pack · new"""
    try:
        raw = (pack / MANIFEST).read_bytes()
        data = json.loads(raw.decode("utf-8"))
        sums_text = (pack / SUMS).read_text(encoding="utf-8")
    except (OSError, ValueError) as e:
        raise PackError(f"{pack}: unreadable pack ({e})") from e
    if not isinstance(data, dict) or data.get("format") != FORMAT or not isinstance(data.get("files"), list):
        raise PackError(f"{pack}: {MANIFEST} is not a {FORMAT} manifest")
    sums, bad = {}, []
    for no, line in enumerate(sums_text.splitlines(), 1):
        m = SUMS_LINE.match(line)
        if m:
            sums[m.group("path")] = m.group("hash")
        elif line.strip():
            bad.append(_f("AP-SUMS", SUMS, "line is not '<sha256>  <path>'", no))
    return data, raw, sums, bad


def _entry_findings(pack: Path, entry: Dict[str, Any], sums: Dict[str, str]) -> List[Finding]:
    """WHAT:       AP-PATH, AP-MISSING, AP-HASH or AP-SUMS for one manifest entry.
    WHY:          spec STD-002 G11b-03: each packed file is what the manifest and SHA256SUMS say.
    RUNS WHEN:    verify(), per entry.
    PARAMS:       pack: pack folder; entry: manifest entry; sums: SHA256SUMS table.
    RETURNS:      findings (at most one).
    SECURITY:     an unsafe path is reported and never opened.
    CHANGED:      2026-12-09 · LilCheesy · audit pack · new"""
    rel = str(entry.get("path", ""))
    if not _safe(rel):
        return [_f("AP-PATH", rel, "manifest path is absolute, climbs out or uses backslashes; not opened")]
    f = pack / FILES_DIR / rel
    if f.is_symlink():
        return [_f("AP-PATH", rel, "packed file is a link; not followed")]
    if not f.is_file():
        return [_f("AP-MISSING", rel, "listed in the manifest but not in the pack")]
    if _sha(f) != (entry.get("sha256"), entry.get("bytes")):
        return [_f("AP-HASH", rel, "content differs from the manifest")]
    if sums.get(f"{FILES_DIR}/{rel}") != entry.get("sha256"):
        return [_f("AP-SUMS", SUMS, f"{FILES_DIR}/{rel}: hash differs from the manifest or is missing")]
    return []


def _extra_findings(pack: Path, listed: Set[str], sums: Dict[str, str]) -> List[Finding]:
    """WHAT:       AP-EXTRA for files in the pack the manifest does not list, AP-PATH for links, AP-SUMS for sums
                  lines naming files the manifest does not list.
    WHY:          spec STD-002 G11b-03: nothing can be slipped into a pack after it was made.
    RUNS WHEN:    verify().
    PARAMS:       pack: pack folder; listed: safe manifest paths; sums: SHA256SUMS table.
    RETURNS:      findings.
    CHANGED:      2026-12-09 · LilCheesy · audit pack · new"""
    out: List[Finding] = []
    base = pack / FILES_DIR
    for p in sorted(base.rglob("*")) if base.is_dir() else []:
        rel = p.relative_to(base).as_posix()
        if p.is_symlink():
            out.append(_f("AP-PATH", rel, "link inside the pack; not followed"))
        elif p.is_file() and rel not in listed:
            out.append(_f("AP-EXTRA", rel, "in the pack but not in the manifest"))
    named = {f"{FILES_DIR}/{r}" for r in listed} | {MANIFEST}
    out += [_f("AP-SUMS", SUMS, f"{p}: not in the manifest") for p in sorted(set(sums) - named)]
    return out


def _commit_findings(root: Path, data: Dict[str, Any], entries: List[Dict[str, Any]]) -> List[Finding]:
    """WHAT:       AP-COMMIT when the manifest's commit is not in the repository, or a tracked file differs from its
                  content at that commit (as checked out, line endings included).
    WHY:          spec STD-002 G11b-03: only the commit binds the pack to the source; hashes alone can be redone.
    RUNS WHEN:    verify() with --root.
    PARAMS:       root: repository; data: manifest; entries: safe, present, unchanged entries.
    RETURNS:      findings.
    CHANGED:      2026-12-09 · LilCheesy · audit pack · new"""
    commit = str(data.get("commit", ""))
    if not re.fullmatch(r"[0-9a-f]{40,64}", commit) or _git(root, "cat-file", "-e", f"{commit}^{{commit}}") is None:
        return [_f("AP-COMMIT", MANIFEST, f"commit {commit[:SHORT] or '(none)'} is not in {root}")]
    out = []
    for e in entries:
        if not e.get("tracked"):
            continue
        blob = _git(root, "cat-file", "--filters", f"{commit}:{e['path']}", raw=True)
        if blob is None or hashlib.sha256(blob).hexdigest() != e.get("sha256"):
            out.append(_f("AP-COMMIT", e["path"], f"differs from commit {commit[:SHORT]}"))
    return out


def verify(pack: Path, root: Optional[Path] = None) -> Dict[str, Any]:
    """WHAT:       check a pack: paths, hashes, missing and extra files, SHA256SUMS, and (with root) the commit.
    WHY:          spec STD-002 G11b-03; the reader checks, offline.
    RUNS WHEN:    main() verify; tests.
    PARAMS:       pack: pack folder; root: the repository the pack claims to come from, or None.
    RETURNS:      {"verdict": PASS | BLOCK, "findings", "counts": {files, commit_checked, signature}}.
    RAISES:       PackError when the pack is unreadable.
    TEST:         tests/test_audit_pack.py::test_forged_manifest_is_caught_by_hash_and_commit
    CHANGED:      2026-12-09 · LilCheesy · audit pack · new"""
    data, raw, sums, findings = _load(pack)
    if sums.get(MANIFEST) != hashlib.sha256(raw).hexdigest():
        findings.append(_f("AP-SUMS", SUMS, f"{MANIFEST} changed after SHA256SUMS was written"))
    good: List[Dict[str, Any]] = []
    listed: Set[str] = set()
    for entry in data["files"]:
        found = _entry_findings(pack, entry, sums)
        findings += found
        if _safe(str(entry.get("path", ""))):
            listed.add(str(entry["path"]))
        if not found:
            good.append(entry)
    findings += _extra_findings(pack, listed, sums)
    if root is not None:
        findings += _commit_findings(root, data, good)
    counts = {"files": len(data["files"]), "commit_checked": root is not None, "signature": "not checked"}
    return {"verdict": "BLOCK" if findings else "PASS", "findings": findings, "counts": counts}


def main(argv: Optional[List[str]] = None) -> int:
    """WHAT:       CLI: `make --out PACK [--root .] [--created YYYY-MM-DD] PATH...` or `verify PACK [--root REPO]`.
    WHY:          the sender and the reader run the same script.
    RUNS WHEN:    by hand, the skill or CI.
    PARAMS:       argv: arguments (default sys.argv[1:]).
    RETURNS:      0 PASS · 1 BLOCK · 2 refused or unreadable.
    AFFECTS:      make writes the pack; stdout / stderr.
    TEST:         tests/test_audit_pack.py::test_make_refuses_with_exit_2
    CHANGED:      2026-12-09 · LilCheesy · audit pack · new"""
    ap = argparse.ArgumentParser(description="Trust Kitchen audit pack (sha256 manifest tied to a commit)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    mk = sub.add_parser("make")
    mk.add_argument("--root", type=Path, default=Path("."))
    mk.add_argument("--out", type=Path, required=True)
    mk.add_argument("--created", help="date for the manifest (default today)")
    mk.add_argument("paths", nargs="+")
    vf = sub.add_parser("verify")
    vf.add_argument("pack", type=Path)
    vf.add_argument("--root", type=Path, help="repository to check the commit against")
    a = ap.parse_args(argv)
    try:
        r = make(a.root, a.out, a.paths, a.created) if a.cmd == "make" else verify(a.pack, a.root)
    except PackError as e:
        print(f"NOT RUN: {e}", file=sys.stderr)
        return EXIT_NOT_RUN
    for f in r["findings"]:
        print(f"{f['rule']} BLOCK {f['file']}:{f['line'] or '-'}: {f['why']}")
    print(_summary(a.cmd, r))
    return EXIT_PASS if r["verdict"] == "PASS" else EXIT_BLOCK


def _summary(cmd: str, r: Dict[str, Any]) -> str:
    """WHAT:       the last line of the report; for verify it always states what was not checked.
    WHY:          a PASS must show what it did not check (commit without --root, the signature always).
    RUNS WHEN:    main().
    PARAMS:       cmd: "make" | "verify"; r: make() or verify() result.
    RETURNS:      one line.
    CHANGED:      2026-12-09 · LilCheesy · audit pack · new"""
    if cmd == "make":
        return (f"{r['verdict']} | packed {r['files']} files at commit {r['commit'][:SHORT]} | now sign {SUMS} with your "
                "own key; this script never signs")
    c = r["counts"]
    commit = "checked" if c["commit_checked"] else "not checked (no --root)"
    return f"{r['verdict']} | files {c['files']} | commit: {commit} | signature: not checked (use your own tool)"


if __name__ == "__main__":
    sys.exit(main())
