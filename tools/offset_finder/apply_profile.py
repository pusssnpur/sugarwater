#!/usr/bin/env python3
"""Apply an Offset Finder profile row and its allproc anchor to Cyanide.

The upstream Offset Finder ends by printing a row for Terminus's
``kProfiles[]`` table.  Cyanide needs two more things before that row can run:

* the row has to be inserted into
  ``Cyanide/terminus/sources/krw/target_profile.m`` (replacing an older row for
  the same machine/build instead of duplicating it), and
* Cyanide's own process lookup needs the profile's static ``allproc`` address,
  which is kept in ``Cyanide/kexploit/terminus_generated.h``.

This module is deliberately small and side-effect free until ``apply_profile``
is called, so the editing rules can be tested with temporary files.
"""
from __future__ import annotations

import re
from pathlib import Path

BEGIN_ALLPROC = "/* BEGIN GENERATED ALLPROC */"
END_ALLPROC = "/* END GENERATED ALLPROC */"
BEGIN_KERNPROC = "/* BEGIN GENERATED KERNPROC */"
END_KERNPROC = "/* END GENERATED KERNPROC */"

_IDENTIFIER_RE = re.compile(r'\.identifier\s*=\s*"([^"]+)"')
_MACHINE_RE = re.compile(r'\.machine\s*=\s*"([^"]+)"')
_BUILD_RE = re.compile(r'\.build\s*=\s*"([^"]+)"')
_ENTRY_LINE_RE = re.compile(r"^\s*\{\s*$")
_ENTRY_END_RE = re.compile(r"^\s*\},\s*$")


def _row_field(row_text: str, regex) -> str | None:
    match = regex.search(row_text)
    return match.group(1) if match else None


def _kprofiles_body(lines: list[str]):
    """Return (body_start_line, body_end_line) for kProfiles' contents."""
    start = None
    for index, line in enumerate(lines):
        if "static const KRWTargetProfile kProfiles[]" in line:
            start = index + 1
            break
    if start is None:
        raise ValueError("kProfiles[] declaration not found")
    end = None
    for index in range(start, len(lines)):
        if lines[index].strip() == "};":
            end = index
            break
    if end is None:
        raise ValueError("kProfiles[] closing brace not found")
    return start, end


def _entry_blocks(lines: list[str], start: int, end: int):
    """Yield (first_comment_line, brace_start, brace_end) for each entry."""
    index = start
    blocks = []
    while index < end:
        if not _ENTRY_LINE_RE.match(lines[index]):
            index += 1
            continue
        brace_start = index
        brace_end = None
        for cursor in range(brace_start + 1, end):
            if _ENTRY_END_RE.match(lines[cursor]):
                brace_end = cursor
                break
        if brace_end is None:
            raise ValueError(f"unterminated kProfiles entry near line {brace_start + 1}")
        first = brace_start
        while first > start:
            stripped = lines[first - 1].strip()
            if (stripped.startswith("//") or stripped.startswith("/*")
                    or stripped.startswith("*") or stripped.startswith("*/")
                    or stripped.endswith("*/")):
                first -= 1
            else:
                break
        blocks.append((first, brace_start, brace_end))
        index = brace_end + 1
    return blocks


def upsert_profile_row(text: str, row_text: str, note: str) -> tuple[str, bool]:
    """Insert or replace a kProfiles row. Returns (new_text, replaced)."""
    row_lines = row_text.strip("\n").splitlines()
    row_lines = [line if line.endswith("\n") else line + "\n" for line in row_lines]
    identifier = _row_field(row_text, _IDENTIFIER_RE)
    machine = _row_field(row_text, _MACHINE_RE)
    build = _row_field(row_text, _BUILD_RE)
    if not identifier or not machine or not build:
        raise ValueError("generated row has no identifier/machine/build")
    stripped_rows = [line.strip() for line in row_lines]
    formatted = []
    for raw in stripped_rows:
        if raw.startswith("."):
            formatted.append("        " + raw + "\n")
        elif raw in ("{", "},"):
            formatted.append("    " + raw + "\n")
        else:
            formatted.append("        " + raw + "\n")
    note_line = f"    // {note}\n"

    lines = text.splitlines(keepends=True)
    start, end = _kprofiles_body(lines)
    blocks = _entry_blocks(lines, start, end)

    target = None
    for first, brace_start, brace_end in blocks:
        block_text = "".join(lines[brace_start:brace_end + 1])
        block_ident = _row_field(block_text, _IDENTIFIER_RE)
        block_machine = _row_field(block_text, _MACHINE_RE)
        block_build = _row_field(block_text, _BUILD_RE)
        if block_ident == identifier or (block_machine == machine and block_build == build):
            target = (first, brace_start, brace_end)
            break

    if target is not None:
        first, brace_start, brace_end = target
        insert_at = first
        remove_end = brace_end + 1
        # Collapse a blank line left behind by removing an attached comment.
        new_lines = [note_line] + formatted
        lines[insert_at:remove_end] = new_lines
        return "".join(lines), True

    insert_at = end
    # Ensure one blank line between the previous row and the new entry.
    while insert_at > start and lines[insert_at - 1].strip() == "":
        insert_at -= 1
        end -= 1
    addition = ["\n", note_line] + formatted
    if insert_at < len(lines) and lines[insert_at].strip() != "":
        addition.append("\n")
    lines[insert_at:insert_at] = addition
    return "".join(lines), False


def _parse_marker_entries(text: str, begin: str, end: str):
    start = text.index(begin) + len(begin)
    finish = text.index(end)
    pattern = re.compile(
        r'^\s*if \(strcmp\(identifier, "([^"]+)"\) == 0\) return (0x[0-9a-fA-F]+)ULL;'
    )
    entries = {}
    for line in text[start:finish].splitlines():
        if not line.strip():
            continue
        match = pattern.match(line)
        if not match:
            raise ValueError(f"malformed generated entry: {line!r}")
        entries[match.group(1)] = int(match.group(2), 16)
    return entries


def _render_marker_entries(entries: dict[str, int], prefix: str) -> str:
    if not entries:
        return ""
    return "".join(
        f'    if (strcmp(identifier, "{identifier}") == 0) '
        f'return 0x{address:x}ULL;\n'
        for identifier, address in sorted(entries.items())
    )


def upsert_generated_symbol(text: str, identifier: str,
                            allproc: int | None, kernproc: int | None) -> str:
    sections = (
        ("allproc", BEGIN_ALLPROC, END_ALLPROC, allproc),
        ("kernproc", BEGIN_KERNPROC, END_KERNPROC, kernproc),
    )
    for _name, begin, end, value in sections:
        if begin not in text or end not in text:
            raise ValueError(f"generated header is missing {_name} markers")
        entries = _parse_marker_entries(text, begin, end)
        if value:
            entries[identifier] = int(value)
        rendered = _render_marker_entries(entries, _name)
        head = text.index(begin) + len(begin)
        tail = text.index(end)
        text = text[:head] + "\n" + rendered + text[tail:]
    return text


GENERATED_HEADER = """\
#ifndef CYANIDE_TERMINUS_GENERATED_H
#define CYANIDE_TERMINUS_GENERATED_H

#include <stdint.h>
#include <string.h>

/*
 * Generated by tools/offset_finder/apply_profile.py.
 *
 * Static kernel addresses for Offset Finder profiles.  Keep this file
 * sorted by identifier; the entries are rewritten by the Offset Finder
 * workflow and should not be edited by hand.
 */

static inline uint64_t terminus_generated_allproc(const char *identifier)
{
    if (!identifier) return 0;
    /* BEGIN GENERATED ALLPROC */
    /* END GENERATED ALLPROC */
    return 0;
}

static inline uint64_t terminus_generated_kernproc(const char *identifier)
{
    if (!identifier) return 0;
    /* BEGIN GENERATED KERNPROC */
    /* END GENERATED KERNPROC */
    return 0;
}

#endif /* CYANIDE_TERMINUS_GENERATED_H */
"""


def apply_profile(repo_root: str | Path, row_text: str, allproc: int | None,
                  kernproc: int | None = None,
                  target_path: str | Path | None = None,
                  generated_header: str | Path | None = None):
    repo = Path(repo_root)
    target = Path(target_path) if target_path else (
        repo / "Cyanide/terminus/sources/krw/target_profile.m"
    )
    header = Path(generated_header) if generated_header else (
        repo / "Cyanide/kexploit/terminus_generated.h"
    )
    identifier = _row_field(row_text, _IDENTIFIER_RE)
    machine = _row_field(row_text, _MACHINE_RE)
    build = _row_field(row_text, _BUILD_RE)
    if not identifier or not machine or not build:
        raise ValueError("generated row has no identifier/machine/build")

    target_text = target.read_text()
    note = (f"Offset Finder profile for {machine} {build} "
            f"(generated from the exact kernelcache with c22dev's OffsetFinder2).")
    new_target, replaced = upsert_profile_row(target_text, row_text, note)
    if new_target != target_text:
        target.write_text(new_target)

    if header.exists():
        header_text = header.read_text()
    else:
        header_text = GENERATED_HEADER
    new_header = upsert_generated_symbol(
        header_text, identifier, allproc, kernproc
    )
    if new_header != header_text:
        header.parent.mkdir(parents=True, exist_ok=True)
        header.write_text(new_header)

    return {
        "identifier": identifier,
        "machine": machine,
        "build": build,
        "replaced": replaced,
        "target": str(target),
        "header": str(header),
    }


if __name__ == "__main__":
    import argparse
    import sys

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("row", help="file containing the generated C row")
    parser.add_argument("--repo-root", default=".", help="Cyanide repository root")
    parser.add_argument("--allproc", help="allproc static address, e.g. 0xfffffe...")
    parser.add_argument("--kernproc", help="optional kernproc static address")
    args = parser.parse_args()
    result = apply_profile(
        args.repo_root,
        Path(args.row).read_text(),
        int(args.allproc, 0) if args.allproc else None,
        int(args.kernproc, 0) if args.kernproc else None,
    )
    print(f"{'Updated' if result['replaced'] else 'Added'} {result['identifier']} "
          f"in {result['target']} and {result['header']}", file=sys.stderr)
