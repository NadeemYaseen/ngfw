#!/usr/bin/env python3
"""Regenerate the task counts and open-task lists of docs/plan/12-remaining-work.md.

Reads the task table (docs/plan/03-tasks.md) and the milestone sections of the delivery plan
(docs/plan/11-delivery-plan.md, section 4) and rewrites the part of 12-remaining-work.md
between the markers `<!-- generated:start -->` and `<!-- generated:end -->`. The rest of that
file is written by hand and kept.

A task belongs to the first milestone section of the delivery plan that names it (`DP-18`,
also `OS-01..04` and `DPI-02/03/05/07`); a task no section names goes by its phase column.

Usage: tools/plan/remaining-work.py [--check]
  --check  exit 1 if the file is not up to date (for CI), without writing it.
"""
import collections
import datetime
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TASKS = ROOT / "docs/plan/03-tasks.md"
PLAN = ROOT / "docs/plan/11-delivery-plan.md"
OUT = ROOT / "docs/plan/12-remaining-work.md"
START, END = "<!-- generated:start -->", "<!-- generated:end -->"
HEADER = "| ID | Title | Ph | Size | Depends | Status |"
STATES = ("done", "doing", "todo", "blocked")
GROUPS = ["Phase 0 foundations", "M1 / 0.1", "M2 / 0.5", "M3 / 0.9 beta", "M4 / 1.0 GA",
          "Phase 5+", "Recurring"]
BY_PHASE = {"0": GROUPS[0], "1": GROUPS[1], "2": GROUPS[2], "3": GROUPS[3], "4": GROUPS[4],
            "5": GROUPS[5], "all": GROUPS[6]}
HEADINGS = {"### M1": GROUPS[1], "### M2": GROUPS[2], "### M3": GROUPS[3], "### M4": GROUPS[4],
            "### Phase 5+": GROUPS[5]}


def tasks():
    """Yield (id, title, phase, size, status, row) for every row of the task tables."""
    in_table = False
    for line in TASKS.read_text().splitlines():
        if line.startswith(HEADER):
            in_table = True
            continue
        if not line.startswith("|"):
            in_table = False
            continue
        if not in_table or re.match(r"^\|\s*:?-", line):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 6:
            sys.exit(f"{TASKS.name}: a row with fewer than 6 cells: {line[:80]}")
        # The title may hold "|" inside code spans; the last four cells are fixed.
        tid, title = cells[0], "|".join(cells[1:-4])
        phase, size, status = cells[-4], cells[-3], cells[-1]
        m = re.match(r"(todo|doing|done|blocked)\b", status)
        if not m:
            sys.exit(f"{TASKS.name}: {tid}: status {status[:40]!r} is not one of {STATES}")
        if phase not in BY_PHASE:
            sys.exit(f"{TASKS.name}: {tid}: phase {phase!r} is not one of {sorted(BY_PHASE)}")
        yield tid, title, phase, size, m.group(1), line


def expand(text):
    """Task ids named in text, with OS-01..04 and DPI-02/03/05 ranges expanded."""
    ids = []
    for m in re.finditer(r"\b([A-Z]{2,4})-(\d{2})((?:\.\.\d{2})|(?:/(?:[A-Z]{2,4}-)?\d{2})+)?", text):
        pre, first, rest = m.group(1), int(m.group(2)), m.group(3) or ""
        ids.append(f"{pre}-{first:02d}")
        if rest.startswith(".."):
            ids += [f"{pre}-{n:02d}" for n in range(first + 1, int(rest[2:]) + 1)]
        else:
            ids += [f"{pre}-{int(n):02d}" for n in re.findall(r"/(?:[A-Z]{2,4}-)?(\d{2})", rest)]
    return ids


def milestones():
    """Task id -> group, from the delivery plan's section 4."""
    named, group = {}, None
    for line in PLAN.read_text().splitlines():
        if line.startswith("## ") and not line.startswith("## 4."):
            group = None
        if line.startswith("### "):
            group = next((g for h, g in HEADINGS.items() if line.startswith(h)), None)
            continue
        if group:
            for tid in expand(line):
                named.setdefault(tid, group)
    return named


def left_of(title):
    """What the task row says is open: its last 'Open:' clause, shortened."""
    parts = re.split(r"\bOpen:\s*", title)
    if len(parts) < 2:
        return "–"
    text = re.split(r"\s(?:Lab )?20\d\d-\d\d-\d\d\b", parts[-1])[0].strip().rstrip(".;")
    text = text.replace("|", "/")
    return text if len(text) <= 220 else text[:217].rsplit(" ", 1)[0] + " …"


def short(title):
    title = re.sub(r"\s*\((?:customer list|ADR-\d{4}[^)]*)[^)]*\)", "", title.replace("**", ""))
    head = re.split(r"(?<=[a-z0-9)`])\. | \d{4}-\d\d-\d\d", title)[0].rstrip(":;, ")
    head = head.replace("|", "/")
    return head if len(head) <= 90 else head[:87].rsplit(" ", 1)[0] + " …"


def render(today):
    named = milestones()
    count = collections.defaultdict(collections.Counter)
    open_rows = collections.defaultdict(list)
    total = collections.Counter()
    for tid, title, phase, size, status, _ in tasks():
        g = named.get(tid, BY_PHASE[phase])
        count[g][status] += 1
        total[status] += 1
        if status != "done":
            open_rows[g].append((tid, short(title), size, status, left_of(title)))
    n = sum(total.values())
    out = [START, "",
           f"*Generated by `tools/plan/remaining-work.py` on {today} from `03-tasks.md` and"
           " `11-delivery-plan.md` §4. Do not edit this part by hand: change those files and"
           " run the tool.*", "",
           "## 1. Summary", "",
           f"The task table has **{n} tasks: {total['done']} done, {total['doing']} doing,"
           f" {total['todo']} todo, {total['blocked']} blocked**. A task is placed in the first"
           " milestone of the delivery plan that names it, otherwise by its phase column.", "",
           "| Group | Tasks | Done | Doing | Todo | Blocked | Left |",
           "| --- | --- | --- | --- | --- | --- | --- |"]
    for g in GROUPS:
        c = count[g]
        tasks_n = sum(c.values())
        left = tasks_n - c["done"]
        out.append(f"| {g} | {tasks_n} | {c['done']} | {c['doing']} | {c['todo']} |"
                   f" {c['blocked']} | {left} |")
    out.append(f"| **Total** | **{n}** | **{total['done']}** | **{total['doing']}** |"
               f" **{total['todo']}** | **{total['blocked']}** | **{n - total['done']}** |")
    out += ["", "## 2. Tasks not done, by milestone", "",
            "*Left* is the task row's last *Open:* note, shortened; the row in `03-tasks.md` has"
            " the full record.", ""]
    for g in GROUPS:
        rows = open_rows[g]
        if not rows:
            continue
        out += [f"### {g} ({len(rows)} left)", "", "| Task | What | Size | State | Left |",
                "| --- | --- | --- | --- | --- |"]
        out += [f"| {t} | {w} | {s} | {st} | {lf} |" for t, w, s, st, lf in rows]
        out.append("")
    weight = {"S": 1, "M": 2, "L": 4, "XL": 8}
    out += ["## 3. Effort estimate (rough)", "",
            "One working session for S, 2 for M, 4 for L, 8 for XL. Todo and blocked tasks count"
            " at their full size; doing tasks at a quarter, because what is left is mostly lab,"
            " device and hardware runs. A rough estimate, not a commitment.", "",
            "| Group | Todo/blocked (full) | Doing (¼) | Sessions |", "| --- | --- | --- | --- |"]
    tf = tq = 0.0
    for g in GROUPS:
        full = sum(weight.get(sz, 2) for _, _, sz, st, _ in open_rows[g] if st != "doing")
        quarter = sum(weight.get(sz, 2) for _, _, sz, st, _ in open_rows[g] if st == "doing") / 4
        tf, tq = tf + full, tq + quarter
        out.append(f"| {g} | {full:g} | {quarter:g} | ~{round(full + quarter)} |")
    out += [f"| **Total** | **{tf:g}** | **{tq:g}** | **~{round(tf + tq)}** |", ""]
    out.append(END)
    return "\n".join(out)


def main():
    check = "--check" in sys.argv[1:]
    text = OUT.read_text()
    if START not in text or END not in text:
        sys.exit(f"{OUT.name}: the markers {START} and {END} are missing")
    head, rest = text.split(START, 1)
    tail = rest.split(END, 1)[1]
    old = START + rest.split(END, 1)[0] + END
    date = re.search(r"on (\d{4}-\d\d-\d\d) from", old)
    new = render(date.group(1) if check and date else datetime.date.today().isoformat())
    if check:
        if old != new:
            sys.exit(f"{OUT.name} is out of date: run tools/plan/remaining-work.py")
        return
    OUT.write_text(head + new + tail)


if __name__ == "__main__":
    main()
