#!/usr/bin/env python3
"""Turn a conformance run's exported results into a Markdown summary.

    summary.py RESULTS_DIR EXPECTED_FAILURES EXPECTED_SKIPS [--exit-code N]

RESULTS_DIR holds the zip files run-test-plan.py exports (one JSON log per test module). Every
failure, warning and skip is matched against the expected files the same way run-test-plan.py
matches them, so the summary can say why an expected result is expected. --exit-code is
run-test-plan.py's exit code: it decides the overall verdict, since the runner also checks
things this script doesn't (such as modules that never ran).

Only the standard library is used, so it runs anywhere Python 3 does.
"""

import argparse
import fnmatch
import json
import sys
import zipfile
from pathlib import Path

ICONS = {
    "ok": "✅",
    "review": "👀",
    "expected": "☑️",
    "unexpected": "❌",
}


def load_modules(results_dir):
    modules = []
    for archive in sorted(Path(results_dir).glob("*.zip")):
        with zipfile.ZipFile(archive) as zf:
            for name in zf.namelist():
                if name.startswith("test-log-") and name.endswith(".json"):
                    modules.append(json.loads(zf.read(name)))
    modules.sort(key=lambda m: m["testInfo"].get("started", ""))
    return modules


def matches(entry, test_name, variant):
    """The same matching as run-test-plan.py's is_expected_for_this_test."""
    if not fnmatch.fnmatch(test_name, entry["test-name"]):
        return False
    expected_variant = entry.get("variant", "*")
    if expected_variant == "*":
        return True
    return all(variant.get(k) == v for k, v in expected_variant.items())


def analyse(module, expected_failures, expected_skips):
    info = module["testInfo"]
    name, variant, result = info["testName"], info.get("variant") or {}, info.get("result")
    blocks = {e["blockId"]: e["msg"] for e in module["results"] if e.get("startBlock")}
    candidates = [e for e in expected_failures if matches(e, name, variant)]

    problems = []
    for entry in module["results"]:
        level = entry.get("result")
        if level not in ("FAILURE", "WARNING"):
            continue
        block = blocks.get(entry.get("blockId"), "")
        expected = next(
            (
                e
                for e in candidates
                if e["condition"] == entry.get("src")
                and e["current-block"] == block
                and e["expected-result"] == level.lower()
            ),
            None,
        )
        if expected is not None:
            expected["__used"] = True
        problems.append(
            {
                "level": level.lower(),
                "condition": entry.get("src", ""),
                "block": block,
                "message": entry.get("msg", ""),
                "expected": expected,
            }
        )

    skip = None
    if result == "SKIPPED":
        skip = next((e for e in expected_skips if matches(e, name, variant)), None)

    unexpected = [p for p in problems if p["expected"] is None]
    if result == "SKIPPED" and skip is None:
        verdict = "unexpected"
    elif unexpected or result is None or info.get("status") != "FINISHED" and not problems:
        verdict = "unexpected"
    elif problems or result == "SKIPPED":
        verdict = "expected"
    elif result == "REVIEW":
        verdict = "review"
    else:
        verdict = "ok"

    return {
        "name": name,
        "variant": variant,
        "result": result or info.get("status", "?"),
        "verdict": verdict,
        "problems": problems,
        "skip": skip,
    }


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def dedupe(problems):
    """Collapse repeats of the same condition (some tests log one per claim)."""
    seen, out = {}, []
    for p in problems:
        key = (p["level"], p["condition"], p["block"], p["expected"] is None)
        if key in seen:
            seen[key]["count"] += 1
        else:
            seen[key] = {**p, "count": 1}
            out.append(seen[key])
    return out


def note(row):
    if row["skip"] is not None:
        return "Skipped as expected: " + row["skip"].get("comment", "")
    if row["verdict"] == "unexpected" and row["result"] == "SKIPPED":
        return "**Skipped, but not listed in expected-skips.json**"
    if row["verdict"] == "review":
        return "Passed; the suite saved a screenshot for a human to look at"
    parts = []
    for p in dedupe(row["problems"]):
        times = f" ×{p['count']}" if p["count"] > 1 else ""
        if p["expected"] is None:
            parts.append(f"**Unexpected {p['level']}**: `{p['condition']}`{times}")
        else:
            parts.append(f"Expected {p['level']}: `{p['condition']}`{times}")
    return "<br>".join(parts)


def variant_label(row, common):
    extra = {k: v for k, v in row["variant"].items() if common.get(k) != v}
    return " ".join(f"`{k}={v}`" for k, v in extra.items())


def render(rows, unused, exit_code):
    out = []
    unexpected = [r for r in rows if r["verdict"] == "unexpected"]
    passed = exit_code == 0 if exit_code is not None else not unexpected and not unused

    out.append("## OpenID Connect conformance: Basic OP")
    out.append("")
    if not rows:
        out.append("❌ **No results.** The suite didn't produce any; see the job log.")
        return "\n".join(out) + "\n"
    if passed:
        out.append("✅ **Passed.** Every result is a pass or is listed, with its reason, in the expected files.")
    else:
        out.append("❌ **Failed.** See the rows marked ❌ below.")
    out.append("")

    counts = {v: sum(r["verdict"] == v for r in rows) for v in ICONS}
    out.append("| ✅ Passed | 👀 Review | ☑️ As expected | ❌ Unexpected | Modules |")
    out.append("|---:|---:|---:|---:|---:|")
    out.append(
        f"| {counts['ok']} | {counts['review']} | {counts['expected']} "
        f"| {counts['unexpected']} | {len(rows)} |"
    )
    out.append("")

    # Most modules run with the same variant: show a module's variant only where it differs from
    # the most common value.
    values = {}
    for r in rows:
        for k, v in r["variant"].items():
            values.setdefault(k, []).append(v)
    common = {k: max(set(vs), key=vs.count) for k, vs in values.items()}

    out.append("| | Test module | Result | Notes |")
    out.append("|---|---|---|---|")
    for r in rows:
        label = f"`{r['name']}`"
        extra = variant_label(r, common)
        if extra:
            label += " " + extra
        out.append(f"| {ICONS[r['verdict']]} | {label} | {r['result']} | {cell(note(r))} |")
    out.append("")

    if unused:
        out.append("### ❌ Expected, but didn't happen")
        out.append("")
        out.append("These entries in the expected files matched nothing. If moidc got better, remove them.")
        out.append("")
        for e in unused:
            out.append(f"- `{e['test-name']}`: `{e.get('condition', '')}` ({e.get('expected-result', 'skip')})")
        out.append("")

    detailed = [r for r in rows if r["problems"]]
    if detailed:
        out.append("### Details")
        out.append("")
        for r in detailed:
            icon = ICONS[r["verdict"]]
            out.append(f"<details><summary>{icon} <code>{r['name']}</code></summary>")
            out.append("")
            for p in dedupe(r["problems"]):
                times = f" (×{p['count']})" if p["count"] > 1 else ""
                where = f" in block _{p['block']}_" if p["block"] else ""
                out.append(f"- **{p['level']}** `{p['condition']}`{where}{times}: {p['message']}")
                if p["expected"] is not None:
                    out.append(f"  - ☑️ Expected: {p['expected'].get('comment', '')}")
                else:
                    out.append("  - ❌ Not in expected-failures.json")
            out.append("")
            out.append("</details>")
            out.append("")

    out.append(
        "The full logs of every test module are in the `conformance-results` artifact: load a zip "
        "into a local suite, or read the JSON."
    )
    return "\n".join(out) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("results_dir")
    parser.add_argument("expected_failures")
    parser.add_argument("expected_skips")
    parser.add_argument("--exit-code", type=int, default=None)
    args = parser.parse_args()

    expected_failures = json.loads(Path(args.expected_failures).read_text())
    expected_skips = json.loads(Path(args.expected_skips).read_text())
    rows = [analyse(m, expected_failures, expected_skips) for m in load_modules(args.results_dir)]

    used_skips = {id(r["skip"]) for r in rows if r["skip"] is not None}
    unused = [e for e in expected_failures if not e.get("__used")]
    unused += [e for e in expected_skips if id(e) not in used_skips]
    sys.stdout.write(render(rows, unused if rows else [], args.exit_code))


if __name__ == "__main__":
    main()
