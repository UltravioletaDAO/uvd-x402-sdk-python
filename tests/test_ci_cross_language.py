"""The cross-language job of ``ci.yml`` builds the TypeScript SDK with a heap ceiling, no skip path.

Run 46503949715 (``main``, 2026-11-30, 577fb1a) failed in that job and only there: ``npm run
build`` of the TypeScript SDK (2.117.0, 548e653) died with ``Error [ERR_WORKER_OUT_OF_MEMORY]:
Worker terminated due to reaching memory limit: JS heap out of memory`` right after ``DTS Build
start``. tsup 8.5.1 builds the ``.d.ts`` files in a worker thread created without
``resourceLimits`` (``dist/index.js:1521``), so the worker gets Node's default heap ceiling: 4144
MB on Node 20 on a 16 GB runner. The same TypeScript commit had built green in this repo's PR run
46489262985 eighty minutes earlier: the OOM is intermittent, nothing in either SDK changed. The
TypeScript SDK's own CI died the same way in four runs and sets
``NODE_OPTIONS=--max-old-space-size=6144`` on its Build steps (its PR #81, owner's decision 329);
this job runs the same ``npm run build`` and needs the same ceiling. Measured with Node 20.20.2:
the DTS worker inherits ``--max-old-space-size`` from ``NODE_OPTIONS`` (6192 MB = 6144 + the young
generation), and 2048 brings back the exact error of the run.

Each rule below returns what it finds wrong in the workflow's text. The real file must break none
(``TestTheWorkflow``), and ``TestMutations`` edits the real text back into each mistake and
asserts the exact set of rules that catch it: a rule that stops catching its mutation guards
nothing.

* ``build_has_heap_ceiling`` -- no step of the job runs ``npm run build`` (the harness imports
  ``dist/``), or one does with a ``NODE_OPTIONS`` (workflow < job < step ``env``) whose heap
  ceiling Node would not set to at least ``HEAP_CEILING_MB``.
* ``no_skip_path`` -- ``continue-on-error`` (anything but ``false``) or an ``if`` on the job or
  any of its steps. The job's own comment says it has no skip path; a red conformance job turned
  green by ``continue-on-error`` checks nothing.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

JOB = "cross-language"
# The TypeScript SDK's value on its own Build steps (uvd-x402-sdk-typescript PR #81). A ceiling,
# not a reservation: Node only takes what the build uses; a public repo's ubuntu-latest has 16 GB.
HEAP_CEILING_MB = 6144

# How Node 20.20.2 reads the heap ceiling out of NODE_OPTIONS, measured option by option: words
# joined by `-` or `_` in any mix, lower case only (`--MAX-OLD-SPACE-SIZE=` "is not allowed in
# NODE_OPTIONS"), the value after `=` as ASCII digits (leading zeros fine; `6144MB`, Arabic-Indic
# digits and the space-separated form `--max-old-space-size 6144` exit 9), and the LAST
# occurrence wins, whatever its spelling.
_CEILING_FLAG = re.compile(r"--max[-_]old[-_]space[-_]size(?:=(?P<value>.*))?")
_ASCII_DIGITS = re.compile(r"[0-9]+")


def heap_ceiling_mb(node_options: str | None) -> int | None:
    """The old-space ceiling Node takes from this NODE_OPTIONS; None if absent or refused."""
    value: str | None = None
    found = False
    for token in (node_options or "").split():
        match = _CEILING_FLAG.fullmatch(token)
        if match:
            found = True
            value = match["value"]
    if not found or value is None or not _ASCII_DIGITS.fullmatch(value):
        return None
    return int(value)


def _load(text: str) -> dict[str, Any]:
    workflow = yaml.safe_load(text)
    assert isinstance(workflow, dict)
    return workflow


def _job(workflow: dict[str, Any]) -> dict[str, Any]:
    job = (workflow.get("jobs") or {}).get(JOB)
    assert isinstance(job, dict), f"ci.yml has no `{JOB}` job"
    return job


def _runs_build(step: dict[str, Any]) -> bool:
    lines = str(step.get("run", "")).splitlines()
    return any(line.strip().startswith("npm run build") for line in lines)


def _label(step: dict[str, Any]) -> str:
    return repr(step.get("name", step.get("uses", step.get("run"))))


def build_has_heap_ceiling(text: str) -> list[str]:
    workflow = _load(text)
    job = _job(workflow)
    problems: list[str] = []
    builds = [step for step in job.get("steps") or [] if _runs_build(step)]
    if not builds:
        problems.append(
            f"no step of `{JOB}` runs `npm run build`: the harness imports the TS SDK's dist/"
        )
    for step in builds:
        env = {
            **(workflow.get("env") or {}),
            **(job.get("env") or {}),
            **(step.get("env") or {}),
        }
        options = env.get("NODE_OPTIONS")
        ceiling = heap_ceiling_mb(None if options is None else str(options))
        if ceiling is None or ceiling < HEAP_CEILING_MB:
            problems.append(
                f"step {_label(step)} builds with NODE_OPTIONS={options!r}: Node's heap ceiling "
                f"would be {ceiling or 'its default'} MB, under {HEAP_CEILING_MB} "
                "(tsup's DTS worker OOM)"
            )
    return problems


def no_skip_path(text: str) -> list[str]:
    job = _job(_load(text))
    blocks = [(f"job `{JOB}`", job)]
    blocks += [(f"step {_label(step)}", step) for step in job.get("steps") or []]
    problems: list[str] = []
    for where, block in blocks:
        if "continue-on-error" in block and block["continue-on-error"] is not False:
            problems.append(f"{where} has continue-on-error: {block['continue-on-error']!r}")
        if "if" in block:
            problems.append(f"{where} has if: {block['if']!r}")
    return problems


RULES: dict[str, Callable[[str], list[str]]] = {
    rule.__name__: rule for rule in (build_has_heap_ceiling, no_skip_path)
}


def _broken(text: str) -> set[str]:
    return {name for name, rule in RULES.items() if rule(text)}


class TestTheWorkflow:
    @pytest.mark.parametrize("rule", sorted(RULES))
    def test_breaks_no_rule(self, rule: str) -> None:
        assert RULES[rule](WORKFLOW) == []

    def test_the_ceiling_is_on_the_build_step_only(self) -> None:
        # npm ci, the vector checks and the conformance run never hit the ceiling: only the build
        # gets it, as in the TypeScript SDK's CI. A workflow or job env would hand it to every step.
        workflow = _load(WORKFLOW)
        job = _job(workflow)
        assert "NODE_OPTIONS" not in (workflow.get("env") or {})
        assert "NODE_OPTIONS" not in (job.get("env") or {})
        with_options = [
            step.get("name") for step in job["steps"] if "NODE_OPTIONS" in (step.get("env") or {})
        ]
        assert with_options == ["Build the TypeScript SDK"]


class TestHeapCeilingReader:
    """What Node 20.20.2 did with each NODE_OPTIONS (heap_size_limit = old space + 48 MB young)."""

    @pytest.mark.parametrize(
        ("node_options", "ceiling"),
        [
            ("--max-old-space-size=6144", 6144),
            ("--max_old_space_size=6144", 6144),
            ("--max-old_space-size=6144", 6144),
            ("  --max-old-space-size=6144  ", 6144),
            ("--max-old-space-size=06144", 6144),
            ("--max-semi-space-size=64 --max-old-space-size=6144", 6144),
            # The last one wins, whatever its spelling.
            ("--max-old-space-size=6144 --max_old_space_size=1024", 1024),
            ("--max_old_space_size=1024 --max-old-space-size=6144", 6144),
            ("--max-old-space-size=6144 --max-old-space-size=1024", 1024),
            # Node exits 9 on these: no ceiling is set, the build never starts.
            ("--max-old-space-size 6144", None),
            ("--max-old-space-size=6144MB", None),
            ("--max-old-space-size=\u0666\u0661\u0664\u0664", None),
            ("--MAX-OLD-SPACE-SIZE=6144", None),
            ("--max-old-space-size=6144 --max-old-space-size", None),
            ("--max-old-space-sizes=6144", None),
            # Node prints "out of bounds" for this one and runs on its default (4144 MB), exit 0.
            ("--max-old-space-size=", None),
            # Nothing that names the ceiling: Node's default.
            ("", None),
            (None, None),
            ("--max-semi-space-size=64", None),
        ],
    )
    def test_reads_what_node_reads(self, node_options: str | None, ceiling: int | None) -> None:
        assert heap_ceiling_mb(node_options) == ceiling


def _replace(text: str, old: str, new: str) -> str:
    assert text.count(old) == 1, f"the mutation's anchor is not in ci.yml once: {old!r}"
    return text.replace(old, new)


CEILING = "--max-old-space-size=6144"
STEP_ENV = f"        env:\n          NODE_OPTIONS: {CEILING}\n"
BUILD_STEP = (
    "      - name: Build the TypeScript SDK\n"
    "        working-directory: uvd-x402-sdk-typescript\n"
    f"{STEP_ENV}"
    "        run: npm run build\n"
)
INSTALL_STEP = (
    "      - name: Install the TypeScript SDK\n"
    "        working-directory: uvd-x402-sdk-typescript\n"
    "        run: npm ci\n"
)
JOB_HEADER = "    name: Cross-language conformance (PY \u2194 TS)\n    runs-on: ubuntu-latest\n"
CONFORMANCE_STEP = "      - name: Sign in each runtime, verify in the other\n"
# The step as main had it on 2026-11-30, when run 46503949715 went red.
OLD_STEP = (
    "      - name: Install and build the TypeScript SDK\n"
    "        working-directory: uvd-x402-sdk-typescript\n"
    "        run: |\n"
    "          npm ci\n"
    "          npm run build\n"
)

MUTATIONS: dict[str, tuple[Callable[[str], str], set[str]]] = {
    "the step of run 46503949715 is back": (
        lambda t: _replace(_replace(t, BUILD_STEP, ""), INSTALL_STEP, OLD_STEP),
        {"build_has_heap_ceiling"},
    ),
    "the env is gone": (
        lambda t: _replace(t, STEP_ENV, ""),
        {"build_has_heap_ceiling"},
    ),
    "the ceiling that reproduces the OOM": (
        lambda t: _replace(t, CEILING, "--max-old-space-size=2048"),
        {"build_has_heap_ceiling"},
    ),
    "one MB under the TypeScript SDK's value": (
        lambda t: _replace(t, CEILING, "--max-old-space-size=6143"),
        {"build_has_heap_ceiling"},
    ),
    "a misspelt variable": (
        lambda t: _replace(t, "          NODE_OPTIONS: --max", "          NODE_OPTION: --max"),
        {"build_has_heap_ceiling"},
    ),
    "a value Node refuses": (
        lambda t: _replace(t, CEILING, "--max-old-space-size 6144"),
        {"build_has_heap_ceiling"},
    ),
    "a later flag lowers it": (
        lambda t: _replace(t, CEILING, f"{CEILING} --max_old_space_size=1024"),
        {"build_has_heap_ceiling"},
    ),
    "no build at all": (
        lambda t: _replace(t, BUILD_STEP, ""),
        {"build_has_heap_ceiling"},
    ),
    "the build turned green by continue-on-error": (
        lambda t: _replace(t, BUILD_STEP, BUILD_STEP + "        continue-on-error: true\n"),
        {"no_skip_path"},
    ),
    "continue-on-error from an expression": (
        lambda t: _replace(
            t,
            BUILD_STEP,
            BUILD_STEP + "        continue-on-error: ${{ github.event_name == 'push' }}\n",
        ),
        {"no_skip_path"},
    ),
    "the whole job turned green by continue-on-error": (
        lambda t: _replace(t, JOB_HEADER, JOB_HEADER + "    continue-on-error: true\n"),
        {"no_skip_path"},
    ),
    "the conformance run skipped": (
        lambda t: _replace(t, CONFORMANCE_STEP, CONFORMANCE_STEP + "        if: false\n"),
        {"no_skip_path"},
    ),
    "the job skipped": (
        lambda t: _replace(t, JOB_HEADER, JOB_HEADER + "    if: github.event_name == 'push'\n"),
        {"no_skip_path"},
    ),
}

# Not mistakes: each must break no rule.
EQUIVALENTS: dict[str, Callable[[str], str]] = {
    "underscores, as Node also reads them": lambda t: _replace(
        t, CEILING, "--max_old_space_size=6144"
    ),
    "a higher ceiling": lambda t: _replace(t, CEILING, "--max-old-space-size=8192"),
    "the ceiling on the job instead of the step": lambda t: _replace(
        _replace(t, STEP_ENV, ""),
        JOB_HEADER,
        JOB_HEADER + f"    env:\n      NODE_OPTIONS: {CEILING}\n",
    ),
    "continue-on-error: false said out loud": lambda t: _replace(
        t, BUILD_STEP, BUILD_STEP + "        continue-on-error: false\n"
    ),
}


class TestMutations:
    @pytest.mark.parametrize("name", sorted(MUTATIONS))
    def test_each_mutation_breaks_exactly_its_rules(self, name: str) -> None:
        mutate, expected = MUTATIONS[name]
        mutated = mutate(WORKFLOW)
        assert mutated != WORKFLOW
        assert _broken(mutated) == expected

    @pytest.mark.parametrize("name", sorted(EQUIVALENTS))
    def test_each_equivalent_breaks_no_rule(self, name: str) -> None:
        mutated = EQUIVALENTS[name](WORKFLOW)
        assert mutated != WORKFLOW
        assert _broken(mutated) == set()
