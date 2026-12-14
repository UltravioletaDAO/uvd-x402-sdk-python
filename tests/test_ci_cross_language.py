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

* ``build_has_heap_ceiling`` flags a job with no ``npm run build`` step (the harness imports
  ``dist/``) and any build step without the TypeScript SDK's exact ``NODE_OPTIONS`` value.
* ``no_skip_path`` -- ``continue-on-error`` (anything but ``false``) or an ``if`` on the job or
  any of its steps. The job's own comment says it has no skip path; a red conformance job turned
  green by ``continue-on-error`` checks nothing.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

JOB = "cross-language"
# Match the TypeScript SDK's Build steps (uvd-x402-sdk-typescript PR #81). An additional
# option can override this ceiling, even when the later flag is quoted inside NODE_OPTIONS.
CEILING = "--max-old-space-size=6144"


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
        options = (step.get("env") or {}).get("NODE_OPTIONS")
        if options != CEILING:
            problems.append(
                f"step {_label(step)} has NODE_OPTIONS={options!r}; expected {CEILING!r} "
                "on the build step to avoid tsup's DTS worker OOM"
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


def _replace(text: str, old: str, new: str) -> str:
    assert text.count(old) == 1, f"the mutation's anchor is not in ci.yml once: {old!r}"
    return text.replace(old, new)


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
    "a later quoted flag lowers it to 2048": (
        lambda t: _replace(t, CEILING, f'{CEILING} "--max-old-space-size=2048"'),
        {"build_has_heap_ceiling"},
    ),
    "a tab between flags": (
        lambda t: _replace(t, CEILING, f'"--max-old-space-size=1024\\t{CEILING}"'),
        {"build_has_heap_ceiling"},
    ),
    "a higher ceiling changes the literal": (
        lambda t: _replace(t, CEILING, "--max-old-space-size=8192"),
        {"build_has_heap_ceiling"},
    ),
    "underscores change the flag name": (
        lambda t: _replace(t, CEILING, "--max_old_space_size=6144"),
        {"build_has_heap_ceiling"},
    ),
    "uppercase changes the flag name": (
        lambda t: _replace(t, CEILING, "--MAX-OLD-SPACE-SIZE=6144"),
        {"build_has_heap_ceiling"},
    ),
    "Unicode digits change the value": (
        lambda t: _replace(t, CEILING, "--max-old-space-size=\u0666\u0661\u0664\u0664"),
        {"build_has_heap_ceiling"},
    ),
    "a leading space inside the value": (
        lambda t: _replace(t, CEILING, f'" {CEILING}"'),
        {"build_has_heap_ceiling"},
    ),
    "an empty value": (
        lambda t: _replace(t, CEILING, "''"),
        {"build_has_heap_ceiling"},
    ),
    "a null value": (
        lambda t: _replace(t, CEILING, "null"),
        {"build_has_heap_ceiling"},
    ),
    "the ceiling is inherited from the job": (
        lambda t: _replace(
            _replace(t, STEP_ENV, ""),
            JOB_HEADER,
            JOB_HEADER + f"    env:\n      NODE_OPTIONS: {CEILING}\n",
        ),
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
    "YAML quotes preserve the value": lambda t: _replace(t, CEILING, f'"{CEILING}"'),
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
