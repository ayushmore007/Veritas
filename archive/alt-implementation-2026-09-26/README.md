# Alternate implementation snapshot (2026-09-26) — not used

These 43 files sat untracked in the repository root. They are a complete, separate implementation of
the `veritas` package flattened into one folder (`cli2.py` … `cli5.py`, `init*.py` are the various
`cli.py` / `__init__.py` files). They were never committed, nothing imports them, and they do not
run as-is: they import modules by their package paths (`veritas.attacks.runner`,
`veritas.testbed.runs`, `veritas.testbed.profile`, `veritas.testbed.netcompat`) that exist only here.

`src/veritas/` is the canonical implementation: it is what the test suite, the training pipeline, the
API and the paper's numbers use. This folder is kept so the work is not lost, not because anything
depends on it. Delete it once the ideas below have been ported or rejected.

## What exists here and not in `src/`

| File here | Would be | What it adds |
|---|---|---|
| `runs.py` | `testbed/runs.py` | `RunManifest` / `RunRecord` — which labels and PCAP belong to which generation run |
| `profile.py` | `testbed/profile.py` | `ScenarioParams` + `sample_params` (randomised scenario parameters), `apply_evasion`, `evasion_ladder`, `held_out_variants` |
| `netcompact.py` | `testbed/netcompat.py` | IPv6-optional wrapper around aioquic's `connect` (`ipv6_available`, `normalize_peer`) |
| `runner.py` | `attacks/runner.py` | `run_campaign` / `summarize_campaign` — Phase 7 injection campaigns as reusable functions |
| `server.py` | `testbed/server.py` | Sized `/page/{kb}`, `/asset/{kb}` routes so benign flows have variable byte counts (stops a model memorising one size) |
| `sanitizer.py` | `defense/sanitizer.py` | RFC-1123 hostname grammar check, and a docstring recording that version's measured 7a/7b ASRs |
| `verifier.py`, `lim.py`, `experiment.py`, `figures.py`, … | same names in `src/` | Larger rewrites of the same modules; see `diff` against `src/` |

Some files are *older* than `src/` (for example `reproduce.py` lacks `--evasion-strengths`), so do
not copy files wholesale. Port an idea, re-run `python scripts/reproduce.py` and the tests, and only
then quote numbers: the measured ASRs in `sanitizer.py`'s docstring came from this snapshot's code,
not from `src/`.
