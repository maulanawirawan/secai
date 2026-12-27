# Nightrun — daily tier0 scan + drift detection (F23)

Night scan orchestrator: tier0 (public data, zero active testing) over
every target program from a single config, then drift detection of the
findings vs the previous run (by deterministic ID + verdict change) and a
rolling weekly summary + PDF.

## Config

A JSON file (e.g. `nightrun.json` in the repo root, NOT part of the release):

```json
{
  "note": "optional",
  "programs": [
    {"id": "prog-a", "name": "Program Name", "domain": "example.com",
     "target": "https://example.com/", "budget": 32},
    {"id": "prog-b", "domain": "example.org", "budget": 0}
  ]
}
```

- `id` must be unique, `domain` is required; `target` defaults to
  `https://<domain>/`;
- `budget` = `--max-requests` for that scan (int >= 0; 64 when neither the
  program nor `--max-requests` sets one, a single scan has 300). **budget 0 = the
  program is skipped with an audit line** (not silently);
- config conflicts (duplicate id, unknown key, negative budget) = a hard
  error, exit 2 — fail-closed.

## Usage

```
python tools/nightrun.py --config nightrun.json [--out findings/night-run]
secai nightrun --config nightrun.json --dry-run   # plan without scanning
```

Output per run (`findings/night-run/<run-id>/`): `nightrun-summary.json`
+ `nightrun-report.pdf` (when typst is available). Per-program state that
is stable across runs: `findings/night-run/state/<id>/` (findings.json +
drift.json — drift is computed BEFORE the old snapshot is overwritten, the
program_sweep pattern). Weekly accumulation:
`findings/night-run/weekly-summary.json`.

Exit code: 0 every scan ok / skipped by budget; 1 some scan failed (the
scheduler can alert); 2 config error.

## Windows scheduler (ready-to-use schtasks — NOT installed automatically)

Run once by hand in PowerShell (from the repo root):

```powershell
schtasks /Create /TN "secai-nightrun" /SC DAILY /ST 02:00 /TR `
  "python tools\nightrun.py --config nightrun.json --out findings\night-run --no-pdf"
```

Notes:
- `/TR` is limited to ~260 characters — if the repo path is long, wrap it
  in a one-line `run-nightrun.cmd` and use the .cmd path in `/TR`.
- Check the log: `schtasks /Query /TN "secai-nightrun" /V`; the run result
  is always in `nightrun-summary.json` (exit code != 0 = failed).
- Remove: `schtasks /Delete /TN "secai-nightrun" /F`.
- The PDF needs typst (see docs/INSTALL.md); use `--no-pdf` if you do not
  need it.
