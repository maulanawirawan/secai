"""test_gha_workflow_audit — OFFLINE audit of GitHub Actions workflows for
CI/CD supply chain risks (#0463), zero network. Synthetic YAML fixtures.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import gha_workflow_audit as gha  # noqa: E402

SHA = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"


def _audit(text: str) -> tuple[list[dict], list[str]]:
    return gha.audit_workflow(text, "wf.yml")


def _checks(res: tuple) -> list[str]:
    return [f["check"] for f in res[0]]


# ------------------------------------------------------- unpinned
def test_unpinned_tag():
    res = _audit(f"- uses: actions/checkout@v4\n")
    assert "unpinned-action" in _checks(res)
    f = res[0][0]
    assert f["severity"] == "medium"


def test_trailing_comment_still_checked():
    # `uses: x@v4  # comment` was skipped entirely before (false negative)
    res = _audit("      - uses: actions/checkout@v4  # pinned later\n")
    assert "unpinned-action" in _checks(res)
    res = _audit(f"      - uses: actions/checkout@{SHA}  # v4\n")
    assert res[0] == []


def test_unpinned_branch_high():
    res = _audit("- uses: evil/action@main\n")
    assert "unpinned-action-branch" in _checks(res)
    assert res[0][0]["severity"] == "high"


def test_sha_pinned_clean():
    res = _audit(f"- uses: actions/checkout@{SHA}\n")
    assert "unpinned-action" not in _checks(res)


def test_docker_and_local_skipped():
    res = _audit("- uses: docker://alpine:3\n"
                 "- uses: ./.github/actions/local\n")
    assert res[0] == []


# ------------------------------------------------------- injection
def test_script_injection_inline():
    res = _audit("      run: echo \"PR: ${{ github.event.pull_request."
                 "title }}\"\n")
    assert "script-injection" in _checks(res)


def test_script_injection_block():
    yml = (
        "  steps:\n"
        "    - run: |\n"
        "        echo \"${{ github.head_ref }}\"\n"
        "        make build\n"
        "    - name: next\n"
        "      run: echo ok\n")
    res = _audit(yml)
    assert "script-injection" in _checks(res)


def test_env_mapping_not_flagged():
    yml = (
        "  steps:\n"
        "    - run: |\n"
        "        make build\n"
        "      env:\n"
        "        PR_TITLE: ${{ github.event.pull_request.title }}\n")
    res = _audit(yml)
    assert "script-injection" not in _checks(res)


def test_no_injection_clean():
    res = _audit("      run: make build && make test\n")
    assert res[0] == []


# ------------------------------------------------------- permissions
def test_permissions_write_all():
    res = _audit("permissions: write-all\n")
    assert "permissions-write-all" in _checks(res)
    assert res[0][0]["severity"] == "high"


def test_permissions_read_clean():
    res = _audit("permissions: read-all\njobs: {}\n")
    assert res[0] == []


# ------------------------------------------------------- pr-target
def test_pr_target_trigger():
    yml = ("on:\n  pull_request_target:\n"
           "jobs:\n  x:\n    steps:\n"
           "      - run: make test\n")
    res = _audit(yml)
    assert "pr-target-trigger" in _checks(res)


def test_pr_trigger_without_run_clean():
    yml = "on: pull_request\njobs:\n  x:\n    steps:\n      - run: make\n"
    res = _audit(yml)
    assert "pr-target-trigger" not in _checks(res)


PR_TARGET_HEAD = """on:
  pull_request_target:
jobs:
  docs:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{sha}
        with:
          repository: ${{{{ github.event.pull_request.head.repo.full_name }}}}
          ref: ${{{{ github.head_ref }}}}
      - run: make docs
"""


def test_pr_target_checkout_head_high():
    res = _audit(PR_TARGET_HEAD.format(sha=SHA))
    hits = [f for f in res[0] if f["check"] == "pr-target-checkout-head"]
    assert [f["line"] for f in hits] == [9, 10]
    assert all(f["severity"] == "high" for f in hits)


def test_pr_target_checkout_base_not_high():
    # FP-control: pull_request_target that checks out the BASE repo
    yml = ("on:\n  pull_request_target:\njobs:\n  x:\n    steps:\n"
           f"      - uses: actions/checkout@{SHA}\n"
           "      - run: ./label.sh\n")
    res = _audit(yml)
    assert "pr-target-checkout-head" not in _checks(res)
    assert "pr-target-trigger" in _checks(res)


def test_pull_request_head_ref_not_flagged():
    # FP-control: plain pull_request runs without the target's secrets
    yml = ("on: pull_request\njobs:\n  x:\n    steps:\n"
           f"      - uses: actions/checkout@{SHA}\n"
           "        with:\n"
           "          ref: ${{ github.event.pull_request.head.sha }}\n"
           "      - run: make test\n")
    res = _audit(yml)
    assert "pr-target-checkout-head" not in _checks(res)


def test_annotations_format_and_escaping():
    lines = gha.annotations([
        {"check": "pr-target-checkout-head", "severity": "high",
         "file": "a,b:c.yml", "line": 9, "detail": "x%y\nz"},
        {"check": "pr-target-trigger", "severity": "medium",
         "file": "w.yml", "line": 0, "detail": "lead"},
    ])
    assert lines[0] == ("::error file=a%2Cb%3Ac.yml,line=9,"
                        "title=secai pr-target-checkout-head::x%25y%0Az")
    assert lines[1] == "::warning file=w.yml,title=secai pr-target-trigger::lead"


def test_annotate_and_summary_end_to_end(tmp_path):
    d = tmp_path / "workflows"
    d.mkdir()
    (d / "docs.yml").write_text(PR_TARGET_HEAD.format(sha=SHA),
                                encoding="utf-8")
    summary = tmp_path / "summary.md"
    summary.write_text("existing\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(TOOLS / "gha_workflow_audit.py"),
         "--dir", str(d), "--annotate", "--fail-on", "high",
         "--summary", str(summary)],
        capture_output=True, text=True)
    assert proc.returncode == 1
    assert proc.stdout.count("::error ") == 2
    assert "::warning " in proc.stdout and "{" not in proc.stdout
    text = summary.read_text(encoding="utf-8")
    assert text.startswith("existing\n### secai workflow audit")
    assert "`pr-target-checkout-head`" in text


# ------------------------------------------------------- secret
def test_secret_in_run():
    res = _audit("      run: curl -H \"Auth: ${{ secrets.TOKEN }}\" "
                 "https://x\n")
    assert "secret-in-run" in _checks(res)


# ------------------------------------------------------- fail-closed
def test_missing_dir_exit2():
    proc = subprocess.run(
        [sys.executable, str(TOOLS / "gha_workflow_audit.py"),
         "--dir", "MISSING/"],
        capture_output=True, text=True)
    assert proc.returncode == 2


def test_empty_dir_exit2(tmp_path):
    d = tmp_path / "workflows"
    d.mkdir()
    proc = subprocess.run(
        [sys.executable, str(TOOLS / "gha_workflow_audit.py"),
         "--dir", str(d)],
        capture_output=True, text=True)
    assert proc.returncode == 2 and "no .yml" in proc.stderr


def test_no_args_exit2():
    proc = subprocess.run(
        [sys.executable, str(TOOLS / "gha_workflow_audit.py")],
        capture_output=True, text=True)
    assert proc.returncode == 2


def test_dir_end_to_end(tmp_path):
    d = tmp_path / "workflows"
    d.mkdir()
    (d / "good.yml").write_text(
        f"- uses: actions/checkout@{SHA}\n"
        "  - run: make build\n", encoding="utf-8")
    (d / "bad.yml").write_text(
        "- uses: evil/action@main\n"
        "permissions: write-all\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(TOOLS / "gha_workflow_audit.py"),
         "--dir", str(d)],
        capture_output=True, text=True)
    out = json.loads(proc.stdout)
    files = {f["file"].replace("\\", "/").split("/")[-1]
             for f in out["findings"]}
    assert files == {"bad.yml"}
    assert proc.returncode == 1
    assert out["stats"]["files_scanned"] == 2
