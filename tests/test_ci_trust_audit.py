"""ci_trust_audit — cache, artifact, runner and OIDC trust in CI."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import ci_trust_audit as m  # noqa: E402


def _run(tmp_path, *argv):
    o = tmp_path / "o.json"
    o.unlink(missing_ok=True)
    code = m.main([*argv, "--out", str(o)])
    d = json.loads(o.read_text(encoding="utf-8")) if o.exists() else {"findings": []}
    return code, {f["check"] for f in d["findings"]}


def _wf(tmp_path, text):
    p = tmp_path / "wf.yml"
    p.write_text(text, encoding="utf-8")
    return ["--file", str(p)]


GOOD = """
on:
  push:
    tags: ['v*']
permissions:
  contents: read
jobs:
  publish:
    runs-on: ubuntu-latest
    environment: release
    permissions:
      id-token: write
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
      - uses: pypa/gh-action-pypi-publish@11d5960a326750d5838078e36cf38b85af677262
"""


def test_pinned_least_privilege_release_is_clean(tmp_path):
    assert _run(tmp_path, *_wf(tmp_path, GOOD)) == (0, set())


def test_release_job_restoring_a_shared_cache(tmp_path):
    bad = GOOD + "      - uses: actions/cache@11d5960a326750d5838078e36cf38b85af677262\n        with: {path: x, key: y}\n"
    assert "release-restores-cache" in _run(tmp_path, *_wf(tmp_path, bad))[1]
    node = GOOD + "      - uses: actions/setup-node@v4\n        with:\n          cache: npm\n"
    assert "release-restores-cache" in _run(tmp_path, *_wf(tmp_path, node))[1]


def test_publish_with_a_stored_token_or_without_environment(tmp_path):
    t = GOOD.replace("    environment: release\n", "")
    assert _run(tmp_path, *_wf(tmp_path, t))[1] == {"publish-without-environment"}
    t = GOOD + "        with:\n          password: ${{ secrets.PYPI_TOKEN }}\n"
    assert "publish-with-stored-token" in _run(tmp_path, *_wf(tmp_path, t))[1]


def test_privileged_workflow_using_foreign_artifacts(tmp_path):
    wf = """
on:
  workflow_run:
    workflows: [build]
    types: [completed]
jobs:
  comment:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
        with:
          run-id: ${{ github.event.workflow_run.id }}
      - run: bash ./out/run.sh
"""
    assert "artifact-from-untrusted-run" in _run(tmp_path, *_wf(tmp_path, wf))[1]
    guarded = wf.replace("  comment:\n", "  comment:\n    if: github.event.workflow_run.event == 'push'\n")
    assert _run(tmp_path, *_wf(tmp_path, guarded))[1] == set()


def test_cache_poisoning_from_pull_request_target(tmp_path):
    wf = """
on: pull_request_target
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: actions/cache@v4
        with: {path: node_modules, key: k}
      - run: npm ci
"""
    assert "pr-code-writes-shared-cache" in _run(tmp_path, *_wf(tmp_path, wf))[1]
    assert _run(tmp_path, *_wf(tmp_path, wf.replace("pull_request_target", "pull_request")))[1] == set()


def test_self_hosted_runner_and_inherited_secrets(tmp_path):
    wf = """
on: [push, pull_request]
jobs:
  a:
    runs-on: [self-hosted, linux]
    steps: [{run: make}]
  b:
    uses: other/repo/.github/workflows/x.yml@main
    secrets: inherit
"""
    _, c = _run(tmp_path, *_wf(tmp_path, wf))
    assert {"self-hosted-runner-on-pull-request", "secrets-inherited-by-external-workflow"} <= c
    assert _run(tmp_path, *_wf(tmp_path, wf.replace("other/repo/.github", "./.github").replace("@main", "")
                               .replace("[self-hosted, linux]", "ubuntu-latest")))[1] == set()


def _aws(tmp_path, cond, action="sts:AssumeRoleWithWebIdentity"):
    p = tmp_path / "t.json"
    p.write_text(json.dumps({"Statement": [{"Effect": "Allow", "Action": action, "Principal": {
        "Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"}, "Condition": cond}]}),
        encoding="utf-8")
    return ["--aws-trust", str(p)]


def test_aws_oidc_trust(tmp_path):
    s, a = "token.actions.githubusercontent.com:sub", "token.actions.githubusercontent.com:aud"
    ok = {"StringEquals": {a: "sts.amazonaws.com", s: "repo:me/app:ref:refs/heads/main"}}
    assert _run(tmp_path, *_aws(tmp_path, ok)) == (0, set())
    assert _run(tmp_path, *_aws(tmp_path, {"StringEquals": {a: "sts.amazonaws.com"}})) == (1, {"oidc-subject-missing"})
    for sub in ("*", "repo:*", "repo:me/*", "repo:me*/app:*"):
        c = {"StringEquals": {a: "x"}, "StringLike": {s: sub}}
        assert "oidc-subject-too-broad" in _run(tmp_path, *_aws(tmp_path, c))[1], sub
    c = {"StringEquals": {a: "x"}, "StringLike": {s: "repo:me/app:*"}}
    assert _run(tmp_path, *_aws(tmp_path, c))[1] == {"oidc-subject-any-ref"}
    c = {"ForAllValues:StringEquals": {s: "repo:me/app:ref:refs/heads/main", a: "x"}}
    assert "oidc-condition-passes-when-absent" in _run(tmp_path, *_aws(tmp_path, c))[1]


def test_gcp_and_azure_trust(tmp_path):
    g = tmp_path / "g.json"
    base = {"name": "p", "oidc": {"issuerUri": "https://token.actions.githubusercontent.com"}}
    g.write_text(json.dumps(base), encoding="utf-8")
    assert "oidc-subject-missing" in _run(tmp_path, "--gcp-provider", str(g))[1]
    g.write_text(json.dumps({**base, "attributeCondition": "assertion.repository=='me/app' && assertion.ref=='refs/heads/main'"}))
    assert _run(tmp_path, "--gcp-provider", str(g))[1] == set()
    z = tmp_path / "z.json"
    z.write_text(json.dumps([{"name": "f", "issuer": "https://token.actions.githubusercontent.com",
                              "subject": "repo:me/app:pull_request"}]), encoding="utf-8")
    assert "oidc-subject-pull-request" in _run(tmp_path, "--azure-credential", str(z))[1]


def test_unreadable_input(tmp_path):
    assert _run(tmp_path)[0] == 2
    assert _run(tmp_path, *_wf(tmp_path, "a: &x 1\nb: *x"))[0] == 2
    assert _run(tmp_path, *_wf(tmp_path, "name: no jobs here"))[0] == 2
