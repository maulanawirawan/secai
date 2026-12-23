"""[SAFETY: read-only] ci_trust_audit — OFFLINE audit of what a CI/CD setup
trusts: shared caches, artifacts of other runs, self-hosted runners,
external reusable workflows, release credentials and OIDC trust policies.
NO network.

Niche vs existing code: gha_workflow_audit looks at single lines (unpinned
actions, script injection, pull_request_target checkouts, token
permissions). This tool reads the parsed workflow and the cloud side, and
reports trust that crosses a boundary. It does not repeat those checks.

Inputs (any combination, repeatable):
  --dir / --file        GitHub Actions workflows
  --aws-trust           AWS role trust policy (JSON)
  --gcp-provider        workload identity pool provider (JSON export)
  --azure-credential    federated identity credentials (JSON export)

Workflow checks:
  pr-code-writes-shared-cache (high)  a pull_request_target, workflow_run or
      issue_comment job checks out foreign code and also uses a cache that
      trusted branches restore later
  artifact-from-untrusted-run (high)  a workflow_run job downloads an
      artifact of the triggering run without checking where that run came from
  release-restores-cache (medium)     a job that publishes restores a cache
  self-hosted-runner-on-pull-request (high)
  secrets-inherited-by-external-workflow (medium)
  publish-with-stored-token (low)     a long-lived registry token although
      trusted publishing exists for that registry
  publish-without-environment (low)   no environment, so no approval step
OIDC checks:
  oidc-subject-missing (critical), oidc-subject-too-broad (high),
  oidc-subject-any-ref (medium), oidc-subject-pull-request (high),
  oidc-audience-missing (medium), oidc-condition-passes-when-absent (high)

A workflow that cannot be parsed is exit 2, never "clean". Findings are
leads: whether an outsider can reach the job also depends on repository
settings that are not in these files.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _miniyaml import YamlError, load  # noqa: E402
from _triage import InputError, finding, load_json, read_text, run  # noqa: E402

SCHEMA = "secai.ci-trust-audit/1"
PRIVILEGED = {"pull_request_target", "workflow_run", "issue_comment"}
FROM_FORKS = {"pull_request", "pull_request_target"}
CACHE_ACTIONS = re.compile(r"^(actions/cache(/restore)?|swatinem/rust-cache|mozilla-actions/sccache-action|"
                           r"gradle/actions/setup-gradle|gradle/gradle-build-action)$", re.I)
SETUP_ACTIONS = re.compile(r"^(actions/setup-(node|python|java|go|dotnet)|astral-sh/setup-uv|pnpm/action-setup|"
                           r"ruby/setup-ruby)$", re.I)
ARTIFACT_ACTIONS = re.compile(r"^(actions/download-artifact|dawidd6/action-download-artifact)$", re.I)
PUBLISH_ACTIONS = re.compile(r"^(pypa/gh-action-pypi-publish|js-devtools/npm-publish|rubygems/release-gem|"
                             r"docker/build-push-action|softprops/action-gh-release)$", re.I)
PUBLISH_RUN = re.compile(r"\b(npm publish|yarn npm publish|pnpm publish|twine upload|uv publish|cargo publish|gem push|"
                         r"docker push|gh release (create|upload)|dotnet nuget push)\b")
TRUSTED_PUBLISHING = re.compile(r"\b(npm publish|twine upload|uv publish|cargo publish|gem push|dotnet nuget push)\b")
FOREIGN_REF = re.compile(r"pull_request\.head|workflow_run\.head|head_ref|refs/pull/|merge_commit_sha", re.I)
ORIGIN_GUARD = re.compile(r"workflow_run\.(event|head_repository|head_branch)|head\.repo\.(full_name|fork)", re.I)
GITHUB_ISS = "token.actions.githubusercontent.com"


def _triggers(wf: dict) -> set[str]:
    on = wf.get("on")
    return {on} if isinstance(on, str) else set(on) if isinstance(on, (list, dict)) else set()


def _text(x) -> str:
    return json.dumps(x, ensure_ascii=False, default=str)


def _uses(step: dict) -> str:
    return str(step.get("uses") or "").partition("@")[0]


def _uses_cache(step: dict) -> bool:
    w = step.get("with") if isinstance(step.get("with"), dict) else {}
    if CACHE_ACTIONS.match(_uses(step)):
        return True
    on = w.get("cache", w.get("enable-cache", w.get("bundler-cache")))
    return bool(SETUP_ACTIONS.match(_uses(step))) and on not in (None, False, "", "false")


def audit_workflow(wf: dict, name: str) -> list[dict]:
    out = []
    trig = _triggers(wf)
    for jid, job in wf["jobs"].items():
        if not isinstance(job, dict):
            continue
        at = {"file": name, "job": jid}
        steps = [s for s in job.get("steps") or [] if isinstance(s, dict)]
        cached = [s for s in steps if _uses_cache(s)]
        guard = str(job.get("if") or "")

        def add(check, sev, msg):
            out.append(finding(check, sev, f"{name}, job {jid}: {msg}", **at))
        foreign = [s for s in steps if _uses(s).lower() == "actions/checkout" and FOREIGN_REF.search(_text(s.get("with")))]
        foreign += [s for s in steps if re.search(r"gh pr checkout|git fetch[^\n]*pull/", str(s.get("run") or ""))]
        if trig & PRIVILEGED and foreign and cached:
            add("pr-code-writes-shared-cache", "high", "runs foreign pull-request code in the context of the default branch "
                "and uses a cache there; a poisoned entry is restored by trusted runs")
        if "workflow_run" in trig and not ORIGIN_GUARD.search(guard):
            for s in steps:
                w = _text(s.get("with"))
                run_s = str(s.get("run") or "")
                if (ARTIFACT_ACTIONS.match(_uses(s)) and ("workflow_run" in w or "run_id" in w or "run-id" in w)) or \
                        "gh run download" in run_s:
                    if not ORIGIN_GUARD.search(str(s.get("if") or "")):
                        add("artifact-from-untrusted-run", "high", "downloads an artifact of the triggering run without "
                            "checking that run's origin; a fork controls the content")
                        break
        labels = job.get("runs-on")
        labels = labels.get("labels") if isinstance(labels, dict) else labels
        labels = [labels] if isinstance(labels, str) else labels or []
        if trig & FROM_FORKS and "self-hosted" in labels and "head.repo" not in guard:
            add("self-hosted-runner-on-pull-request", "high", "pull requests run on a self-hosted runner; foreign code can "
                "stay on that machine")
        reuse = str(job.get("uses") or "")
        if reuse and not reuse.startswith("./") and job.get("secrets") == "inherit":
            pinned = re.search(r"@[0-9a-f]{40}$", reuse)
            add("secrets-inherited-by-external-workflow", "low" if pinned else "medium",
                f"passes every secret to {reuse}" + ("" if pinned else ", which can change at any time"))
        pub_steps = [s for s in steps if PUBLISH_ACTIONS.match(_uses(s)) or PUBLISH_RUN.search(str(s.get("run") or ""))]
        pub_steps = [s for s in pub_steps if not (_uses(s).lower() == "docker/build-push-action"
                                                  and (s.get("with") or {}).get("push") in (None, False, "false"))]
        if pub_steps:
            if cached:
                add("release-restores-cache", "medium", "a publishing job restores a cache; build releases from a clean state")
            if not job.get("environment"):
                add("publish-without-environment", "low", "publishes without an environment, so no approval or branch rule applies")
            for s in pub_steps:
                own = TRUSTED_PUBLISHING.search(str(s.get("run") or "")) or _uses(s).lower() == "pypa/gh-action-pypi-publish"
                cred = _text([s.get("with"), s.get("env"), job.get("env"), wf.get("env")])
                if own and re.search(r"secrets\.\w*(TOKEN|PASSWORD|KEY)", cred, re.I) and \
                        not re.search(r"^\W*GITHUB_TOKEN\W*$", " ".join(re.findall(r"secrets\.(\w+)", cred))):
                    add("publish-with-stored-token", "low", "uses a long-lived registry token; trusted publishing needs none")
                    break
    return out


def _subject(sub: str, where: str) -> list[dict]:
    s = sub.strip()
    m = re.match(r"repo:([^/:]*)(?:/([^:]*))?(?::(.*))?$", s)
    if not m or "*" in m.group(1) or not m.group(1) or not m.group(2) or "*" in m.group(2) or "?" in m.group(1) + m.group(2):
        return [finding("oidc-subject-too-broad", "high", f"{where}: subject {s!r} is not limited to one repository")]
    rest = m.group(3) or "*"
    if rest == "pull_request":
        return [finding("oidc-subject-pull-request", "high", f"{where}: any pull request run in {m.group(1)}/{m.group(2)} "
                        "gets this identity")]
    if rest.strip("*") == "":
        return [finding("oidc-subject-any-ref", "medium", f"{where}: every branch, tag and pull request of "
                        f"{m.group(1)}/{m.group(2)} gets this identity")]
    return []


def audit_aws(doc: dict, name: str) -> list[dict]:
    st = doc.get("AssumeRolePolicyDocument", doc)
    st = st.get("Statement") if isinstance(st, dict) else None
    st = [st] if isinstance(st, dict) else st
    if not isinstance(st, list):
        raise InputError(f"{name}: no Statement; an AWS trust policy is expected")
    out = []
    for s in st:
        if not isinstance(s, dict) or s.get("Effect") != "Allow" or "Federated" not in (s.get("Principal") or {}):
            continue
        fed = _text(s["Principal"]["Federated"])
        if "oidc-provider" not in fed:
            continue
        subs, aud, weak = [], False, False
        for op, block in (s.get("Condition") or {}).items():
            for key, val in (block or {}).items():
                vals = val if isinstance(val, list) else [val]
                if op.lower().startswith("forallvalues") or op.lower().endswith("ifexists"):
                    weak = weak or key.lower().endswith((":sub", ":aud"))
                if key.lower().endswith((":sub", ":repository", ":job_workflow_ref")) and "not" not in op.lower():
                    subs += [(v, key) for v in map(str, vals)]
                aud = aud or key.lower().endswith(":aud")
        where = f"{name}"
        if weak:
            out.append(finding("oidc-condition-passes-when-absent", "high", f"{where}: ForAllValues or IfExists is true when "
                               "the claim is missing"))
        if not subs:
            out.append(finding("oidc-subject-missing", "critical", f"{where}: no condition on the subject; any workflow on "
                               "that provider can assume the role"))
        elif GITHUB_ISS in fed:
            for v, key in subs:
                if key.lower().endswith(":sub"):
                    out += _subject(v, where)
        if not aud:
            out.append(finding("oidc-audience-missing", "medium", f"{where}: no condition on the audience"))
    return out


def audit_gcp(doc, name: str) -> list[dict]:
    out, seen = [], 0
    for p in doc if isinstance(doc, list) else [doc]:
        if not isinstance(p, dict) or not isinstance(p.get("oidc"), dict):
            continue
        seen += 1
        cond, where = str(p.get("attributeCondition") or ""), f"{name}: {p.get('name', 'provider')}"
        if GITHUB_ISS not in str(p["oidc"].get("issuerUri")):
            continue
        if not cond.strip():
            out.append(finding("oidc-subject-missing", "critical", f"{where} has no attribute condition; every repository on "
                               "the provider is accepted"))
        elif not re.search(r"\b(repository|repository_id|sub|job_workflow_ref)\b", cond):
            out.append(finding("oidc-subject-too-broad", "high", f"{where} checks {cond!r}, which is not one repository"))
        elif not re.search(r"\b(ref|environment|sub|job_workflow_ref|event_name)\b", cond):
            out.append(finding("oidc-subject-any-ref", "medium", f"{where} accepts every branch and pull request of the repository"))
    if not seen:
        raise InputError(f"{name}: no OIDC provider found")
    return out


def audit_azure(doc, name: str) -> list[dict]:
    rows = doc.get("value", [doc]) if isinstance(doc, dict) else doc
    rows = [r for r in rows if isinstance(r, dict) and r.get("issuer")] if isinstance(rows, list) else []
    if not rows:
        raise InputError(f"{name}: no federated credentials found")
    out = []
    for r in rows:
        where = f"{name}: {r.get('name', 'credential')}"
        if GITHUB_ISS not in r["issuer"]:
            continue
        expr = r.get("claimsMatchingExpression")
        expr = expr.get("value") if isinstance(expr, dict) else expr
        subs = [r["subject"]] if r.get("subject") else re.findall(r"claims\['sub'\]\s+(?:eq|matches)\s+'([^']+)'", expr or "")
        if not subs:
            out.append(finding("oidc-subject-missing", "critical", f"{where} does not limit the subject"))
        for s in subs:
            out += _subject(s, where)
    return out


def collect(args):
    files = list(args.file)
    for d in args.dir:
        found = sorted(p for p in Path(d).glob("*.y*ml")) if Path(d).is_dir() else []
        if not found:
            raise InputError(f"no workflow files in {d}")
        files += found
    if not (files or args.aws_trust or args.gcp_provider or args.azure_credential):
        raise InputError("need --dir, --file, --aws-trust, --gcp-provider or --azure-credential")
    findings = []
    for f in files:
        try:
            wf = load(read_text(f))
        except YamlError as exc:
            raise InputError(f"{f}: cannot be read as a workflow: {exc}") from exc
        if not isinstance(wf, dict) or not isinstance(wf.get("jobs"), dict):
            raise InputError(f"{f}: no jobs; a workflow is expected")
        findings += audit_workflow(wf, Path(f).name)
    for paths, fn in ((args.aws_trust, audit_aws), (args.gcp_provider, audit_gcp), (args.azure_credential, audit_azure)):
        for p in paths:
            findings += fn(load_json(p), Path(p).name)
    stats = {"workflows": len(files), "trust_policies": len(args.aws_trust + args.gcp_provider + args.azure_credential)}
    return findings, stats, ["repository settings (fork approval, branch rules, runner groups) are not in these files"]


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        for flag, text in (("--dir", "directory with workflow files"), ("--file", "one workflow file"),
                           ("--aws-trust", "AWS role trust policy JSON"),
                           ("--gcp-provider", "GCP workload identity provider JSON"),
                           ("--azure-credential", "Azure federated credential JSON")):
            ap.add_argument(flag, action="append", default=[], help=text + " (repeatable)")
    return run(argv, doc="Offline audit of CI/CD trust: caches, artifacts, runners, OIDC.", schema=SCHEMA,
               configure=configure, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
