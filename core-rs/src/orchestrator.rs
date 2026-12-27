//! F6 — Native orchestrator: one `secai scan` command runs the
//! recon pipe -> findings.json (single entry point) -> PDF report.
//!
//! Built from scratch in the core (Rust) — a direct replacement for the
//! orchestrator + worker + queue pipe of similar platforms, without extra
//! infrastructure: the same binary, the same contract.
//!
//! Safety gate (fail-closed):
//!   mode tier0 : only read-only + 1-request skills (public data)
//!   mode lab   : anything in the registry (requires --lab, LAB=1 fail-closed
//!                stays the responsibility of each skill)
//!   --evidence : only read-only skills, in either mode: they judge the stored
//!                page or ask public registries, the target gets 0 requests
//! Skills with another safety class (active-probe, credential-bearing,
//! state-changing) are NOT in the tier0 registry and must NOT enter
//! without an explicit class + authorisation — the registry is an allowlist.

use crate::contract::Finding;
use crate::fao;
use crate::runner::{run_skill_guarded, run_skill_with_env, write_merged};
use serde::Deserialize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

// ---------------------------------------------------------------------------
// Registry schema — hardened, fail-closed
// ---------------------------------------------------------------------------

/// The list of allowed classes — a closed enum. Values outside it = fail-closed.
pub const KNOWN_SAFETY_CLASSES: &[&str] = &[
    "read-only",
    "1-request",
    "bounded-requests",
    "active-probe",
    "credential-bearing",
    "state-changing",
];

/// Classes that may ONLY run in lab mode. In tier0 they are skipped with an audit line.
pub const LAB_ONLY_CLASSES: &[&str] = &[
    "active-probe",
    "credential-bearing",
    "state-changing",
];

/// Budget-request default per run (hard cap). Registry 45+ skill per
/// target can blow up the request count — without a cap, a single skill that
/// "lies" (bounded-requests without a real limit) could send hundreds.
/// 300 lets every skill run on an ordinary site (213 requests on a
/// WordPress-like test site); with 64, half of them were always skipped.
pub const DEFAULT_MAX_REQUESTS: usize = 300;

/// MAXIMUM estimated requests per skill based on the safety class — used
/// for budget projection BEFORE a skill runs. Skills that leak
/// more than this estimate still have their actual count tallied (audit, not silence).
pub fn estimate_max_requests(safety_class: &str) -> usize {
    match safety_class {
        "read-only" => 0,
        "1-request" => 1,
        "bounded-requests" => 5,
        // lab classes (active-probe etc.) never run in tier0;
        // in the lab the budget is counted from actuals — the estimate does not limit.
        _ => usize::MAX,
    }
}

/// Per-skill estimate: the `est_requests` field (an honest per-skill number)
/// overrides the class projection when present. The bounded class defaults to 5 — skills
/// with a larger footprint MUST declare the real number, otherwise the
/// budget projection lies and the scan aborts midway (real case
/// nightrun 2026-11-01: param-probe-checker actual 14 vs class est 5).
pub fn estimate_skill_requests(s: &SkillSpec) -> usize {
    s.est_requests
        .unwrap_or_else(|| estimate_max_requests(&s.safety_class))
}

fn is_known_safety_class(s: &str) -> bool {
    KNOWN_SAFETY_CLASSES.contains(&s)
}

fn is_lab_only_class(s: &str) -> bool {
    LAB_ONLY_CLASSES.contains(&s)
}

#[derive(Debug, Deserialize)]
pub struct SkillSpec {
    pub name: String,
    pub cmd: Vec<String>,
    pub safety_class: String,
    pub needs: String,
    #[serde(default)]
    pub requires_evidence: bool,
    /// ACTUAL estimated requests per skill (optional, overrides the class
    /// projection — see estimate_skill_requests).
    #[serde(default)]
    pub est_requests: Option<usize>,
    /// Explicit lab_only flag (optional, default false). If true, the skill
    /// may only run in lab mode — fail-closed in tier0.
    #[serde(default)]
    pub lab_only: bool,
}

#[derive(Debug, Deserialize)]
pub struct Registry {
    pub version: u32,
    pub skills: Vec<SkillSpec>,
}

/// Strict registry schema validation (fail-closed).
/// Called right after deserialisation — rejects a defective registry before any skill runs.
pub fn validate_registry(reg: &Registry) -> Result<(), String> {
    // version must be an integer >0 (u32 is already an integer, check >0)
    if reg.version == 0 {
        return Err("registry.version must be integer >0 — fail-closed".into());
    }
    if reg.skills.is_empty() {
        return Err("registry.skills must be non-empty array — fail-closed".into());
    }
    let mut seen_names: HashSet<String> = HashSet::new();
    for s in &reg.skills {
        // unique & non-empty name
        if s.name.trim().is_empty() {
            return Err("registry skill.name must be non-empty — fail-closed".into());
        }
        if !seen_names.insert(s.name.clone()) {
            return Err(format!(
                "registry skill.name '{}' duplicate — fail-closed (name must be unique)",
                s.name
            ));
        }
        // cmd non-empty vec with at least 2 elements (program + args or program + -c)
        if s.cmd.is_empty() {
            return Err(format!(
                "registry skill '{}': cmd must be non-empty array — fail-closed",
                s.name
            ));
        }
        if s.cmd.len() < 2 {
            return Err(format!(
                "registry skill '{}': cmd must have at least 2 elements (program + args) — fail-closed",
                s.name
            ));
        }
        for (i, c) in s.cmd.iter().enumerate() {
            if c.trim().is_empty() {
                return Err(format!(
                    "registry skill '{}': cmd[{}] must be non-empty — fail-closed",
                    s.name, i
                ));
            }
        }
        // closed safety_class enum
        if !is_known_safety_class(&s.safety_class) {
            return Err(format!(
                "registry skill '{}': unknown safety_class '{}' — fail-closed (allowed: {})",
                s.name,
                s.safety_class,
                KNOWN_SAFETY_CLASSES.join(", ")
            ));
        }
        // needs enum (loose but validates common values)
        match s.needs.as_str() {
            "none" | "domain" | "target" | "source" => {},
            other => {
                return Err(format!(
                    "registry skill '{}': unknown needs '{}' (allowed: none|domain|target|source) — fail-closed",
                    s.name, other
                ));
            }
        }
        // lab_only is already a bool via the serde default — no extra validation needed
    }
    Ok(())
}

pub fn load_registry(path: &Path) -> Result<Registry, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("registry {path:?}: {e}"))?;
    let reg: Registry =
        serde_json::from_str(&raw).map_err(|e| format!("registry invalid: {e}"))?;
    validate_registry(&reg).map_err(|e| format!("registry {path:?} schema violation: {e}"))?;
    Ok(reg)
}

/// Skills that MAY run in a given mode. tier0 = purely public data.
pub fn allowed_safety_classes(mode: &str) -> Result<Vec<&'static str>, String> {
    match mode {
        "tier0" => Ok(vec!["read-only", "1-request", "bounded-requests"]),
        "lab" => Ok(vec!["read-only", "1-request", "bounded-requests",
                         "active-probe", "credential-bearing",
                         "state-changing"]),
        other => Err(format!(
            "unknown mode '{other}' (tier0 | lab) — fail-closed"
        )),
    }
}

pub struct ScanParams {
    pub mode: String,
    pub target: Option<String>,
    pub domain: Option<String>,
    pub evidence: Option<String>,
    /// F70 — LOCAL source path for code/configuration review skills
    /// (repo-secret-scan, infra-config-audit): 0 network requests.
    pub source: Option<String>,
    pub out_dir: PathBuf,
    pub registry: PathBuf,
    pub report: bool,
    pub dry_run: bool,
    /// Hard cap on requests to the target per run. 0 = fail-closed (rejected).
    pub max_requests: usize,
    /// F20 — User-Agent profile: None = tool identity (honest default);
    /// Some("browser") = realistic Chrome UA; Some(custom) = a free string.
    pub ua: Option<String>,
    /// F20 — proxy for EVERY request of the run (including DoH): env
    /// HTTP_PROXY/HTTPS_PROXY/ALL_PROXY for the skill processes.
    pub proxy: Option<String>,
    /// F20b — proxy list file (one URL per line, # = comment):
    /// deterministic round-robin per skill. Must not be combined
    /// with --proxy. Every assignment is recorded in data.sources.
    pub proxies_file: Option<String>,
    /// Phase 2-C (CONTROLLED-NETWORK) — scope JSON file (domains/ips/
    /// cidrs) for tier0 runs: default-deny + anti-rebinding IP pinning on
    /// the skill side. None = budget only (the old run --net-budget behaviour).
    pub net_scope: Option<String>,
}

/// Load a proxy pool from a file — one URL per line, empty/# skipped.
/// Fail-closed: missing file / no valid proxy / unknown scheme
/// = error. Userinfo (credentials) is separated from display.
pub fn load_proxy_pool(path: &str) -> Result<Vec<String>, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("proxies-file {path:?}: {e}"))?;
    let mut pool = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let valid = line.starts_with("http://") || line.starts_with("https://")
            || line.starts_with("socks5://");
        if !valid {
            return Err(format!(
                "proxies-file {path:?}: invalid line '{line}' — must be http:// https:// or socks5:// — fail-closed"
            ));
        }
        if !pool.contains(&line.to_string()) {
            pool.push(line.to_string());
        }
    }
    if pool.is_empty() {
        return Err(format!(
            "proxies-file {path:?}: empty — no valid proxy — fail-closed"
        ));
    }
    Ok(pool)
}

/// Redact credentials from a proxy URL for audit: http://user:pass@host:port
/// -> http://***@host:port (operational details stay in the source file).
pub fn redact_proxy(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => match rest.split_once('@') {
            Some((_, host)) => format!("{scheme}://***@{host}"),
            None => url.to_string(),
        },
        None => "***".into(),
    }
}

/// Env for ONE skill: the global low_profile merged with that skill's rotated
/// proxy (overriding the global env when present).
pub fn skill_env(p: &ScanParams, proxy: Option<&str>) -> Vec<(String, String)> {
    let mut env = low_profile_env(p);
    if let Some(px) = proxy {
        for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
            env.retain(|(k, _)| k != key);
            env.push((key.to_string(), px.to_string()));
        }
    }
    env
}

/// The env injected into every skill process of this run.
pub fn low_profile_env(p: &ScanParams) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = Vec::new();
    if let Some(ua) = &p.ua {
        if !ua.trim().is_empty() {
            env.push(("SECAI_UA".into(), ua.trim().into()));
        }
    }
    if let Some(proxy) = &p.proxy {
        if !proxy.trim().is_empty() {
            let proxy = proxy.trim().to_string();
            env.push(("HTTP_PROXY".into(), proxy.clone()));
            env.push(("HTTPS_PROXY".into(), proxy.clone()));
            env.push(("ALL_PROXY".into(), proxy));
        }
    }
    env
}

#[derive(Debug)]
pub struct ScanResult {
    pub skills_run: Vec<String>,
    /// Skills skipped because the request budget ran out (audit line).
    pub skipped_budget: Vec<String>,
    pub total_findings: usize,
    pub reportable: usize,
    pub requests: usize,
    pub merged_path: PathBuf,
    pub pdf_path: Option<PathBuf>,
    pub elapsed_s: f64,
}

/// Skill selection (public — used by run_scan AND cmd_queue): allowed
/// class + required variables available + evidence-mode rules + lab_only gating.
pub fn select_skills<'a>(reg: &'a Registry, p: &ScanParams,
                         allowed: &[&'static str]) -> Vec<&'a SkillSpec> {
    let mut selected: Vec<&SkillSpec> = Vec::new();
    let mut left_out = 0usize;
    for s in &reg.skills {
        // Enforce lab_only: skip lab-only classes in tier0 with audit
        if LAB_ONLY_CLASSES.contains(&s.safety_class.as_str()) && p.mode != "lab" {
            eprintln!("skip lab-only skill {} in tier0 (audit)", s.name);
            continue;
        }
        if s.lab_only && p.mode != "lab" {
            eprintln!("skip lab-only skill {} in tier0 (audit)", s.name);
            continue;
        }
        // 1) Gate allowlist mode
        if !allowed.contains(&s.safety_class.as_str()) {
            // Audit line for high-risk classes rejected in tier0
            if is_lab_only_class(&s.safety_class) || s.lab_only {
                eprintln!("skip lab-only skill {} in tier0 (audit)", s.name);
            }
            continue;
        }
        if s.requires_evidence && p.evidence.is_none() {
            continue;
        }
        let usable = match s.needs.as_str() {
            "none" => true,
            "domain" => p.domain.is_some(),
            "target" => p.target.is_some(),
            "source" => p.source.is_some(),
            _ => false,
        };
        if !usable {
            continue;
        }
        // Evidence mode sends the target nothing. Named by the one class that
        // may run, so a new class is left out until someone decides otherwise.
        if p.evidence.is_some() && s.safety_class != "read-only" {
            left_out += 1;
            continue;
        }
        selected.push(s);
    }
    if left_out > 0 {
        eprintln!("evidence mode: {left_out} skill(s) that send requests are left \
                   out; scan without --evidence to run them (audit)");
    }
    selected
}

// ---------------------------------------------------------------------------
// Python executable resolution — sys.executable fallback chain
// ---------------------------------------------------------------------------

/// find_python helper — tries the PYTHON env var, then "python", "python3", "py".
/// Probes via Command::new(candidate).arg("--version").status(), picks the first that exits 0, else fails.
pub fn find_python() -> Result<String, String> {
    if let Ok(env_py) = std::env::var("PYTHON") {
        if !env_py.trim().is_empty() {
            let ok = std::process::Command::new(&env_py)
                .arg("--version")
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                return Ok(env_py);
            }
        }
    }
    for cand in ["python", "python3", "py"] {
        let ok = std::process::Command::new(cand)
            .arg("--version")
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            return Ok(cand.to_string());
        }
    }
    Err("no python interpreter found (tried PYTHON env, python, python3, py) — fail-closed".into())
}

/// Find an available python executable: try the PYTHON env, then python3, then python.
/// Returns the executable name that passes `--version`. Fail-closed: if none
/// is found, return "python" and let the caller error with a clear message.
pub fn resolve_python() -> String {
    find_python().unwrap_or_else(|_| "python".to_string())
}

pub fn run_scan(p: &ScanParams) -> Result<ScanResult, String> {
    // fail-closed: a budget of 0 does not mean "unlimited" — that is misuse
    // F20b — rotating proxy pool (optional). Conflict with --proxy =
    // fail-closed (pick one egress mode, do not mix). Loaded at the
    // start: fail-closed applies to --dry-run too.
    if p.proxy.is_some() && p.proxies_file.is_some() {
        return Err("--proxy and --proxies must not be combined — pick "
            .to_string() + "one egress mode — fail-closed");
    }
    let proxy_pool: Vec<String> = match &p.proxies_file {
        Some(path) => load_proxy_pool(path)?,
        None => Vec::new(),
    };
    if p.max_requests == 0 {
        return Err("max_requests=0 is invalid (0 is not 'unlimited') — "
            .to_string() + "fail-closed");
    }
    let allowed = allowed_safety_classes(&p.mode)?;
    let reg = load_registry(&p.registry)?;
    let selected = select_skills(&reg, p, &allowed);

    // --dry-run: print selected skills table: name | safety_class | needs and return Ok with 0 findings without executing. Must still validate registry and allowed classes (already done above).
    if p.dry_run {
        println!("dry-run mode={} allowed=[{}]", p.mode, allowed.join(", "));
        println!(
            "low-profile: ua={} egress={}",
            p.ua.as_deref().unwrap_or("default"),
            if p.proxy.is_some() {
                "single proxy".to_string()
            } else if !proxy_pool.is_empty() {
                format!("round-robin {} proxy", proxy_pool.len())
            } else {
                "direct".to_string()
            }
        );
        println!("registry: {} version={} total_skills={}", p.registry.display(), reg.version, reg.skills.len());
        println!("selected {} skill(s):", selected.len());
        println!("name | safety_class | needs | max_requests_est");
        for s in &selected {
            println!("{} | {} | {} | {}", s.name, s.safety_class, s.needs,
                     estimate_skill_requests(s));
        }
        if selected.is_empty() {
            println!("(no skills selected — fail-closed would trigger on real run)");
        } else {
            println!("dry-run: no skills executed, no requests sent, no files written");
        }
        return Ok(ScanResult {
            skills_run: selected.iter().map(|s| s.name.clone()).collect(),
            skipped_budget: Vec::new(),
            total_findings: 0,
            reportable: 0,
            requests: 0,
            merged_path: p.out_dir.join("findings.json"),
            pdf_path: None,
            elapsed_s: 0.0,
        });
    }

    if selected.is_empty() {
        return Err("no skill matches this mode/target — fail-closed".into());
    }

    let out_dir = &p.out_dir;
    std::fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let mut all_findings: Vec<Finding> = Vec::new();
    let mut skills_run = Vec::new();
    let mut skipped_budget: Vec<String> = Vec::new();
    let mut requests = 0usize;
    let mut per_skill_sources: Vec<serde_json::Value> = Vec::new();
    let t0 = Instant::now();

    for (skill_idx, s) in selected.iter().enumerate() {
        // Remaining run accounting budget — used in two layers: skip projection
        // (tier0, before spawn) and the net-guard limit (network layer).
        let remaining = p.max_requests.saturating_sub(requests);
        // --- Per-run request budget (hard cap): projection from the safety
        // class BEFORE the skill runs; skills exceeding the remaining budget
        // are skipped with an audit line (not silently).
        // Enforced only in tier0: the lab already passed the authorisation gate and
        // lab classes have unlimited estimates — in the lab the budget is only
        // metadata + an audit line (actuals are still counted).
        if p.mode == "tier0" {
            let est = estimate_skill_requests(s);
            if est > remaining {
                eprintln!(
                    "skip {}: request budget exhausted (est {} > remaining {}) (audit)",
                    s.name, est, remaining
                );
                skipped_budget.push(s.name.clone());
                continue;
            }
        }

        // F20b — rotating egress: one skill = one proxy (deterministic
        // round-robin); the assignment is recorded in data.sources.
        let skill_proxy: Option<&String> = if proxy_pool.is_empty() {
            None
        } else {
            Some(&proxy_pool[skill_idx % proxy_pool.len()])
        };

        let out_path = out_dir.join(format!("{}.json", s.name));
        let argv: Vec<String> = s
            .cmd
            .iter()
            .map(|a| {
                a.replace("@TARGET@", p.target.as_deref().unwrap_or(""))
                    .replace("@DOMAIN@", p.domain.as_deref().unwrap_or(""))
                    .replace("@EVIDENCE@", p.evidence.as_deref().unwrap_or(""))
                    .replace("@SOURCE@", p.source.as_deref().unwrap_or(""))
                    .replace("@OUT@", &out_path.to_string_lossy().to_string())
            })
            .collect();
        let res = if p.mode == "tier0" {
            // CONTROLLED-NETWORK §3 — tier0 runs UNDER net-guard:
            // network limit = the remaining run accounting budget. Honest skills
            // (est <= remaining) feel no change; a skill that lies
            // about its request count is cut at the socket, not just
            // recorded. Floor 1: an est=0 skill (purely local analysis) may still
            // run when the budget is exactly exhausted — its first connection
            // still goes through the gate + audit.
            run_skill_guarded(
                &argv,
                &out_path,
                None,
                remaining.max(1),
                p.net_scope.as_deref().map(std::path::Path::new),
                &skill_env(p, skill_proxy.map(|x| x.as_str())),
            )?
        } else {
            // Lab: already through the authorisation gate (lab-only), net-guard
            // does not enforce the lab budget (class estimate = unlimited).
            run_skill_with_env(
                &argv,
                &out_path,
                None,
                &skill_env(p, skill_proxy.map(|x| x.as_str())),
            )?
        };
        if !res.ok {
            return Err(format!(
                "skill '{}' violated the contract ({}) — scan stopped (fail-closed)",
                s.name,
                res.invalid.join("; ")
            ));
        }
        skills_run.push(s.name.clone());

        // Merge findings (single entry point); the request count to the target
        // is taken from each skill's contract meta. The
        // write_findings contract writes THE SAME number at the top level and in
        // data.requests — count it ONCE (top level is authoritative, data
        // is only a fallback) so budget & density are not doubled.
        let raw = std::fs::read_to_string(&out_path).map_err(|e| e.to_string())?;
        let doc: serde_json::Value =
            serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let top_requests = doc
            .get("requests")
            .and_then(|r| r.as_u64());
        let data_requests = doc
            .get("data")
            .and_then(|d| d.get("requests"))
            .and_then(|r| r.as_u64())
            .unwrap_or(0) as usize;
        let skill_requests = match top_requests {
            Some(n) => n as usize,
            None => data_requests,
        };
        requests = requests.saturating_add(skill_requests);
        // Hard-fail (audit 2026-10): overflow used to be only recorded and the scan
        // continued — the documented "hard cap" did not match the behaviour. Now
        // a budget violation = a contract violation: the run stops fail-closed.
        // (Network-layer enforcement for external processes = the native-engine
        // roadmap; this is a firm accounting gate.)
        if requests > p.max_requests {
            return Err(format!(
                "request budget exceeded by '{}': {} > {} — scan stopped (fail-closed)",
                s.name, requests, p.max_requests
            ));
        }
        // Skills that do NOT track their own requests cannot be billed
        // for budget — in tier0 that is a leak: rejected, not
        // assumed zero. (nuclei_runner etc = lab class, not tier0.)
        if p.mode == "tier0" {
            let untracked = doc
                .get("data")
                .and_then(|d| d.get("requests_untracked"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
                || doc.get("requests_untracked").and_then(|v| v.as_bool()).unwrap_or(false);
            if untracked {
                return Err(format!(
                    "skill '{}' does not track its request count (requests_untracked) — tier0 rejects a budget that cannot be enforced (fail-closed)",
                    s.name
                ));
            }
        }
        per_skill_sources.push(serde_json::json!({
            "skill": s.name,
            "safety_class": s.safety_class,
            "requests": skill_requests,
            "proxy": skill_proxy.map(|px| redact_proxy(px)),
        }));
        if let Some(arr) = doc.get("findings").and_then(|f| f.as_array()) {
            for f in arr {
                let parsed: Finding = serde_json::from_value(f.clone())
                    .map_err(|e| format!("invalid row: {e}"))?;
                parsed.validate()?;
                all_findings.push(parsed);
            }
        }
    }

    // fail-closed: a budget that consumes ALL skills = a failed run, not an
    // empty success (an empty "successful" result misleads triage).
    if skills_run.is_empty() {
        return Err(format!(
            "request budget ({}): every skill was skipped, none ran — fail-closed",
            p.max_requests
        ));
    }

    let merged_path = out_dir.join("findings.json");
    // FAO: dedup + quorum + cross-confirm + evidence hash (F8)
    fao::correlate(&mut all_findings);
    // Hardened merged writer: include per-skill requests in data.sources + total requests
    // (runner::write_merged is kept for compatibility, but we enrich here)
    // Write with per_skill_sources so the audit clearly shows requests per skill.
    {
        // Prefer the enriched write; fall back to the runner helper if needed
        // We write directly so data.sources = per-skill objects
        let doc = serde_json::json!({
            "ok": true,
            "data": {
                "run": "secai-core",
                "sources": per_skill_sources,
                "total_findings": all_findings.len(),
                "mode": p.mode,
                "elapsed_s": t0.elapsed().as_secs_f64(),
                "budget": {
                    "max_requests": p.max_requests,
                    "skipped": skipped_budget,
                    // true = every tier0 skill ran under
                    // net-guard (audit verified per skill —
                    // run_skill_guarded hard-fails without guard evidence).
                    "net_guard": p.mode == "tier0",
                },
                "low_profile": {
                    "ua": p.ua.clone().unwrap_or_else(|| "default".into()),
                    "proxy": p.proxy.is_some(),
                    "proxies_file": p.proxies_file.clone(),
                    "proxy_count": proxy_pool.len(),
                    "strategy": if proxy_pool.is_empty() { "single" } else { "round-robin-per-skill" },
                },
            },
            "findings": all_findings,
            "requests": requests,
        });
        if let Some(parent) = merged_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(
            &merged_path,
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        // Keep write_merged file for legacy readers? Not needed — merged_path is already enriched.
        // To stay compatible, also make sure the runner helper does not overwrite:
        let _ = write_merged; // suppress unused warning in case of future use
    }
        // (optional) PDF report via the Typst generator — python via the fallback chain
        // Audit 2026-10: the PDF is made BEFORE the manifest so report.pdf is
        // covered by the run evidence chain (the manifest used to be written first — the latest
        // PDF was not registered).
    let mut pdf_path = None;
    if p.report {
        let out_pdf = out_dir.join("report.pdf");
        let py = resolve_python();
        let status = std::process::Command::new(&py)
            .arg("tools/report_pdf.py")
            .arg("--findings")
            .arg(&merged_path)
            .arg("--out")
            .arg(&out_pdf)
            .status()
            .map_err(|e| format!("report generator ({}): {e}", py))?;
        if status.success() {
            pdf_path = Some(out_pdf);
        } else {
            return Err(format!("report generator failed ({} exit {:?}) — fail-closed", py, status.code()));
        }
    }

    // run-manifest: sha256 of every run artifact (run-level evidence chain)
    let mut manifest_files: Vec<PathBuf> = vec![merged_path.clone()];
    if let Some(pdf) = &pdf_path {
        manifest_files.push(pdf.clone());
    }
    manifest_files.extend(out_dir.read_dir().into_iter().flatten().flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().map(|x| x == "json").unwrap_or(false)
            && p.file_name().map(|n| n != "run-manifest.json").unwrap_or(true)));
    fao::write_run_manifest(out_dir, &manifest_files)?;

    let reportable = all_findings.iter().filter(|f| f.reportable).count();
    Ok(ScanResult {
        skills_run,
        skipped_budget,
        total_findings: all_findings.len(),
        reportable,
        requests,
        merged_path,
        pdf_path,
        elapsed_s: t0.elapsed().as_secs_f64(),
    })
}

/// CLI scan (blocking) — called from main.
pub fn cmd_scan(args: &[String]) -> i32 {
    let mut p = ScanParams {
        mode: "tier0".into(),
        target: None,
        domain: None,
        evidence: None,
        source: None,
        out_dir: PathBuf::from("findings/scan"),
        registry: PathBuf::from("skills/registry.json"),
        report: false,
        dry_run: false,
        max_requests: DEFAULT_MAX_REQUESTS, ua: None, proxy: None, proxies_file: None,
        net_scope: None,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => { p.mode = args.get(i+1).cloned().unwrap_or(p.mode); i += 2; }
            "--target" => { p.target = args.get(i+1).cloned(); i += 2; }
            "--domain" => { p.domain = args.get(i+1).cloned(); i += 2; }
            "--evidence" => { p.evidence = args.get(i+1).cloned(); i += 2; }
            // F70 — local source review (needs=source); no target
            "--source" => { p.source = args.get(i+1).cloned(); i += 2; }
            "--net-scope" => {
                // Phase 2-C: scope JSON file (domains/ips/cidrs) for
                // tier0 — default-deny + anti-rebinding IP pinning on the
                // skill side. Existence is validated here (early fail-closed):
                // a scope with a wrong path = every skill connection silently
                // rejected on the guard side.
                let v = args.get(i+1).cloned().unwrap_or_default();
                if v.trim().is_empty() || !std::path::Path::new(&v).is_file() {
                    eprintln!("--net-scope needs an existing scope JSON file path — fail-closed");
                    return 2;
                }
                p.net_scope = Some(v);
                i += 2;
            }
            "--out" => { p.out_dir = PathBuf::from(args.get(i+1).map(String::as_str).unwrap_or("findings/scan")); i += 2; }
            "--registry" => { p.registry = PathBuf::from(args.get(i+1).map(String::as_str).unwrap_or("skills/registry.json")); i += 2; }
            "--report" => { p.report = true; i += 1; }
            "--lab" => { p.mode = "lab".into(); i += 1; }
            "--dry-run" => { p.dry_run = true; i += 1; }
            "--ua" => {
                let v = args.get(i+1).cloned().unwrap_or_default();
                if v.trim().is_empty() {
                    eprintln!("--ua needs 'browser' or a custom string — fail-closed");
                    return 2;
                }
                p.ua = Some(v);
                i += 2;
            }
            "--proxies" => {
                let v = args.get(i+1).cloned().unwrap_or_default();
                if v.trim().is_empty() {
                    eprintln!("--proxies needs a proxy list file path — fail-closed");
                    return 2;
                }
                p.proxies_file = Some(v);
                i += 2;
            }
            "--proxy" => {
                let v = args.get(i+1).cloned().unwrap_or_default();
                if !(v.starts_with("http://") || v.starts_with("https://")
                    || v.starts_with("socks5://")) {
                    eprintln!("--proxy needs an http:// https:// or socks5:// URL — fail-closed");
                    return 2;
                }
                p.proxy = Some(v);
                i += 2;
            }
            "--max-requests" => {
                match args.get(i+1).and_then(|v| v.parse::<usize>().ok()) {
                    Some(n) => { p.max_requests = n; i += 2; }
                    None => {
                    eprintln!("--max-requests needs an integer >= 1 — fail-closed");
                        return 2;
                    }
                }
            }
            other => { eprintln!("unknown flag: {other}"); return 2; }
        }
    }
    match run_scan(&p) {
        Ok(r) => {
            if p.dry_run {
                // dry-run already printed details; summary line
                println!(
                    "dry-run OK: {} skill would run, {} allowed classes",
                    r.skills_run.len(),
                    allowed_safety_classes(&p.mode).map(|v| v.join(",")).unwrap_or_default()
                );
            } else {
                println!(
                    "scan OK: {} skills ({} budget skips), {} findings ({} reportable), {} requests (cap {}), {:.1}s -> {}{}",
                    r.skills_run.len(), r.skipped_budget.len(),
                    r.total_findings, r.reportable, r.requests,
                    p.max_requests, r.elapsed_s, r.merged_path.display(),
                    r.pdf_path.as_ref()
                        .map(|p| format!(" + {}", p.display()))
                        .unwrap_or_default()
                );
            }
            0
        }
        Err(e) => {
            eprintln!("SCAN STOPPED: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier0_mode_rejects_active_probe() {
        let allowed = allowed_safety_classes("tier0").unwrap();
        assert!(!allowed.contains(&"active-probe"));
        assert!(!allowed.contains(&"credential-bearing"));
        assert!(allowed.contains(&"read-only"));
        assert!(allowed.contains(&"1-request"));
    }

    #[test]
    fn unknown_mode_fails_closed() {
        assert!(allowed_safety_classes("aggressive").is_err());
    }

    #[test]
    fn registry_rejects_unknown_safety_class() {
        let reg = Registry {
            version: 1,
            skills: vec![SkillSpec {
                est_requests: None,
                name: "bad".into(),
                cmd: vec!["python".into(), "x.py".into()],
                safety_class: "yolo-probe".into(),
                needs: "none".into(),
                requires_evidence: false,
                lab_only: false,
            }],
        };
        let err = validate_registry(&reg).unwrap_err();
        assert!(err.contains("unknown safety_class"), "got: {err}");
    }

    #[test]
    fn registry_rejects_duplicate_name() {
        let reg = Registry {
            version: 1,
            skills: vec![
                SkillSpec { est_requests: None, name: "dup".into(), cmd: vec!["python".into()], safety_class: "read-only".into(), needs: "none".into(), requires_evidence: false, lab_only: false },
                SkillSpec { est_requests: None, name: "dup".into(), cmd: vec!["python".into()], safety_class: "read-only".into(), needs: "none".into(), requires_evidence: false, lab_only: false },
            ],
        };
        assert!(validate_registry(&reg).is_err());
    }

    #[test]
    fn registry_rejects_empty_cmd() {
        let reg = Registry {
            version: 1,
            skills: vec![SkillSpec {
                est_requests: None,
                name: "empty".into(),
                cmd: vec![],
                safety_class: "read-only".into(),
                needs: "none".into(),
                requires_evidence: false,
                lab_only: false,
            }],
        };
        assert!(validate_registry(&reg).is_err());
    }

    #[test]
    fn registry_rejects_version_zero() {
        let reg = Registry {
            version: 0,
            skills: vec![SkillSpec {
                est_requests: None,
                name: "ok".into(),
                cmd: vec!["python".into()],
                safety_class: "read-only".into(),
                needs: "none".into(),
                requires_evidence: false,
                lab_only: false,
            }],
        };
        assert!(validate_registry(&reg).is_err());
    }

    #[test]
    fn lab_only_class_skipped_in_tier0_with_audit() {
        let reg = Registry {
            version: 1,
            skills: vec![
                SkillSpec { est_requests: None, name: "safe".into(), cmd: vec!["python".into()], safety_class: "read-only".into(), needs: "none".into(), requires_evidence: false, lab_only: false },
                SkillSpec { est_requests: None, name: "probe".into(), cmd: vec!["python".into()], safety_class: "active-probe".into(), needs: "none".into(), requires_evidence: false, lab_only: false },
                SkillSpec { est_requests: None, name: "creds".into(), cmd: vec!["python".into()], safety_class: "credential-bearing".into(), needs: "none".into(), requires_evidence: false, lab_only: false },
            ],
        };
        let p = ScanParams { mode: "tier0".into(), target: None, domain: None, evidence: None, source: None, out_dir: PathBuf::from("x"), registry: PathBuf::from("x"), report: false, dry_run: false, max_requests: DEFAULT_MAX_REQUESTS, ua: None, proxy: None, proxies_file: None, net_scope: None };
        let allowed = allowed_safety_classes(&p.mode).unwrap();
        let sel = select_skills(&reg, &p, &allowed);
        assert_eq!(sel.len(), 1);
        assert_eq!(sel[0].name, "safe");
        let p_lab = ScanParams { mode: "lab".into(), target: None, domain: None, evidence: None, source: None, out_dir: PathBuf::from("x"), registry: PathBuf::from("x"), report: false, dry_run: false, max_requests: DEFAULT_MAX_REQUESTS, ua: None, proxy: None, proxies_file: None, net_scope: None };
        let allowed_lab = allowed_safety_classes(&p_lab.mode).unwrap();
        let sel_lab = select_skills(&reg, &p_lab, &allowed_lab);
        assert_eq!(sel_lab.len(), 3);
    }

    #[test]
    fn scan_end_to_end_with_fake_registry() {
        // a temporary registry with two inline python "skills" that
        // write valid findings.json — no network
        let tmp = std::env::temp_dir().join(format!("secai_scan_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let reg_path = tmp.join("registry.json");
        let script = r#"import json,sys,hashlib
def vid(title,target,verdict,tag):
    h=hashlib.sha256(f"t|{title}|{target}||".encode()).hexdigest()[:16]
    return {"tool":"t","title":title,"severity":"info","description":"d",
            "target_url":target,"evidence_kind":"dns","finding_class":"posture",
            "confidence":1.0,"status":"confirmed","verdict":verdict,
            "verdict_tag":tag,"id":h,"reportable":verdict>=3}
rows=[vid("ok","x.id",0,"L0 OBSERVED - LEAD")]
open(sys.argv[1],"w").write(json.dumps({"ok":True,"data":{},"findings":rows}))
"#;
        let mut skills = Vec::new();
        for (i, _nm) in ["s1", "s2"].iter().enumerate() {
            skills.push(serde_json::json!({
                "name": format!("s{}", i + 1),
                "cmd": ["python", "-c", script, "@OUT@"],
                "safety_class": "read-only",
                "needs": "none"
            }));
        }
        std::fs::write(
            &reg_path,
            serde_json::json!({"version": 1, "skills": skills}).to_string(),
        )
        .unwrap();
        let p = ScanParams {
            mode: "tier0".into(),
            target: None,
            domain: None,
            evidence: None,
            source: None,
            out_dir: tmp.join("out"),
            registry: reg_path,
            report: false,
            dry_run: false,
            max_requests: DEFAULT_MAX_REQUESTS, ua: None, proxy: None, proxies_file: None,
            net_scope: None,
        };
        let r = run_scan(&p).expect("the scan must succeed");
        assert_eq!(r.skills_run.len(), 2);
        // FAO: two skills write IDENTICAL findings -> deduped into 1
        // (dup_count=2) — evidence FAO runs in the real pipe
        assert_eq!(r.total_findings, 1);
        let doc: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&r.merged_path).unwrap(),
        )
        .unwrap();
        assert_eq!(doc["ok"], serde_json::json!(true));
        let arr = doc["findings"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["dup_count"], serde_json::json!(2));
        assert!(arr[0]["evidence_hash"].is_string(), "the evidence hash is required");
        assert!(tmp.join("out").join("run-manifest.json").exists(),
                "run-manifest.json must be written");
        // hardened: data.sources must be per-skill objects with requests
        let sources = doc["data"]["sources"].as_array().unwrap();
        assert_eq!(sources.len(), 2);
        assert!(sources[0].get("requests").is_some());
        assert!(sources[0].get("skill").is_some());
        // tier0 = every skill runs under net-guard (audit
        // verified per skill — without it run_scan already returns Err).
        assert_eq!(
            doc["data"]["budget"]["net_guard"],
            serde_json::json!(true),
            "a tier0 scan must record net_guard=true"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn scan_tier0_est0_skill_still_runs_when_budget_exhausted() {
        // Floor 1 net-guard: an est=0 skill (local analysis, 0 connections)
        // may still run when the accounting budget is exactly exhausted — without
        // the floor, run_skill_guarded rejects budget 0 and the scan dies for
        // a skill that does not even touch the network.
        let tmp = std::env::temp_dir().join(format!("secai_scan_ng_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let reg_path = tmp.join("registry.json");
        let script_one = r#"import json,sys
open(sys.argv[1],"w").write(json.dumps({"ok":True,"requests":1,"data":{},"findings":[]}))
"#;
        let script_local = r#"import json,sys
open(sys.argv[1],"w").write(json.dumps({"ok":True,"requests":0,"data":{},"findings":[]}))
"#;
        let skills = serde_json::json!({
            "version": 1,
            "skills": [
                {"name": "one", "cmd": ["python", "-c", script_one, "@OUT@"],
                 "safety_class": "1-request", "needs": "none"},
                {"name": "local", "cmd": ["python", "-c", script_local, "@OUT@"],
                 "safety_class": "read-only", "needs": "none"},
            ]
        });
        std::fs::write(&reg_path, skills.to_string()).unwrap();
        let p = ScanParams {
            mode: "tier0".into(), target: None, domain: None, evidence: None,
            source: None, out_dir: tmp.join("out"), registry: reg_path,
            report: false, dry_run: false, max_requests: 1,
            ua: None, proxy: None, proxies_file: None, net_scope: None,
        };
        let r = run_scan(&p).expect("an est=0 skill must still run with an exhausted budget");
        assert_eq!(r.skills_run.len(), 2);
        assert_eq!(r.requests, 1);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn evidence_mode_runs_only_read_only_skills() {
        let skill = |class: &str, evidence: bool| SkillSpec {
            est_requests: None, name: format!("{class}-{evidence}"),
            cmd: vec!["python".into(), "x".into()], safety_class: class.into(),
            needs: "target".into(), requires_evidence: evidence, lab_only: false,
        };
        let mut skills: Vec<SkillSpec> =
            KNOWN_SAFETY_CLASSES.iter().map(|c| skill(c, false)).collect();
        skills.push(skill("read-only", true));
        let reg = Registry { version: 1, skills };
        let names = |mode: &str, evidence: Option<&str>| -> Vec<String> {
            let p = ScanParams {
                mode: mode.into(), target: Some("https://x.test".into()), domain: None,
                evidence: evidence.map(String::from), source: None,
                out_dir: PathBuf::from("x"), registry: PathBuf::from("x"),
                report: false, dry_run: false, max_requests: DEFAULT_MAX_REQUESTS,
                ua: None, proxy: None, proxies_file: None, net_scope: None,
            };
            let allowed = allowed_safety_classes(mode).unwrap();
            select_skills(&reg, &p, &allowed).iter().map(|s| s.name.clone()).collect()
        };
        for mode in ["tier0", "lab"] {
            assert_eq!(names(mode, Some("page.html")), ["read-only-false", "read-only-true"], "{mode}");
        }
        assert_eq!(names("tier0", None),
                   ["read-only-false", "1-request-false", "bounded-requests-false"]);
    }

    #[test]
    fn source_skills_selected_only_with_source_param() {
        // F70: needs=source skills are only selected when --source is set
        let reg = Registry {
            version: 1,
            skills: vec![
                SkillSpec { est_requests: None, name: "cfg".into(), cmd: vec!["python".into()], safety_class: "read-only".into(), needs: "source".into(), requires_evidence: false, lab_only: false },
                SkillSpec { est_requests: None, name: "web".into(), cmd: vec!["python".into()], safety_class: "read-only".into(), needs: "target".into(), requires_evidence: false, lab_only: false },
            ],
        };
        let base = |source: Option<String>| ScanParams {
            mode: "tier0".into(), target: None, domain: None, evidence: None,
            source,
            out_dir: PathBuf::from("x"), registry: PathBuf::from("x"),
            report: false, dry_run: false, max_requests: DEFAULT_MAX_REQUESTS,
            ua: None, proxy: None, proxies_file: None,
            net_scope: None,
        };
        let allowed = allowed_safety_classes("tier0").unwrap();
        assert!(select_skills(&reg, &base(None), &allowed).is_empty(),
                "without --source no source skill is selected");
        let sel = select_skills(&reg, &base(Some("src".into())), &allowed);
        assert_eq!(sel.len(), 1);
        assert_eq!(sel[0].name, "cfg");
    }

    #[test]
    fn registry_rejects_source_need_without_param_is_selection_only() {
        // needs=source is a valid registry value (registry validation passes)
        let reg = Registry {
            version: 1,
            skills: vec![SkillSpec { est_requests: None, name: "cfg".into(), cmd: vec!["python".into(), "skills/x.py".into()], safety_class: "read-only".into(), needs: "source".into(), requires_evidence: false, lab_only: false }],
        };
        assert!(validate_registry(&reg).is_ok());
    }

    #[test]
    fn scan_fails_closed_on_budget_overflow() {
        // audit 2026-10: overflow used to only WARN and the scan continued —
        // now a budget violation stops the run (fail-closed)
        let tmp = std::env::temp_dir().join(format!("secai_bof_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let reg_path = tmp.join("registry.json");
        let script = r#"import json,sys,hashlib
h=hashlib.sha256(f"t|ok|x.id||".encode()).hexdigest()[:16]
json.dump({"ok":True,"data":{},"requests":50,
  "findings":[{"tool":"t","title":"ok","severity":"info","description":"d",
  "target_url":"x.id","evidence_kind":"dns","finding_class":"posture",
  "confidence":1.0,"status":"confirmed","verdict":0,
  "verdict_tag":"L0 OBSERVED - LEAD","id":h,"reportable":False}]}, open(sys.argv[1],"w"))
"#;
        std::fs::write(
            &reg_path,
            serde_json::json!({"version": 1, "skills": [{
                "name": "boros", "cmd": ["python", "-c", script, "@OUT@"],
                "safety_class": "bounded-requests", "needs": "none"}]}).to_string(),
        )
        .unwrap();
        let p = ScanParams {
            mode: "tier0".into(), target: None, domain: None, evidence: None, source: None,
            out_dir: tmp.join("out"), registry: reg_path, report: false,
            dry_run: false, max_requests: 10, ua: None, proxy: None, proxies_file: None,
            net_scope: None,
        };
        let err = run_scan(&p).expect_err("overflow must fail the run");
        assert!(err.contains("request budget exceeded"), "got: {err}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn tier0_rejects_untracked_request_skills() {
        // audit 2026-10: a skill that does not track its own requests
        // = an unenforceable budget — tier0 rejects it (fail-closed)
        let tmp = std::env::temp_dir().join(format!("secai_untracked_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let reg_path = tmp.join("registry.json");
        let script = r#"import json,sys,hashlib
h=hashlib.sha256(f"t|ok|x.id||".encode()).hexdigest()[:16]
json.dump({"ok":True,"data":{"requests_untracked":True},"requests":0,
  "findings":[{"tool":"t","title":"ok","severity":"info","description":"d",
  "target_url":"x.id","evidence_kind":"dns","finding_class":"posture",
  "confidence":1.0,"status":"confirmed","verdict":0,
  "verdict_tag":"L0 OBSERVED - LEAD","id":h,"reportable":False}]}, open(sys.argv[1],"w"))
"#;
        std::fs::write(
            &reg_path,
            serde_json::json!({"version": 1, "skills": [{
                "name": "dark", "cmd": ["python", "-c", script, "@OUT@"],
                "safety_class": "read-only", "needs": "none"}]}).to_string(),
        )
        .unwrap();
        let p = ScanParams {
            mode: "tier0".into(), target: None, domain: None, evidence: None, source: None,
            out_dir: tmp.join("out"), registry: reg_path, report: false,
            dry_run: false, max_requests: DEFAULT_MAX_REQUESTS, ua: None, proxy: None, proxies_file: None,
            net_scope: None,
        };
        let err = run_scan(&p).expect_err("untracked requests must be rejected in tier0");
        assert!(err.contains("requests_untracked"), "got: {err}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn scan_fails_closed_on_contract_violation() {
        let tmp = std::env::temp_dir().join(format!("secai_scanbad_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let reg_path = tmp.join("registry.json");
        let script = r#"import json,sys
json.dump({"ok":True,"data":{},"findings":[{"tool":"t","title":"x",
  "severity":"bogus","verdict":1,"verdict_tag":"WRONG","id":"00",
  "reportable":True}]}, open(sys.argv[1],"w"))
"#;
        std::fs::write(
            &reg_path,
            serde_json::json!({"version": 1, "skills": [{
                "name": "bad", "cmd": ["python", "-c", script, "@OUT@"],
                "safety_class": "read-only", "needs": "none"}]}).to_string(),
        )
        .unwrap();
        let p = ScanParams {
            mode: "tier0".into(),
            target: None, domain: None, evidence: None, source: None,
            out_dir: tmp.join("out"), registry: reg_path, report: false, dry_run: false, max_requests: DEFAULT_MAX_REQUESTS, ua: None, proxy: None, proxies_file: None,
            net_scope: None,
        };
        assert!(run_scan(&p).is_err(), "a broken contract must stop the scan");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn active_probe_runs_only_in_lab_mode() {
        // two skills: read-only + active-probe (both valid).
        // tier0: only read-only may run. lab: both.
        let tmp = std::env::temp_dir().join(format!("secai_gate_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let reg_path = tmp.join("registry.json");
        let script = r#"import json,sys,hashlib
h=hashlib.sha256(f"t|ok|x.id||".encode()).hexdigest()[:16]
json.dump({"ok":True,"data":{},"findings":[{"tool":"t","title":"ok",
  "severity":"info","description":"d","target_url":"x.id","evidence_kind":"dns",
  "finding_class":"posture","confidence":1.0,"status":"confirmed","verdict":0,
  "verdict_tag":"L0 OBSERVED - LEAD","id":h,"reportable":False}]}, open(sys.argv[1],"w"))
"#;
        std::fs::write(
            &reg_path,
            serde_json::json!({"version": 1, "skills": [
                {"name": "safe", "cmd": ["python", "-c", script, "@OUT@"],
                 "safety_class": "read-only", "needs": "none"},
                {"name": "probe", "cmd": ["python", "-c", script, "@OUT@"],
                 "safety_class": "active-probe", "needs": "none"},
            ]}).to_string(),
        )
        .unwrap();
        let base = |mode: &str| ScanParams {
            mode: mode.into(),
            target: None, domain: None, evidence: None, source: None,
            out_dir: tmp.join(format!("out-{mode}")),
            registry: reg_path.clone(), report: false, dry_run: false, max_requests: DEFAULT_MAX_REQUESTS, ua: None, proxy: None, proxies_file: None,
            net_scope: None,
        };
        let t0 = run_scan(&base("tier0")).expect("tier0 must run");
        assert_eq!(t0.skills_run, vec!["safe".to_string()],
                   "active-probe must NOT run in tier0");
        let l0 = run_scan(&base("lab")).expect("lab must run");
        assert_eq!(l0.skills_run.len(), 2, "in the lab both run");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn dry_run_prints_without_executing() {
        let tmp = std::env::temp_dir().join(format!("secai_dry_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let reg_path = tmp.join("registry.json");
        // a skill that would fail if executed — dry-run must not execute it
        std::fs::write(
            &reg_path,
            serde_json::json!({"version": 1, "skills": [
                {"name": "safe", "cmd": ["python", "-c", "import sys; sys.exit(99)", "@OUT@"],
                 "safety_class": "read-only", "needs": "none"},
            ]}).to_string(),
        ).unwrap();
        let p = ScanParams {
            mode: "tier0".into(), target: None, domain: None, evidence: None, source: None,
            out_dir: tmp.join("out"), registry: reg_path, report: false, dry_run: true, max_requests: DEFAULT_MAX_REQUESTS, ua: None, proxy: None, proxies_file: None,
            net_scope: None,
        };
        let r = run_scan(&p).expect("dry-run must succeed without execution");
        assert_eq!(r.skills_run.len(), 1);
        assert_eq!(r.requests, 0);
        assert_eq!(r.total_findings, 0);
        // dry-run must not create findings.json
        assert!(!tmp.join("out").join("findings.json").exists(), "dry-run must not write files");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn requests_top_authoritative_data_is_fallback() {
        // The write_findings contract writes THE SAME number at the top & data.requests —
        // counting both = double. Top is authoritative; data is only a fallback.
        let tmp = std::env::temp_dir().join(format!("secai_reqsum_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let reg_path = tmp.join("registry.json");
        // the skill writes top=3 and data.requests=3 (same number, a real case)
        let script = r#"import json,sys,hashlib
h=hashlib.sha256(f"t|ok|x.id||".encode()).hexdigest()[:16]
json.dump({"ok":True,"data":{"requests":3},"requests":3,"findings":[{"tool":"t","title":"ok",
  "severity":"info","description":"d","target_url":"x.id","evidence_kind":"dns",
  "finding_class":"posture","confidence":1.0,"status":"confirmed","verdict":0,
  "verdict_tag":"L0 OBSERVED - LEAD","id":h,"reportable":False}]}, open(sys.argv[1],"w"))
"#;
        // variant without a top level (fallback to data.requests)
        let script2 = r#"import json,sys,hashlib
h=hashlib.sha256(f"t|ok|x.id||".encode()).hexdigest()[:16]
json.dump({"ok":True,"data":{"requests":2},"findings":[{"tool":"t","title":"ok",
  "severity":"info","description":"d","target_url":"x.id","evidence_kind":"dns",
  "finding_class":"posture","confidence":1.0,"status":"confirmed","verdict":0,
  "verdict_tag":"L0 OBSERVED - LEAD","id":h,"reportable":False}]}, open(sys.argv[1],"w"))
"#;
        std::fs::write(
            &reg_path,
            serde_json::json!({"version": 1, "skills": [
                {"name": "s1", "cmd": ["python", "-c", script, "@OUT@"],
                 "safety_class": "read-only", "needs": "none"},
                {"name": "s2", "cmd": ["python", "-c", script2, "@OUT@"],
                 "safety_class": "read-only", "needs": "none"},
            ]}).to_string(),
        ).unwrap();
        let p = ScanParams {
            mode: "tier0".into(), target: None, domain: None, evidence: None, source: None,
            out_dir: tmp.join("out"), registry: reg_path, report: false, dry_run: false, max_requests: DEFAULT_MAX_REQUESTS, ua: None, proxy: None, proxies_file: None,
            net_scope: None,
        };
        let r = run_scan(&p).expect("the scan must succeed");
        assert_eq!(r.requests, 5, "s1 top=3 (not 3+3) + s2 fallback data=2");
        let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&r.merged_path).unwrap()).unwrap();
        assert_eq!(doc["requests"], serde_json::json!(5));
        assert_eq!(doc["data"]["sources"][0]["requests"], serde_json::json!(3));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn estimate_max_requests_by_class() {
        assert_eq!(estimate_max_requests("read-only"), 0);
        assert_eq!(estimate_max_requests("1-request"), 1);
        assert_eq!(estimate_max_requests("bounded-requests"), 5);
        assert_eq!(estimate_max_requests("active-probe"), usize::MAX);
    }

    #[test]
    fn estimate_skill_requests_override() {
        // real case nightrun 2026-11-01: param-probe-checker actual
        // 2+12=14 — the est_requests field MUST override the class projection (5)
        // so the budget projection is honest and the scan does not abort midway.
        let s = SkillSpec {
            est_requests: Some(14),
            name: "param-probe-checker".into(),
            cmd: vec!["python".into()],
            safety_class: "bounded-requests".into(),
            needs: "target".into(),
            requires_evidence: false,
            lab_only: false,
        };
        assert_eq!(estimate_skill_requests(&s), 14);
        // without an override = the class projection
        let s2 = SkillSpec {
            est_requests: None,
            ..s
        };
        assert_eq!(estimate_skill_requests(&s2), 5);
    }

    #[test]
    fn low_profile_env_reaches_skill_process() {
        // F20: --ua/--proxy are injected as env into the skill process;
        // the skill records that env value into data.meta — verified back.
        let tmp = std::env::temp_dir().join(format!("secai_ua_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let reg_path = tmp.join("registry.json");
        let script = r#"import json,sys,os,hashlib
h=hashlib.sha256(f"t|ok|x.id||".encode()).hexdigest()[:16]
json.dump({"ok":True,"data":{"ua":os.environ.get("SECAI_UA","(none)"),
  "https_proxy":os.environ.get("HTTPS_PROXY","(none)")},"requests":0,
  "findings":[{"tool":"t","title":"ok","severity":"info","description":"d",
  "target_url":"x.id","evidence_kind":"dns","finding_class":"posture",
  "confidence":1.0,"status":"confirmed","verdict":0,
  "verdict_tag":"L0 OBSERVED - LEAD","id":h,"reportable":False}]}, open(sys.argv[1],"w"))
"#;
        std::fs::write(
            &reg_path,
            serde_json::json!({"version": 1, "skills": [
                {"name": "s1", "cmd": ["python", "-c", script, "@OUT@"],
                 "safety_class": "read-only", "needs": "none"},
            ]}).to_string(),
        ).unwrap();
        let p = ScanParams {
            mode: "tier0".into(), target: None, domain: None, evidence: None, source: None,
            out_dir: tmp.join("out"), registry: reg_path, report: false,
            dry_run: false, max_requests: DEFAULT_MAX_REQUESTS,
            ua: Some("browser".into()),
            proxy: Some("http://127.0.0.1:18080".into()),
            proxies_file: None,
            net_scope: None,
        };
        let r = run_scan(&p).expect("the scan must succeed");
        // the env seen by the SKILL is recorded in the per-skill output file;
        // the merged doc carries the orchestrator's low_profile metadata.
        let skill_doc: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(tmp.join("out").join("s1.json")).unwrap(),
        ).unwrap();
        assert!(skill_doc["data"]["ua"].as_str().unwrap_or("")
                    .starts_with("browser"),
                "the SECAI_UA env (raw --ua value) must reach the skill; \
                 browser profile expansion happens in skills/ua.py");
        assert_eq!(skill_doc["data"]["https_proxy"],
                   serde_json::json!("http://127.0.0.1:18080"));
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&r.merged_path).unwrap()).unwrap();
        let data = &doc["data"];
        assert_eq!(data["low_profile"]["proxy"], serde_json::json!(true));
        assert_eq!(data["low_profile"]["ua"], serde_json::json!("browser"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn proxy_pool_round_robin_reaches_skill_processes() {
        // F20b: two skills, two proxies -> each skill sees a different
        // HTTPS_PROXY (deterministic round-robin) + per-skill audit
        // recorded in data.sources (credentials redacted).
        let tmp = std::env::temp_dir().join(format!("secai_pxrot_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let reg_path = tmp.join("registry.json");
        let script = r#"import json,sys,os,hashlib
h=hashlib.sha256(f"t|ok|x.id||".encode()).hexdigest()[:16]
json.dump({"ok":True,"data":{"https_proxy":os.environ.get("HTTPS_PROXY","(none)")},
  "requests":0,"findings":[{"tool":"t","title":"ok","severity":"info",
  "description":"d","target_url":"x.id","evidence_kind":"dns",
  "finding_class":"posture","confidence":1.0,"status":"confirmed",
  "verdict":0,"verdict_tag":"L0 OBSERVED - LEAD","id":h,
  "reportable":False}]}, open(sys.argv[1],"w"))
"#;
        std::fs::write(
            &reg_path,
            serde_json::json!({"version": 1, "skills": [
                {"name": "s1", "cmd": ["python", "-c", script, "@OUT@"],
                 "safety_class": "read-only", "needs": "none"},
                {"name": "s2", "cmd": ["python", "-c", script, "@OUT@"],
                 "safety_class": "read-only", "needs": "none"},
            ]}).to_string(),
        ).unwrap();
        let px_file = tmp.join("proxies.txt");
        std::fs::write(&px_file, "# egress pool
http://user:secret@10.0.0.1:9001

http://10.0.0.2:9002
").unwrap();
        let p = ScanParams {
            mode: "tier0".into(), target: None, domain: None, evidence: None, source: None,
            out_dir: tmp.join("out"), registry: reg_path, report: false,
            dry_run: false, max_requests: DEFAULT_MAX_REQUESTS,
            ua: None, proxy: None,
            proxies_file: Some(px_file.to_string_lossy().to_string()),
            net_scope: None,
        };
        let r = run_scan(&p).expect("the scan must succeed");
        let out = tmp.join("out");
        let s1: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(out.join("s1.json")).unwrap()).unwrap();
        let s2: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(out.join("s2.json")).unwrap()).unwrap();
        assert_eq!(s1["data"]["https_proxy"], serde_json::json!("http://user:secret@10.0.0.1:9001"));
        assert_eq!(s2["data"]["https_proxy"], serde_json::json!("http://10.0.0.2:9002"));
        let doc: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&r.merged_path).unwrap()).unwrap();
        assert_eq!(doc["data"]["low_profile"]["proxy_count"], serde_json::json!(2));
        assert_eq!(doc["data"]["low_profile"]["strategy"],
                   serde_json::json!("round-robin-per-skill"));
        let sources = doc["data"]["sources"].as_array().unwrap();
        // user:secret credentials must NOT leak into the merged doc
        assert_eq!(sources[0]["proxy"], serde_json::json!("http://***@10.0.0.1:9001"));
        assert_eq!(sources[1]["proxy"], serde_json::json!("http://10.0.0.2:9002"));
        let raw = std::fs::read_to_string(&r.merged_path).unwrap();
        assert!(!raw.contains("user:secret"), "proxy credentials must not enter the merged doc");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn proxy_pool_fail_closed_and_conflict() {
        // a file with an invalid line -> hard error
        let tmp = std::env::temp_dir().join(format!("secai_pxfail_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let bad = tmp.join("bad.txt");
        std::fs::write(&bad, "http://ok:1
garbage-without-scheme
").unwrap();
        assert!(load_proxy_pool(bad.to_str().unwrap()).is_err());
        // empty file -> error
        let empty = tmp.join("empty.txt");
        std::fs::write(&empty, "# comment only

").unwrap();
        assert!(load_proxy_pool(empty.to_str().unwrap()).is_err());
        // --proxy + --proxies together -> error (egress conflict)
        let p = ScanParams {
            mode: "tier0".into(), target: None, domain: None, evidence: None, source: None,
            out_dir: PathBuf::from("x"), registry: PathBuf::from("x"),
            report: false, dry_run: false, max_requests: DEFAULT_MAX_REQUESTS,
            ua: None, proxy: Some("http://a:1".into()),
            proxies_file: Some("x.txt".into()),
            net_scope: None,
        };
        let err = run_scan(&p).unwrap_err();
        assert!(err.contains("fail-closed"), "got: {err}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn budget_zero_fails_closed() {
        let p = ScanParams {
            mode: "tier0".into(), target: None, domain: None, evidence: None, source: None,
            out_dir: PathBuf::from("x"), registry: PathBuf::from("x"),
            report: false, dry_run: false, max_requests: 0, ua: None, proxy: None, proxies_file: None,
            net_scope: None,
        };
        let err = run_scan(&p).unwrap_err();
        assert!(err.contains("fail-closed"), "got: {err}");
    }

    #[test]
    fn budget_skips_skill_with_audit_line() {
        // two 1-request skills, cap = 1 -> the second skill is skipped with an
        // audit line + recorded in data.budget.skipped
        let tmp = std::env::temp_dir().join(format!("secai_budget_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let reg_path = tmp.join("registry.json");
        let script = r#"import json,sys,hashlib
h=hashlib.sha256(f"t|ok|x.id||".encode()).hexdigest()[:16]
json.dump({"ok":True,"data":{"requests":1},"requests":1,"findings":[{"tool":"t","title":"ok",
  "severity":"info","description":"d","target_url":"x.id","evidence_kind":"dns",
  "finding_class":"posture","confidence":1.0,"status":"confirmed","verdict":0,
  "verdict_tag":"L0 OBSERVED - LEAD","id":h,"reportable":False}]}, open(sys.argv[1],"w"))
"#;
        std::fs::write(
            &reg_path,
            serde_json::json!({"version": 1, "skills": [
                {"name": "one", "cmd": ["python", "-c", script, "@OUT@"],
                 "safety_class": "1-request", "needs": "none"},
                {"name": "two", "cmd": ["python", "-c", script, "@OUT@"],
                 "safety_class": "1-request", "needs": "none"},
            ]}).to_string(),
        ).unwrap();
        let p = ScanParams {
            mode: "tier0".into(), target: None, domain: None, evidence: None, source: None,
            out_dir: tmp.join("out"), registry: reg_path, report: false,
            dry_run: false, max_requests: 1, ua: None, proxy: None, proxies_file: None,
            net_scope: None,
        };
        let r = run_scan(&p).expect("the scan must still succeed (one skill ran)");
        assert_eq!(r.skills_run, vec!["one".to_string()]);
        assert_eq!(r.skipped_budget, vec!["two".to_string()]);
        assert_eq!(r.requests, 1);
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&r.merged_path).unwrap()).unwrap();
        assert_eq!(doc["data"]["budget"]["max_requests"], serde_json::json!(1));
        assert_eq!(doc["data"]["budget"]["skipped"], serde_json::json!(["two"]));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn budget_exhausting_all_skills_fails_closed() {
        // one bounded-requests skill (est 5), cap 1 -> all skipped ->
        // the run fails (not an empty success that misleads triage)
        let tmp = std::env::temp_dir().join(format!("secai_budgetall_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let reg_path = tmp.join("registry.json");
        std::fs::write(
            &reg_path,
            serde_json::json!({"version": 1, "skills": [
                {"name": "heavy", "cmd": ["python", "-c", "pass"],
                 "safety_class": "bounded-requests", "needs": "none"},
            ]}).to_string(),
        ).unwrap();
        let p = ScanParams {
            mode: "tier0".into(), target: None, domain: None, evidence: None, source: None,
            out_dir: tmp.join("out"), registry: reg_path, report: false,
            dry_run: false, max_requests: 1, ua: None, proxy: None, proxies_file: None,
            net_scope: None,
        };
        let err = run_scan(&p).unwrap_err();
        assert!(err.contains("fail-closed"), "got: {err}");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
