//! findings.json contract — SINGLE DOOR. Must be identical to
//! `core/findings.py` (python). Any drift = a contract bug.
//!
//! Verdict ladder: 0 OBSERVED, 1 SUSPECTED, 2 REPRODUCED,
//! 3 DETERMINISTICALLY_VERIFIED, 4 IMPACT_VERIFIED, 5 BLIND_VALIDATED,
//! -1 REJECTED. MIN_REPORT_LEVEL = 3 (below that = LEAD).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "info"];
pub const MIN_REPORT_LEVEL: i8 = 3;

pub fn verdict_name(level: i8) -> &'static str {
    match level {
        0 => "OBSERVED",
        1 => "SUSPECTED",
        2 => "REPRODUCED",
        3 => "DETERMINISTICALLY_VERIFIED",
        4 => "IMPACT_VERIFIED",
        5 => "BLIND_VALIDATED",
        -1 => "REJECTED",
        _ => "UNKNOWN",
    }
}

/// Identical to python `verdict_tag()`: `L{level} {NAME with spaces}`
/// plus the suffix " - LEAD" for level < MIN_REPORT_LEVEL (L0 included),
/// and "L-x REJECTED" for -1.
pub fn verdict_tag(level: i8) -> String {
    if level == -1 {
        return "L-x REJECTED".to_string();
    }
    let name = verdict_name(level).replace('_', " ");
    if level < MIN_REPORT_LEVEL {
        format!("L{level} {name} - LEAD")
    } else {
        format!("L{level} {name}")
    }
}

/// One findings.json row — optional fields are tolerated so older
/// skills stay valid; required fields: tool, title, severity, verdict.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct Finding {
    pub tool: String,
    pub title: String,
    pub severity: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub recommendation: String,
    #[serde(default)]
    pub cwe: Option<String>,
    #[serde(default)]
    pub target_url: Option<String>,
    #[serde(default)]
    pub evidence_kind: Option<String>,
    #[serde(default)]
    pub finding_class: Option<String>,
    #[serde(default = "default_confidence")]
    pub confidence: f64,
    #[serde(default = "default_status")]
    pub status: String,
    pub verdict: i8,
    pub verdict_tag: String,
    pub id: String,
    #[serde(default)]
    pub reportable: bool,
    #[serde(default)]
    pub lab_only: bool,
    #[serde(default)]
    pub file_path: Option<String>,
    #[serde(default)]
    pub param: Option<String>,
    /// Extra fields (category, safety_class, etc.) are passed through as-is
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

fn default_confidence() -> f64 {
    0.5
}

fn default_status() -> String {
    "unconfirmed".to_string()
}

impl Finding {
    /// Validate + normalise a finding row: severity valid, verdict_tag
    /// must match the contract format, id must be deterministic. Returns
    /// Err with a specific reason (fail-closed, never silently passing).
    pub fn validate(&self) -> Result<(), String> {
        if !SEVERITIES.contains(&self.severity.as_str()) {
            return Err(format!("invalid severity: {}", self.severity));
        }
        if !matches!(
            self.status.as_str(),
            "confirmed" | "unconfirmed" | "false-positive"
        ) {
            return Err(format!("invalid status: {}", self.status));
        }
        if !(0.0..=1.0).contains(&self.confidence) {
            return Err(format!(
                "confidence out of range 0.0..1.0: {}",
                self.confidence
            ));
        }
        if let Some(cwe) = &self.cwe {
            if !cwe.is_empty() && !is_valid_cwe(cwe) {
                return Err(format!("invalid cwe format: {cwe}"));
            }
        }
        if self.verdict < -1 || self.verdict > 5 {
            return Err(format!("verdict out of range L-x..L5: {}", self.verdict));
        }
        let expect_tag = verdict_tag(self.verdict);
        if self.verdict_tag != expect_tag {
            return Err(format!(
                "verdict_tag mismatch: got '{}', contract '{}'",
                self.verdict_tag, expect_tag
            ));
        }
        let file_path = self
            .file_path
            .as_deref()
            .or_else(|| self.extra.get("file_path").and_then(|v| v.as_str()));
        let param = self
            .param
            .as_deref()
            .or_else(|| self.extra.get("param").and_then(|v| v.as_str()));
        let expect_id = finding_id(
            &self.tool,
            &self.title,
            self.target_url.as_deref(),
            file_path,
            param,
        );
        if self.id != expect_id {
            return Err(format!(
                "id mismatch: got '{}', contract '{}'",
                self.id, expect_id
            ));
        }
        let expect_reportable = self.verdict >= MIN_REPORT_LEVEL;
        if self.reportable != expect_reportable {
            return Err(format!(
                "reportable mismatch: verdict {} => {expect_reportable}",
                self.verdict
            ));
        }
        // Evidence Gate (sync core/findings.py validate_finding):
        // request/response/poc live in extra (flatten) because the python
        // contract injects them as core dict fields.
        if self.status == "unconfirmed" && self.verdict >= MIN_REPORT_LEVEL {
            return Err(format!(
                "unconfirmed finding cannot carry verdict {} (>= L{MIN_REPORT_LEVEL}) — unconfirmed claim is capped at L1",
                self.verdict
            ));
        }
        if self.status == "false-positive" && self.verdict != -1 {
            return Err(format!(
                "false-positive must carry verdict -1, got {}",
                self.verdict
            ));
        }
        if self.status == "confirmed"
            && expect_reportable
            && !has_core_evidence(
                self.extra.get("request"),
                self.extra.get("response"),
                self.extra.get("poc"),
            )
        {
            return Err(format!(
                "confirmed verdict {} without evidence: request/response/poc all empty — L3 requires real evidence",
                self.verdict
            ));
        }
        Ok(())
    }
}

fn is_valid_cwe(s: &str) -> bool {
    // CWE-XXX or CWE-XXXX, e.g. CWE-79, CWE-614
    if !s.starts_with("CWE-") {
        return false;
    }
    let num = &s[4..];
    !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) && num.len() <= 5
}

/// Real evidence = at least one of request/response/poc non-empty
/// (strip first — whitespace is not evidence). Sync python
/// `_has_core_evidence`.
fn has_core_evidence(
    request: Option<&serde_json::Value>,
    response: Option<&serde_json::Value>,
    poc: Option<&serde_json::Value>,
) -> bool {
    [request, response, poc].into_iter().any(|v| {
        v.and_then(|x| x.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
    })
}

/// id = sha256(tool|title|target_url|file_path|param)[:16] — identical
/// to python. file_path/param None = empty string.
pub fn finding_id(
    tool: &str,
    title: &str,
    target_url: Option<&str>,
    file_path: Option<&str>,
    param: Option<&str>,
) -> String {
    let basis = format!(
        "{}|{}|{}|{}|{}",
        tool,
        title,
        target_url.unwrap_or(""),
        file_path.unwrap_or(""),
        param.unwrap_or("")
    );
    let digest = Sha256::digest(basis.as_bytes());
    hex16(&digest)
}

fn hex16(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(16);
    for b in bytes.iter().take(8) {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// The single-door findings.json document.
#[derive(Debug, Serialize, Deserialize)]
pub struct FindingsDoc {
    pub ok: bool,
    #[serde(default)]
    pub data: serde_json::Value,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub requests: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Valid L0 confirmed finding (posture) — mutation base for gate tests.
    fn valid_finding(status: &str, verdict: i8) -> Finding {
        Finding {
            tool: "t".into(),
            title: "test".into(),
            severity: "high".into(),
            description: "d".into(),
            recommendation: String::new(),
            cwe: None,
            target_url: Some("http://x".into()),
            evidence_kind: Some("request-response".into()),
            finding_class: Some("weakness".into()),
            confidence: 0.9,
            status: status.into(),
            verdict,
            verdict_tag: verdict_tag(verdict),
            id: finding_id("t", "test", Some("http://x"), None, None),
            reportable: verdict >= MIN_REPORT_LEVEL,
            lab_only: false,
            file_path: None,
            param: None,
            extra: serde_json::Map::new(),
        }
    }

    #[test]
    fn evidence_gate_rejects_unconfirmed_l3() {
        let mut f = valid_finding("unconfirmed", 3);
        let err = f.validate().unwrap_err();
        assert!(err.contains("unconfirmed"), "got: {err}");
    }

    #[test]
    fn evidence_gate_rejects_l3_without_evidence() {
        let f = valid_finding("confirmed", 3);
        let err = f.validate().unwrap_err();
        assert!(err.contains("without evidence"), "got: {err}");
    }

    #[test]
    fn evidence_gate_allows_l3_with_evidence() {
        let mut f = valid_finding("confirmed", 3);
        f.extra.insert(
            "response".into(),
            serde_json::json!("HTTP/1.1 200 OK"),
        );
        f.validate().expect("L3 with evidence must be valid");
    }

    #[test]
    fn evidence_gate_whitespace_is_not_evidence() {
        let mut f = valid_finding("confirmed", 3);
        f.extra.insert("request".into(), serde_json::json!("   "));
        let err = f.validate().unwrap_err();
        assert!(err.contains("without evidence"), "got: {err}");
    }

    #[test]
    fn false_positive_requires_minus_one() {
        let f = valid_finding("false-positive", 3);
        let err = f.validate().unwrap_err();
        assert!(err.contains("false-positive"), "got: {err}");
        let f2 = valid_finding("false-positive", -1);
        f2.validate().expect("false-positive L-x is valid");
    }

    #[test]
    fn confirmed_l0_without_evidence_is_valid() {
        let f = valid_finding("confirmed", 0);
        f.validate().expect("posture L0 without evidence is valid");
    }

    #[test]
    fn fixtures_cross_language_with_python() {
        // F2 — single source of truth with tests/test_contract_fixtures.py
        #[derive(serde::Deserialize)]
        struct Fixture {
            name: String,
            finding: serde_json::Value,
            expect_valid: bool,
            #[serde(default)]
            reject_because: String,
        }
        #[derive(serde::Deserialize)]
        struct FixtureDoc {
            valid: Vec<Fixture>,
            invalid: Vec<Fixture>,
        }
        let doc: FixtureDoc = serde_json::from_str(
            include_str!("../tests/contract_fixtures.json"),
        )
        .expect("contract fixture must be valid JSON");

        let resolve_id = |v: &serde_json::Value| -> serde_json::Value {
            let mut out = v.clone();
            if out.get("id").and_then(|x| x.as_str()) == Some("AUTO_ID") {
                let basis = format!(
                    "{}|{}|{}|{}|{}",
                    out.get("tool").and_then(|x| x.as_str()).unwrap_or(""),
                    out.get("title").and_then(|x| x.as_str()).unwrap_or(""),
                    out.get("target_url").and_then(|x| x.as_str()).unwrap_or(""),
                    out.get("file_path").and_then(|x| x.as_str()).unwrap_or(""),
                    out.get("param").and_then(|x| x.as_str()).unwrap_or(""),
                );
                out["id"] = serde_json::json!(finding_id(
                    out.get("tool").and_then(|x| x.as_str()).unwrap_or(""),
                    out.get("title").and_then(|x| x.as_str()).unwrap_or(""),
                    out.get("target_url").and_then(|x| x.as_str()),
                    out.get("file_path").and_then(|x| x.as_str()),
                    out.get("param").and_then(|x| x.as_str()),
                ));
                let _ = basis;
            }
            out
        };

        for f in &doc.valid {
            let payload = resolve_id(&f.finding);
            let finding: Finding = serde_json::from_value(payload)
                .unwrap_or_else(|e| panic!("{} failed to parse: {e}", f.name));
            finding
                .validate()
                .unwrap_or_else(|e| panic!("{} must be valid: {e}", f.name));
        }
        for f in &doc.invalid {
            let payload = resolve_id(&f.finding);
            let parsed: Result<Finding, _> = serde_json::from_value(payload);
            let rejected = match parsed {
                Err(_) => true,
                Ok(finding) => finding.validate().is_err(),
            };
            assert!(
                rejected,
                "{} must be REJECTED by Rust ({})",
                f.name, f.reject_because
            );
        }
    }

    #[test]
    fn serde_rejects_string_confidence() {
        // sync with python: confidence must be a number, string "0.9" = parse error
        let raw = r#"{"tool":"t","title":"x","severity":"high","verdict":0,
            "verdict_tag":"L0 OBSERVED - LEAD","id":"x","confidence":"0.9"}"#;
        let res: Result<Finding, _> = serde_json::from_str(raw);
        assert!(res.is_err(), "confidence as string must fail to parse (sync)");
    }
}
