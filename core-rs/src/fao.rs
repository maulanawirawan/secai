//! F8 — FAO (Findings-Augmented Orchestration): evidence correlation & integrity.
//!
//! Ground rules (honest-by-design, never inventing verdicts):
//!   1. DEDUP: identical id (tool|title|target) = the same finding, merged.
//!   2. QUORUM: findings with the same (target, category, cwe) from >= 2 DIFFERENT
//!      TOOLS (independent sources) get quorum + sources metadata.
//!   3. CROSS-CONFIRM: only L1 leads rise to L2 (REPRODUCED by a
//!      second source). L0 never rises (inventory is not a vulnerability);
//!      L3+ is untouched (already reportable). A rise gets an explicit
//!      note in the description.
//!   4. FAMILY QUORUM (F18): header-family findings on the same (target, header)
//!      from >= 3 different TOOLS (across aspects/keys) get
//!      family_quorum + family_sources metadata — WITHOUT a verdict rise (zero-FP:
//!      a class rise stays exclusive to identical-key quorum).
//!   5. EVIDENCE HASH: sha256(request|response|poc) per finding — a verifiable
//!      evidence chain, not a loose claim.

use crate::contract::Finding;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

fn hex_full(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes.iter() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// sha256(request|response|poc)[:16] — raw evidence from extra (the
/// request/response/poc fields live in extra because the python contract injects them
/// as extensions).
pub fn evidence_hash(f: &Finding) -> String {
    let norm = |k: &str| {
        let s = f
            .extra
            .get(k)
            .map(|v| match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .unwrap_or_default();
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let basis = format!("{}|{}|{}", norm("request"), norm("response"), norm("poc"));
    // Audit 2026-10: this used to be cut to 16 hex — long-term integrity
    // uses the full SHA-256 digest (64 hex).
    hex_full(&Sha256::digest(basis.as_bytes()))
}

fn key_of(f: &Finding) -> String {
    let cat = f
        .extra
        .get("category")
        .and_then(|v| v.as_str())
        .unwrap_or("-");
    format!(
        "{}|{}|{}",
        f.target_url.clone().unwrap_or_default(),
        cat,
        f.cwe.clone().unwrap_or_default()
    )
}

/// Header family key: (target, "header-family", header_name) — only
/// findings that mark extra.header explicitly (zero-FP: without a trustworthy
/// tag, a finding does not join a family).
fn header_family_key(f: &Finding) -> Option<String> {
    let header = f.extra.get("header")?.as_str()?;
    if header.trim().is_empty() {
        return None;
    }
    Some(format!(
        "{}|header-family|{}",
        f.target_url.clone().unwrap_or_default(),
        header.to_lowercase()
    ))
}

/// Dedup by id (tool|title|target|file|param): the first row is kept,
/// duplicates are dropped, `dup_count` on the first row records the total occurrences.
/// Returns the number of dropped rows. Used by FAO (per run) AND
/// `secai merge --dedup-id` (cross-mode tier0/lab merging) — one
/// semantics for every path, same as tools/merge_findings.py.
pub fn dedup_by_id(findings: &mut Vec<Finding>) -> usize {
    let mut idx_by_id: HashMap<String, usize> = HashMap::new();
    let mut deduped: Vec<Finding> = Vec::new();
    let mut dropped = 0usize;
    for f in findings.drain(..) {
        match idx_by_id.get(&f.id) {
            Some(&i) => {
                dropped += 1;
                let e = deduped[i]
                    .extra
                    .entry("dup_count".to_string())
                    .or_insert(serde_json::json!(1));
                if let Some(n) = e.as_u64() {
                    let next = if n == u64::MAX { n } else { n + 1 };
                    *e = serde_json::json!(next);
                }
            }
            None => {
                idx_by_id.insert(f.id.clone(), deduped.len());
                deduped.push(f);
            }
        }
    }
    *findings = deduped;
    dropped
}

/// Full correlation: dedup -> quorum -> cross-confirm -> evidence hash.
pub fn correlate(findings: &mut Vec<Finding>) {
    // --- 1. dedup by id (shared helper with the cross-mode merge)
    dedup_by_id(findings);
    let mut deduped: Vec<Finding> = std::mem::take(findings);

    deduped.sort_by(|a, b| a.id.cmp(&b.id));

    // --- 2. quorum per key (target|category|cwe), needs >= 2 unique tools
    // zero-FP: only rows with status "confirmed" may confirm
    // each other — two tools that FAIL the same way (DNS timeout,
    // etc.) are not cross-confirmation, that is an environmental coincidence.
    let mut groups: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, f) in deduped.iter().enumerate() {
        if f.status != "confirmed" {
            continue;
        }
        groups.entry(key_of(f)).or_default().push(i);
    }
    for idxs in groups.into_values() {
        if idxs.len() < 2 {
            continue;
        }
        let tools: HashSet<String> =
            idxs.iter().map(|&i| deduped[i].tool.clone()).collect();
        if tools.len() < 2 {
            continue; // the same tool on two rows = not an independent source
        }
        let mut sorted: Vec<&String> = tools.iter().collect();
        sorted.sort();
        let quorum = sorted.len();
        for &i in &idxs {
            deduped[i]
                .extra
                .insert("quorum".into(), serde_json::json!(quorum));
            deduped[i].extra.insert(
                "sources".into(),
                serde_json::json!(sorted.iter().map(|s| s.as_str()).collect::<Vec<_>>()),
            );
        }
        // --- 3. cross-confirm: L1 -> L2 only
        for &i in &idxs {
            if deduped[i].verdict == 1 {
                deduped[i].verdict = 2;
                deduped[i].verdict_tag = crate::contract::verdict_tag(2);
                deduped[i].reportable = deduped[i].verdict >= crate::contract::MIN_REPORT_LEVEL;
                let note = format!(
                    " [FAO: cross-confirmed by {} independent sources — {}]",
                    quorum,
                    sorted.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
                );
                deduped[i].description.push_str(&note);
                deduped[i]
                    .extra
                    .insert("cross_confirmed".into(), serde_json::json!(true));
            }
        }
    }

    // --- 4. family quorum (F18): header family × 3 tools on the
    // same (target, header) — metadata only, WITHOUT a verdict rise
    // (zero-FP: a class rise stays exclusive to identical-key quorum).
    let mut fam_groups: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, f) in deduped.iter().enumerate() {
        if let Some(k) = header_family_key(f) {
            fam_groups.entry(k).or_default().push(i);
        }
    }
    for idxs in fam_groups.into_values() {
        if idxs.len() < 3 {
            continue;
        }
        let tools: HashSet<String> =
            idxs.iter().map(|&i| deduped[i].tool.clone()).collect();
        if tools.len() < 3 {
            continue; // one tool with many rows is not cross-tool confirmation
        }
        let mut sorted: Vec<&String> = tools.iter().collect();
        sorted.sort();
        for &i in &idxs {
            if deduped[i].extra.contains_key("family_quorum") {
                continue; // do not overwrite existing metadata
            }
            deduped[i]
                .extra
                .insert("family_quorum".into(), serde_json::json!(sorted.len()));
            deduped[i].extra.insert(
                "family_sources".into(),
                serde_json::json!(sorted.iter().map(|s| s.as_str()).collect::<Vec<_>>()),
            );
        }
    }

    // --- 5. evidence hash for every finding
    for f in deduped.iter_mut() {
        let h = evidence_hash(f);
        f.extra.insert("evidence_hash".into(), serde_json::json!(h));
    }

    *findings = deduped;
}

/// Write run-manifest.json: sha256 of every run artifact — a run-level
/// evidence chain (anyone can verify the files were not changed).
pub fn write_run_manifest(
    out_dir: &std::path::Path,
    files: &[std::path::PathBuf],
) -> Result<(), String> {
    let mut entries = Vec::new();
    for p in files {
        let data = std::fs::read(p).map_err(|e| format!("manifest: {p:?}: {e}"))?;
        let full = Sha256::digest(&data);
        let mut hex = String::with_capacity(64);
        for b in full.iter() {
            hex.push_str(&format!("{b:02x}"));
        }
        let mtime = std::fs::metadata(p)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        entries.push(serde_json::json!({
            "file": p.file_name().map(|n| n.to_string_lossy()).unwrap_or_default(),
            "bytes": data.len(),
            "sha256": hex,
            "mtime_epoch": mtime,
        }));
    }
    let doc = serde_json::json!({
        "created_at_epoch": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        "files": entries,
    });
    std::fs::write(
        out_dir.join("run-manifest.json"),
        serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::finding_id;

    fn f(tool: &str, title: &str, target: &str, verdict: i8, category: &str, cwe: &str) -> Finding {
        let tag = crate::contract::verdict_tag(verdict);
        let id = finding_id(tool, title, Some(target), None, None);
        let mut v = serde_json::json!({
            "tool": tool, "title": title, "severity": "low",
            "description": "d", "target_url": target,
            "evidence_kind": "dns", "finding_class": "posture",
            "confidence": 1.0, "status": "confirmed",
            "verdict": verdict, "verdict_tag": tag, "id": id,
            "reportable": verdict >= 3,
            "category": category, "cwe": cwe,
        });
        if verdict == 1 {
            v["verdict_tag"] = serde_json::json!("L1 SUSPECTED - LEAD");
        }
        if verdict == 2 {
            v["verdict_tag"] = serde_json::json!("L2 REPRODUCED - LEAD");
        }
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn quorum_upgrades_l1_to_l2_with_two_tools() {
        let mut rows = vec![
            f("banner-posture", "x", "http://t/", 1, "MISC", "CWE-693"),
            f("nuclei", "header check", "http://t/", 1, "MISC", "CWE-693"),
        ];
        correlate(&mut rows);
        for r in &rows {
            assert_eq!(r.verdict, 2, "quorum 2 must raise L1 to L2");
            assert_eq!(r.extra["quorum"], serde_json::json!(2));
            assert_eq!(r.extra["cross_confirmed"], serde_json::json!(true));
            assert!(r.description.contains("cross-confirmed"));
        }
    }

    #[test]
    fn unconfirmed_rows_never_cross_confirm() {
        // zero-FP: two tools that FAIL the same way (DNS timeout,
        // etc.) are not cross-confirmation — unconfirmed rows do not join
        // the quorum and never rise in verdict.
        let mut rows = vec![
            {
                let mut r = f("dns-axfr-check", "failed a", "dns:t/", 1,
                              "MISC", "CWE-200");
                r.status = "unconfirmed".into();
                r
            },
            {
                let mut r = f("spf-dmarc-posture", "failed b", "dns:t/", 1,
                              "MISC", "CWE-200");
                r.status = "unconfirmed".into();
                r
            },
        ];
        correlate(&mut rows);
        for r in &rows {
            assert_eq!(r.verdict, 1, "unconfirmed must not rise to L2");
            assert!(r.extra.get("cross_confirmed").is_none());
            assert!(r.extra.get("quorum").is_none());
            assert!(!r.description.contains("cross-confirmed"));
        }
    }

    #[test]
    fn l0_never_upgraded_even_with_quorum() {
        let mut rows = vec![
            f("a-tool", "obs", "http://t/", 0, "SURFACE", "CWE-200"),
            f("b-tool", "other obs", "http://t/", 0, "SURFACE", "CWE-200"),
        ];
        correlate(&mut rows);
        assert_eq!(rows[0].verdict, 0, "inventory must not become a vulnerability");
        assert_eq!(rows[0].extra["quorum"], serde_json::json!(2)); // metadata stays
    }

    #[test]
    fn same_tool_twice_is_not_quorum() {
        let mut rows = vec![
            f("tool-a", "x1", "http://t/", 1, "MISC", "CWE-693"),
            f("tool-a", "x2", "http://t/", 1, "MISC", "CWE-693"),
        ];
        correlate(&mut rows);
        for r in &rows {
            assert_eq!(r.verdict, 1, "one tool with two rows is not an independent source");
            assert!(r.extra.get("quorum").is_none());
        }
    }

    #[test]
    fn l3_untouched_by_quorum() {
        let mut rows = vec![
            f("tool-a", "vuln", "http://t/", 3, "WEAKNESS", "CWE-89"),
            f("tool-b", "vuln2", "http://t/", 3, "WEAKNESS", "CWE-89"),
        ];
        correlate(&mut rows);
        assert_eq!(rows[0].verdict, 3, "L3 is never touched by FAO");
        assert_eq!(rows[0].extra["quorum"], serde_json::json!(2));
    }

    #[test]
    fn dedup_merges_identical_ids() {
        let mut rows = vec![
            f("tool-a", "dup", "http://t/", 1, "MISC", "CWE-693"),
            f("tool-a", "dup", "http://t/", 1, "MISC", "CWE-693"),
        ];
        correlate(&mut rows);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].extra["dup_count"], serde_json::json!(2));
    }

    #[test]
    fn dedup_by_id_returns_dropped_and_keeps_first_order() {
        // cross-mode merge: unique rows + 2 duplicates with the same id + another unique
        // row — the first-row order is kept, the dropped count is accurate
        let mut rows = vec![
            f("tool-a", "unique1", "http://t/", 1, "MISC", "CWE-693"),
            f("tool-a", "dup", "http://t/", 1, "MISC", "CWE-693"),
            f("tool-a", "dup", "http://t/", 1, "MISC", "CWE-693"),
            f("tool-a", "dup", "http://t/", 1, "MISC", "CWE-693"),
            f("tool-a", "unique2", "http://t/", 1, "MISC", "CWE-693"),
        ];
        let dropped = dedup_by_id(&mut rows);
        assert_eq!(dropped, 2, "2 extra copies dropped (3 dup rows)");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].title, "unique1");
        assert_eq!(rows[1].title, "dup");
        assert_eq!(rows[2].title, "unique2");
        assert_eq!(rows[1].extra["dup_count"], serde_json::json!(3),
                   "dup_count = total occurrences (1 + 2 duplicates)");
        assert!(rows[0].extra.get("dup_count").is_none());
    }

    #[test]
    fn dedup_by_id_noop_on_unique() {
        let mut rows = vec![
            f("tool-a", "x", "http://t/", 1, "MISC", "CWE-693"),
            f("tool-a", "y", "http://t/", 1, "MISC", "CWE-693"),
        ];
        let dropped = dedup_by_id(&mut rows);
        assert_eq!(dropped, 0);
        assert_eq!(rows.len(), 2);
    }

    fn with_header(mut x: Finding, header: &str) -> Finding {
        x.extra.insert("header".into(), serde_json::json!(header));
        x
    }

    #[test]
    fn family_quorum_header_x3_is_metadata_only() {
        // 3 different tools report on HSTS for the same target; (category,
        // cwe) all made different so the identical-key quorum does NOT fire —
        // what is tested is purely the family quorum: metadata without a verdict rise
        let mut rows = vec![
            with_header(f("banner-posture", "a", "http://t/", 1, "MISC", "CWE-100"),
                        "strict-transport-security"),
            with_header(f("http-security-headers", "b", "http://t/", 1, "MISC", "CWE-200"),
                        "Strict-Transport-Security"),
            with_header(f("csp-analyzer", "c", "http://t/", 1, "MISC", "CWE-300"),
                        "strict-transport-security"),
        ];
        correlate(&mut rows);
        for r in &rows {
            assert_eq!(r.extra["family_quorum"], serde_json::json!(3));
            assert_eq!(r.verdict, 1, "family quorum does NOT raise the class");
            assert!(r.extra.get("cross_confirmed").is_none());
            assert!(r.extra.get("quorum").is_none(),
                    "identical keys deliberately made different so they do not fire");
            let srcs = r.extra["family_sources"].as_array().unwrap();
            assert_eq!(srcs.len(), 3);
        }
    }

    #[test]
    fn family_quorum_needs_three_distinct_tools() {
        let mut rows = vec![
            with_header(f("a-tool", "x", "http://t/", 1, "MISC", "CWE-693"),
                        "content-security-policy"),
            with_header(f("b-tool", "y", "http://t/", 1, "MISC", "CWE-693"),
                        "content-security-policy"),
        ];
        correlate(&mut rows);
        for r in &rows {
            assert!(r.extra.get("family_quorum").is_none(), "2 tools are not a family quorum");
        }
    }

    #[test]
    fn findings_without_header_tag_never_get_family_quorum() {
        let mut rows = vec![
            f("a-tool", "x", "http://t/", 1, "MISC", "CWE-693"),
            f("b-tool", "y", "http://t/", 1, "MISC", "CWE-693"),
            f("c-tool", "z", "http://t/", 1, "MISC", "CWE-693"),
        ];
        correlate(&mut rows);
        for r in &rows {
            assert!(r.extra.get("family_quorum").is_none(),
                    "no explicit header tag -> not a header family");
        }
    }

    #[test]
    fn same_tool_many_header_rows_is_not_family_quorum() {
        let mut rows = vec![
            with_header(f("one-tool", "x1", "http://t/", 1, "MISC", "CWE-693"),
                        "x-frame-options"),
            with_header(f("one-tool", "x2", "http://t/", 1, "MISC", "CWE-693"),
                        "x-frame-options"),
            with_header(f("one-tool", "x3", "http://t/", 1, "MISC", "CWE-693"),
                        "x-frame-options"),
        ];
        correlate(&mut rows);
        for r in &rows {
            assert!(r.extra.get("family_quorum").is_none());
        }
    }

    #[test]
    fn evidence_hash_deterministic_and_changes_with_evidence() {
        let mut r = f("t", "x", "http://t/", 1, "MISC", "CWE-693");
        r.extra.insert(
            "request".into(),
            serde_json::json!("GET / HTTP/1.1"),
        );
        let h1 = evidence_hash(&r);
        let h2 = evidence_hash(&r);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64); // audit 2026-10: full SHA-256 digest
        r.extra.insert("response".into(), serde_json::json!("HTTP/1.1 200"));
        assert_ne!(evidence_hash(&r), h1, "evidence changed -> hash changed");
    }
}
