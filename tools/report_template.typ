// SecAI categorical report template — Typst.
// Data is injected from data.json (produced by tools/report_pdf.py) so
// finding text is NEVER interpreted as typst markup.
#let data = json("data.json")
#let sevcolor(sev) = if sev == "critical" { rgb("7f1d1d") } else if sev == "high" { rgb("b91c1c") } else if sev == "medium" { rgb("b45309") } else if sev == "low" { rgb("a16207") } else { rgb("374151") }
#let verdictcolor(v) = if v == -1 { rgb("6b7280") } else if v >= 3 { rgb("166534") } else { rgb("92400e") }

#set page(paper: "a4", margin: (x: 2.2cm, y: 2.2cm),
  numbering: "1", header: context {
    if counter(page).get().first() > 1 [
      #set text(size: 8pt, fill: rgb("6b7280"))
      #data.title #h(1fr) SecAI — internal report · LOCAL-ONLY
    ]
  })
#set text(font: "Libertinus Serif", size: 10pt)
#set par(justify: true)

// ===== COVER =====
#align(center)[
  #v(2cm)
  #text(size: 24pt, weight: "bold")[#data.title]
  #v(0.5cm)
  #text(size: 12pt, fill: rgb("374151"))[#data.subtitle]
  #v(1cm)
  #text(size: 10pt, fill: rgb("6b7280"))[
    Date: #data.date \
    Target: #data.targets.join(", ") \
    Data sources: #data.sources.join("; ") \
    Total findings: #data.total_findings (#data.reportable_count reportable L3+, #data.lead_count lead, #data.rejected_count rejected) \
    Network requests in the run (besides DoH): #data.requests
  ]
  #v(1cm)
  #text(size: 9pt, fill: rgb("6b7280"))[
    LOCAL-ONLY document. Built from contract-verified
    findings.json data — every claim carries evidence; anything not yet proven
    is labelled LEAD (not a claim).
  ]
]
#pagebreak()

// ===== EXECUTIVE SUMMARY =====
= Executive Summary

#block(width: 100%, fill: rgb("eef2ff"), stroke: (left: 3pt + rgb("1d4ed8")), inset: 9pt, radius: 3pt)[
  #text(size: 9.5pt)[#text(weight: "bold")[Bottom line: ]#data.bottom_line]
]

#data.executive_summary

#v(0.4cm)

#block(width: 100%, fill: luma(248), stroke: (left: 3pt + rgb("1d4ed8")), inset: 9pt, radius: 3pt)[
  #text(size: 10.5pt, weight: "bold")[How to read this report (plain language)]
  #v(0.2cm)
  #table(
    columns: (auto, 1fr, auto),
    inset: 5pt,
    align: (left, left, right),
    table.header([*Status*], [*What it means for you*], [*Count*]),
    ..data.plain_guide.map(g => (table.cell(box(fill: rgb(g.color), radius: 2pt, inset: (x: 5pt, y: 2pt))[
        #text(fill: white, size: 8pt, weight: "bold")[#g.label]
      ]),
      table.cell([#text(size: 9pt)[#g.meaning]]),
      table.cell([#text(weight: "bold")[#g.count]]))).flatten(),
  )
  #text(size: 8.5pt, fill: rgb("6b7280"))[
    The statuses above map directly onto the L0-L5 evidence ladder (the
    Methodology section) — no extra judgement beyond the evidence. What is
    PROVEN can be acted on/reported right away; everything else is working
    material, not a conclusion.
  ]
]

#v(0.4cm)
#table(
  columns: 6,
  align: center,
  table.header([*Severity*], [*critical*], [*high*], [*medium*], [*low*], [*info*]),
  table.cell(fill: luma(245))[*Count*],
  ..data.by_severity.map(n => table.cell([#n])),
)

#v(0.4cm)
#table(
  columns: 5,
  align: center,
  table.header([*Verdict*], [*L2+ reproduced*], [*L1 suspected*], [*L0 clean*], [*rejected*]),
  table.cell(fill: luma(245))[*Count*],
  ..(data.verdict_counts.l2plus, data.verdict_counts.l1, data.verdict_counts.l0, data.verdict_counts.rejected).map(n => table.cell([#n])),
)
#text(size: 9pt, fill: rgb("6b7280"))[
  Effective coverage: #data.coverage.note#if data.coverage.failed_tools.len() > 0 [ — fully failed: #data.coverage.failed_tools.join(", ") (see the fail-closed section) ]
]

#if data.top_leads.len() > 0 [
  == Needs Attention Most

  #for tl in data.top_leads [
    #block(width: 100%, stroke: (left: 2.5pt + rgb("b45309")), inset: (left: 8pt, y: 5pt))[
      #text(weight: "bold", size: 10.5pt)[#tl.title]
      #box(fill: rgb("92400e"), radius: 2pt, inset: (x: 4pt, y: 1pt))[
        #text(fill: white, size: 7.5pt, weight: "bold")[#tl.verdict_tag]
      ]
      #text(size: 9pt)[#tl.why#if tl.why.len() >= 200 […]]
    ]
    #v(0.25cm)
  ]
]

#if data.egress != none [
  #block(width: 100%, fill: luma(245), inset: 8pt, radius: 3pt)[
    #text(size: 9pt, weight: "bold")[Egress health during the run]
    #text(size: 9pt)[
      #for c in data.egress.checks [#c.check: #if c.ok [OK] else [BLOCKED] (#c.detail) · ]
      #data.egress.note
    ]
  ]
]

#if data.threat_model != none [
  #block(width: 100%, fill: luma(245), inset: 8pt, radius: 3pt)[
    #text(size: 9pt, weight: "bold")[Program threat model (owner context)]
    #text(size: 9pt)[
      #data.threat_model.title
      #if data.threat_model.sections.len() > 0 [
        — sections: #for s in data.threat_model.sections [#s · ]
      ]
      (Source: #data.threat_model.path, sha256 #data.threat_model.sha256.        Triage context from the program owner — does not change the classification of        findings in this report.)
    ]
  ]
]

= Methodology & Verdict Ladder

Every finding is given an evidence level (the verdict ladder). Only L3+
(_deterministically verified_ and above) is reported as a claim;
L0-L2 are _leads_ (hints that are not yet proven), L-x are findings
that were rejected (proven false positives). This discipline pushes false
positives to zero in the final report.

#table(
  columns: (auto, auto, 1fr),
  inset: 6pt,
  table.header([*Level*], [*Name*], [*Meaning*]),
  ..data.ladder.map(l => (table.cell([#l.level]), table.cell([#l.name]), table.cell([#l.desc]))).flatten(),
)

= Findings by Category

#for cat in data.categories [
  == Category: #cat.name (#cat.count findings)

  #for f in cat.findings [
    #block(width: 100%, stroke: (left: 2.5pt + sevcolor(f.severity)), inset: (left: 8pt, y: 6pt))[
      #text(weight: "bold", size: 11pt)[#f.title]
      #h(1fr)
      #box(fill: sevcolor(f.severity), radius: 2pt, inset: (x: 5pt, y: 2pt))[
        #text(fill: white, size: 8pt, weight: "bold")[#upper(f.severity)]
      ]
      #box(fill: verdictcolor(f.verdict), radius: 2pt, inset: (x: 5pt, y: 2pt))[
        #text(fill: white, size: 8pt, weight: "bold")[#f.verdict_tag]
      ]
      #box(fill: rgb(f.plain_color), stroke: 0.5pt + luma(255), radius: 2pt, inset: (x: 5pt, y: 2pt))[
        #text(fill: white, size: 8pt, weight: "bold")[#f.plain_label]
      ]
      #if f.family_quorum != none [
        #box(fill: rgb("1d4ed8"), radius: 2pt, inset: (x: 5pt, y: 2pt))[
          #text(fill: white, size: 8pt, weight: "bold")[FQ ×#f.family_quorum]
        ]
      ]

      #text(size: 9.5pt)[
        #f.description
      ]

      #text(size: 9pt, fill: rgb("1f2937"))[
        #text(weight: "bold")[#f.plain_why]
      ]

      // [F75 STEP N] NEEDS-CHECKING leads always carry specific manual
      // verification steps (exact URL/setting + pass/fail criteria)
      #if f.manual_steps.len() > 0 [
        #block(fill: rgb("f8fafc"), stroke: 0.5pt + rgb("cbd5e1"), radius: 3pt, inset: 6pt, width: 100%)[
          #text(size: 8.5pt, weight: "bold")[How to verify manually — 3 steps:]
          #v(2pt)
          #for s in f.manual_steps [
            #text(size: 8.5pt)[#s]
            #v(1pt)
          ]
        ]
      ]

      #if f.recommendation != "" [
        #text(size: 9pt)[*Recommendation:* #f.recommendation]
      ]
      #text(size: 8pt, fill: rgb("6b7280"))[
        Target: #f.target \
        Evidence: #f.evidence_kind #if f.cwe != none [(#f.cwe)] \
        Safety class: #f.safety_class · Confidence: #f.confidence · ID: #f.id \
        #if f.family_quorum != none [
          Family quorum: ×#f.family_quorum (#f.family_sources.join(", "))
        ]
      ]
    ]
    #v(0.3cm)
  ]
]

= Cannot Be Assessed (fail-closed)

#if data.unconfirmed.len() > 0 [
  This is the _CANNOT BE ASSESSED_ status section (see the "How to read" box).
  The rows below are data collection failures (network/timeout)
  or sources skipped by an opt-in policy — _not findings_, and
  deliberately recorded so nothing is hidden. Rerun when the
  network is healthy for full coverage.

  #for u in data.unconfirmed [
    #block(width: 100%, stroke: (left: 2pt + rgb("9ca3af")), inset: (left: 8pt, y: 4pt))[
      #text(size: 9.5pt)[#u.title #h(1fr) #u.tool]
      #text(size: 8.5pt, fill: rgb("6b7280"))[
        #u.description
      ]
    ]
  ]
] else [
  No failed rows — every skill finished without obstacles.
]

// ===== APPENDIX A — PRECISION =====
#pagebreak()
= Appendix A — Precision Metrics per Tool

Precision is reported per tool: how many findings reached reportable
evidence (L3+) compared with the total findings the tool produced.
Rejected findings (L-x) are recorded separately as evidence of the
zero-FP discipline.

#table(
  columns: 8,
  align: (left, center, center, center, center, center, center, center),
  table.header([*Tool*], [*Total*], [*L3+ (reportable)*], [*Lead (L0-L2)*], [*L-x*], [*L3+ ratio*], [*Requests*], [*Findings/Req*]),
  ..data.precision.map(t => (table.cell([#t.tool]), table.cell([#t.total]), table.cell([#t.reportable]), table.cell([#t.leads]), table.cell([#t.rejected]), table.cell([#t.ratio]), table.cell([#t.requests]), table.cell([#t.findings_per_request]))).flatten(),
)

= Appendix A2 — Run Density Metrics

Density measures pipeline efficiency: how many findings are produced
per unit of cost — network requests to the target and seconds of run time. These numbers
are _not_ a measure of finding quality; they help compare run
configurations (e.g. with/without evidence mode) fairly.

#table(
  columns: (auto, auto),
  align: (left, right),
  table.header([*Metric*], [*Value*]),
  [Total findings], [#data.density.total_findings],
  [Requests to the target], [#data.density.requests],
  [Run duration (seconds)], [#data.density.elapsed_s_display],
  [Findings / request], [#data.density.fpr_display],
  [Findings / second], [#data.density.fps_display],
  [Reportable (L3+) / request], [#data.density.rpr_display],
)

= Appendix B — Compliance Mapping (Indicative)

An indicative per-CWE mapping onto common compliance frameworks. Not an
audit assessment — only a conversation starter.

#table(
  columns: 4,
  align: (left, left, left, left),
  table.header([*CWE*], [*PCI DSS 4.0*], [*SOC 2*], [*ISO 27001*]),
  ..data.compliance.map(c => (table.cell([#c.cwe]), table.cell([#c.pci]), table.cell([#c.soc2]), table.cell([#c.iso]))).flatten(),
)

#if data.delta != none [
  = Appendix C — Retest Delta (Changes Since the Previous Assessment)

  The delta is computed from deterministic finding IDs (sha256
  tool|title|target|file|param). Changed title text is counted
  as a different finding — this methodology note is included so
  readers do not misinterpret it.

  #table(
    columns: (auto, auto),
    align: (left, right),
    table.header([*Status*], [*Count*]),
    [Still present (old n new)], [#data.delta.persist],
    [Proven fixed (only in the old run)], [#data.delta.fixed],
    [Newly appeared (only in the new run)], [#data.delta.new],
  )

  #if data.delta.fixed_items.len() > 0 [
    === Proven fixed
    #for t in data.delta.fixed_items [ - #t ]
  ]
  #if data.delta.new_items.len() > 0 [
    === Newly appeared
    #for t in data.delta.new_items [ - #t ]
  ]
]

#if data.class_history.len() > 0 [
  #pagebreak()
  = Appendix D — Class History (Learning Loop)

  Real triage outcome statistics per finding class (from learning
  outcomes, read-only). Classes with a history of _duplicate_ rejections
  require a novelty check before reporting; classes with a history of _impact_
  rejections must come with an impact narrative + measured evidence. This table is
  context for writing the report — not part of the finding claims.

  #table(
    columns: 6,
    align: (left, center, center, center, center, center),
    table.header([*Class*], [*Seen*], [*Accepted (Fixing)*], [*Rejected Duplicate*], [*Rejected Impact*], [*Ratio*]),
    ..data.class_history.map(c => (table.cell([#c.finding_class]), table.cell([#c.seen]), table.cell([#c.accepted_fixing]), table.cell([#c.rejected_duplicate]), table.cell([#c.rejected_impact]), table.cell([#c.acceptance_rate_display]))).flatten(),
  )
]
