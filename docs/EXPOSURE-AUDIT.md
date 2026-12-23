# Exposure Audit — client workflow (F48-F54)

> Use-case product: the client hands over **their own bundle/artifact**
> (frontend build output, Electron, APK, extension) → secai shows "what
> reverse-engineering tools see inside it BEFORE an attacker does" → a
> plain-language PDF report.
> Authorisation is the responsibility of the asset owner (the client);
> ZERO network; read-only; zero-FP (strict signatures, no guessing).

## Commands (one workflow, two steps)

```bash
# 1) exposure audit (single file / dist tree / packaged archive)
python tools/bundle_exposure.py --dir dist/ --out findings/exposure.json
python tools/bundle_exposure.py --file app.apk --out findings/exposure.json

# 1b) binary (exe/dll/so/firmware): string layer + byte offsets
#     + section provenance (ELF: .rodata etc.)
python tools/binary_strings_surface.py --file lib.so --out findings/binary.json

# 2) plain-language PDF report (PROVEN/NEEDS CHECKING/CLEAN/...)
python tools/report_pdf.py --findings findings/exposure.json \
    --out exposure-report-client.pdf \
    --title "Exposure Audit — <client name>"
```

## Supported formats

| Input | What is scanned |
|---|---|
| .js/.mjs/.cjs/.ts/.json/.html/.py (file/tree) | absolute URLs, literal API paths, formatted secrets (sk_live_/AKIA/ghp_/xoxb/AIza), variables named like secrets, admin/debug flags |
| app.asar (Electron) | every text entry inside the archive + sourcemaps |
| app.apk / .zip | every entry; classes.dex/.so through the strings surface |
| .crx (Chrome extension) | the ZIP payload after the Cr24 header |
| .map (sourcemap) | CWE-540 lead + sourcesContent audited; `--restore` writes the original source (anti-traversal) |
| binary (exe/dll/so/firmware) | ASCII + UTF-16LE strings with byte offsets + ELF section provenance (.rodata etc.) |

## Interpreting the results

- **URL / API path (L0 inventory)** — a fact: readable by anyone holding
  the bundle. Not a vulnerability; input for the surface map.
- **Formatted secret / secret variable (L1 lead)** — verify by hand:
  real → rotate + move server-side; placeholder → record it.
- **Admin/debug flag (L1, CWE-489)** — a privileged path in client code.
- **Deployed sourcemap (L1, CWE-540)** — the original pre-minify source is
  exposed; its content is audited automatically too.
- The verdict ladder still applies: only L3+ (PoC) is reportable — this
  tool deliberately stops at leads (L1) because static exposure is not
  proof of exploitation.

## Honest limits

Static analysis of the string/structure layer only — not a disassembler,
not dynamic analysis. Obfuscation raises the attacker's cost, it does not
prevent analysis. The real defence stays server-side (authz, rate limits,
canaries — docs/ANTIBOT-DEFENSE-BLUEPRINT.md).
