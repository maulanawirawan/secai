"""[AUDIT: static] token_rug_scan — rug-token posture from contract SOURCES
(.sol): mint vectors, blacklists, proxy/upgradeability, fees, anti-whale,
honeypot patterns, fake-renounce signals, LP control — plus honest NOTES for
LP/lock claims that cannot be verified offline.

Domain (ABH-PORT ANTI-COLLISION): all .sol/token = W2. This tool does NOT
claim prices, liquidity depth, holder distribution, deployer
history or on-chain authority state — all of that needs live data
(outside the tool; recorded explicitly in the "offline_limits" output). LP/lock
claims that are only WRITTEN in the source are emitted as notes (verdict
L0 OBSERVED) with the warning "source declaration != on-chain lock".

Categories scanned (id -> pattern):
  1. MINT_UNBOUNDED          — mint()/  _mint( without a supply cap in the same
                               function; direct _balances[..] += / totalSupply
                               += (supply manipulation).
  2. BLACKLIST_CONTROL       — blacklist variables/setters; on the transfer path
                               -> can block selling (honeypot vector).
  3. PROXY_UPGRADEABILITY    — delegatecall, upgradeTo/UUPS/ERC1967/
                               Transparent, initialize() without
                               _disableInitializers / initializer.
  4. FEE_UNBOUNDED           — fee/tax setters without a require <= MAX bound;
                               exclusion-fee mapping.
  5. WHALE_GUARD_BYPASSABLE  — maxTx/maxWallet setters without a floor, or
                               removeLimits/disableLimits switches.
  6. HONEYPOT_SELL_PATTERN   — trading toggles that can be switched off again,
                               a sell path restricted by special logic, an approve
                               override without super/_approve, unbounded
                               cooldowns.
  7. FAKE_RENOUNCE_SIGNALS   — overridden renounceOwnership, shadow
                               admin, selfdestruct.
  8. LP_CONTROL              — setPair/setRouter/migrate/emergencyWithdraw/
                               rescueTokens (liquidity drain/migration).
  9. LP_LOCK_NOTE            — LP lock/locker mentions in the source -> note
                               (an honest note, not a safety claim).

Verdict contract (core/findings.py): lead = status "unconfirmed", verdict
L1/L2 (max L2 — without execution there is no "vulnerable" claim); the
LP-lock note = verdict 0 (OBSERVED — the text does exist). Uncertain patterns always
come with an explicit "note" + low confidence.

Fail-closed:
  - target missing, unreadable file, no .sol found, or a
    keccak self-test failure -> exit 2 (no fake "safe scan").
  - comments/strings are stripped (anti-FP for text in comments).

Usage:
  python tools/token_rug_scan.py Token.sol --json
  python tools/token_rug_scan.py contracts/ -r --out rug.json
  python tools/token_rug_scan.py Token.sol --fail-on high
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.token_rug_scan.v1"
TOOL = "token_rug_scan"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# reuse the engine from solidity_static_audit (sibling tool, same W2 domain)
# + verdict tags from the single core entry point (the repo findings contract)
_TOOLS_DIR = Path(__file__).resolve().parent
_ROOT = _TOOLS_DIR.parent
for _p in (str(_TOOLS_DIR), str(_ROOT / "core")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
from solidity_static_audit import (  # noqa: E402
    FunctionDef, _keccak_selftest, extract_functions,
    strip_comments_strings,
)
from findings import verdict_tag  # noqa: E402

# ── Finding skeleton ──────────────────────────────────────────────────────────


def _lead_id(class_id: str, rel: str, line: int) -> str:
    basis = "|".join([TOOL, class_id, rel, str(line)])
    return hashlib.sha256(basis.encode()).hexdigest()[:16]


def make_lead(class_id: str, title: str, severity: str, verdict: int,
              file_path: str, line: int, snippet: str, rationale: str,
              verify_hint: str, note: str = "",
              confidence: float | None = None) -> dict:
    if verdict not in (0, 1, 2):
        raise ValueError("token_rug_scan only emits L0/L1/L2")
    if confidence is None:
        confidence = {0: 1.0, 1: 0.5, 2: 0.75}[verdict]
    tag = verdict_tag(verdict)  # the repo's single-entry verdict contract
    return {
        "class_id": class_id,
        "title": title,
        "severity": severity,
        "status": "unconfirmed",
        "verdict": verdict,
        "verdict_tag": tag,
        "reportable": False,
        "confidence": round(confidence, 2),
        "file": file_path,
        "line": line,
        "snippet": snippet.strip()[:800],
        "rationale": rationale,
        "verify_hint": verify_hint,
        "note": note,
    }


def _snippet_of(lines: list[str], line_no: int, context: int = 2) -> str:
    lo = max(0, line_no - 1 - context)
    hi = min(len(lines), line_no + context)
    return "\n".join(lines[lo:hi])


_STD_MOVER_RE = re.compile(
    r"^(?:mint|_mint|burn|_burn|transfer|transferFrom|_transfer|_update|"
    r"_spendAllowance|_beforeTokenTransfer|_afterTokenTransfer)$")


def _fn_body_lines(fns: list[FunctionDef], only_standard: bool = False) -> \
        set[int]:
    """Set of line numbers inside function bodies (optionally: only the
    standard ERC20 supply-moving functions) — for context anti-FP."""
    out: set[int] = set()
    for fn in fns:
        if only_standard and not _STD_MOVER_RE.match(fn.name):
            continue
        out.update(range(fn.line, fn.end_line + 1))
    return out


# ── Per-category patterns ────────────────────────────────────────────────────────

_MINT_FN_RE = re.compile(r"\bfunction\s+\w*mint\w*\s*\(", re.IGNORECASE)
_MINT_CALL_RE = re.compile(r"_mint\s*\(")
_CAP_RE = re.compile(
    r"(?:require|if)\s*\([^;]*(?:maxSupply|MAX_SUPPLY|MAX_TOTAL|"
    r"MAX_BALANCE|maxBalance|cap)"
    r"|totalSupply\(\)\s*\+\s*\w+\s*<=|_totalSupply\s*\+\s*\w+\s*<=",
    re.IGNORECASE)
_DIRECT_BAL_RE = re.compile(r"_balances\s*\[[^\]]+\]\s*\+=")
_DIRECT_TS_RE = re.compile(r"\b_totalSupply?\s*\+=|totalSupply\s*\+=")


def check_mint(fns: list[FunctionDef], rel: str, orig: list[str],
               mlines: list[str]) -> list[dict]:
    out: list[dict] = []
    std_lines = _fn_body_lines(fns, only_standard=True)
    # map line -> the non-standard function owning the line (for context)
    nonstd = [(fn.name, range(fn.line, fn.end_line + 1)) for fn in fns
              if not _STD_MOVER_RE.match(fn.name)]

    def _owner_of(ln: int) -> str:
        for name, span in nonstd:
            if ln in span:
                return name
        return ""

    for fn in fns:
        if not (_MINT_FN_RE.search(fn.head) or _MINT_CALL_RE.search(fn.body)):
            continue
        if fn.name in ("_mint", "_burn", "_mintBatch"):
            continue
        has_cap = bool(_CAP_RE.search(fn.body))
        ln = fn.line
        if has_cap:
            out.append(make_lead(
                "MINT_UNBOUNDED",
                f"Mint with a cap sign in {fn.name}() — verify "
                f"that it is complete",
                "low", 1, rel, ln, _snippet_of(orig, ln, 3),
                "There is a cap constant/supply condition in the body — make sure ALL "
                "mint paths go through it (sibling check).",
                "Check every other _mint/ mint caller in the contract.",
                note="cap detected — not an unbounded vector.",
                confidence=0.35))
        else:
            out.append(make_lead(
                "MINT_UNBOUNDED",
                f"Mint without a supply cap in {fn.name}()",
                "high", 2, rel, ln, _snippet_of(orig, ln, 3),
                f"{fn.name}() mints new supply without a visible "
                "MAX_SUPPLY limit in the body — the authority holder "
                "can add supply at any time (holder dilution).",
                "Write a test: call mint repeatedly, check totalSupply "
                "exceeds the public budget; verify who has "
                "access (authority path).",
                confidence=0.7))
    for i, raw in enumerate(mlines, 1):
        if _DIRECT_BAL_RE.search(raw) and i not in std_lines:
            out.append(make_lead(
                "MINT_UNBOUNDED",
                "Direct balance manipulation outside the standard transfer "
                "functions (" + ("in %s()" % _owner_of(i)
                               if _owner_of(i) else "contract level") + ")",
                "critical", 2, rel, i, _snippet_of(orig, i),
                "_balances[..] += outside the standard _mint/transfer flow — "
                "supply can be raised silently without a Transfer event.",
                "Prove it: call the function owning this path, compare "
                "totalSupply vs sum(balances).",
                confidence=0.8))
        if _DIRECT_TS_RE.search(raw):
            out.append(make_lead(
                "MINT_UNBOUNDED",
                "Direct totalSupply manipulation",
                "critical", 2, rel, i, _snippet_of(orig, i),
                "totalSupply changed directly without _mint/_burn — "
                "supply accounting can desync (hidden rebase).",
                "Audit every such write; it must go through _mint/_burn.",
                confidence=0.8))
    return out


_BLACKLIST_VAR_RE = re.compile(
    r"\b(?:_?isBlacklisted|_?blacklisted|_?blacklist|isBot|_?bots|"
    r"_?blocked|_?feeWhite?listBlack)\s*(?:\[|mapping)", re.IGNORECASE)
_BLACKLIST_SETTER_RE = re.compile(
    r"\bfunction\s+(?:set(?:Blacklist|Bot|Blocked)|add(?:Blacklist|Bot)|"
    r"blacklist|unblacklist|blockAddress|removeBlacklist)\w*\s*\(",
    re.IGNORECASE)
_BLACKLIST_USE_RE = re.compile(
    r"(?:isBlacklisted|blacklist|isBot|_bots|blocked)\s*\[", re.IGNORECASE)


def check_blacklist(fns: list[FunctionDef], rel: str, orig: list[str],
                    mlines: list[str]) -> list[dict]:
    out: list[dict] = []
    in_fn = _fn_body_lines(fns)
    var_lines = [i for i, raw in enumerate(mlines, 1)
                 if _BLACKLIST_VAR_RE.search(raw) and i not in in_fn]
    setter_lines = [fn.line for fn in fns
                    if _BLACKLIST_SETTER_RE.search(fn.head)]
    used_in_transfer = any(
        _BLACKLIST_USE_RE.search(fn.body) and re.search(
            r"transfer|_beforeToken|_update", fn.name, re.IGNORECASE)
        for fn in fns)
    for i in var_lines:
        out.append(make_lead(
            "BLACKLIST_CONTROL",
            "Blacklist data structure present",
            "high" if used_in_transfer else "medium", 2, rel, i,
            _snippet_of(orig, i),
            "The contract stores a list of restricted addresses. If the owner can fill it, "
            "selling by every holder can be blocked (honeypot).",
            "Check who writes it + whether the DEX pair can be listed.",
            note=("used on the transfer path — an active block-sell "
                  "vector." if used_in_transfer else
                  "not yet seen on the transfer path."),
            confidence=0.8 if used_in_transfer else 0.55))
    for i in setter_lines:
        out.append(make_lead(
            "BLACKLIST_CONTROL",
            "Blacklist setter available",
            "high" if used_in_transfer else "medium", 2, rel, i,
            _snippet_of(orig, i, 3),
            "A blacklist mutator — combined with the transfer path = "
            "a block-sell switch at any time.",
            "Write a test: the owner flags the pair, check transfers revert.",
            confidence=0.75))
    return out


_PROXY_RE = re.compile(
    r"\bdelegatecall\b|UUPS|TransparentUpgradeable|ERC1967|upgradeTo|"
    r"\bProxy\b|_IMPLEMENTATION_SLOT|beacon", re.IGNORECASE)
_INITIALIZE_RE = re.compile(r"\bfunction\s+initialize\s*\(")
_DISABLE_INIT_RE = re.compile(r"_disableInitializers\s*\(")
_INITIALIZER_MOD_RE = re.compile(r"\binitializer\b|onlyProxy|reinitializer")


def check_proxy(fns: list[FunctionDef], rel: str, orig: list[str],
                mlines: list[str]) -> list[dict]:
    out: list[dict] = []
    joined = "\n".join(mlines)
    for i, raw in enumerate(mlines, 1):
        if _PROXY_RE.search(raw):
            out.append(make_lead(
                "PROXY_UPGRADEABILITY",
                "Upgradeability/proxy marker present",
                "medium", 2, rel, i, _snippet_of(orig, i),
                "The contract uses a proxy/upgrade pattern — the logic can be replaced "
                "after launch by the proxy admin holder.",
                "Identify the on-chain proxy admin + timelock/multisig; "
                "without them = a full rule-change vector.",
                confidence=0.65))
    for fn in fns:
        if not _INITIALIZE_RE.search(fn.head):
            continue
        guarded = bool(_INITIALIZER_MOD_RE.search(fn.head)
                       or _DISABLE_INIT_RE.search(fn.body)
                       or fn.has_guard()
                       or any(m.lower().startswith("only")
                              for m in fn.modifiers))
        if not guarded:
            out.append(make_lead(
                "PROXY_UPGRADEABILITY",
                "initialize() without a visible initializer protection",
                "high", 2, rel, fn.line, _snippet_of(orig, fn.line, 3),
                "public initialize() without an initializer/onlyProxy modifier "
                "or _disableInitializers — anyone can take the "
                "state owner (Wormhole-class).",
                "Call initialize() with your address on a fork; success = "
                "takeover confirmed.",
                note="the guard may be inherited from an unscanned base.",
                confidence=0.6))
    if _DISABLE_INIT_RE.search(joined):
        out.append(make_lead(
            "PROXY_UPGRADEABILITY",
            "_disableInitializers present — the implementation locks itself",
            "low", 0, rel,
            next(i for i, raw in enumerate(mlines, 1)
                 if _DISABLE_INIT_RE.search(raw)),
            "", "The implementation protects itself from direct init — good.",
            "Verify OZ version >= 4.9 in the deployment lockfile.",
            note="a positive note; not an overall safety claim.",
            confidence=1.0))
    return out


_FEE_SETTER_RE = re.compile(
    r"\bfunction\s+set(?:Fees?|Tax(?:es)?|BuyFee|SellFee|FeesBps|"
    r"MarketingFee|DevFee|LiquidityFee)\w*\s*\(", re.IGNORECASE)
_FEE_BOUND_RE = re.compile(r"require\s*\([^)]*(?:<=|<)\s*(?:MAX|max|\d{1,2})")
_FEE_EXCLUDE_RE = re.compile(
    r"isExcludedFromFee|_isExcluded|excludeFromFee|_feeExcluded",)


def check_fee(fns: list[FunctionDef], rel: str, orig: list[str],
              mlines: list[str]) -> list[dict]:
    out: list[dict] = []
    for fn in fns:
        if not _FEE_SETTER_RE.search(fn.head):
            continue
        bounded = bool(_FEE_BOUND_RE.search(fn.body))
        out.append(make_lead(
            "FEE_UNBOUNDED",
            f"Setter fee {fn.name}() "
            + ("bounded (can still be changed)" if bounded
               else "WITHOUT a visible bound"),
            "medium" if bounded else "high", 2 if not bounded else 1,
            rel, fn.line, _snippet_of(orig, fn.line, 3),
            ("There is a require <= small bound in the body — the fee is still the owner's "
             "but bounded." if bounded else
             "No require fee <= MAX is visible — the fee can be raised to "
             "99-100% (selling = total loss) once liquidity has accumulated."),
            ("Read the MAX value + who can set it; also check separate "
             "buy/sell setters." if bounded else
             "Prove it on a fork: set the fee to 99%, the holders' sell path is gone."),
            note=("bound recognised via a require pattern — verify the actual "
                  "value." if bounded else
                  "the bound may use another name (false negative possible)."),
            confidence=0.7 if not bounded else 0.4))
    for i, raw in enumerate(mlines, 1):
        if _FEE_EXCLUDE_RE.search(raw):
            out.append(make_lead(
                "FEE_UNBOUNDED",
                "Fee exclusion list present",
                "medium", 2, rel, i, _snippet_of(orig, i),
                "Certain addresses are fee-free — the owner can sell without tax "
                "while holders are taxed (rug asymmetry).",
                "Check whether the owner/pair is in the default exclusion list.",
                confidence=0.6))
    return out


_MAXTX_VAR_RE = re.compile(
    r"\b_?max(?:Tx|Transaction)Amount|maxWallet(?:Amount|Size)?\b",
    re.IGNORECASE)
_LIMITS_SETTER_RE = re.compile(
    r"\bfunction\s+(?:setMax(?:Tx|Wallet|Transaction)\w*|removeLimits|"
    r"disableLimits|setLimitsEnabled|updateMaxTx\w*)\s*\(",
    re.IGNORECASE)
_LIMITS_FLOOR_RE = re.compile(
    r"require\s*\([^)]*(?:>=\s*\d|_tTotal\s*/|totalSupply\s*\(\)\s*/)")
_LIMITS_OFF_RE = re.compile(
    r"removeLimits|disableLimits|limitsEnabled\s*=\s*false|"
    r"_limitsEnabled\s*=\s*false")


def check_whale(fns: list[FunctionDef], rel: str, orig: list[str],
                mlines: list[str]) -> list[dict]:
    out: list[dict] = []
    in_fn = _fn_body_lines(fns)
    var_lines = [i for i, raw in enumerate(mlines, 1)
                 if _MAXTX_VAR_RE.search(raw) and "=" in raw
                 and i not in in_fn]
    for fn in fns:
        if _LIMITS_SETTER_RE.search(fn.head):
            floored = bool(_LIMITS_FLOOR_RE.search(fn.body))
            off_switch = bool(_LIMITS_OFF_RE.search(fn.body))
            sev = "medium" if floored else "high"
            out.append(make_lead(
                "WHALE_GUARD_BYPASSABLE",
                f"Transaction limit setter {fn.name}() "
                + ("with a floor" if floored else "without a visible floor"),
                sev, 2 if not floored else 1, rel, fn.line,
                _snippet_of(orig, fn.line, 3),
                ("The maxTx/maxWallet limit has a floor relative to supply — "
                 "still check its value." if floored else
                 "The limit can be lowered without a floor (even 0 = block "
                 "all sells, or raised without limit)."),
                "Call the setter with extreme values on a fork; watch transfers "
                "get blocked/fully free.",
                note=("floor detected via a require pattern — verify the "
                      "number." if floored else
                      "the floor may be written with another pattern."),
                confidence=0.7 if not floored else 0.4))
            if off_switch:
                out.append(make_lead(
                    "WHALE_GUARD_BYPASSABLE",
                    "Switch to disable the anti-whale limit in the owner's hands",
                    "medium", 2, rel, fn.line, _snippet_of(orig, fn.line, 3),
                    "This function can disable the transaction limit — the anti-whale "
                    "protection is temporary.",
                    "Record the switch event + verify whether it is one-way or two-way.",
                    confidence=0.7))
    for i in var_lines[:1]:
        out.append(make_lead(
            "WHALE_GUARD_BYPASSABLE",
            "maxTx/maxWallet limit declared",
            "low", 1, rel, i, _snippet_of(orig, i),
            "There is a transaction size limit — check whether the owner can disable "
            "it (see the setter).",
            "Follow its setter; a permanent limit = mark the note safe.",
            note="declaration only — not necessarily a vector.",
            confidence=0.3))
    return out


_TRADING_TOGGLE_RE = re.compile(
    r"\b(?:tradingEnabled|tradingActive|_tradingOpen|canTrade|"
    r"tradingOpen|isTradingEnabled)\b", re.IGNORECASE)
_SELL_PATH_RE = re.compile(
    r"(?:to|recipient|_to)\s*==\s*(?:uniswapV2Pair|pancakePair|_pair|pair)\b"
    r"|(?:isSell|sellLimit|canSell|maxSell|_sellAllowed)", re.IGNORECASE)
_APPROVE_OVERRIDE_RE = re.compile(
    r"\bfunction\s+approve\s*\([^)]*\)\s*[^{]*\b(?:override|virtual)\b")
_COOLDOWN_RE = re.compile(
    r"\b(?:cooldown|_lastSell|_lastTx|tradeCooldown)\s*\[|"
    r"\bcooldown[A-Za-z]*\s*=\s*\d", re.IGNORECASE)


def check_honeypot(fns: list[FunctionDef], rel: str, orig: list[str],
                   mlines: list[str]) -> list[dict]:
    out: list[dict] = []
    joined = "\n".join(mlines)
    toggle_lines = [i for i, raw in enumerate(mlines, 1)
                    if _TRADING_TOGGLE_RE.search(raw)]
    for fn in fns:
        if not re.search(r"(?:enable|set|open|start)\w*[Tt]rading|"
                         r"openTrading", fn.name):
            continue
        param_bool = bool(re.search(r"\bbool\s+\w+", fn.params_raw))
        body_sets = bool(re.search(r"=\s*(?:true|false|\w+)", fn.body))
        if param_bool or re.search(r"false|!=", fn.body) or body_sets:
            out.append(make_lead(
                "HONEYPOT_SELL_PATTERN",
                f"Trading switch {fn.name}() looks two-way",
                "medium", 1, rel, fn.line, _snippet_of(orig, fn.line, 3),
                "The trading toggle appears to accept a value/reset — "
                "selling can be CLOSED again after opening (honeypot stop).",
                "Read the body: is it only true->true one-way? Write a test "
                "that sets false then transfers.",
                note="uncertain pattern — the full body needs reading.",
                confidence=0.45))
    if toggle_lines and not any(re.search(r"enable|open|start", f.name)
                                for f in fns):
        out.append(make_lead(
            "HONEYPOT_SELL_PATTERN",
            "Trading flag present without a visible opening function",
            "low", 1, rel, toggle_lines[0], _snippet_of(orig,
                                                        toggle_lines[0]),
            "The trading flag is set elsewhere (constructor/another "
            "interaction) — its origin cannot be traced from this file.",
            "Find the flag setter across the whole project.",
            note="uncertain pattern.", confidence=0.3))
    for fn in fns:
        if re.search(r"transfer|_update", fn.name, re.IGNORECASE) and \
                _SELL_PATH_RE.search(fn.body):
            ln = fn.line + next(
                j for j, bl in enumerate(fn.body.splitlines())
                if _SELL_PATH_RE.search(bl))
            out.append(make_lead(
                "HONEYPOT_SELL_PATTERN",
                f"Sell path has special-logic branches in {fn.name}()",
                "medium", 2, rel, ln, _snippet_of(orig, ln),
                "Transfers to the pair are treated differently from normal transfers — "
                "the classic hiding place for block-sell/extra fees.",
                "Check every branch with the pair: revert? large fee? blacklist?",
                confidence=0.55))
    for i, raw in enumerate(mlines, 1):
        if _APPROVE_OVERRIDE_RE.search(raw):
            body_open = "\n".join(lines[i:i + 6])
            delegating = bool(re.search(r"super\.approve|_approve\(",
                                        body_open))
            out.append(make_lead(
                "HONEYPOT_SELL_PATTERN",
                "approve() di-override "
                + ("(delegates to super)" if delegating
                   else "without a visible super delegation"),
                "medium" if delegating else "high",
                1 if delegating else 2, rel, i, _snippet_of(orig, i, 3),
                ("The approve override still reaches _approve — low "
                 "risk, still review." if delegating else
                 "approve() override WITHOUT a visible super/_approve "
                 "call — router approval can silently fail/"
                 "be cancelled (selling becomes impossible)."),
                "Compare allowance before/after approve on a fork.",
                note="only the first 6 lines of the body are checked.",
                confidence=0.5 if delegating else 0.65))
        if _COOLDOWN_RE.search(raw):
            out.append(make_lead(
                "HONEYPOT_SELL_PATTERN",
                "Transfer/sell cooldown present",
                "medium", 1, rel, i, _snippet_of(orig, i),
                "A delay between transactions can be used to block selling when "
                "its threshold is controlled by the owner.",
                "Check the cooldown setter: bounded? set once?",
                note="uncertain pattern.", confidence=0.4))
    if _TRADING_TOGGLE_RE.search(joined) and _BLACKLIST_USE_RE.search(joined):
        out.append(make_lead(
            "HONEYPOT_SELL_PATTERN",
            "Trading flag + blacklist combination in one contract",
            "high", 2, rel, toggle_lines[0] if toggle_lines else 1,
            _snippet_of(orig, toggle_lines[0] if toggle_lines else 1, 1),
            "Combined posture: open/close-selling control + a block list — "
            "two independent honeypot mechanisms in one token.",
            "Test both on a fork; treat holders as locked until "
            "proven otherwise.",
            confidence=0.7))
    return out


_RENOUNCE_OVERRIDE_RE = re.compile(
    r"\bfunction\s+renounceOwnership\s*\([^)]*\)\s*[^{]*override\b")
_SHADOW_ADMIN_RE = re.compile(
    r"\b_?shadowAdmin|_?backupOwner|_?secondOwner|_?hiddenOwner|"
    r"_?realOwner|_?masterAdmin", re.IGNORECASE)


def check_fake_renounce(rel: str, orig: list[str],
                        mlines: list[str]) -> list[dict]:
    out: list[dict] = []
    for i, raw in enumerate(mlines, 1):
        if _RENOUNCE_OVERRIDE_RE.search(raw):
            window = "\n".join(mlines[i - 1:i + 8])
            transfers_zero = bool(re.search(
                r"_transferOwnership\s*\(\s*address\s*\(\s*0\s*\)|"
                r"owner\s*=\s*address\s*\(\s*0\s*\)", window))
            out.append(make_lead(
                "FAKE_RENOUNCE_SIGNALS",
                "renounceOwnership di-override "
                + ("(forwards to zero — reasonable)" if transfers_zero
                   else "WITHOUT a visible transfer to address(0)"),
                "medium" if transfers_zero else "critical",
                1 if transfers_zero else 2, rel, i,
                _snippet_of(orig, i, 4),
                ("The override still releases ownership to zero — still "
                 "verify." if transfers_zero else
                 "Renounce is overridden without a visible zero — "
                 "ownership may NOT really be released "
                 "(fake renounce)."),
                "Call renounce then read owner() on a fork.",
                note="only the first 8 lines of the body are checked.",
                confidence=0.4 if transfers_zero else 0.7))
        if _SHADOW_ADMIN_RE.search(raw):
            out.append(make_lead(
                "FAKE_RENOUNCE_SIGNALS",
                "Shadow admin variable present",
                "critical", 2, rel, i, _snippet_of(orig, i),
                "There is a second admin/owner variable name — control can "
                "survive a renounce (hidden authority).",
                "Trace every write to this variable + who "
                "can use it.",
                confidence=0.75))
    return out


_LP_CONTROL_RE = re.compile(
    r"\bfunction\s+(?:setPair|setNewPair|updatePair|changePair|setRouter|"
    r"updateRouter|changeRouter|migrate(?:LP|Liquidity)?|"
    r"emergencyWithdraw|forceWithdraw|rescueTokens|recoverTokens|"
    r"rescue(?:ETH|ERC20))\w*\s*\(", re.IGNORECASE)


def check_lp_control(fns: list[FunctionDef], rel: str,
                     orig: list[str]) -> list[dict]:
    out: list[dict] = []
    lp_ctx = re.compile(r"pair|router|liquid|lp|IERC20|token",
                        re.IGNORECASE)
    for fn in fns:
        if _LP_CONTROL_RE.search(fn.head) and lp_ctx.search(fn.body):
            out.append(make_lead(
                "LP_CONTROL",
                f"Liquidity control function {fn.name}() available",
                "high", 2, rel, fn.line, _snippet_of(orig, fn.line, 3),
                f"{fn.name}() can change the pair/router/rescue "
                "funds — in the owner's hands = a liquidity drain/migration "
                "vector.",
                "Check the guard + timelock; write a drain scenario on a fork.",
                confidence=0.65))
    return out


_LP_LOCK_NOTE_RE = re.compile(
    r"\b(?:lpLock|lockLP|lockLiquidity|liquidityLock|LPLocked|locker|"
    r"pinklock|pinksale|unicrypt|uncx|team\.finance|teamfinance|"
    r"mudra|tokenlocker|LPtimeLock|lockTime)\b", re.IGNORECASE)


def check_lp_note(rel: str, orig: list[str],
                  mlines: list[str]) -> list[dict]:
    out: list[dict] = []
    # This class deliberately matches ORIGINAL lines (comments included):
    # "LP will be locked" claims really do live in comments/code, and the note
    # must capture the written promise — not a technical pattern.
    for i, raw in enumerate(orig, 1):
        if _LP_LOCK_NOTE_RE.search(raw):
            out.append(make_lead(
                "LP_LOCK_NOTE",
                "LP lock claim written in the source (NOT VERIFIED "
                "offline)",
                "info", 0, rel, i, _snippet_of(orig, i, 1),
                "The source mentions an LP lock/locker. A declaration in code/comments "
                "is NOT on-chain proof — the real token may not be locked.",
                "Verify on an explorer: locker address, lock tx, "
                "expiry and LP burn.",
                note=("an honest note, not a safety claim; the tool CANNOT "
                      "verify the lock offline."),
                confidence=1.0))
    return out


# ── Orchestration ───────────────────────────────────────────────────────────────

def scan_source(rel: str, source: str) -> tuple[list[dict], dict]:
    stripped = strip_comments_strings(source)
    mlines = stripped.splitlines()   # lines for matching (anti-FP)
    orig = source.splitlines()       # original lines for evidence/snippets
    fns = extract_functions(stripped)
    findings: list[dict] = []
    findings += check_mint(fns, rel, orig, mlines)
    findings += check_blacklist(fns, rel, orig, mlines)
    findings += check_proxy(fns, rel, orig, mlines)
    findings += check_fee(fns, rel, orig, mlines)
    findings += check_whale(fns, rel, orig, mlines)
    findings += check_honeypot(fns, rel, orig, mlines)
    findings += check_fake_renounce(rel, orig, mlines)
    findings += check_lp_control(fns, rel, orig)
    findings += check_lp_note(rel, orig, mlines)
    # dedupe: the same class on EXACTLY the same line = one occurrence (the
    # most severe is kept); findings on different lines are still reported because
    # they may be different evidence (e.g. a function head vs a write in the body).
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["line"]))
    kept: list[dict] = []
    for f in findings:
        dup = any(k["class_id"] == f["class_id"] and k["line"] == f["line"]
                  for k in kept)
        if not dup:
            kept.append(f)
    findings = kept
    for f in findings:
        f["id"] = _lead_id(f["class_id"], f["file"], f["line"])

    vectors: dict[str, bool] = {}
    for cls in ("MINT_UNBOUNDED", "BLACKLIST_CONTROL",
                "PROXY_UPGRADEABILITY", "FEE_UNBOUNDED",
                "WHALE_GUARD_BYPASSABLE", "HONEYPOT_SELL_PATTERN",
                "FAKE_RENOUNCE_SIGNALS", "LP_CONTROL", "LP_LOCK_NOTE"):
        vectors[cls] = any(f["class_id"] == cls and f["verdict"] >= 1
                           for f in findings)
    token_like = bool(re.search(
        r"\btotalSupply\b|_balances\s*\[|balanceOf\b|ERC20|_transfer\s*\(",
        stripped))
    return findings, {
        "vectors": vectors,
        "token_like_source": token_like,
        "contracts": sorted({fn.contract for fn in fns if fn.contract}),
    }


def collect_sol_files(target: Path, recursive: bool,
                      exclude: set[str]) -> list[Path]:
    if target.is_file():
        return [target]
    it = target.rglob("*.sol") if recursive else target.glob("*.sol")
    return sorted(p for p in it
                  if not any(part in exclude for part in p.parts))


def _parse_args(argv: "list[str] | None" = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="token_rug_scan — rug-token posture from .sol sources; "
                    "evidence-backed leads max L2 + honest LP notes; NO "
                    "price/liquidity claims; zero network (fail-closed).")
    ap.add_argument("target", help=".sol file or directory")
    ap.add_argument("--recursive", "-r", action="store_true",
                    help="scan the directory recursively")
    ap.add_argument("--exclude", nargs="*", default=[],
                    help="directory names to skip")
    ap.add_argument("--out", help="write the JSON result to a file")
    ap.add_argument("--fail-on", choices=("medium", "high", "any"),
                    help="exit 1 when there is a finding that severe "
                         "(any = everything except info)")
    ap.add_argument("--quiet", action="store_true",
                    help="print the summary only")
    return ap.parse_args(argv)


def main(argv: "list[str] | None" = None) -> int:
    try:
        _keccak_selftest()
    except RuntimeError as exc:
        print(f"[rug-scan] internal failure: {exc}", file=sys.stderr)
        return 2
    args = _parse_args(argv)
    target = Path(args.target)
    if not target.exists():
        print(f"[rug-scan] failed: target does not exist: {target}",
              file=sys.stderr)
        return 2
    files = collect_sol_files(target, args.recursive,
                              set(args.exclude) |
                              {"node_modules", "lib", ".git", "test",
                               "tests", "mock", "mocks", "out", "cache"})
    if not files:
        print("[rug-scan] failed: no .sol files found — "
              "an empty scan must not be reported as a success",
              file=sys.stderr)
        return 2
    all_findings: list[dict] = []
    errors: list[str] = []
    vectors: dict[str, bool] = {}
    contracts: list[str] = []
    token_like = False
    for f in files:
        try:
            source = f.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"{f}: {exc}")
            continue
        rel = str(f)
        findings, meta = scan_source(rel, source)
        all_findings += findings
        for k, v in meta["vectors"].items():
            vectors[k] = vectors.get(k, False) or v
        token_like = token_like or meta["token_like_source"]
        contracts += meta["contracts"]
    if errors:
        for e in errors:
            print(f"[rug-scan] read error: {e}", file=sys.stderr)
        return 2  # fail-closed: do not report a partial result as a success
    all_findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9),
                                     f["class_id"], f["line"]))
    by_class: dict[str, int] = {}
    by_sev: dict[str, int] = {}
    by_verdict: dict[int, int] = {}
    for f in all_findings:
        by_class[f["class_id"]] = by_class.get(f["class_id"], 0) + 1
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_verdict[f["verdict"]] = by_verdict.get(f["verdict"], 0) + 1
    result = {
        "schema": SCHEMA,
        "tool": TOOL,
        "target": str(target),
        "files_scanned": len(files),
        "token_like_source": token_like,
        "vectors": vectors,
        "summary": {
            "total": len(all_findings),
            "by_class": by_class,
            "by_severity": by_sev,
            "by_verdict": {f"L{v}": c for v, c in sorted(by_verdict.items())},
        },
        "findings": all_findings,
        "contracts": sorted(set(contracts)),
        "offline_limits": [
            "NO claims about price, liquidity depth, holder "
            "distribution or deployer history — all need live on-chain "
            "data and are outside this tool",
            "An LP lock only written in the source = an L0 note; real "
            "verification needs an explorer/locker (address, tx, expiry, burn)",
            "on-chain authority state (current owner, proxy admin, "
            "mint authority) is not checked offline",
            "text/structure analysis without a compiler — inheritance & "
            "interfaces are not followed; every finding = a lead max L2 "
            "(status unconfirmed)",
        ],
    }
    rendered = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    active_vectors = [k for k, v in vectors.items() if v]
    print(f"[rug-scan] {len(files)} file .sol; "
          f"{len(all_findings)} findings "
          f"({', '.join(f'{k}={v}' for k, v in by_class.items()) or 'clean'})")
    print(f"[rug-scan] active vectors: "
          f"{', '.join(active_vectors) or '-'}")
    if not args.quiet:
        for f in all_findings[:12]:
            print(f"  [{f['severity']:8}] {f['verdict_tag']:22} "
                  f"{f['class_id']:24} {f['file']}:{f['line']}")
        if len(all_findings) > 12:
            print(f"  ... {len(all_findings) - 12} more findings "
                  f"(--out for the full list)")
    if args.fail_on:
        floor = 4 if args.fail_on == "any" else SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(f["severity"], 9) <= floor
               for f in all_findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
