"""Zero network — test token_rug_scan (rug posture from the contract source;
leads up to L2 + an honest LP-lock note; fail-closed; no price/liquidity claims).

Contract fixtures are written to tmp at runtime (inline in this file) — no
Solidity compilation, no network, deterministic.
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "core"))

import token_rug_scan as trs  # noqa: E402
from findings import verdict_tag  # noqa: E402

# ── Fixture: a rug-style token touching 8 vectors + LP note ─────────────────

RUG_TOKEN = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

contract RugToken {
    uint256 public _totalSupply = 1_000_000e18;
    mapping(address => uint256) public _balances;
    mapping(address => bool) public isBlacklisted;
    mapping(address => bool) public isExcludedFromFee;
    uint256 public _taxFee = 2;
    uint256 public maxTxAmount = 20_000e18;
    bool public tradingEnabled;
    address public uniswapV2Pair;
    address public _backupOwner;

    event Transfer(address indexed from, address indexed to, uint256 v);

    constructor() { _backupOwner = tx.origin; }

    function mint(address to, uint256 amount) external {
        _balances[to] += amount;
        _totalSupply += amount;
        emit Transfer(address(0), to, amount);
    }

    function setBlacklist(address a, bool v) external { isBlacklisted[a] = v; }

    function setFees(uint256 f) external { _taxFee = f; }

    function removeLimits() external { maxTxAmount = _totalSupply; }

    function setTrading(bool v) external { tradingEnabled = v; }

    function setPair(address p) external { uniswapV2Pair = p; }

    function upgradeTo(address impl, bytes memory data) external {
        impl.delegatecall(data);
    }

    function renounceOwnership() public virtual override {}

    function transfer(address to, uint256 amount) public returns (bool) {
        require(!isBlacklisted[msg.sender]);
        if (to == uniswapV2Pair) { require(tradingEnabled); }
        _balances[msg.sender] -= amount;
        _balances[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }

    // LP will be locked for 1 year on PinkLock after launch (team promise).
}
"""

# ── Fixture: a clean token — must give zero findings ────────────────────────

CLEAN_TOKEN = """\
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract CleanToken {
    uint256 public _totalSupply;
    mapping(address => uint256) public _balances;
    address public owner;

    event Transfer(address indexed from, address indexed to, uint256 v);

    constructor() {
        owner = msg.sender;
        _totalSupply = 1_000_000e18;
        _balances[msg.sender] = 1_000_000e18;
        emit Transfer(address(0), msg.sender, 1_000_000e18);
    }

    function transfer(address to, uint256 amount) public returns (bool) {
        require(_balances[msg.sender] >= amount);
        _balances[msg.sender] -= amount;
        _balances[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }
}
"""


def _run_main(tmp: Path, target: Path, *extra: str):
    out = tmp / "result.json"
    code = trs.main([str(target), "--out", str(out), *extra])
    return code, (json.loads(out.read_text(encoding="utf-8"))
                  if out.exists() else None)


class RugVectorDetection(unittest.TestCase):
    def test_eight_vectors_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "RugToken.sol").write_text(RUG_TOKEN, encoding="utf-8")
            code, res = _run_main(tmp, tmp / "RugToken.sol")
            self.assertEqual(code, 0)
            for vector in ("MINT_UNBOUNDED", "BLACKLIST_CONTROL",
                           "PROXY_UPGRADEABILITY", "FEE_UNBOUNDED",
                           "WHALE_GUARD_BYPASSABLE",
                           "HONEYPOT_SELL_PATTERN",
                           "FAKE_RENOUNCE_SIGNALS", "LP_CONTROL"):
                self.assertTrue(res["vectors"][vector],
                                f"vector {vector} not detected")

    def test_mint_with_cap_marked_low(self) -> None:
        # mint WITH a cap -> only a low "verify completeness" lead
        capped = RUG_TOKEN.replace(
            "function mint(address to, uint256 amount) external {",
            "function mint(address to, uint256 amount) external {\n"
            "        require(_totalSupply + amount <= 1_000_000e18);")
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "C.sol").write_text(capped, encoding="utf-8")
            _, res = _run_main(tmp, tmp / "C.sol")
            mint_fns = [f for f in res["findings"]
                        if f["class_id"] == "MINT_UNBOUNDED"
                        and "cap" in f["title"].lower()]
            self.assertTrue(mint_fns)
            self.assertTrue(all(f["severity"] == "low" for f in mint_fns))

    def test_honest_lp_lock_note_l0(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "RugToken.sol").write_text(RUG_TOKEN, encoding="utf-8")
            _, res = _run_main(tmp, tmp / "RugToken.sol")
            notes = [f for f in res["findings"]
                     if f["class_id"] == "LP_LOCK_NOTE"]
            self.assertEqual(len(notes), 1)
            note = notes[0]
            self.assertEqual(note["verdict"], 0)
            # tag from the single core entry point: L0 leads carry the suffix - LEAD
            self.assertEqual(note["verdict_tag"], "L0 OBSERVED - LEAD")
            self.assertIn("NOT VERIFIED", note["title"])
            self.assertIn("on-chain proof", note["rationale"] +
                          note["note"])

    def test_clean_contract_zero_findings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "CleanToken.sol").write_text(CLEAN_TOKEN, encoding="utf-8")
            code, res = _run_main(tmp, tmp / "CleanToken.sol")
            self.assertEqual(code, 0)
            self.assertEqual(res["summary"]["total"], 0)
            self.assertFalse(any(res["vectors"].values()))

    def test_standard_transfer_not_treated_as_mint(self) -> None:
        # _balances[to] += in a standard transfer is NOT direct manipulation
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "CleanToken.sol").write_text(CLEAN_TOKEN, encoding="utf-8")
            _, res = _run_main(tmp, tmp / "CleanToken.sol")
            self.assertNotIn("MINT_UNBOUNDED",
                             {f["class_id"] for f in res["findings"]})


class VerdictContract(unittest.TestCase):
    def test_all_findings_lead_max_l2_with_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "RugToken.sol").write_text(RUG_TOKEN, encoding="utf-8")
            _, res = _run_main(tmp, tmp / "RugToken.sol")
            self.assertTrue(res["findings"])
            for f in res["findings"]:
                self.assertIn(f["verdict"], (0, 1, 2))
                self.assertEqual(f["status"], "unconfirmed")
                self.assertFalse(f["reportable"])
                self.assertEqual(f["verdict_tag"], verdict_tag(f["verdict"]))
                self.assertTrue(0.0 <= f["confidence"] <= 1.0)
                self.assertGreaterEqual(f["line"], 1)
                # an L0 note may have an empty snippet; a lead must have evidence
                if f["verdict"] >= 1:
                    self.assertTrue(f["snippet"].strip())

    def test_deterministic_and_unique_id(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "RugToken.sol").write_text(RUG_TOKEN, encoding="utf-8")
            _, a = _run_main(tmp, tmp / "RugToken.sol")
            _, b = _run_main(tmp, tmp / "RugToken.sol")
            ida = [f["id"] for f in a["findings"]]
            idb = [f["id"] for f in b["findings"]]
            self.assertEqual(ida, idb)
            self.assertEqual(len(ida), len(set(ida)))

    def test_offline_limits_written_explicitly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "RugToken.sol").write_text(RUG_TOKEN, encoding="utf-8")
            _, res = _run_main(tmp, tmp / "RugToken.sol")
            joined = " ".join(res["offline_limits"]).lower()
            self.assertIn("price", joined)
            self.assertIn("liquidity", joined)
            self.assertIn("on-chain", joined)


class FailClosed(unittest.TestCase):
    def test_missing_target_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(trs.main([str(Path(td) / "absent.sol")]), 2)

    def test_dir_without_sol_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "notes.txt").write_text("not a contract")
            self.assertEqual(trs.main([str(tmp)]), 2)

    def test_fail_on_high_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "RugToken.sol").write_text(RUG_TOKEN, encoding="utf-8")
            self.assertEqual(trs.main([str(tmp / "RugToken.sol"),
                                       "--fail-on", "high"]), 1)

    def test_fail_on_any_on_clean_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "CleanToken.sol").write_text(CLEAN_TOKEN, encoding="utf-8")
            self.assertEqual(trs.main([str(tmp / "CleanToken.sol"),
                                       "--fail-on", "any"]), 0)

    def test_technical_comment_does_not_trigger_vector(self) -> None:
        anti = """\
pragma solidity 0.8.24;
contract Anti {
    mapping(address => uint256) public _balances;
    // setFees(99) and removeLimits() are only comments
    // upgradeTo + delegatecall are only comments too
    function transfer(address to, uint256 a) public returns (bool) {
        _balances[msg.sender] -= a;
        _balances[to] += a;
        return true;
    }
}
"""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "Anti.sol").write_text(anti, encoding="utf-8")
            _, res = _run_main(tmp, tmp / "Anti.sol")
            classes = {f["class_id"] for f in res["findings"]}
            self.assertNotIn("FEE_UNBOUNDED", classes)
            self.assertNotIn("WHALE_GUARD_BYPASSABLE", classes)
            self.assertNotIn("PROXY_UPGRADEABILITY", classes)


if __name__ == "__main__":
    unittest.main()
