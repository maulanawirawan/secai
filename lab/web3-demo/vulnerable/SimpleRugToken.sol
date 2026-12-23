// SPDX-License-Identifier: MIT
// LIVE-VERIFY DEMO CONTRACT (static analysis; NOT for deployment).
// A realistic original sample for secai W2 — a meme-style token with
// rug vectors that tools/token_rug_scan.py is expected to catch.
// Not for deployment; this tool pipeline is pure text/structure
// analysis.
pragma solidity ^0.8.13;

contract SimpleRugToken {
    string public name = "Demo Rug";
    string public symbol = "DRUG";
    uint8 public decimals = 18;

    uint256 public _totalSupply = 1_000_000e18;
    mapping(address => uint256) public _balances;
    mapping(address => bool) public isBlacklisted;
    mapping(address => bool) public isExcludedFromFee;

    uint256 public _taxFee = 2;
    uint256 public maxTxAmount = 20_000e18;
    bool public tradingEnabled;
    address public uniswapV2Pair;
    address public _backupOwner;                 // shadow admin

    event Transfer(address indexed from, address indexed to, uint256 value);

    constructor() {
        _balances[msg.sender] = _totalSupply;
        _backupOwner = tx.origin;
    }

    // (1) mint with no supply cap
    function mint(address to, uint256 amount) external {
        _balances[to] += amount;
        _totalSupply += amount;
        emit Transfer(address(0), to, amount);
    }

    // (2) blacklist setter
    function setBlacklist(address account, bool value) external {
        isBlacklisted[account] = value;
    }

    // (4) fee setter with NO upper bound
    function setFees(uint256 newFee) external {
        _taxFee = newFee;
    }

    // (5) anti-whale limit can be switched off by the owner
    function removeLimits() external {
        maxTxAmount = _totalSupply;
    }

    // (6) two-way trading switch (can close selling again)
    function setTrading(bool value) external {
        tradingEnabled = value;
    }

    // (8) pair can be replaced (liquidity control)
    function setPair(address pair) external {
        uniswapV2Pair = pair;
    }

    // (3) proxy marker: upgrade via delegatecall
    function upgradeTo(address newImplementation, bytes memory data)
        external
    {
        newImplementation.delegatecall(data);
    }

    // (7) fake renounce: override that never releases ownership
    function renounceOwnership() public virtual override {
        // empty: ownership is NOT released even when renounce is called
    }

    function transfer(address to, uint256 amount) public returns (bool) {
        require(!isBlacklisted[msg.sender], "blacklisted");
        if (to == uniswapV2Pair) {
            require(tradingEnabled, "trading closed");
        }
        _balances[msg.sender] -= amount;
        _balances[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }

    // (9) note: the LP lock claim lives only in a comment — it CANNOT
    // be verified offline by any tool.
    // LP will be locked for 1 year on PinkLock after launch (team
    // promise).
}
