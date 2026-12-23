// SPDX-License-Identifier: MIT
// LIVE-VERIFY DEMO CONTRACT (static analysis; NOT for deployment).
// Realistic original example for secai W2 — contains the bad
// patterns that tools/solidity_static_audit.py should catch
// (10 lead classes). Deliberately NOT deployed and not compiled:
// this tool pipeline is pure text/structure analysis.
pragma solidity ^0.7.6;

interface IPriceFeed {
    function latestRoundData()
        external view
        returns (uint80 roundId, int256 answer, uint256 startedAt,
                 uint256 updatedAt, uint80 answeredInRound);
}

interface IRouter {
    function swapExactTokensForETH(
        uint256 amountIn, uint256 amountOutMin, address[] calldata path,
        address to, uint256 deadline)
        external returns (uint256[] memory amounts);
}

contract SimpleVulnerableVault {
    address public owner;
    mapping(address => uint256) public balances;
    IPriceFeed public feed;

    constructor(IPriceFeed _feed) {
        owner = tx.origin;                       // (2) tx.origin as identity
        feed = _feed;
    }

    // (7) public initialization function without any guard
    function initialize(address newOwner) external {
        owner = newOwner;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        // (1) external call BEFORE state update -> reentrancy window
        (bool ok, ) = msg.sender.call{value: amount}("");
        ok;
        balances[msg.sender] -= amount;
    }

    // (7) no guard + (3) send return ignored + drains the shared pool
    function emergencyWithdrawAll() external {
        payable(msg.sender).send(address(this).balance);
        balances[msg.sender] = 0;
    }

    // (4) delegatecall with target taken from a parameter
    function adminExecute(address target, bytes memory data) external {
        target.delegatecall(data);
    }

    // (5) selfdestruct
    function kill() external {
        selfdestruct(payable(owner));
    }

    // (8) oracle without staleness / positive price check
    function collateralValue() external view returns (uint256) {
        (, int256 price, , , ) = feed.latestRoundData();
        return uint256(price) * balances[msg.sender];
    }

    // (9) amountOutMin = 0 (second argument position)
    function exitToEth(address router, address[] memory path) external {
        IRouter(router).swapExactTokensForETH(
            balances[msg.sender], 0, path, msg.sender, block.timestamp + 15);
    }

    // (2) tx.origin used for authorization
    function changeOwner(address next) external {
        require(tx.origin == owner, "not authorized");
        owner = next;
    }
}
