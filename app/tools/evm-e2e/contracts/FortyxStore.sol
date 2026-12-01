// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// FORTYX v1.8.0 EVM integration test contract: storage read/write + event.
contract FortyxStore {
    uint256 public value;
    address public lastWriter;
    event ValueChanged(address indexed writer, uint256 oldValue, uint256 newValue);

    constructor(uint256 initial) {
        value = initial;
        lastWriter = msg.sender;
    }

    function set(uint256 newValue) external {
        uint256 old = value;
        value = newValue;
        lastWriter = msg.sender;
        emit ValueChanged(msg.sender, old, newValue);
    }

    function get() external view returns (uint256) {
        return value;
    }

    function fail() external pure {
        revert("FortyxStore: intentional revert");
    }

    function context() external view returns (uint256 number, uint256 timestamp, uint256 chainid, uint256 basefee, address coinbase, uint256 prevrandao, uint256 gaslimit) {
        return (block.number, block.timestamp, block.chainid, block.basefee, block.coinbase, block.prevrandao, block.gaslimit);
    }
}
