// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @title FortyXSepoliaGateway
/// @notice Lab gateway for the FORTYX <-> Ethereum Sepolia bridge.
///         Locks native Sepolia ETH in escrow; releases it only when a
///         threshold of registered bridge attesters (secp256k1) have
///         signed the release digest bound to the lock record.
///         TESTNET ONLY. Not audited. Do not deploy to mainnet.
contract FortyXSepoliaGateway {
    struct Lock {
        address sender;
        uint256 amount;
        bytes32 destFortyx;
        bool released;
    }

    address public owner;
    address[] public attesters;
    mapping(address => bool) public isAttester;
    uint256 public threshold;

    uint256 public lockNonce;
    mapping(bytes32 => Lock) public locks;

    event Locked(
        bytes32 indexed lockId,
        address indexed sender,
        uint256 amount,
        bytes32 destFortyx
    );
    event Released(bytes32 indexed lockId, address indexed recipient, uint256 amount);
    event AttestersUpdated(address[] attesters, uint256 threshold);

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    /// @notice Replace the attester set and threshold. This is also the
    ///         recovery path if attester keys are lost: the owner can
    ///         rotate the set, but can never move escrowed funds directly.
    function setAttesters(address[] calldata newAttesters, uint256 newThreshold)
        external
        onlyOwner
    {
        require(newAttesters.length > 0, "empty attester set");
        require(newThreshold > 0 && newThreshold <= newAttesters.length, "bad threshold");
        for (uint256 i = 0; i < attesters.length; i++) {
            isAttester[attesters[i]] = false;
        }
        for (uint256 i = 0; i < newAttesters.length; i++) {
            require(newAttesters[i] != address(0), "zero attester");
            require(!isAttester[newAttesters[i]], "duplicate attester");
            isAttester[newAttesters[i]] = true;
        }
        attesters = newAttesters;
        threshold = newThreshold;
        emit AttestersUpdated(newAttesters, newThreshold);
    }

    function attesterCount() external view returns (uint256) {
        return attesters.length;
    }

    /// @notice Lock native ETH in escrow for minting wETH on FORTYX.
    /// @param destFortyx Identifier of the FORTYX-side recipient
    ///        (keccak256 of the FORTYX address string; opaque to this contract).
    function lock(bytes32 destFortyx) external payable returns (bytes32 lockId) {
        require(msg.value > 0, "zero amount");
        lockId = keccak256(
            abi.encode(block.chainid, address(this), msg.sender, lockNonce)
        );
        lockNonce += 1;
        locks[lockId] = Lock({
            sender: msg.sender,
            amount: msg.value,
            destFortyx: destFortyx,
            released: false
        });
        emit Locked(lockId, msg.sender, msg.value, destFortyx);
    }

    /// @notice The digest attesters sign to authorize a release.
    ///         Binds chain, contract, lock, recipient and amount so a
    ///         signature cannot be replayed elsewhere.
    function releaseDigest(bytes32 lockId, address recipient, uint256 amount)
        public
        view
        returns (bytes32)
    {
        bytes32 inner = keccak256(
            abi.encode(block.chainid, address(this), lockId, recipient, amount)
        );
        return keccak256(
            abi.encodePacked("\x19Ethereum Signed Message:\n32", inner)
        );
    }

    /// @notice Release escrowed ETH back to the original locker once a
    ///         threshold of attesters signed the release digest.
    ///         Recipient and amount come from the lock record, never
    ///         from caller input, so the relayer cannot redirect funds.
    function release(bytes32 lockId, bytes[] calldata signatures) external {
        Lock storage lk = locks[lockId];
        require(lk.amount > 0, "unknown lock");
        require(!lk.released, "already released");
        require(signatures.length >= threshold, "below threshold");

        bytes32 digest = releaseDigest(lockId, lk.sender, lk.amount);
        address[] memory seen = new address[](signatures.length);
        uint256 valid = 0;
        for (uint256 i = 0; i < signatures.length; i++) {
            address signer = _recover(digest, signatures[i]);
            require(signer != address(0), "bad signature");
            require(isAttester[signer], "not attester");
            for (uint256 j = 0; j < valid; j++) {
                require(seen[j] != signer, "duplicate signer");
            }
            seen[valid] = signer;
            valid += 1;
        }
        require(valid >= threshold, "below threshold");

        lk.released = true;
        emit Released(lockId, lk.sender, lk.amount);
        (bool ok, ) = lk.sender.call{value: lk.amount}("");
        require(ok, "transfer failed");
    }

    function _recover(bytes32 digest, bytes calldata sig)
        internal
        pure
        returns (address)
    {
        if (sig.length != 65) return address(0);
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (v < 27) v += 27;
        if (v != 27 && v != 28) return address(0);
        return ecrecover(digest, v, r, s);
    }
}
