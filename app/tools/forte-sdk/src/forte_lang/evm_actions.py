"""Opt-in owner-only EVM entry points for supported chain system contracts."""

ARC_USDC = "0x3600000000000000000000000000000000000000"
CORE_WRITER = "0x3333333333333333333333333333333333333333"

ARC = """
    modifier forte_arc_owner() {
        require(block.chainid == 5042 || block.chainid == 5042002, "Arc chain required");
        require(msg.sender == forte_owner, "FORTE owner-only");
        _;
    }

    function arc_send_native_usdc(address recipient, uint64 amount6)
        external payable forte_arc_owner
    {
        require(recipient != address(0) && recipient != address(this) && amount6 != 0);
        uint256 amount18 = uint256(amount6) * 1e12;
        require(msg.value == amount18, "incorrect native USDC value");
        (bool ok,) = recipient.call{value: amount18}("");
        require(ok, "native USDC transfer failed");
    }

    function arc_transfer_usdc(address recipient, uint64 amount6) external forte_arc_owner {
        require(recipient != address(0) && recipient != address(this) && amount6 != 0);
        require(IForteUsdc(USDC).transfer(recipient, amount6), "USDC transfer failed");
    }

    function arc_transfer_from_usdc(address recipient, uint64 amount6) external forte_arc_owner {
        require(recipient != address(0) && recipient != address(this) && amount6 != 0);
        require(IForteUsdc(USDC).transferFrom(msg.sender, recipient, amount6), "USDC transferFrom failed");
    }

    function arc_usdc_balance(address account) external view returns (uint256) {
        require(block.chainid == 5042 || block.chainid == 5042002, "Arc chain required");
        return IForteUsdc(USDC).balanceOf(account);
    }
"""

HYPER = """
    event ForteOrderSubmitted(uint32 indexed asset, uint128 indexed cloid, bytes32 actionHash);

    event ForteCancelSubmitted(uint32 indexed asset, uint128 indexed cloid, bytes32 actionHash);

    modifier forte_hyper_owner() {
        require(block.chainid == 999 || block.chainid == 998, "HyperEVM chain required");
        require(msg.sender == forte_owner, "FORTE owner-only");
        _;
    }

    function hyper_limit_order(uint32 asset, bool isBuy, uint64 price8, uint64 size8,
                               bool reduceOnly, uint8 tif, uint128 cloid)
        external forte_hyper_owner
    {
        require(price8 != 0 && size8 != 0 && tif >= 1 && tif <= 3 && cloid != 0, "invalid order");
        bytes memory action = abi.encodePacked(hex"01000001",
            abi.encode(asset, isBuy, price8, size8, reduceOnly, tif, cloid));
        IForteCoreWriter(CORE_WRITER).sendRawAction(action);
        emit ForteOrderSubmitted(asset, cloid, keccak256(action));
    }

    function hyper_cancel_by_cloid(uint32 asset, uint128 cloid) external forte_hyper_owner {
        require(cloid != 0, "invalid cloid");
        bytes memory action = abi.encodePacked(hex"0100000b", abi.encode(asset, cloid));
        IForteCoreWriter(CORE_WRITER).sendRawAction(action);
        emit ForteCancelSubmitted(asset, cloid, keccak256(action));
    }
"""


def action_source(target):
    if target == "arc":
        interface = """interface IForteUsdc {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}"""
        return interface, f"    address private constant USDC = {ARC_USDC};\n" + ARC
    interface = "interface IForteCoreWriter { function sendRawAction(bytes calldata data) external; }"
    return interface, f"    address private constant CORE_WRITER = {CORE_WRITER};\n" + HYPER
