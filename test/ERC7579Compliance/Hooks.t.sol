// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.0;

import "./ModuleManagement.t.sol";
import { ModeLib } from "src/lib/ModeLib.sol";
import "forge-std/console2.sol";

interface MockFn {
    function fallbackFn(bytes32 value) external returns (bytes32);
}

contract HookTest is BaseTest, MockFn {
    uint256 preCheckCalled;
    uint256 postCheckCalled;
    bool _rejectPostCheck;
    bytes _data;
    address _caller;

    modifier requireHookCalled(uint256 expected) {
        preCheckCalled = 0;
        postCheckCalled = 0;
        _;
        assertEq(preCheckCalled, expected, "preCheckCalled");
        assertEq(postCheckCalled, expected, "postCheckCalled");
    }

    function fallbackFn(bytes32 value) external returns (bytes32) {
        return value;
    }

    function onInstall(bytes calldata data) public virtual override {
        assertEq(_data, data);
        assertEq(msg.sender, address(account));
    }

    function onUninstall(bytes calldata data) public override {
        assertEq(_data, data);
        assertEq(msg.sender, address(account));
    }

    function preCheck(
        address msgSender,
        uint256 msgValue,
        bytes calldata msgData
    )
        external
        override
        returns (bytes memory hookData)
    {
        preCheckCalled++;
        assertEq(msgSender, address(_caller));
        console2.log("preCheck");

        return hex"beef";
    }

    function postCheck(bytes calldata hookData) external virtual override {
        require(!_rejectPostCheck);
        postCheckCalled++;
        assertEq(hookData, hex"beef");
    }

    function setUp() public virtual override {
        super.setUp();
    }

    function test_WhenExecutingVia4337() external requireHookCalled(1) {
        _data = hex"4141414141414141";
        _caller = address(entrypoint);
        vm.startPrank(address(entrypoint));

        account.installModule(4, SELF, _data);

        bytes memory setValueOnTarget = abi.encodeCall(MockTarget.set, 1337);
        account.execute(
            ModeLib.encodeSimpleSingle(),
            ExecutionLib.encodeSingle(address(target), uint256(0), setValueOnTarget)
        );
        vm.stopPrank();
    }

    function test_WhenExecutingViaModule() external requireHookCalled(1) {
        _data = hex"4141414141414141";
        _caller = address(this);
        vm.startPrank(address(entrypoint));
        // installing this test as an executor
        account.installModule(2, SELF, _data);
        account.installModule(4, SELF, _data);

        vm.stopPrank();

        bytes memory setValueOnTarget = abi.encodeCall(MockTarget.set, 1337);
        account.executeFromExecutor(
            ModeLib.encodeSimpleSingle(),
            ExecutionLib.encodeSingle(address(target), uint256(0), setValueOnTarget)
        );
    }

    function test_WhenUsingFallbacks() external requireHookCalled(1) {
        // It should execute hook
        _data = hex"4141414141414141";
        _caller = address(this);
        vm.startPrank(address(entrypoint));
        // installing fallback
        account.installModule(3, SELF, abi.encode(this.fallbackFn.selector, CALLTYPE_SINGLE, _data));

        account.installModule(4, SELF, _data);
        vm.stopPrank();

        bytes32 val = bytes32(bytes(hex"414141414141"));
        // calling fallback
        bytes32 ret = MockFn(address(account)).fallbackFn(val);
        assertEq(ret, val);
    }

    function test_WhenReceivingERC721() external requireHookCalled(1) {
        _callDefaultCallback(
            abi.encodeWithSignature(
                "onERC721Received(address,address,uint256,bytes)", SELF, SELF, 1, ""
            )
        );
    }

    function test_WhenReceivingERC1155() external requireHookCalled(1) {
        _callDefaultCallback(
            abi.encodeWithSignature(
                "onERC1155Received(address,address,uint256,uint256,bytes)", SELF, SELF, 1, 1, ""
            )
        );
    }

    function test_WhenReceivingERC1155Batch() external requireHookCalled(1) {
        _callDefaultCallback(
            abi.encodeWithSignature(
                "onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)",
                SELF,
                SELF,
                new uint256[](2),
                new uint256[](2),
                ""
            )
        );
    }

    function testFuzz_DefaultCallbackCompletesOnlyWithBothChecks(
        uint256 callback,
        bytes calldata args,
        bool rejectPostCheck
    )
        external
    {
        bytes4[3] memory selectors = [bytes4(0x150b7a02), bytes4(0xf23a6e61), bytes4(0xbc197c81)];
        bytes memory callData = bytes.concat(selectors[callback % 3], args);
        _data = hex"4141414141414141";
        _caller = address(this);
        vm.prank(address(entrypoint));
        account.installModule(4, SELF, _data);

        _rejectPostCheck = rejectPostCheck;
        (bool success,) = address(account).call(callData);

        uint256 expected = rejectPostCheck ? 0 : 1;
        assertEq(success, !rejectPostCheck);
        assertEq(preCheckCalled, expected);
        assertEq(postCheckCalled, expected);
    }

    function _callDefaultCallback(bytes memory callData) internal {
        _data = hex"4141414141414141";
        _caller = address(this);
        vm.prank(address(entrypoint));
        account.installModule(4, SELF, _data);

        (bool success, bytes memory returnData) = address(account).call(callData);
        assertTrue(success);
        assertEq(returnData, bytes.concat(bytes4(callData), bytes28(0)));
    }

    function test_WhenInstallingModule() external requireHookCalled(1) {
        // It should execute hook
        _data = hex"4141414141414141";
        _caller = address(entrypoint);
        vm.startPrank(address(entrypoint));
        account.installModule(4, SELF, _data);

        // installing fallback
        account.installModule(2, SELF, _data);
        vm.stopPrank();
    }

    function test_WhenHookReverts() external {
        // It should revert execution
    }
}
