// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {EpochSettlement, IEpochVerifier} from "../src/EpochSettlement.sol";

/// Cross-epoch harvest-to-lot replay with real proofs across a map update
/// (fixtures written by `epoch -mode replay -calldata contracts/fixtures`):
/// epoch 1 settles under map v1 with one flagged harvest, the map authority
/// publishes v2, and epoch 2 settles with the late plot proof, a flagged harvest
/// of the plot not re-proved under v2, a passing lot from the earlier passing
/// harvest and a flagged lot from the earlier flagged harvest.
contract ReplayTest is Test {
    function load(string memory path) internal view returns (uint256[17] memory x, bytes memory proof) {
        string memory j = vm.readFile(path);
        uint256[] memory xs = vm.parseJsonUintArray(j, ".x");
        proof = vm.parseJsonBytes(j, ".proof");
        for (uint256 i = 0; i < 17; i++) x[i] = xs[i];
    }

    function sig1(EpochSettlement s, uint64 e, uint64 h, uint256 n, uint256 acc) internal view returns (bytes[] memory sigs) {
        bytes32 d = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", s.checkpointDigest(e, h, n, acc)));
        (uint8 v, bytes32 r, bytes32 ss) = vm.sign(42, d);
        sigs = new bytes[](1);
        sigs[0] = abi.encodePacked(r, ss, v);
    }

    function testReplayAcrossMapUpdate() public {
        if (!vm.exists("fixtures/replay1.json") || !vm.exists("fixtures/replay2.json")) {
            vm.skip(true);
            return;
        }
        (uint256[17] memory x1, bytes memory p1) = load("fixtures/replay1.json");
        (uint256[17] memory x2, bytes memory p2) = load("fixtures/replay2.json");
        address ver = deployCode("EpochVerifier.sol:Verifier");
        address[] memory signers = new address[](1);
        signers[0] = vm.addr(42);
        EpochSettlement.Chain memory g = EpochSettlement.Chain(x1[0], x1[2], x1[4], x1[6], x1[8], x1[10], x1[12]);
        EpochSettlement s = new EpochSettlement(IEpochVerifier(ver), address(this), address(this), signers, 1, g, x1[14], x1[15], x1[16]);

        s.submitEpoch(x1, 1, p1, sig1(s, 1, 1, x1[1], x1[3]));
        assertEq(x1[11] - x1[10], 3, "epoch 1 records");
        assertEq(x1[13] - x1[12], 1, "epoch 1 flagged");

        // epoch 2 is rejected under the old map, accepted after the update
        bytes[] memory sg2 = sig1(s, 2, 2, x2[1], x2[3]);
        vm.expectRevert();
        s.submitEpoch(x2, 2, p2, sg2);
        s.setMap(x2[14], x2[15]);
        s.submitEpoch(x2, 2, p2, sg2);
        assertEq(s.epoch(), 2);
        assertEq(x2[11] - x2[10], 4, "epoch 2 records");
        assertEq(x2[13] - x2[12], 2, "epoch 2 flagged");
        // a replay of epoch 2 is rejected (signatures built before expectRevert,
        // which applies to the next external call)
        bytes[] memory sg3 = sig1(s, 3, 3, x2[1], x2[3]);
        vm.expectRevert();
        s.submitEpoch(x2, 3, p2, sg3);
    }
}
