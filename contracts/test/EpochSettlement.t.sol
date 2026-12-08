// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {EpochSettlement, IEpochVerifier} from "../src/EpochSettlement.sol";

contract AcceptAll is IEpochVerifier {
    uint256 public expect;
    function setExpect(uint256 e) external { expect = e; }
    function verifyProof(bytes calldata, uint256[1] calldata input) external view {
        require(expect == 0 || input[0] == expect, "proof");
    }
}

/// Settlement rules with a stub verifier (attacks at the contract layer).
contract EpochSettlementTest is Test {
    EpochSettlement s;
    AcceptAll v;
    uint256[] keys;
    address[] signers;

    function setUp() public {
        v = new AcceptAll();
        for (uint256 i = 1; i <= 4; i++) {
            keys.push(i * 1000 + 7);
            signers.push(vm.addr(i * 1000 + 7));
        }
        EpochSettlement.Chain memory g = EpochSettlement.Chain(0, 11, 0, 12, 13, 0, 0);
        s = new EpochSettlement(v, address(this), address(this), signers, 3, g, 21, 22, 23);
    }

    function stmt() internal pure returns (uint256[17] memory x) {
        x[0] = 0; x[1] = 10; x[2] = 11; x[3] = 111; x[4] = 0; x[5] = 16; x[6] = 12; x[7] = 112;
        x[8] = 13; x[9] = 113; x[10] = 0; x[11] = 10; x[12] = 0; x[13] = 2; x[14] = 21; x[15] = 22; x[16] = 23;
    }

    function sign(uint64 e, uint64 h, uint256 n, uint256 acc, uint256 k) internal view returns (bytes[] memory sigs) {
        bytes32 d = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", s.checkpointDigest(e, h, n, acc)));
        // sort signers ascending
        uint256[] memory idx = new uint256[](4);
        for (uint256 i = 0; i < 4; i++) idx[i] = i;
        for (uint256 i = 0; i < 4; i++)
            for (uint256 j = i + 1; j < 4; j++)
                if (signers[idx[j]] < signers[idx[i]]) (idx[i], idx[j]) = (idx[j], idx[i]);
        sigs = new bytes[](k);
        for (uint256 i = 0; i < k; i++) {
            (uint8 vv, bytes32 r, bytes32 ss) = vm.sign(keys[idx[i]], d);
            sigs[i] = abi.encodePacked(r, ss, vv);
        }
    }

    function testAccept() public {
        uint256[17] memory x = stmt();
        s.submitEpoch(x, 500, hex"", sign(1, 500, 10, 111, 3));
        assertEq(s.epoch(), 1);
        (uint256 n, uint256 acc,,,,,) = s.chain();
        assertEq(n, 10);
        assertEq(acc, 111);
    }

    function testGasAccept() public {
        uint256[17] memory x = stmt();
        bytes[] memory sigs = sign(1, 500, 10, 111, 3);
        uint256 g0 = gasleft();
        s.submitEpoch(x, 500, hex"", sigs);
        emit log_named_uint("submitEpoch gas (stub verifier)", g0 - gasleft());
    }

    // T: replay or skip of log ranges
    function testRejectGapOrOverlap() public {
        uint256[17] memory x = stmt();
        x[0] = 1;
        bytes[] memory sigs = sign(1, 500, 10, 111, 3);
        vm.expectRevert(abi.encodeWithSelector(EpochSettlement.StaleStart.selector, 0));
        s.submitEpoch(x, 500, hex"", sigs);
    }

    // T: state rollback (start from an older state root)
    function testRejectStaleState() public {
        uint256[17] memory x = stmt();
        x[8] = 99;
        bytes[] memory sigs = sign(1, 500, 10, 111, 3);
        vm.expectRevert(abi.encodeWithSelector(EpochSettlement.StaleStart.selector, 8));
        s.submitEpoch(x, 500, hex"", sigs);
    }

    // T: proof against an outdated map or registry
    function testRejectStaleMap() public {
        uint256[17] memory x = stmt();
        s.setMap(31, 32);
        bytes[] memory sigs = sign(1, 500, 10, 111, 3);
        vm.expectRevert(abi.encodeWithSelector(EpochSettlement.StaleRoot.selector, 14));
        s.submitEpoch(x, 500, hex"", sigs);
    }

    // T: operator omits records (log root not signed by a quorum)
    function testRejectWithoutQuorum() public {
        uint256[17] memory x = stmt();
        bytes[] memory sigs = sign(1, 500, 10, 111, 2);
        vm.expectRevert(abi.encodeWithSelector(EpochSettlement.NoQuorum.selector, 2, 3));
        s.submitEpoch(x, 500, hex"", sigs);
        // signatures on a different log root do not count
        x[3] = 112;
        sigs = sign(1, 500, 10, 111, 3);
        vm.expectRevert(abi.encodeWithSelector(EpochSettlement.NoQuorum.selector, 0, 3));
        s.submitEpoch(x, 500, hex"", sigs);
    }

    // duplicated signatures do not count twice
    function testRejectDuplicateSignatures() public {
        uint256[17] memory x = stmt();
        bytes[] memory one = sign(1, 500, 10, 111, 1);
        bytes[] memory dup = new bytes[](3);
        dup[0] = one[0]; dup[1] = one[0]; dup[2] = one[0];
        vm.expectRevert(abi.encodeWithSelector(EpochSettlement.NoQuorum.selector, 1, 3));
        s.submitEpoch(x, 500, hex"", dup);
    }

    // the proof is bound to the hash of the full statement
    function testProofBoundToStatement() public {
        uint256[17] memory x = stmt();
        v.setExpect(s.statementHash(x));
        x[13] = 1; // under-report flagged records
        bytes[] memory sigs = sign(1, 500, 10, 111, 3);
        vm.expectRevert(bytes("proof"));
        s.submitEpoch(x, 500, hex"", sigs);
    }
}

/// End to end with the generated verifier and a real epoch (fixtures/epoch.json
/// is written by `epoch -mode run -calldata fixtures`).
contract EpochRealProofTest is Test {
    function testRealEpoch() public {
        string memory path = "fixtures/epoch.json";
        if (!vm.exists(path)) {
            vm.skip(true);
            return;
        }
        string memory j = vm.readFile(path);
        uint256[] memory xs = vm.parseJsonUintArray(j, ".x");
        bytes memory proof = vm.parseJsonBytes(j, ".proof");
        address ver = deployCode("EpochVerifier.sol:Verifier");
        uint256[17] memory x;
        for (uint256 i = 0; i < 17; i++) x[i] = xs[i];
        EpochSettlement.Chain memory g = EpochSettlement.Chain(x[0], x[2], x[4], x[6], x[8], x[10], x[12]);
        address[] memory signers = new address[](1);
        signers[0] = vm.addr(42);
        EpochSettlement s = new EpochSettlement(IEpochVerifier(ver), address(this), address(this), signers, 1, g, x[14], x[15], x[16]);
        bytes32 d = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", s.checkpointDigest(1, 1, x[1], x[3])));
        (uint8 v, bytes32 r, bytes32 ss) = vm.sign(42, d);
        bytes[] memory sigs = new bytes[](1);
        sigs[0] = abi.encodePacked(r, ss, v);
        uint256 g0 = gasleft();
        s.submitEpoch(x, 1, proof, sigs);
        emit log_named_uint("submitEpoch gas (real proof)", g0 - gasleft());
        // a tampered statement is rejected by the verifier
        x[13] += 1;
        vm.expectRevert();
        s.submitEpoch(x, 2, proof, sigs);
    }
}
