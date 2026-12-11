// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {EpochSettlement, IEpochVerifier} from "../src/EpochSettlement.sol";
import {PerLotSettlement, SignedCheckpoint} from "../src/Baselines.sol";

contract Stub is IEpochVerifier {
    function verifyProof(bytes calldata, uint256[1] calldata) external pure {}
}

/// RQ4 settlement baselines with the same record mix, verifier and storage rules.
/// Gas is execution gas measured with gasleft plus the intrinsic cost of the
/// transaction (21000 + calldata), so it is comparable with receipt gas.
/// The real verifier is the one exported for the epoch wrap: a lot proof with one
/// public input costs the same to verify, so the per-lot baseline uses its gas.
/// Run: forge test --match-contract SettlementBaselines -vv
contract SettlementBaselines is Test {
    uint256 constant LOTS = 10; // ~9.7 lots per epoch in the RQ4 run
    uint256 constant K = 3;     // checkpoint quorum

    function calldataGas(bytes memory data) internal pure returns (uint256 g) {
        g = 21000;
        for (uint256 i = 0; i < data.length; i++) g += data[i] == 0 ? 4 : 16;
    }

    function sorted(uint256[] memory keys) internal pure returns (uint256[] memory) {
        for (uint256 i = 0; i < keys.length; i++)
            for (uint256 j = i + 1; j < keys.length; j++)
                if (vm.addr(keys[j]) < vm.addr(keys[i])) (keys[i], keys[j]) = (keys[j], keys[i]);
        return keys;
    }

    function signers(uint256[] memory keys) internal pure returns (address[] memory a) {
        a = new address[](keys.length);
        for (uint256 i = 0; i < keys.length; i++) a[i] = vm.addr(keys[i]);
    }

    function quorumKeys() internal pure returns (uint256[] memory keys) {
        keys = new uint256[](4);
        for (uint256 i = 0; i < 4; i++) keys[i] = (i + 1) * 1000 + 7;
        keys = sorted(keys);
    }

    function sigsFor(bytes32 d, uint256[] memory keys, uint256 k) internal pure returns (bytes[] memory sigs) {
        bytes32 h = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", d));
        sigs = new bytes[](k);
        for (uint256 i = 0; i < k; i++) {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(keys[i], h);
            sigs[i] = abi.encodePacked(r, s, v);
        }
    }

    /// Gas of one call to the real verifier on the fixture proof, or 0 without fixtures.
    function realVerifyGas() internal returns (uint256 g, bytes memory proof, uint256 input, bool ok) {
        string memory path = "fixtures/epoch.json";
        if (!vm.exists(path)) return (0, "", 0, false);
        string memory j = vm.readFile(path);
        uint256[] memory xs = vm.parseJsonUintArray(j, ".x");
        proof = vm.parseJsonBytes(j, ".proof");
        uint256[17] memory x;
        for (uint256 i = 0; i < 17; i++) x[i] = xs[i];
        input = uint256(sha256(abi.encodePacked(x))) & ((uint256(1) << 248) - 1);
        IEpochVerifier ver = IEpochVerifier(deployCode("EpochVerifier.sol:Verifier"));
        uint256 g0 = gasleft();
        ver.verifyProof(proof, [input]);
        g = g0 - gasleft();
        ok = true;
    }

    function testBaselines() public {
        (uint256 gv, bytes memory proof, , bool real) = realVerifyGas();
        if (!real) {
            proof = new bytes(256);
            for (uint256 i = 0; i < 256; i++) proof[i] = bytes1(uint8(i + 1));
        }
        uint256[] memory keys = quorumKeys();

        // (a) one proof per lot, stub verifier + measured real verification cost
        PerLotSettlement pl = new PerLotSettlement(new Stub(), 22, 23);
        uint256 perLotTotal = 0;
        for (uint256 i = 0; i < LOTS; i++) {
            bytes memory cd = abi.encodeCall(PerLotSettlement.submitLot, (1000 + i, i % 2, proof));
            uint256 g0 = gasleft();
            pl.submitLot(1000 + i, i % 2, proof);
            perLotTotal += (g0 - gasleft()) + gv + calldataGas(cd);
        }

        // (b) signed checkpoint, no proof
        SignedCheckpoint sc = new SignedCheckpoint(signers(keys), K);
        bytes[] memory sigs = sigsFor(sc.digest(1, 32, 111, 112), keys, K);
        bytes memory cdc = abi.encodeCall(SignedCheckpoint.submit, (32, 111, 112, sigs));
        uint256 g1 = gasleft();
        sc.submit(32, 111, 112, sigs);
        uint256 ckTotal = (g1 - gasleft()) + calldataGas(cdc);

        // (c) ZK-EUDR epoch: same quorum, stub verifier + measured real verification
        EpochSettlement.Chain memory gen = EpochSettlement.Chain(0, 11, 0, 12, 13, 0, 0);
        EpochSettlement es = new EpochSettlement(new Stub(), address(this), address(this), signers(keys), K, gen, 21, 22, 23);
        uint256[17] memory x;
        x[1] = 32; x[2] = 11; x[3] = 111; x[5] = 40; x[6] = 12; x[7] = 112; x[8] = 13; x[9] = 113;
        x[11] = 32; x[13] = 5; x[14] = 21; x[15] = 22; x[16] = 23;
        bytes[] memory sigs2 = sigsFor(es.checkpointDigest(1, 500, 32, 111), keys, K);
        bytes memory cde = abi.encodeCall(EpochSettlement.submitEpoch, (x, uint64(500), proof, sigs2));
        uint256 g2 = gasleft();
        es.submitEpoch(x, 500, proof, sigs2);
        uint256 epTotal = (g2 - gasleft()) + gv + calldataGas(cde);

        emit log_named_uint("real verifier gas (0 = no fixture)", gv);
        emit log_named_uint("per-lot proofs, total for LOTS lots", perLotTotal);
        emit log_named_uint("per-lot proofs, per lot", perLotTotal / LOTS);
        emit log_named_uint("signed checkpoint, per epoch", ckTotal);
        emit log_named_uint("ZK-EUDR epoch (k=3), per epoch", epTotal);
        emit log_named_uint("ZK-EUDR epoch (k=3), per lot", epTotal / LOTS);
    }
}
