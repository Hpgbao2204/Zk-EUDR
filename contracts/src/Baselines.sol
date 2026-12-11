// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IEpochVerifier} from "./EpochSettlement.sol";

/// Baselines for the settlement-cost comparison in RQ4 (not part of ZK-EUDR).

/// One proof per lot: the verifier checks a lot proof whose public input binds
/// the lot reference, its verdict and the current roots; the verdict is stored.
contract PerLotSettlement {
    IEpochVerifier public immutable verifier;
    uint256 public rmap;
    uint256 public rreg;
    mapping(uint256 => uint256) public verdict; // lot ref -> 1 (flag) or 2 (pass)

    error Duplicate();

    constructor(IEpochVerifier v, uint256 rmap_, uint256 rreg_) {
        verifier = v;
        rmap = rmap_;
        rreg = rreg_;
    }

    function lotInput(uint256 lotRef, uint256 b) public view returns (uint256) {
        return uint256(sha256(abi.encodePacked(lotRef, b, rmap, rreg))) & ((uint256(1) << 248) - 1);
    }

    function submitLot(uint256 lotRef, uint256 b, bytes calldata proof) external {
        if (verdict[lotRef] != 0) revert Duplicate();
        verifier.verifyProof(proof, [lotInput(lotRef, b)]);
        verdict[lotRef] = b + 1;
    }
}

/// Signed checkpoint without a proof: a quorum signs the log root and the verdict
/// root, and verifiers check verdict openings off chain against the stored root.
/// Soundness of verdicts then rests on the signers, not on a proof.
contract SignedCheckpoint {
    mapping(address => bool) public isSigner;
    uint256 public immutable quorum;
    uint64 public epoch;
    uint256 public n;
    uint256 public acc;
    uint256 public vroot;

    error NoQuorum(uint256 valid, uint256 needed);
    error BadRange();

    constructor(address[] memory signers, uint256 quorum_) {
        for (uint256 i = 0; i < signers.length; i++) isSigner[signers[i]] = true;
        quorum = quorum_;
    }

    function digest(uint64 e, uint256 n1, uint256 acc1, uint256 v1) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), e, n1, acc1, v1));
    }

    function submit(uint256 n1, uint256 acc1, uint256 v1, bytes[] calldata sigs) external {
        if (n1 < n) revert BadRange();
        uint64 e = epoch + 1;
        bytes32 h = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest(e, n1, acc1, v1)));
        address last = address(0);
        uint256 valid = 0;
        for (uint256 i = 0; i < sigs.length; i++) {
            bytes calldata sig = sigs[i];
            if (sig.length != 65) continue;
            address a = ecrecover(h, uint8(sig[64]), bytes32(sig[0:32]), bytes32(sig[32:64]));
            if (a <= last) continue;
            last = a;
            if (isSigner[a]) valid++;
        }
        if (valid < quorum) revert NoQuorum(valid, quorum);
        epoch = e;
        n = n1;
        acc = acc1;
        vroot = v1;
    }
}
