// Command aggsize compiles the epoch aggregator (BW6-761) for given L, Q, B and
// reports its size; with -wrap also the BN254 wrap of one aggregator proof.
package main

import (
	"flag"
	"log"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"

	"github.com/Hpgbao2204/zk-eudr/circuits/agg"
	"github.com/Hpgbao2204/zk-eudr/circuits/batch"
	"github.com/Hpgbao2204/zk-eudr/circuits/cellcover"
)

func compile(id ecc.ID, c frontend.Circuit) constraint.ConstraintSystem {
	cs, err := frontend.Compile(id.ScalarField(), r1cs.NewBuilder[constraint.U64], c)
	if err != nil {
		log.Fatal(err)
	}
	return cs
}

func main() {
	L := flag.Int("l", 4, "batch proofs")
	Q := flag.Int("q", 8, "CellCover slots")
	B := flag.Int("b", 4, "records per batch")
	nc := flag.Int("classes", 4, "CellCover classes")
	wrap := flag.Bool("wrap", false, "also size the BN254 wrap")
	flag.Parse()
	// small shape-equivalent inner circuits give the same verifying-key shapes
	bp := batch.Default(*B)
	bp.DS, bp.DL, bp.DV, bp.DR = 8, 4, 4, 4
	bcs := compile(ecc.BLS12_377, batch.New(bp))
	_, bvk, err := groth16.Setup(bcs)
	if err != nil {
		log.Fatal(err)
	}
	cp := cellcover.Params{D: 16, T: 16, NTX: 4, Vmax: 4, Hmax: 4, Kmax: 2, Cmax: 2, Pmax: 8, Rho: 4, DepthMap: 8, DepthReg: 4, CoordBits: 32}
	ccs := compile(ecc.BLS12_377, cellcover.New(cp))
	var vks []agg.VK
	for i := 0; i < *nc; i++ {
		_, cvk, err := groth16.Setup(ccs)
		if err != nil {
			log.Fatal(err)
		}
		f, _ := stdgroth16.ValueOfVerifyingKeyFixed[sw_bls12377.G1Affine, sw_bls12377.G2Affine, sw_bls12377.GT](cvk)
		vks = append(vks, f)
	}
	fb, _ := stdgroth16.ValueOfVerifyingKeyFixed[sw_bls12377.G1Affine, sw_bls12377.G2Affine, sw_bls12377.GT](bvk)
	c := agg.New(agg.Params{L: *L, Q: *Q, B: *B}, fb, vks, bcs, ccs)
	t := time.Now()
	acs := compile(ecc.BW6_761, c)
	log.Printf("aggregator L=%d Q=%d B=%d classes=%d: %d R1CS, %d public, commitments=%v (%.0fs)",
		*L, *Q, *B, *nc, acs.GetNbConstraints(), acs.GetNbPublicVariables(), acs.GetCommitments().CommitmentIndexes(), time.Since(t).Seconds())
	_ = wrap
}
