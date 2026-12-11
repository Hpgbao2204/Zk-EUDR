// Command listener is the block listener and checkpoint signer of one ledger
// member. It reads the chaincode events of committed (valid) transactions in
// block order, appends each registration to the registration log, keeps the
// incremental log tree, and at every epoch boundary (every -blocks blocks)
// signs the checkpoint (e, h, N, Acc) with each of its signer keys in the
// format the settlement contract checks.
package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"log"
	"math/big"
	"os"
	"os/signal"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	secpecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/hyperledger/fabric-gateway/pkg/client"
	"golang.org/x/crypto/sha3"

	"github.com/Hpgbao2204/zk-eudr/circuits/batch"
	"github.com/Hpgbao2204/zk-eudr/fabapp/internal/conn"
	"github.com/Hpgbao2204/zk-eudr/internal/imt"
	"github.com/Hpgbao2204/zk-eudr/internal/wire"
)

// Entry is one line of the registration log.
type Entry struct {
	N     uint64   `json:"n"`
	Block uint64   `json:"block"`
	Tx    string   `json:"tx"`
	T     int64    `json:"t_ms"` // time the listener saw the commit
	Rec   wire.Rec `json:"rec"`
}

// Checkpoint is a signed epoch boundary.
type Checkpoint struct {
	E    uint64   `json:"e"`
	H    uint64   `json:"h"`
	N    uint64   `json:"n"`
	Acc  string   `json:"acc"`
	Sigs []string `json:"sigs"`
}

func word(v *big.Int) []byte { b := make([]byte, 32); v.FillBytes(b); return b }

// digest matches EpochSettlement.checkpointDigest with the EIP-191 prefix.
func digest(chainID uint64, contract []byte, e, h, n uint64, acc fr.Element) []byte {
	k := sha3.NewLegacyKeccak256()
	k.Write(word(new(big.Int).SetUint64(chainID)))
	var a [32]byte
	copy(a[12:], contract)
	k.Write(a[:])
	for _, v := range []uint64{e, h, n} {
		k.Write(word(new(big.Int).SetUint64(v)))
	}
	var ab big.Int
	acc.BigInt(&ab)
	k.Write(word(&ab))
	d := k.Sum(nil)
	k2 := sha3.NewLegacyKeccak256()
	k2.Write([]byte("\x19Ethereum Signed Message:\n32"))
	k2.Write(d)
	return k2.Sum(nil)
}

func main() {
	tn := flag.String("tn", "", "fabric-samples/test-network directory")
	ep := flag.String("peer", "localhost:7051", "peer gateway endpoint")
	channel := flag.String("channel", "eudr", "channel")
	ccName := flag.String("cc", "zkeudr", "chaincode name")
	logPath := flag.String("log", "data/run/log.jsonl", "registration log (append)")
	ckPath := flag.String("ck", "data/run/checkpoints.jsonl", "checkpoints (append)")
	every := flag.Uint64("blocks", 10, "blocks per epoch (at most)")
	maxRec := flag.Int("maxrec", 0, "records per epoch at most (L*B of the aggregator; 0 = no limit)")
	maxPlots := flag.Int("maxplots", 0, "plot records per epoch at most (Q of the aggregator; 0 = no limit)")
	signerHex := flag.String("signers", "", "comma-free list of 32-byte hex secp256k1 keys, concatenated")
	chainID := flag.Uint64("chainid", 31337, "settlement chain id")
	contract := flag.String("contract", "", "settlement contract address (hex)")
	nuHex := flag.String("nu", "", "current nu (plot record hash)")
	flag.Parse()
	nu, err := wire.P(*nuHex)
	if err != nil {
		log.Fatal(err)
	}
	caddr, _ := hex.DecodeString(trim(*contract))
	var keys []*secp256k1.PrivateKey
	raw, _ := hex.DecodeString(trim(*signerHex))
	for i := 0; i+32 <= len(raw); i += 32 {
		keys = append(keys, secp256k1.PrivKeyFromBytes(raw[i:i+32]))
	}
	gw, cc, err := conn.Open(*tn, *ep)
	if err != nil {
		log.Fatal(err)
	}
	defer cc.Close()
	defer gw.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	events, err := gw.GetNetwork(*channel).ChaincodeEvents(ctx, *ccName, client.WithStartBlock(0))
	if err != nil {
		log.Fatal(err)
	}
	lf, err := os.Create(*logPath)
	if err != nil {
		log.Fatal(err)
	}
	cf, err := os.Create(*ckPath)
	if err != nil {
		log.Fatal(err)
	}
	lw, cw := bufio.NewWriter(lf), bufio.NewWriter(cf)
	tree := imt.New(batch.Default(1).DL)
	bp := batch.Default(1)
	var epoch, lastBlock uint64
	sign := func(h uint64) {
		epoch++
		ck := Checkpoint{E: epoch, H: h, N: tree.N, Acc: wire.F(tree.Root())}
		d := digest(*chainID, caddr, epoch, h, tree.N, tree.Root())
		for _, k := range keys {
			sig := secpecdsa.SignCompact(k, d, false) // [v | r | s], v = 27 + recid
			ck.Sigs = append(ck.Sigs, wire.H(append(sig[1:], sig[0])))
		}
		b, _ := json.Marshal(ck)
		cw.Write(append(b, '\n'))
		cw.Flush()
		log.Printf("checkpoint e=%d h=%d N=%d", epoch, h, tree.N)
	}
	// Records are buffered per block: an epoch ends at a block boundary, before
	// the block that would exceed the aggregator capacity, or every -blocks
	// blocks; a single block that exceeds the capacity is cut between records.
	type item struct {
		e Entry
		r *batch.Record
	}
	var buf []item
	var cur, flushed uint64
	since, plots := 0, 0
	flush := func() {
		if len(buf) == 0 {
			return
		}
		np := 0
		for _, it := range buf {
			if it.r.Kind == batch.KindPlot {
				np++
			}
		}
		if since > 0 && ((*maxRec > 0 && since+len(buf) > *maxRec) || (*maxPlots > 0 && plots+np > *maxPlots)) {
			sign(flushed)
			since, plots = 0, 0
		}
		for _, it := range buf {
			// A block larger than the remaining capacity is cut inside the
			// block: the checkpoint names the log length N, so an epoch may end
			// between two records of block h.
			isPlot := 0
			if it.r.Kind == batch.KindPlot {
				isPlot = 1
			}
			if since > 0 && ((*maxRec > 0 && since+1 > *maxRec) || (*maxPlots > 0 && plots+isPlot > *maxPlots)) {
				sign(cur)
				since, plots = 0, 0
			}
			it.e.N = tree.N
			tree.Append(bp.Hash(it.r, nu))
			b, _ := json.Marshal(it.e)
			lw.Write(append(b, '\n'))
			since++
			plots += isPlot
		}
		lw.Flush()
		flushed = cur
		buf = buf[:0]
	}
	for ev := range events {
		if ev.BlockNumber != cur {
			flush()
			cur = ev.BlockNumber
			if since > 0 && cur/(*every) > flushed/(*every) {
				sign(flushed)
				since, plots = 0, 0
			}
		}
		lastBlock = ev.BlockNumber
		if ev.EventName != "rec" {
			continue
		}
		var w wire.Rec
		if err := json.Unmarshal(ev.Payload, &w); err != nil {
			log.Printf("skip tx %s: %v", ev.TransactionID, err)
			continue
		}
		r, err := w.ToBatch()
		if err != nil {
			log.Printf("skip tx %s: %v", ev.TransactionID, err)
			continue
		}
		buf = append(buf, item{Entry{Block: ev.BlockNumber, Tx: ev.TransactionID, T: time.Now().UnixMilli(), Rec: w}, r})
	}
	_ = lastBlock
}

func trim(s string) string {
	if len(s) > 1 && s[:2] == "0x" {
		return s[2:]
	}
	return s
}
