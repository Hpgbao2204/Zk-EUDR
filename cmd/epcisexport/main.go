// Command epcisexport maps ZK-EUDR records of a prepared area to the two
// formats an operator already uses: GS1 EPCIS 2.0 JSON-LD events (harvest,
// lot, shipment, verdict check) and the TRACES DDS submission (SubmitDdsRequest,
// due-diligence-statement v4). Plot geometry goes only into the DDS, which the
// operator files with the authority; the EPCIS events carry commitments,
// nullifiers and ledger positions. Run it on a synthetic area for a public sample.
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"flag"
	"fmt"
	"log"
	"math/rand"
	"os"
	"path/filepath"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bls12-377/fr"

	"github.com/Hpgbao2204/zk-eudr/circuits/batch"
	"github.com/Hpgbao2204/zk-eudr/circuits/cellcover"
	"github.com/Hpgbao2204/zk-eudr/internal/dataset"
	"github.com/Hpgbao2204/zk-eudr/internal/geom"
	"github.com/Hpgbao2204/zk-eudr/internal/p2"
	"github.com/Hpgbao2204/zk-eudr/internal/wire"
)

const (
	cellsPerDeg = 12000
	gs1Ctx      = "https://ref.gs1.org/standards/epcis/epcis-context.jsonld"
	zkNS        = "https://w3id.org/zk-eudr/voc#"
	company     = "0614141" // GS1 example company prefix
)

type obj = map[string]any

func hx(e fr.Element) string { return wire.F(e) }

func lonlat(x, y, lon0, lat0 float64) [2]float64 {
	d := float64(cellcover.AreaD) * cellsPerDeg
	return [2]float64{lon0 + x/d, lat0 - y/d}
}

// DDS XML (TRACES EUDRDueDiligenceStatementServiceV4)
type goodsMeasure struct {
	NetWeight string `xml:"common:netWeight"`
}
type descriptors struct {
	Desc  string       `xml:"common:descriptionOfGoods"`
	Goods goodsMeasure `xml:"common:goodsMeasure"`
}
type producer struct {
	Position int64  `xml:"dds:position"`
	Country  string `xml:"dds:country"`
	Name     string `xml:"dds:name"`
	Geo      string `xml:"dds:geometryGeojson"`
}
type commodity struct {
	Position  int64       `xml:"dds:position"`
	Desc      descriptors `xml:"dds:descriptors"`
	HS        string      `xml:"dds:hsHeading"`
	Producers []producer  `xml:"dds:producers"`
}
type statement struct {
	Ref          string      `xml:"dds:internalReferenceNumber"`
	Activity     string      `xml:"dds:activityType"`
	Country      string      `xml:"dds:countryOfActivity"`
	Comment      string      `xml:"dds:comment"`
	Commodities  []commodity `xml:"dds:commodities"`
	Confidential bool        `xml:"dds:geoLocationConfidential"`
}
type submit struct {
	XMLName   xml.Name  `xml:"dds:SubmitDdsRequest"`
	NsDds     string    `xml:"xmlns:dds,attr"`
	NsCommon  string    `xml:"xmlns:common,attr"`
	Role      string    `xml:"dds:operatorRole"`
	Statement statement `xml:"dds:statement"`
}

func main() {
	area := flag.String("area", "", "prepared area")
	n := flag.Int("n", 200, "plots")
	lotSize := flag.Int("lot", 4, "harvests per lot")
	lon0 := flag.Float64("lon0", -55.0, "west edge of the area (deg)")
	lat0 := flag.Float64("lat0", -12.0, "north edge of the area (deg)")
	kappa := flag.Int64("kappa", 0, "forest tolerance")
	out := flag.String("out", "", "output dir")
	seed := flag.Int64("seed", 1, "seed")
	flag.Parse()
	m, err := dataset.LoadMap(*area)
	if err != nil {
		log.Fatal(err)
	}
	plots, err := dataset.LoadPlots(*area, 0)
	if err != nil {
		log.Fatal(err)
	}
	os.MkdirAll(filepath.Join(*out, "dds"), 0o755)
	rng := rand.New(rand.NewSource(*seed))
	bp := batch.Default(8)
	coop := batch.NewKey()
	pol := geom.Policy{Kappa: *kappa, KappaL: -1}
	t0 := time.Date(2027, 3, 1, 8, 0, 0, 0, time.FixedZone("BRT", -3*3600))
	var events []obj
	type harv struct {
		idx  int
		cm   fr.Element
		nf   fr.Element
		w    int64
		poly geom.Poly
		ha   float64
		pass bool
	}
	var pending []harv
	nPass, nFlag, nLots, nDDS, logIdx := 0, 0, 0, 0, 0
	ev := func(e obj, dt time.Duration) obj {
		ts := t0.Add(dt)
		e["eventTime"] = ts.Format(time.RFC3339)
		e["eventTimeZoneOffset"] = "-03:00"
		return e
	}
	clock := time.Duration(0)
	flush := func() {
		if len(pending) == 0 {
			return
		}
		nLots++
		lot := fmt.Sprintf("L%05d", nLots)
		var in []obj
		var prods []producer
		var q int64
		for i, h := range pending {
			in = append(in, obj{"epcClass": fmt.Sprintf("urn:epc:class:lgtin:%s.0000001.H%05d", company, h.idx), "quantity": h.w, "uom": "KGM"})
			q += h.w
			// GeoJSON polygon, lon/lat with 6+ decimals, closed ring
			var ring [][2]float64
			for _, v := range h.poly {
				ring = append(ring, lonlat(float64(v.X), float64(v.Y), *lon0, *lat0))
			}
			ring = append(ring, ring[0])
			gj, _ := json.Marshal(obj{"type": "FeatureCollection", "features": []obj{{"type": "Feature",
				"properties": obj{"ProducerName": fmt.Sprintf("Producer %d", h.idx), "ProducerCountry": "BR", "Area": fmt.Sprintf("%.4f", h.ha)},
				"geometry":   obj{"type": "Polygon", "coordinates": [][][2]float64{ring}}}}})
			prods = append(prods, producer{Position: int64(i + 1), Country: "BR", Name: fmt.Sprintf("Producer %d", h.idx), Geo: base64.StdEncoding.EncodeToString(gj)})
		}
		ddsRef := fmt.Sprintf("ZKEUDR-%s", lot)
		ddsF := p2.Hash(p2.E(5), p2.E(int64(nLots)))
		lotRec := &batch.Record{Kind: batch.KindLot, Dds: ddsF, QLot: q, Signer: coop}
		for _, h := range pending {
			lotRec.In = append(lotRec.In, batch.Input{Nf: h.nf, Q: h.w})
		}
		lotHash := bp.Hash(lotRec, fr.Element{})
		lotLog := logIdx
		logIdx++
		lotClass := fmt.Sprintf("urn:epc:class:lgtin:%s.0000002.%s", company, lot)
		clock += 2 * time.Hour
		events = append(events, ev(obj{"type": "TransformationEvent", "eventID": fmt.Sprintf("ni:///sha-256;%s?ver=CBV2.0", sum(lot+"T")),
			"inputQuantityList": in, "outputQuantityList": []obj{{"epcClass": lotClass, "quantity": q, "uom": "KGM"}},
			"bizStep": "commissioning", "disposition": "active",
			"readPoint":   obj{"id": fmt.Sprintf("urn:epc:id:sgln:%s.00001.0", company)},
			"ilmd":        obj{"zk:lotRecord": hx(lotHash), "zk:ddsField": hx(ddsF)},
			"zk:logIndex": lotLog}, clock))
		clock += 24 * time.Hour
		events = append(events, ev(obj{"type": "ObjectEvent", "eventID": fmt.Sprintf("ni:///sha-256;%s?ver=CBV2.0", sum(lot+"S")), "action": "OBSERVE",
			"quantityList": []obj{{"epcClass": lotClass, "quantity": q, "uom": "KGM"}},
			"bizStep":      "shipping", "disposition": "in_transit",
			"readPoint":          obj{"id": fmt.Sprintf("urn:epc:id:sgln:%s.00001.0", company)},
			"bizTransactionList": []obj{{"type": zkNS + "dds", "bizTransaction": "urn:zk-eudr:dds:" + ddsRef}}}, clock))
		events = append(events, ev(obj{"type": "ObjectEvent", "eventID": fmt.Sprintf("ni:///sha-256;%s?ver=CBV2.0", sum(lot+"I")), "action": "OBSERVE",
			"quantityList": []obj{{"epcClass": lotClass, "quantity": q, "uom": "KGM"}},
			"bizStep":      "inspecting", "disposition": "conformant",
			"readPoint": obj{"id": fmt.Sprintf("urn:epc:id:sgln:%s.00009.0", company)},
			"zk:epoch":  1 + lotLog/32, "zk:logIndex": lotLog, "zk:verdict": "pass"}, clock+time.Hour))
		st := submit{NsDds: "http://ec.europa.eu/tracesnt/certificate/eudr/due-diligence-statement/v4", NsCommon: "http://ec.europa.eu/tracesnt/certificate/eudr/common/v4",
			Role: "OPERATOR", Statement: statement{Ref: ddsRef, Activity: "IMPORT", Country: "NL",
				Comment:     "ZK-EUDR lot " + lot + "; lot record " + hx(lotHash)[:18],
				Commodities: []commodity{{Position: 1, Desc: descriptors{Desc: "Soya beans, whether or not broken", Goods: goodsMeasure{NetWeight: fmt.Sprintf("%d", q)}}, HS: "1201", Producers: prods}}}}
		b, _ := xml.MarshalIndent(st, "", "  ")
		os.WriteFile(filepath.Join(*out, "dds", lot+".xml"), append([]byte(xml.Header), b...), 0o644)
		nDDS++
		pending = pending[:0]
	}
	for i := 0; i < len(plots) && nPass+nFlag < *n; i++ {
		pl := plots[i]
		sh := geom.ShapeOf(pl.Poly, cellcover.AreaD, cellcover.AreaT)
		c := cellcover.ClassFor(sh)
		if c < 0 || c > 4 {
			continue
		}
		k, kL := geom.Count(geom.ComputeCover(pl.Poly, cellcover.AreaD), m)
		pass := pol.Pass(k, kL)
		var salt fr.Element
		salt.SetUint64(rng.Uint64())
		cm := cellcover.Commit(cellcover.Classes[c], pl.Poly, salt)
		logIdx++ // plot verdict record
		if !pass {
			nFlag++
			continue // a flagged plot never feeds a lot: the harvest is refused at endorsement
		}
		nPass++
		w := int64(pl.Ha*3400 + 0.5) // soy, ~3.4 t/ha
		var nonce fr.Element
		nonce.SetUint64(rng.Uint64())
		hr := &batch.Record{Kind: batch.KindHarvest, Cm: cm, W: w, Season: 2027, Cap: w, Nonce: nonce, Signer: coop}
		nf := bp.Nf(hr)
		hLog := logIdx
		logIdx++
		clock += 30 * time.Minute
		events = append(events, ev(obj{"type": "ObjectEvent", "eventID": fmt.Sprintf("ni:///sha-256;%s?ver=CBV2.0", sum(fmt.Sprint("H", pl.Index))), "action": "ADD",
			"quantityList": []obj{{"epcClass": fmt.Sprintf("urn:epc:class:lgtin:%s.0000001.H%05d", company, pl.Index), "quantity": w, "uom": "KGM"}},
			"bizStep":      "commissioning", "disposition": "active",
			"readPoint":   obj{"id": fmt.Sprintf("urn:epc:id:sgln:%s.00001.0", company)},
			"ilmd":        obj{"zk:plotCommitment": hx(cm), "zk:nullifier": hx(nf), "zk:season": 2027},
			"zk:logIndex": hLog}, clock))
		pending = append(pending, harv{idx: pl.Index, cm: cm, nf: nf, w: w, poly: pl.Poly, ha: pl.Ha, pass: true})
		if len(pending) == *lotSize {
			flush()
		}
	}
	flush()
	doc := obj{"@context": []any{gs1Ctx, obj{"zk": zkNS}}, "type": "EPCISDocument", "schemaVersion": "2.0",
		"creationDate": t0.Format(time.RFC3339), "epcisBody": obj{"eventList": events}}
	b, _ := json.MarshalIndent(doc, "", "  ")
	os.WriteFile(filepath.Join(*out, "epcis.jsonld"), b, 0o644)
	sumj, _ := json.MarshalIndent(obj{"plots": nPass + nFlag, "pass": nPass, "flag": nFlag, "lots": nLots, "dds": nDDS, "events": len(events), "epcis_bytes": len(b)}, "", " ")
	os.WriteFile(filepath.Join(*out, "summary.json"), sumj, 0o644)
	fmt.Println(string(sumj))
}

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
