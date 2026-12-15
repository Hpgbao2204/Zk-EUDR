"""Validate the EPCIS 2.0 document and the TRACES DDS files written by cmd/epcisexport.
usage: python epcis_validate.py OUT_DIR EPCIS_SCHEMA_JSON DDS_XSD RESULT_JSON"""
import collections, glob, json, subprocess, sys
import jsonschema

out, schema, xsd, res = sys.argv[1:5]
doc = json.load(open(f"{out}/epcis.jsonld"))
v = jsonschema.Draft7Validator(json.load(open(schema)))
errs = list(v.iter_errors(doc))
bad = json.loads(json.dumps(doc)); bad["epcisBody"]["eventList"][0]["action"] = "MOVE"   # negative control
neg = len(list(v.iter_errors(bad)))
files = sorted(glob.glob(f"{out}/dds/*.xml"))
r = subprocess.run(["xmllint", "--noout", "--schema", xsd, *files], capture_output=True, text=True)
ok = r.stderr.count(" validates")
ctl = open(files[0]).read().replace("<dds:hsHeading>1201", "<dds:hsHeading>12A1")   # negative control
open(f"{out}/neg.xml", "w").write(ctl)
r2 = subprocess.run(["xmllint", "--noout", "--schema", xsd, f"{out}/neg.xml"], capture_output=True, text=True)
summ = json.load(open(f"{out}/summary.json"))
summ.update({"epcis_schema_errors": len(errs), "epcis_negative_control_errors": neg,
             "events_by_type": {f"{a}/{b}": c for (a, b), c in collections.Counter((e["type"], e["bizStep"]) for e in doc["epcisBody"]["eventList"]).items()},
             "dds_files": len(files), "dds_valid": ok, "dds_negative_control_rejected": "fails to validate" in r2.stderr,
             "dds_mean_bytes": sum(len(open(f, "rb").read()) for f in files) / max(1, len(files))})
json.dump(summ, open(res, "w"), indent=1)
print(json.dumps(summ, indent=1))
