"""Recalculate paired report costs without using an API."""
import csv
from pathlib import Path
from collections import Counter, defaultdict
import argparse

p=argparse.ArgumentParser(description=__doc__)
p.add_argument("--rates", nargs=3,type=float,default=[0.12,0.0024,0.48],metavar=("INPUT","READ","OUTPUT"))
a,b,c=p.parse_args().rates
rows=defaultdict(dict)
with (Path(__file__).resolve().parents[1]/"docs/pairs.csv").open(encoding="utf8") as f:
    for row in csv.DictReader(f):
        names=[row.pop(k)for k in ("client","model","issue","mode")]
        client,model,key,mode=names
        table=rows[client,model,mode]
        assert key not in table
        table[key]=Counter({k:int(v) for k,v in row.items()})
for (client,model,mode),items in rows.items():
    peer=rows[client,model,"TracePocket"]
    assert items.keys()==peer.keys() and len(items)==(17 if client=="Pi" else 24)
    common=[k for k in items if items[k]["success"] and peer[k]["success"]]
    t=sum(items.values(),Counter())
    assert not t["cache_write"]
    total=t["uncached"]+t["cache_read"]
    print(client,model,mode,len(items),dict(t), "input",total)
    if "flash" in model:
        print("USD scenario",round((a*t["uncached"]+b*t["cache_read"]+c*(t["output"]+t["reasoning"]))/1e6,8))
    if mode!="TracePocket":
        for group in [items,peer]:
            u=sum((group[k] for k in common),Counter())
            print("common",len(common),u["calls"],u["uncached"]+u["cache_read"])
