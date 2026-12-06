import sys, json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
print("=== sections ===")
for nm,va0,vs,raw,rawsz in SECS: print(f"{nm:8s} VA={va0:#x} vsize={vs:#x} raw={raw:#x} rawsz={rawsz:#x}")
print("\n=== 0x530460 first bytes ===")
for a,b,m,o in txt(0x530460,0x30,True): print(f"{a:#x} {b:20s} {m} {o}")
print("\n=== 0x5b3c20 first bytes ===")
for a,b,m,o in txt(0x5b3c20,0x40,True): print(f"{a:#x} {b:20s} {m} {o}")
print("\n=== symbols.json probe ===")
try:
    sym=json.load(open('out/reverse/symbols.json'))
    print("type",type(sym), len(sym) if hasattr(sym,'__len__') else '')
    keys=list(sym.keys())[:5] if isinstance(sym,dict) else sym[:5]
    print("sample", keys)
    hs=[ (k,v) for k,v in (sym.items() if isinstance(sym,dict) else []) if 'Mix' in str(k) or 'Mix' in str(v)][:20]
    print("Mix hits", hs)
except Exception as e:
    print("ERR", e)
print("\n=== string refs to MIX names near 0x530460 ===")
d=rd(0x530460,0x600)
print("readable", d is not None, len(d) if d else 0)
