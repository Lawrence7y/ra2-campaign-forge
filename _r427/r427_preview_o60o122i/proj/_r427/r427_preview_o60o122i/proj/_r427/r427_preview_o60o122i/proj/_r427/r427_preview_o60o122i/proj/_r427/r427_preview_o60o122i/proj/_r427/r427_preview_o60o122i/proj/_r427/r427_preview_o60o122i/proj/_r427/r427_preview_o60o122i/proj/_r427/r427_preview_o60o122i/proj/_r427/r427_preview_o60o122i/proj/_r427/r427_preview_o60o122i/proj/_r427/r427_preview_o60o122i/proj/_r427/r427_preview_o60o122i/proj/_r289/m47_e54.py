import sys,struct,re
sys.path.insert(0,'_r287b')
from lib import rd,dis
TSV='_r281_lead/insn.tsv'
rows=[l.rstrip('\n').split('\t') for l in open(TSV)]
INS={int(r[0],16):(r[2],r[3]) for r in rows}
print("=== writers of [reg+0xe54] ===")
w=[(int(r[0],16),r[2],r[3]) for r in rows if ', ' in r[3] and r[3].split(', ')[0].startswith(('dword ptr','byte ptr','word ptr')) and '+ 0xe54]' in r[3].split(', ')[0]]
print("  n=%d"%len(w))
for a,mn,op in w[:20]: print("   %08x %-6s %-42s %s"%(a,mn,op," ".join("%02x"%b for b in rd(a,8))))
print("=== does any of their enclosing code write vptr 0x7ea8a0 (HouseClass)? scan 0x300 back/forward ===")
for a,mn,op in w[:6]:
    found=[]
    for x,sz,m2,o2 in dis(a-0x200,0x400):
        if '0x7ea8a0' in o2: found.append((x,o2))
    print("   %08x -> 0x7ea8a0 refs nearby: %s"%(a,[("%08x"%x,o) for x,o in found][:3]))
print("=== HouseClass full ctor: any [esi/edi+0xe54]? (already scanned ebp; try all bases) ===")
hit=[]
for x,sz,m2,o2 in dis(0x4f54a0,0x2200):
    if '+ 0xe54]' in o2 or '+ 0x108]' in o2 or '+ 0x258]' in o2 or '+ 0x5704]' in o2 or '+ 0x5708]' in o2 or '+ 0x5714]' in o2 or '+ 0x5720]' in o2 or '+ 0x5750]' in o2:
        hit.append((x,o2))
    if x>0x4f6537: break
print("  hits:",[("%08x"%x,o) for x,o in hit][:10] or "NONE")
