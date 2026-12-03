import json,hashlib,collections
import pefile
BIN='ra2bench/gamemd.exe'; TSV='_r281_lead/insn.tsv'
data=open(BIN,'rb').read(); pe=pefile.PE(BIN,fast_load=True); ib=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.VirtualAddress,s.Misc_VirtualSize,s.SizeOfRawData,s.PointerToRawData,s.Name.rstrip(b'\0').decode()) for s in pe.sections]
def va2off(va):
    r=va-ib
    for v,vs,rs,p,n in secs:
        if v<=r<v+max(vs,rs) and r-v<rs: return p+r-v
def raw(va,n):
    o=va2off(va); return None if o is None else data[o:o+n]
RANGES=[(0x401390,0x4013d0),(0x4015b0,0x4015e0),(0x734860,0x7348e0),(0x734e70,0x734ea5),
        (0x7c8b3d,0x7c8b50),(0x7c8d20,0x7c8e00),(0x7c8e25,0x7c8f10),
        (0x5d8590,0x5d8640),(0x5d8730,0x5d87e0),(0x5c5990,0x5c59e0)]
rows=collections.defaultdict(list)
allrows=[]
hitvars=[0x4013b2,0x4015c4,0x7348d3,0x734e8a]
for line in open(TSV,encoding='ascii',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    va=int(p[0],16); hb=p[1]; m=p[2]; o=p[3]; sz=len(hb)//2
    allrows.append((va,hb,m,o,sz))
    for lo,hi in RANGES:
        if lo<=va<hi: rows[(lo,hi)].append((va,hb,m,o,sz))
for lo,hi in RANGES:
    print('=== RANGE %08x..%08x (%d insns) ==='%(lo,hi,len(rows[(lo,hi)])))
    for va,hb,m,o,sz in rows[(lo,hi)]:
        print('  %08x %-16s %-8s %s'%(va,hb,m,o))
    print()
print('=== entry raw bytes ===')
for a,n in [(0x7c8d20,8),(0x7c8b3d,8),(0x7c8e25,10),(0x5d8730,8),(0x5d8590,8),(0x5c5990,8)]:
    print('%08x raw%d %s'%(a,n,raw(a,n).hex(' ')))
print('=== dword hit containment ===')
for hv in hitvars:
    # find instruction whose [va,va+sz) contains hv
    enc=None
    for va,hb,m,o,sz in allrows:
        if va<=hv<va+sz and sz>1: enc=(va,hb,m,o,sz); break
    print('%08x -> %s'%(hv,enc))
    off=hv-enc[0]; print('   dword offset in insn %d, opcode byte %02x'%(off,bytes.fromhex(enc[1])[0]))
print('=== push 0x7c8d20 instructions in TSV ===')
for va,hb,m,o,sz in allrows:
    if m=='push' and o=='0x7c8d20': print('  push at %08x bytes %s'%(va,hb))
print('=== calls to 0x7c8e25 ===')
for va,hb,m,o,sz in allrows:
    if m.startswith('call') and o=='0x7c8e25': print('  call at %08x'%va)
print('=== ret instructions inside 0x7c8e25..0x7c8f00 ===')
for va,hb,m,o,sz in allrows:
    if 0x7c8e25<=va<0x7c8f00 and m.startswith('ret'): print('  %08x %s'%(va,hb))
print('=== 0x7c8d20 count in [start,0x7c8def] ===')
c=[(va,hb,m,o) for va,hb,m,o,sz in allrows if 0x7c8d20<=va<=0x7c8def]
print('count',len(c),'last',c[-1][:2] if c else None)
print('=== 0x5c5990 count in [start,0x5c59d6] ===')
c=[(va,hb,m,o) for va,hb,m,o,sz in allrows if 0x5c5990<=va<=0x5c59d6]
print('count',len(c),'last',c[-1][:2] if c else None)
print('=== 0x7c8b3d count in [start,0x7c8b47] ===')
c=[(va,hb,m,o) for va,hb,m,o,sz in allrows if 0x7c8b3d<=va<=0x7c8b47]
print('count',len(c),[(hex(a),h) for a,h,_,_ in c])
print('=== 0x7c8e25 count [start,first ret] ===')
c=[(va,hb,m,o) for va,hb,m,o,sz in allrows if 0x7c8e25<=va<=0x7c8e93]
print('count',len(c),'last',c[-3:])
print('=== base setter free-call scan 0x5d8590..0x5d8640 ===')
for va,hb,m,o,sz in allrows:
    if 0x5d8590<=va<0x5d8640 and m.startswith('call'): print('  call %08x %s -> %s'%(va,hb,o))
print('=== setter 0x5d8730 call scan to 0x5d87e0 ===')
for va,hb,m,o,sz in allrows:
    if 0x5d8730<=va<0x5d87e0 and m.startswith('call'): print('  call %08x %s -> %s'%(va,hb,o))
print('=== destructor 0x5c5990 calls ===')
for va,hb,m,o,sz in allrows:
    if 0x5c5990<=va<0x5c59e0 and m.startswith('call'): print('  call %08x %s -> %s'%(va,hb,o))
print('=== symbols exact address scan ===')
sj=json.load(open('out/reverse/symbols.json'))
tgt={'007C8D20','007C8E17','007C8B3D','007C8E25'}
hits=[]; vf=0; classes=0
for k,c in sj['classes'].items():
    classes+=1
    for f in ('vtable_va','col_va','type_descriptor_va'):
        v=c.get(f)
        if isinstance(v,str) and v.upper() in tgt: hits.append((k,f,v))
    for a in c.get('vfuncs',[]) or []:
        vf+=1
        if str(a).upper() in tgt: hits.append((k,'vfunc',a))
print('classes',classes,'vfuncs_total',vf,'exact_hits',hits)
print('keys',list(sj.keys()),'diag',list(sj['diagnostics'].keys()))
print('classes_sample_kinds',collections.Counter(c.get('kind') for c in sj['classes'].values()))
