import json,struct
import pefile
PE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
data=open(PE,'rb').read(); secs={}
for s in pe.sections:
    secs[s.Name.rstrip(b'\x00').decode()]=(IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData)
tva,tvsz,traw=secs['.text']; rva,rvsz,rraw=secs['.rdata']; dva,dvsz,draw=secs['.data']
def va2off(va):
    for nm,(v0,vs,pr) in secs.items():
        if v0<=va<v0+vs: return pr+va-v0
    return None
d32=lambda va: struct.unpack_from('<I',data,va2off(va))[0] if va2off(va) is not None and va2off(va)+4<=len(data) else None
intext=lambda x: tva<=x<tva+tvsz
indr  =lambda x: rva<=x<rva+rvsz
indata=lambda x: dva<=x<dva+dvsz
# C12: recompute vtable set
cands=[]
va=rva
while va+8<rva+rvsz:
    n=0; p=va
    while intext(d32(p) or 0): n+=1; p+=4
    if n>=1:
        col=d32(va-4)
        ok = col is not None and (indata(col) or indr(col)) and (d32(col)==0) and ((d32(col+0xC) or 0) and (indata(d32(col+0xC)) or indr(d32(col+0xC))))
        if ok: cands.append((va,n,4*n))
        va=p
    else: va+=4
print('C12_vtables_mycrit',len(cands))
m7=json.load(open('_r255_r17/m7.json'))
s7={e['V'] for e in m7}
sm={c[0] for c in cands}
print('m7_n',len(m7),'vo0',sum(1 for e in m7 if e['voff']==0),'vonz',sum(1 for e in m7 if e['voff']!=0))
print('mine_n',len(sm),'only_mine',len(sm-s7),'only_m7',len(s7-sm))
print('only_m7_sample',[hex(x) for x in sorted(s7-sm)[:15]])
print('only_mine_sample',[hex(x) for x in sorted(sm-s7)[:15]])
# size-match check: m7 slots*4 vs contiguous count
diff=[]
for e in m7:
    c=next((c for c in cands if c[0]==e['V']),None)
    if c and c[2]!=e['slots']*4: diff.append((hex(e['V']),e['slots'],c[1]))
print('slots!=runlen count',len(diff),diff[:6])
# C5: lea before the 4 miss tables; C10 bytes
miss=[0x7e2288,0x7eb03c,0x7f5200,0x7f5c54]
recs=json.load(open('_r256_r17/m9_composite.json'))['recs']
def show(va,n=24):
    o=va2off(va); return data[o:o+n].hex(' ')
for v in [0x6d1770,0x4c9150]:
    print('BYTES',hex(v),show(v,24))
for t in [0x7e195c,0x7edfac,0x7f108c,0x7e1fbc]:
    print('TAB',hex(t),'slot0',hex(d32(t)),'slot1',(hex(d32(t+4)) if intext(d32(t+4) or 0) else 'END'),'V-4',hex(d32(t-4)))
# find lea sites mentioning these tables? print composite recs for the 4 miss tables
for m in miss:
    rs=[r for r in recs if r.get('imm')==m]
    print('MISS',hex(m),'nrecs',len(rs),[ (hex(r['a']),r.get('reg'),r.get('disp'),r.get('cls'),r.get('bias'),r.get('raw')) for r in rs[:4]])
