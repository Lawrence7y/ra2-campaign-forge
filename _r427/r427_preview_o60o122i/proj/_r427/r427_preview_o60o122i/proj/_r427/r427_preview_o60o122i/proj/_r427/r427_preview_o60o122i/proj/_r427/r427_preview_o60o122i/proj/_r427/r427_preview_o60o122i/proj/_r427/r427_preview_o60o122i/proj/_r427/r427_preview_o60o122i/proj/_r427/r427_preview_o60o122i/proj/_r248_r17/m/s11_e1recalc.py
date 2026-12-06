"""R248 s11 (main session, independent): recompute E1's function-boundary + H-rule + M1 numbers
from scratch.  Streaming disasm_lite, 64KB blocks, detail=False."""
import sys, json, collections, re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib, capstone
from bisect import bisect_right
S=json.load(open('/home/t628/projects/ra2-campaign-forge/_r245_r17/m/stores.json'))['stores']
md=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail=False
lo,hi=lib.TEXT_VA0, lib.TEXT_VA0+lib.TEXT[4]
targets={lo}; ninst=0
va=lo
while va<hi:
    end=min(va+0x10000,hi); o0=lib.off_of(va)
    chunk=lib.DATA[o0:o0+(end-va)]
    for a,sz,mn,ops in md.disasm_lite(chunk,va):
        ninst+=1
        if mn in ('call','jmp'):
            t=ops.strip()
            if t.startswith('0x'):
                try: v=int(t,16)
                except ValueError: continue
                if lo<=v<hi: targets.add(v)
    del chunk
    va=end
B=sorted(targets)
print('instructions %d ; function boundaries %d'%(ninst,len(B)))
def fno(a):
    i=bisect_right(B,a)-1
    return B[i] if i>=0 else None
bg=[s for s in S if s[4]==0 and s[2]!=0]
print('B-group stores %d ; distinct functions %d'%(len(bg),len({fno(s[0]) for s in bg})))
byfun=collections.defaultdict(list)
for s in S: byfun[fno(s[0])].append(s)
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import P, COLS
h_true=0; h_fail=collections.Counter(); m1=0; hits=[]
for s in bg:
    site,reg,disp,td,coff=s
    f=fno(site)
    hosts=[q for q in byfun[f] if q[1]==reg and q[2]==0 and q[4]==0]
    if not hosts:
        has0=[q for q in byfun[f] if q[2]==0 and q[4]==0]
        h_fail['no_any_host_store_in_fn' if not has0 else 'host_store_other_reg']+=1
        continue
    h_true+=1
    for q in hosts:
        H=q[3]
        if H in P and any(r['ptd']==td and (r['mdisp'] or 0)==disp for r in P[H]['recs']):
            m1+=1; hits.append((hex(site),hex(H),disp)); break
print('H true %d ; H fail %s'%(h_true,dict(h_fail)))
print('M1 hits %d/%d = %.4f'%(m1,h_true,m1/max(h_true,1)))
print('hit sites:',hits[:8])
