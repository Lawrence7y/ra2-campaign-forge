"""R248 s13 (main): interpret the 142 host-identified embedded stores.
Q1 does the host's BCA list the stored class at all, and at which offset?
Q2 is the stored class a *base* of the host (BCA entry) or absent (=> member / unrelated object)? """
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
import json
S=json.load(open('/home/t628/projects/ra2-campaign-forge/_r245_r17/m/stores.json'))['stores']
sys.path.insert(0,'_r248_r17/m')
# reuse boundary function from s11 output? recompute cheaply from cached list
import pickle, os
cache='/home/t628/projects/ra2-campaign-forge/_r248_r17/m/bounds.pkl'
if os.path.exists(cache): B=pickle.load(open(cache,'rb'))
else:
    import capstone
    sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17'); import lib
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
    lo,hi=lib.TEXT_VA0,lib.TEXT_VA0+lib.TEXT[4]; t={lo}; va=lo
    while va<hi:
        end=min(va+0x10000,hi); o0=lib.off_of(va); ch=lib.DATA[o0:o0+(end-va)]
        for a,sz,mn,ops in md.disasm_lite(ch,va):
            if mn in ('call','jmp') and ops.strip().startswith('0x'):
                try: v=int(ops.strip(),16)
                except ValueError: continue
                if lo<=v<hi: t.add(v)
        del ch; va=end
    B=sorted(t); pickle.dump(B,open(cache,'wb'))
from bisect import bisect_right
def fno(a):
    i=bisect_right(B,a)-1; return B[i] if i>=0 else None
byfun=collections.defaultdict(list)
for s in S: byfun[fno(s[0])].append(s)
bg=[s for s in S if s[4]==0 and s[2]!=0]
cnt=collections.Counter(); ex=collections.defaultdict(list)
for s in bg:
    site,reg,disp,td,coff=s; f=fno(site)
    hosts=[q for q in byfun[f] if q[1]==reg and q[2]==0 and q[4]==0]
    if not hosts: continue
    H=hosts[0][3]
    if H not in P: cnt['H_not_in_P']+=1; continue
    ent=[(r['i'],r['mdisp']) for r in P[H]['recs'] if r['ptd']==td]
    if not ent: cnt['M_NOT_a_base_of_H']+=1; ex['notbase'].append((P[H]['name'][:26],nm(td)[:24],disp))
    elif len(ent)>1: cnt['M_base_multiple']+=1
    elif ent[0][1]==disp: cnt['M_base_at_EXACT_disp']+=1
    else:
        cnt['M_base_at_OTHER_disp']+=1; ex['other'].append((P[H]['name'][:26],nm(td)[:24],disp,ent[0][1]))
print('142-population breakdown:',dict(cnt))
for k in ex: print(k,'sample:',ex[k][:6])
# does the host's BCA contain the *stored* class as ANY record, over all 168?
c2=collections.Counter()
for s in bg:
    td=s[3]; ok=False
    for H in P:
        if any(r['ptd']==td for r in P[H]['recs']): ok=True; break
    c2['M_is_a_base_somewhere' if ok else 'M_never_a_base']+=1
print('over all 168 stores:',dict(c2))
# how many of the 168 stored classes are in P (have CHD)?
print('stored classes with own CHD:',sum(1 for s in bg if s[3] in P),'/168')
