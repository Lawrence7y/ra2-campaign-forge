# -*- coding: utf-8 -*-
"""R283 STRICT aliasing: slot = X + delta, where delta = (esp at site) - B,
B = esp immediately after 'sub esp,0x1b4' at 0x52cb90.
Two sites alias iff slots equal. Every call resolved to a known ret-imm or flagged."""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import txt
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
ROWS=[(int(p[0],16),p[1],p[2],p[3]) for p in (ln.rstrip('\n').split('\t') for ln in open(TSV))]
def retimm(t):
    ts=txt(t,800)
    for a,b,m,o in ts:
        if m=='ret':
            return int(o.strip(),16) if o.strip() else 0
    return None
CACHE={}
def callee_ret(target):
    if target in CACHE: return CACHE[target]
    CACHE[target]=retimm(target); return CACHE[target]
IAT={0x7e1208:8,0x7e120c:8,0x7e1300:4}
VT_RET={}   # vtable slot call sites resolved by inspection below
def nm(s):
    s=s.strip(); return int(s,16) if s.startswith('0x') else int(s)
lo,hi=0x52cb90,0x52cd68
delta=0; rows=[]; unknown=[]
import re
for a,b,m,o in ROWS:
    if not (lo<=a<hi): continue
    mm=re.search(r'\[esp \+ (0x[0-9a-f]+)\]',o)
    if mm: rows.append((a,m,o,int(mm.group(1),16)+delta))
    if m=='push': delta-=4
    elif m=='pop': delta+=4
    elif m in('add','sub') and o.replace(' ','').startswith('esp,'):
        v=nm(o.replace(' ','').split(',')[1]); delta = delta+v if m=='add' else delta-v
    elif m=='call':
        t=o.strip()
        if t.startswith('0x'):
            r=callee_ret(int(t,16))
            if r is None: unknown.append((a,t)); r=0
            delta+=r
        elif t.startswith('dword ptr [0x7'):
            va=int(t[t.index('0x'):t.index(']')],16)
            if va in IAT: delta+=IAT[va]
            else: unknown.append((a,t))
        else:
            unknown.append((a,t))
print('%-9s %-6s %s'%('site','slot','insn'))
for a,m,o,s in rows: print('%08x %+05x  %s %s'%(a,s,m,o))
print('\nunresolved call sites (delta held constant):',[(hex(a),t) for a,t in unknown])
flag=[(a,s) for a,m,o,s in rows if a in (0x52cba5,0x52cc60,0x52ccc0)]
print('\nflag-equivalent bytes:',[(hex(a),'%+#05x'%s) for a,s in flag])
print('ALL THREE ALIAS:', len({s for a,s in flag})==1)
