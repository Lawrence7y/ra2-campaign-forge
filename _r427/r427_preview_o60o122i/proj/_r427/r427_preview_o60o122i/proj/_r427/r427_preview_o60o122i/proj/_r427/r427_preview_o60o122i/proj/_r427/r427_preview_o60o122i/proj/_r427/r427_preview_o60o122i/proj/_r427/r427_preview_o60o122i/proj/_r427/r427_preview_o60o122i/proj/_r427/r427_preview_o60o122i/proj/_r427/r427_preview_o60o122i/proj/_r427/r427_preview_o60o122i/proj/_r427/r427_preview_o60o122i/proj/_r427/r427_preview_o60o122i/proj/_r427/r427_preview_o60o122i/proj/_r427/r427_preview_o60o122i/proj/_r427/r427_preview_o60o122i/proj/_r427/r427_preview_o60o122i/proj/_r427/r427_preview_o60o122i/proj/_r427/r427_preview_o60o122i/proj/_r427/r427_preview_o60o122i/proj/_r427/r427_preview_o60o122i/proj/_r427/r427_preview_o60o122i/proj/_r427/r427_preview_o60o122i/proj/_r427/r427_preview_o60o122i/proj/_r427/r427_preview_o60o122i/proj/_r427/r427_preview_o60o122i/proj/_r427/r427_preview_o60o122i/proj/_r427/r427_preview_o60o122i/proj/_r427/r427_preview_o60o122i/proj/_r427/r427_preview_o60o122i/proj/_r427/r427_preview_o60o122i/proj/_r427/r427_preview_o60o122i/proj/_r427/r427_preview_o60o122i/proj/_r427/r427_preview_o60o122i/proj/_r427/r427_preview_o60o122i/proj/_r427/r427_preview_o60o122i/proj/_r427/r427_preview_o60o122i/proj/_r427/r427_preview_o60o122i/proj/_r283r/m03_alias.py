# -*- coding: utf-8 -*-
"""R283 aliasing, corrected. F = esp BEFORE 'sub esp,0x1b4'; E = esp AFTER (=F-0x1b4).
slot = F + delta + X, delta starts 0 and decreases on push / increases on pop and callee ret-imm.
Control targets: FindFileData must be one single slot for 0x52cb98 lea and 0x52cbbf test."""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import txt,u32
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
ROWS=[(int(p[0],16),p[1],p[2],p[3]) for p in (ln.rstrip('\n').split('\t') for ln in open(TSV))]
def retimm(t):
    for a,b,m,o in txt(t,900):
        if m=='ret': return int(o.strip(),16) if o.strip() else 0
    return None
print('vtable 0x7e1af4 slot0 =',hex(u32(0x7e1af4)),'ret form:',txt(u32(0x7e1af4),200)[-1][2:])
SLOT0RET=None
for a,b,m,o in txt(u32(0x7e1af4),200):
    if m=='ret': SLOT0RET=int(o.strip(),16) if o.strip() else 0; break
print('slot0 ret imm =',SLOT0RET)
RET={0x4739f0:4,0x7c8e17:0,0x52ace0:0,0x4741f0:0xc,0x7c8d20:0,0x46ce10:0,
     0x43ae50:0,0x431b80:0}
IAT={0x7e1208:8,0x7e120c:8,0x7e1300:4}
VTCALL={0x52cc76:SLOT0RET or 0, 0x52cd37:SLOT0RET or 0}
def nm(s):
    s=s.strip(); return int(s,16) if s.startswith('0x') else int(s)
lo,hi=0x52cb90,0x52cd68
delta=0; rows=[]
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
        if a in VTCALL: delta+=VTCALL[a]
        elif t.startswith('0x'): delta+= (RET.get(int(t,16)) if int(t,16) in RET else (retimm(int(t,16)) or 0))
        else:
            va=int(t[t.index('0x'):t.index(']')],16)
            delta+= IAT.get(va,0)
print('\n%-9s %-7s %-6s %s'%('site','slotF','slotE','insn'))
for a,m,o,s in rows: print('%08x %+06x %+06x  %s %s'%(a,s,s+0x1b4,m,o))
ffd=[s for a,m,o,s in rows if a in (0x52cb98,0x52cbbf)]
print('\nCONTROL FindFileData slots equal:',len(set(ffd))==1,['%+#x'%x for x in ffd])
flag=[(a,s) for a,m,o,s in rows if a in (0x52cba5,0x52cc60,0x52ccc0)]
print('flag sites:',[(hex(a),'%+#06x (E%+#x)'%(s,s+0x1b4)) for a,s in flag])
print('ALL THREE ALIAS:',len({s for a,s in flag})==1)
