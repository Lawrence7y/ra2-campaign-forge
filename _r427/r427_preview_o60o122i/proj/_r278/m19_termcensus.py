# -*- coding: utf-8 -*-
"""R278 m19: terminator census for all COL-owned tables (checks audit claim 719/186/46/5) + 13/25 recount."""
import sys,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,rd,SECS
out=[];P=F=0
def chk(t,c,d=''):
    global P,F
    out.append(('PASS ' if c else 'FAIL ')+t+' :: '+d)
    if c: P+=1
    else: F+=1
def cstr(va,n=140):
    nm,va0,vs,raw,rawsz=sec_of(va)
    if nm is None: return None
    off=raw+(va-va0)
    if off<raw or off>=raw+rawsz: return None
    e=_data.find(b'\0',off)
    if e<0 or e-off>n: return None
    try: return _data[off:e].decode('ascii')
    except: return None
def intext(v): return v is not None and 0x401000<=v<0x7e038d
def tdname(td):
    if td is None or td%4: return None
    if u32(td)!=0x7f9594: return None
    s=cstr(td+8,140)
    return s if (s and s.startswith('.?A')) else None
def chd_ok(p):
    if p is None or p%4: return False
    n=u32(p+8); pb=u32(p+0xc)
    if n is None or pb is None or not (1<=n<=80): return False
    b0=u32(pb)
    return b0 is not None and tdname(u32(b0)) is not None
def col_ok(c):
    if c is None or c%4: return False
    return tdname(u32(c+0xc)) is not None and chd_ok(u32(c+0x10))
COLS={}
for nm,va0,vs,raw,rawsz in SECS:
    for va in range(va0,va0+vs-0x14,4):
        if col_ok(va): COLS[va]=tdname(u32(va+0xc))
TABS=[]
for nm,va0,vs,raw,rawsz in SECS:
    for va in range(va0,va0+vs-4,4):
        if u32(va) in COLS:
            T=va+4; n=0
            while n<500 and intext(u32(T+4*n)): n+=1
            TABS.append((T,u32(va),COLS[u32(va)],u32(u32(va)+4),n,u32(T+4*n)))
chk('T COL total == 1214', len(COLS)==1214, str(len(COLS)))
chk('T table total == 1275', len(TABS)==1275, str(len(TABS)))
cnt=collections.Counter()
for T,c,cls,off,n,term in TABS:
    if term is None: cnt['none']+=1
    elif term==0: cnt['zero']+=1
    elif term in COLS: cnt['col']+=1
    else: cnt['other']+=1
out.append('T terminator census: '+str(dict(cnt)))
chk('T terminator census col/zero == 719/186 (audit)', cnt['col']==719 and cnt['zero']==186, str(dict(cnt)))
# offset-0 tables only
cnt0=collections.Counter()
for T,c,cls,off,n,term in TABS:
    if off!=0: continue
    if term is None: cnt0['none']+=1
    elif term==0: cnt0['zero']+=1
    elif term in COLS: cnt0['col']+=1
    else: cnt0['other']+=1
out.append('T offset-0-only census: '+str(dict(cnt0)))
chk('T offset-0 tables having a physical COL boundary + those ending at 0 are both nonzero',
    cnt0['col']>0 and cnt0['zero']>0, str(dict(cnt0)))
# 13 / 25 recount
f27=sorted({cls for T,c,cls,off,n,term in TABS if off==0 and n==27 and
      any(o==4 and nn==6 for T2,c2,cl2,o,nn,t2 in TABS if cl2==cls) and
      any(o==8 and nn==1 for T2,c2,cl2,o,nn,t2 in TABS if cl2==cls) and
      any(o==12 and nn==1 for T2,c2,cl2,o,nn,t2 in TABS if cl2==cls)})
f24=sorted({cls for T,c,cls,off,n,term in TABS if off==0 and n==24 and
      any(o==4 and nn==6 for T2,c2,cl2,o,nn,t2 in TABS if cl2==cls) and
      any(o==8 and nn==1 for T2,c2,cl2,o,nn,t2 in TABS if cl2==cls) and
      any(o==12 and nn==1 for T2,c2,cl2,o,nn,t2 in TABS if cl2==cls)})
chk('T (0,27)(4,6)(8,1)(12,1) class count == 13', len(f27)==13, str(f27))
chk('T (0,24)(4,6)(8,1)(12,1) class count == 25', len(f24)==25, str(len(f24)))
open('/home/t628/projects/ra2-campaign-forge/_r278/m19_termcensus.txt','w').write('\n'.join(out)+f'\n=== PASS={P} FAIL={F}\n')
print('\n'.join(out)); print('=== PASS=%d FAIL=%d'%(P,F))
