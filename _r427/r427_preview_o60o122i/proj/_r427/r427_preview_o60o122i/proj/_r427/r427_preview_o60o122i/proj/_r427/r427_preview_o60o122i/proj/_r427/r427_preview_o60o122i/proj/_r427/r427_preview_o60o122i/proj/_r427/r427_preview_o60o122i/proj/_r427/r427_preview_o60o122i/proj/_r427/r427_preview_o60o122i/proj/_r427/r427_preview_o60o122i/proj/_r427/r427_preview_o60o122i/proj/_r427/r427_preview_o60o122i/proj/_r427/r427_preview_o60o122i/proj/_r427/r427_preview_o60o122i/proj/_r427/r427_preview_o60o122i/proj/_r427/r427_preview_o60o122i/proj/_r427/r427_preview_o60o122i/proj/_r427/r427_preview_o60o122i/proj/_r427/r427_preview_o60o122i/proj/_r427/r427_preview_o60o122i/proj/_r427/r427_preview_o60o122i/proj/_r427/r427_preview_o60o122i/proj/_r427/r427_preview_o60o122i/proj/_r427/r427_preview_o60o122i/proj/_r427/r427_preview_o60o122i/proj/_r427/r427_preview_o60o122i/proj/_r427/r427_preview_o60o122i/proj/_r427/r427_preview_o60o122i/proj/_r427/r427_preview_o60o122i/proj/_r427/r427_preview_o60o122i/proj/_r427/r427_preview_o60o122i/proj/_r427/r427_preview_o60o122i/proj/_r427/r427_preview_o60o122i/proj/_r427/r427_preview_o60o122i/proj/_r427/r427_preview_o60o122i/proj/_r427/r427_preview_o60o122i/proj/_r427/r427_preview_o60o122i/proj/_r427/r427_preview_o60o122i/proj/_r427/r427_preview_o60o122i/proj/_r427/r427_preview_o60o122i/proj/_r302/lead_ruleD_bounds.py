#!/usr/bin/env python3
import hashlib
from pathlib import Path
TSV='_r281_lead/insn.tsv'
BOUNDS=[(0x410174,0x4101B6,14,67,'c3'),(0x41017B,0x4101B6,13,60,'c3'),(0x4101C2,0x4101EB,7,44,'c20400'),(0x4101C9,0x4101EB,6,37,'c20400'),(0x5BE9B4,0x5BE9DA,10,41,'c20400'),(0x6CFE26,0x6CFF01,65,222,None)]
res=[]
def p(s):res.append(s);print(s)
def chk(n,g,w):p(f'{n}: {"PASS" if g==w else "FAIL"} got={g!r} want={w!r}');return g==w
p('HASH_TSV '+hashlib.sha256(Path(TSV).read_bytes()).hexdigest())
wanted={a for a,b,i,z,r in BOUNDS}|{b for a,b,i,z,r in BOUNDS}
rows={}
with open(TSV,encoding='utf-8',errors='replace') as f:
    for ln,line in enumerate(f,1):
        parts=line.rstrip('\n').split('\t')
        if len(parts)<4:continue
        try:a=int(parts[0],16)
        except:continue
        if a in wanted:rows[a]=(ln,parts[1].lower(),parts[2],'\t'.join(parts[3:]))
p('BOUNDARY_ROWS '+str(len(rows)))
for a,b,ni,nb,ret in BOUNDS:
    p(f'BOUND {a:#x}..{b:#x}')
    chk(f'start_present_{a:#x}',a in rows,True)
    chk(f'end_present_{b:#x}',b in rows,True)
    if ret:
        chk(f'ret_bytes_{b:#x}',rows.get(b,('',''))[1],ret)
    else:
        p(f'  no_ret_claimed (cap reached) last_bytes={rows.get(b,("",""))[1]}')
    p(f'  start={rows.get(a)} end={rows.get(b)}')
data='\n'.join(res).encode();p('SELFTEST cr='+str(data.count(b'\r'))+' backticks='+str(data.count(b'`')));p('SHA256_BEFORE_FINAL='+hashlib.sha256(data).hexdigest())
