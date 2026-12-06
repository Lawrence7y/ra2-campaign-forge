#!/usr/bin/env python3
import hashlib,struct
from pathlib import Path
PE='ra2bench/gamemd.exe';TSV='_r281_lead/insn.tsv'
ST=[0x410174,0x41017B,0x4101C2,0x4101C9,0x5BE9BD,0x6CFE3C]
EXP_LINES=[24331,24332,24355,24356,626049,1009651]
# bounded windows reconfirmed by two independent passes: (start,end,insns,bytes)
EXP_BODY={0x410174:(0x410174,0x4101B6,14,67),0x41017B:(0x41017B,0x4101B6,13,60),0x4101C2:(0x4101C2,0x4101EB,7,44),0x4101C9:(0x4101C9,0x4101EB,6,37),0x5BE9BD:(0x5BE9B4,0x5BE9DA,10,41),0x6CFE3C:(0x6CFE26,0x6CFF01,65,222)}
EXP_RET={0x410174:'c3',0x41017B:'c3',0x4101C2:'c20400',0x4101C9:'c20400',0x5BE9BD:'c20400',0x6CFE3C:None}
res=[]
def p(s):res.append(s);print(s)
def chk(n,g,w):p(f'{n}: {"PASS" if g==w else "FAIL"} got={g!r} want={w!r}');return g==w
p('HASH_PE '+hashlib.sha256(Path(PE).read_bytes()).hexdigest())
p('HASH_TSV '+hashlib.sha256(Path(TSV).read_bytes()).hexdigest())
# window scan: keep only rows within tight address windows around the six stores
lo=min(ST)-0x100; hi=0x6CFF10
win=[]
with open(TSV,encoding='utf-8',errors='replace') as f:
    for i,line in enumerate(f,1):
        parts=line.rstrip('\n').split('\t')
        if len(parts)<4:continue
        try:a=int(parts[0],16)
        except:continue
        if lo<=a<=hi:win.append((i,a,parts[1],parts[2],'\t'.join(parts[3:])))
p('WINDOW_ROWS '+str(len(win)))
by={a:[r for r in win if r[1]==a] for a in ST}
for a,e in zip(ST,EXP_LINES):
    r=by[a]
    chk(f'line_{a:#x}',len(r)==1 and r[0][0]==e,True)
# precise bounded reconstruction: store -> forward to first ret c3 or c2; backward to first 56/57 prologue
wstart={a:min([r[1] for r in win]) for a in ST}
for a in ST:
    s=None;e=None
    for idx,r in enumerate(win):
        if r[1]==a:
            for j in range(idx,-1,-1):
                if win[j][2].lower() in ('56','57','55'):
                    s=win[j][1];break
            for j in range(idx,len(win)):
                if win[j][2].lower().startswith('c3') or win[j][2].lower().startswith('c2'):
                    e=win[j][1];break
            break
    if s is None or e is None:
        p(f'BODY_{a:#x}: NO_RET_BOUND');chk(f'body_{a:#x}',False,True);continue
    body=[r for r in win if s<=r[1]<=e]
    total=sum(len(bytes.fromhex(r[2])) for r in body)
    last=next(r for r in win if r[1]==e)
    retb=last[2].lower()
    got=(s,e,len(body),total)
    chk(f'body_{a:#x}',got,EXP_BODY[a])
    chk(f'ret_{a:#x}',retb,EXP_RET[a])
    p(f'  last_line={last[0]} last_bytes={last[2]} last_ops={last[4]}')
data='\n'.join(res).encode()
p('SELFTEST cr='+str(data.count(b'\r'))+' backticks='+str(data.count(b'`')))
p('SHA256_BEFORE_FINAL='+hashlib.sha256(data).hexdigest())
