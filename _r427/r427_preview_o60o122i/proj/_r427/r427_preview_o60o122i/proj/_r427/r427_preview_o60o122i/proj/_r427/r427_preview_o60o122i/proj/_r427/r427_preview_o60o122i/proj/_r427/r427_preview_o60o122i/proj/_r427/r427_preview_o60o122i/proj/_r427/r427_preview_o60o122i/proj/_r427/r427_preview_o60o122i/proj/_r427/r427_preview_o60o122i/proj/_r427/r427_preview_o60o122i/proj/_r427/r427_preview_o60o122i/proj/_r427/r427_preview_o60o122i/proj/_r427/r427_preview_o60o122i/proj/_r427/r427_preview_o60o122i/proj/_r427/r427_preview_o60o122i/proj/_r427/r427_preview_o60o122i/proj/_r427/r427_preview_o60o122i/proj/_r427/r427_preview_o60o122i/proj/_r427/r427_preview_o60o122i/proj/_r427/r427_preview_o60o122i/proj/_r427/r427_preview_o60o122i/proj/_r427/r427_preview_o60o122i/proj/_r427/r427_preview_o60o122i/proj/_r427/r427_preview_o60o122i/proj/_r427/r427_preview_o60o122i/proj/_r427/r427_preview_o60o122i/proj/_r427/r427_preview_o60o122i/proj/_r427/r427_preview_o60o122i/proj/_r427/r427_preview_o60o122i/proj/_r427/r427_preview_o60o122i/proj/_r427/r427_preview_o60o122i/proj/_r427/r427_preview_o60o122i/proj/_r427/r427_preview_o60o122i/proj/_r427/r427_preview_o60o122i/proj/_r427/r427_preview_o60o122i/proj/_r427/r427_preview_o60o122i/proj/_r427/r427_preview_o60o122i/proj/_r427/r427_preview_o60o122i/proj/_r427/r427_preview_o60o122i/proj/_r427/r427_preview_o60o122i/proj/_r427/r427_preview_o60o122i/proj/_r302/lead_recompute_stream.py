#!/usr/bin/env python3
import hashlib, struct
from pathlib import Path
PE='ra2bench/gamemd.exe'; SYM='out/reverse/symbols.json'; TSV='_r281_lead/insn.tsv'
EXP={'pe':'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476','sym':'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688','tsv':'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'}
STORE_ADDRS=[0x410174,0x41017B,0x4101C2,0x4101C9,0x5BE9BD,0x6CFE3C]
COL_VAS=[0x7FAFC0,0x7FB160,0x804F10,0x808180]
WANT={0x410174:24331,0x41017B:24332,0x4101C2:24355,0x4101C9:24356,0x5BE9BD:626049,0x6CFE3C:1009651}
res=[]
def p(s): res.append(s); print(s)
def chk(n,g,w): p(f'{n}: {"PASS" if g==w else "FAIL"} got={g!r} want={w!r}'); return g==w
h={k:hashlib.sha256(Path(v).read_bytes()).hexdigest() for k,v in [('pe',PE),('sym',SYM),('tsv',TSV)]}
[chk('hash_'+k,h[k],EXP[k]) for k in h]
store={a:None for a in STORE_ADDRS}; col_tok={c:0 for c in COL_VAS}; col_le={c:0 for c in COL_VAS}; col_p1={c:0 for c in COL_VAS}
n=0; passthrough=[]
with open(TSV,encoding='utf-8',errors='replace') as f:
    for i,line in enumerate(f,1):
        parts=line.rstrip('\n').split('\t')
        if len(parts)<4: continue
        try: a=int(parts[0],16)
        except ValueError: continue
        n+=1
        if a in store: store[a]=(i,a,parts[1],parts[2],'\t'.join(parts[3:]))
        low=line.lower()
        for c in COL_VAS:
            if f'{c:x}' in low.replace('0x',''): col_tok[c]+=1
            if struct.pack('<I',c).hex() in low: col_le[c]+=1
            if f'{c+1:x}' in low.replace('0x',''): col_p1[c]+=1
chk('tsv_rows',n,1392706)
p('=== store rows ===')
for a in STORE_ADDRS:
    r=store[a]
    chk(f'row_{a:#x}', r is not None and r[0]==WANT[a], True)
    if r:
        b=bytes.fromhex(r[2]); va=struct.unpack('<I',b[-4:])[0]
        p(f'{a:#x} line={r[0]} bytes={r[2]} mn={r[3]} ops={r[4]} imm={va:#x}')
        chk(f'imm_{a:#x}',va in (0x7E1FB4,0x7E1FBC),True)
p('=== COL census ===')
for c in COL_VAS:
    p(f'{c:#x} operand_tokens={col_tok[c]} le_bytes={col_le[c]} plus1_tokens={col_p1[c]}')
    chk(f'col_{c:#x}_zero',col_tok[c]+col_le[c],0)
data='\n'.join(res).encode('utf-8')
p('SELFTEST cr='+str(data.count(b'\r'))+' backticks='+str(data.count(b'`')))
p('SHA256_BEFORE_FINAL='+hashlib.sha256(data).hexdigest())
