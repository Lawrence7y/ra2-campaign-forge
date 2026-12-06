#!/usr/bin/env python3
import hashlib, struct, sys
from pathlib import Path

PE='ra2bench/gamemd.exe'; SYM='out/reverse/symbols.json'; TSV='_r281_lead/insn.tsv'
EXP={'pe':'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
     'sym':'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
     'tsv':'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'}
STORE_ADDRS=[0x410174,0x41017B,0x4101C2,0x4101C9,0x5BE9BD,0x6CFE3C]
COL_VAS=[0x7FAFC0,0x7FB160,0x804F10,0x808180]
VPTRS={0x7E1FB4,0x7E1FBC,0x7ECF64,0x7F0064}
res=[]
def p(s): res.append(s); print(s)
def chk(name,got,want): p(f'{name}: {"PASS" if got==want else "FAIL"} got={got!r} want={want!r}'); return got==want

h={k:hashlib.sha256(Path(v).read_bytes()).hexdigest() for k,v in [('pe',PE),('sym',SYM),('tsv',TSV)]}
[chk('hash_'+k,h[k],EXP[k]) for k in h]
rows=[]
with open(TSV,encoding='utf-8',errors='replace') as f:
    for i,line in enumerate(f,1):
        parts=line.rstrip('\n').split('\t')
        if len(parts)<4: continue
        try: a=int(parts[0],16)
        except ValueError: continue
        rows.append((i,a,parts[1],parts[2],'\t'.join(parts[3:])))
chk('tsv_rows',len(rows),1392706)
byaddr={}
for r in rows: byaddr.setdefault(r[1],[]).append(r)

# --- Card A: exact store rows
p('=== Card A store rows ===')
store_rows={}
for a in STORE_ADDRS:
    hits=byaddr.get(a,[])
    store_rows[a]=hits
    p(f'{a:#x} hits={len(hits)}')
    for r in hits: p(f'  line={r[0]} bytes={r[2]} mn={r[3]} ops={r[4]}')
    chk(f'store_count_{a:#x}',len(hits),1)
    if hits:
        b=bytes.fromhex(hits[0][2]); imm=b[-4:]
        va=struct.unpack('<I',imm)[0]
        chk(f'store_imm_{a:#x}',va in (0x7E1FB4,0x7E1FBC),True)

# --- ret-bounded body: forward from store to first ret, backward to push e*, cap 64 insns/256 bytes
idx={r[1]:i for i,r in enumerate(rows)}
def bounded(start,back_cap=64,fwd_cap=64,byte_cap=256):
    i=idx.get(start)
    if i is None: return None
    # backward to push esi/edi/ebx or prologue
    s=i
    for j in range(max(0,i-back_cap),i):
        if rows[j][3] in ('push','mov') and rows[j][3]=='push' and rows[j][4] in ('esi','edi','ebx','ebp'):
            s=j; break
    e=i
    for j in range(i,min(len(rows),i+fwd_cap)):
        if rows[j][3].startswith('ret'):
            e=j; break
    else: return None
    body=rows[s:e+1]
    if len(body)>back_cap+fwd_cap: return None
    total=sum(len(bytes.fromhex(r[2])) for r in body)
    if total>byte_cap: return None
    return s,e,body,total

p('=== Card A ret-bounded bodies ===')
for a in STORE_ADDRS:
    rr=bounded(a)
    if rr is None: p(f'{a:#x} NO_BOUNDED_BODY'); continue
    s,e,body,total=rr
    p(f'{a:#x} body=[{rows[s][1]:#x}..{rows[e][1]:#x}] insns={len(body)} bytes={total} last={rows[e][3]} {rows[e][4]}')

# --- Card B: exact COL token count in operands + immediate store detection
p('=== Card B COL census ===')
for va in COL_VAS:
    tok=sum(1 for r in rows if f'{va:x}' in r[4].lower().replace('0x',''))
    le=struct.pack('<I',va).hex()
    byt=sum(1 for r in rows if le in r[2].lower())
    p(f'{va:#x} operand_tokens={tok} le_bytes_in_code={byt} fake_plus1_tokens={sum(1 for r in rows if f"{va+1:x}" in r[4].lower().replace("0x",""))}')

# --- self test
data='\n'.join(res).encode('utf-8')
p('SELFTEST cr='+str(data.count(b'\r'))+' backticks='+str(data.count(b'`')))
p('SHA256_BEFORE_FINAL='+hashlib.sha256(data).hexdigest())
PY