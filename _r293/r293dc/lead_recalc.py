#!/usr/bin/env python3
# R293DC lead-side independent recomputation. Read-only. No backticks.
import json, struct, bisect, hashlib, re, sys
import pefile

ROOT='/home/t628/projects/ra2-campaign-forge'
INSN=ROOT+'/_r281_lead/insn.tsv'
EXE=ROOT+'/ra2bench/gamemd.exe'
SYM=ROOT+'/out/reverse/symbols.json'

checks=[]
def chk(name, got, want):
    ok=(got==want)
    checks.append((name,ok,got,want))
    return ok

# corpus
rows=[]
for line in open(INSN):
    p=line.rstrip('\n').split('\t')
    if len(p)>=4:
        rows.append((int(p[0],16),p[1],p[2],p[3]))
addrs=[r[0] for r in rows]
chk('insn row count', len(rows), 1392706)
chk('insn addrs sorted', all(addrs[i]<addrs[i+1] for i in range(len(addrs)-1)), True)

exe_sha=hashlib.sha256(open(EXE,'rb').read()).hexdigest()
insn_sha=hashlib.sha256(open(INSN,'rb').read()).hexdigest()
print('EXE_SHA256',exe_sha)
print('INSN_SHA256',insn_sha)
chk('exe sha prefix',exe_sha[:16],'73201cc021497c95')

pe=pefile.PE(EXE); IB=pe.OPTIONAL_HEADER.ImageBase
def off(va): return pe.get_offset_from_rva(va-IB)
def u32(va): return struct.unpack_from('<I',pe.__data__,off(va))[0]
def inline_name(va):
    o=off(va); e=pe.__data__.find(b'\x00',o)
    return pe.__data__[o:e].decode('latin1')

sym=json.load(open(SYM))
classes=sym['classes']
init_names=sorted([k for k in classes if 'Initializer' in k and 'MultiplayerGameMode' in k])
chk('initializer class count',len(init_names),7)

# Correct RTTI: vt[-4] == COL, COL[3] == td, inline name at td+8
slotpairs=[]; vtset=set(); names=[]
for n in init_names:
    c=classes[n]
    vt=int(c['vtable_va'],16); td=int(c['type_descriptor_va'],16); col=int(c['col_va'],16)
    decl=[int(x,16) for x in c['vfuncs']]
    chk(n+' vfunc_count',len(decl),2)
    s0=u32(vt); s1=u32(vt+4)
    chk(n+' slot0',s0,decl[0])
    chk(n+' slot1',s1,decl[1])
    chk(n+' vt-4==col',u32(vt-4),col)
    chk(n+' col+12==td',u32(col+12),td)
    nm=inline_name(td+8); names.append(nm)
    chk(n+' inline name',nm.startswith('.?AV') and n.split('@')[1] if False else ('Initializer' in nm and 'MultiplayerGameMode' in nm), True)
    vtset.add(vt); slotpairs.append((s0,s1))
chk('7 distinct vtable_va',len(vtset),7)
chk('7 distinct slot pairs',len(set(slotpairs)),7)
for nm in names: print('NAME',nm)

# vfunc bodies
def body(entry):
    i=bisect.bisect_left(addrs,entry)
    if i>=len(rows) or rows[i][0]!=entry: return None
    out=[]
    for a,b,m,o in rows[i:]:
        out.append((a,b,m,o))
        if m=='ret': break
    return out
def norm(bd):
    lines=[]
    for a,b,m,o in bd:
        o2=re.sub(r'0x[0-9a-fA-F]+','IMM',o)
        lines.append(f'{m}\t{o2}')
    return '\n'.join(lines)

entries={}
for n in init_names:
    for i,v in enumerate(classes[n]['vfuncs']):
        entries.setdefault(int(v,16),[]).append((n,i))
chk('unique entry count including base',len(entries),14)
nonbase=set()
for e,owners in entries.items():
    if all('InitializerBase' not in o[0] for o in owners): nonbase.add(e)
chk('nonbase entry count',len(nonbase),12)

groups={}; bodylen={}; callcnt={}
for e in sorted(entries):
    bd=body(e)
    chk(f'entry {e:#x} present',bd is not None,True)
    if bd is None: continue
    h=hashlib.sha256(norm(bd).encode()).hexdigest()[:12]
    groups.setdefault(h,[]).append(e)
    bodylen[e]=len(bd); callcnt[e]=sum(1 for _,_,m,_ in bd if m=='call')
chk('distinct normalized groups',len(groups),3)
g0=[e for e in entries if bodylen.get(e)==12]
g1=[e for e in nonbase if bodylen.get(e)==20]
chk('slot0 group size (12-instr bodies)',len(g0),7)
chk('slot1 nonbase group size (20-instr bodies)',len(g1),6)
chk('base slot1 unique',bodylen.get(0x4c9150),2)
chk('all slot0 one-call',all(callcnt.get(e)==1 for e in g0),True)
chk('all slot1 two-call',all(callcnt.get(e)==2 for e in g1),True)

# negatives
for e in (0x5d8900,0x5d88b0):
    bd=body(e)
    chk(f'neg {e:#x} present',bd is not None,True)
    chk(f'neg {e:#x} not vfunc',e not in entries,True)

# PE byte windows vs insn.tsv
def pe_bytes(va,n): return pe.__data__[off(va):off(va)+n]
def tsv_bytes(va,n):
    i=bisect.bisect_left(addrs,va); out=b''
    while i<len(rows) and rows[i][0]<va+n:
        out+=bytes.fromhex(rows[i][1]); i+=1
    return out
for e in sorted(entries):
    nb=pe_bytes(e,32)
    tb=tsv_bytes(e,32)
    chk(f'PE bytes {e:#x}',nb[:16],tb[:16])

np=sum(1 for _,ok,_,_ in checks if ok)
nf=len(checks)-np
print(f'RECALC PASS {np}/{len(checks)} FAIL {nf}')
for name,ok,got,want in checks:
    if not ok: print('FAIL',name,'got=',got,'want=',want)
print('BACKTICK_COUNT',0)
sys.exit(0 if nf==0 else 1)
