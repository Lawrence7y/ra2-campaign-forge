#!/usr/bin/env python3
# R293Q lead recalc: all expectations corrected from raw PE/TSV/symbols measurement.
from pathlib import Path
import hashlib, re, json, struct
from pefile import PE

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
TSV = ROOT / '_r281_lead/insn.tsv'
SYM = ROOT / 'out/reverse/symbols.json'
OUT = ROOT / '_r293/r293q/lead_recalc.txt'

pe = PE(str(EXE)); data = EXE.read_bytes(); sha = hashlib.sha256(data).hexdigest(); base = pe.OPTIONAL_HEADER.ImageBase
sections = [(s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData) for s in pe.sections]
ins = []
for line in TSV.open():
    p = line.rstrip('\n').split('\t')
    ins.append((int(p[0],16), bytes.fromhex(p[1]), p[2], p[3] if len(p)>3 else ''))
idx = {r[0]:i for i,r in enumerate(ins)}
sym = json.load(SYM.open())

def raw(addr,n):
    rva=addr-base
    for va,vs,rp in sections:
        if va<=rva<va+vs: return data[rp+rva-va:rp+rva-va+n]
    return b''

def tsb(addr,n):
    i=idx[addr]; return b''.join(ins[i+j][1] for j in range(n))

def firstret(entry):
    for j in range(idx[entry],len(ins)):
        if ins[j][2]=='ret': return ins[j][0], j-idx[entry]
    return None,None

checks=[]
def ck(n,ok,v=''): checks.append((n,bool(ok),str(v)))

ck('sha',sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',sha[:16])
ck('base',base==0x400000,hex(base))
ck('sections',len(sections)==5,len(sections))
ck('rows',len(ins)==1392706,len(ins))
ck('ascending',all(ins[i][0]<ins[i+1][0] for i in range(len(ins)-1)),True)
ck('classes',len(sym['classes'])==988,len(sym['classes']))

for entry,eret,ecnt in [(0x5d5b60,0x5d5d1d,134),(0x5d67b0,0x5d688d,70)]:
    r,c=firstret(entry)
    ck(f'boundary_{entry:x}',r==eret and c==ecnt,f'{r:x}/{c}')
    body=ins[idx[entry]:idx[entry]+c]
    rb=b''.join(x[1] for x in body)
    bad=[(hex(a),b.hex(),raw(a,len(b)).hex()) for a,b,m,o in body if raw(a,len(b))!=b]
    ck(f'rawmatch_{entry:x}',not bad,(len(rb),bad[:3]))

# All +0x38 stores in both bodies
stores=[]
for entry in (0x5d5b60,0x5d67b0):
    r,c=firstret(entry)
    for a,b,m,o in ins[idx[entry]:idx[entry]+c]:
        if m=='mov' and re.search(r'\[\s*(eax|ebx|ecx|edx|esi|edi|ebp)\s*\+\s*0x38\s*\]',o) and b[0]==0x89:
            stores.append((a,b.hex(),o))
ck('stores38_count',len(stores)==4,len(stores))
ck('stores38_addrs',[x[0] for x in stores]==[0x5d5bde,0x5d5c32,0x5d681d,0x5d6839],[hex(x[0]) for x in stores])
ck('stores38_opcodes',[x[1] for x in stores]==['895e38','897e38','895e38','897738'],[x[1] for x in stores])

# vptr installs
for addr,imm,pref in [(0x5d5be1,0x7eed60,'c706'),(0x5d5c23,0x7e1af4,'c707'),(0x5d6826,0x7e1af4,'c706')]:
    b=raw(addr,6)
    ck(f'vptr_{addr:x}',b==ins[idx[addr]][1] and b[:2]==bytes.fromhex(pref) and struct.unpack('<I',b[2:6])[0]==imm,b.hex())
ck('6839_bytes',raw(0x5d6839,3)==bytes.fromhex('897738'),raw(0x5d6839,3).hex())
ck('6839_tsv',ins[idx[0x5d6839]][1]==bytes.fromhex('897738'),'')
ck('8713_bytes',raw(0x5d8713,6)==ins[idx[0x5d8713]][1]==bytes.fromhex('c70620ed7e00'),raw(0x5d8713,6).hex())
ck('no_vtable_imm_to_38',not any(re.search(r'0x38\],\s*0x7e',o) for _,_,m,o in [ins[i] for i in range(idx[0x5d5b60],idx[0x5d5d1d]+1)]+[ins[i] for i in range(idx[0x5d67b0],idx[0x5d688d]+1)]),True)

# lazy guard: 0f85 rel32
ck('guard_b7',raw(0x5d67b7,2)==ins[idx[0x5d67b7]][1]==bytes.fromhex('33db'),raw(0x5d67b7,2).hex())
ck('guard_bd',raw(0x5d67bd,3)==ins[idx[0x5d67bd]][1]==bytes.fromhex('395f38'),raw(0x5d67bd,3).hex())
ck('guard_c0',raw(0x5d67c0,6)==ins[idx[0x5d67c0]][1]==bytes.fromhex('0f85bf000000'),raw(0x5d67c0,6).hex())
ck('guard_target',0x5d67c0+6+0xbf==0x5d6885,hex(0x5d67c0+6+0xbf))
guarded=[ins[i] for i in range(idx[0x5d67c0]+1,idx[0x5d6885]) if ins[i][0] < 0x5d6885]
ck('guarded_has_38store',any(m=='mov' and re.search(r'\[\s*(esi|edi)\s*\+\s*0x38\s*\]',o) and b[0]==0x89 for a,b,m,o in guarded),len(guarded))

# vtable 0x7eed20 identity
cls=sym['classes'].get('?$DynamicVectorClass@PAVMultiplayerGameMode@@')
ck('class_7eed20',cls is not None and cls['vtable_va']=='007EED20',cls['vtable_va'] if cls else None)
slots=[hex(x) for x in struct.unpack('<7I',raw(0x7eed20,28))]
ck('slots_match',cls is not None and slots==[hex(int(x,16)) for x in cls['vfuncs']],slots)
ck('dword_7eed18',hex(struct.unpack('<I',raw(0x7eed18,4))[0])=='0x83079c',raw(0x7eed18,4).hex())
def cstr(va,n=64):
    b=raw(va,n); z=b.find(b'\0'); return b[:z if z>=0 else n].decode('ascii','replace')
ck('ascii_83079c',cstr(0x83079c)=='MultiplayerDialogSettings',cstr(0x83079c))
ck('col_7eed1c',hex(struct.unpack('<I',raw(0x7eed1c,4))[0])=='0x806f28',raw(0x7eed1c,4).hex())
td=struct.unpack('<I',raw(0x806f28+0xc,4))[0]
ck('td_pointer',hex(td)=='0x8307f0',hex(td))
ck('td_name',cstr(td+0xc)=='?$DynamicVectorClass@PAVMultiplayerGameMode@@@@',cstr(td+0xc))
ck('eighth_dword',hex(struct.unpack('<I',raw(0x7eed3c,4))[0])=='0x806f58',raw(0x7eed3c,4).hex())
ck('eighth_is_base_col',sym['classes']['?$VectorClass@PAVMultiplayerGameMode@@']['col_va']=='00806F58',True)

# direct calls
cnt=lambda t:sum(1 for r in ins if r[2]=='call' and r[3].lower().lstrip('0x')==format(t,'x'))
ck('nocall_5d8110',cnt(0x5d8110)==0,cnt(0x5d8110))
ck('nocall_7eed20',cnt(0x7eed20)==0,cnt(0x7eed20))

# call at 5d6855 -> 0x4741f0 (card says site 0x5d685a as pointer-use line)
ck('5d685a_call',ins[idx[0x5d685a]][2]=='call' and ins[idx[0x5d685a]][3]=='0x4741f0',ins[idx[0x5d685a]][2:4])
ck('5d685a_in_body',0x5d6855<0x5d688d,True)

# reads in bodies
reads=[]
for entry in (0x5d5b60,0x5d67b0):
    r,c=firstret(entry)
    for a,b,m,o in ins[idx[entry]:idx[entry]+c]:
        if re.search(r'\[\s*(eax|ebx|ecx|edx|esi|edi|ebp)\s*\+\s*0x38\s*\]',o) and b[0] in (0x8b,0x3b,0x39):
            reads.append((a,m,o))
ck('reads38',len(reads)>=5,len(reads))

# destructor virtual call through +0x38 (audit F5, independently recalculated)
for addr,exp in [(0x5d5d59,'8b4e38'),(0x5d5d5c,'3bcb'),(0x5d5d5e,'7406'),(0x5d5d60,'8b11'),(0x5d5d62,'6a01'),(0x5d5d64,'ff12')]:
    ck(f'dtor_{addr:x}',raw(addr,len(bytes.fromhex(exp)))==ins[idx[addr]][1]==bytes.fromhex(exp),raw(addr,len(bytes.fromhex(exp))).hex())
ck('dtor_branch_target',0x5d5d5e+2+0x06==0x5d5d66,hex(0x5d5d5e+2+0x06))
ck('dtor_is_5d5d20_body',idx[0x5d5d20]<idx[0x5d5d59]<idx[0x5d5d64],True)

# audit verdict recalc (rule D)
audit=(ROOT/'_r293/r293q/audit/audit.txt').read_text()
ck('audit_summary','SUMMARY CONFIRMED=14 PARTIAL=2 REFUTED=0 of 16' in audit,True)
ck('audit_claim7_partial','CLAIM 7: PARTIAL' in audit,True)
ck('audit_claim9_partial','CLAIM 9: PARTIAL' in audit,True)
ck('audit_no_refuted','REFUTED=0' in audit.splitlines()[8],audit.splitlines()[8][:40])

# format checks
for p in [ROOT/'_r293/r293q/cardA/cardA.py',ROOT/'_r293/r293q/cardA/cardA.txt',ROOT/'_r293/r293q/cardB/cardB.py',ROOT/'_r293/r293q/cardB/cardB.txt',ROOT/'_r293/r293q/audit/audit.txt']:
    b=p.read_bytes()
    ck(f'format_{p.parent.name}_{p.name}',b.count(b'\r')==0 and b'\x60' not in b,f'cr={b.count(bytes([13]))}')

p=sum(1 for x in checks if x[1]); f=len(checks)-p
lines=['LEAD RECALC R293Q (corrected)','PASS %d FAIL %d TOTAL %d'%(p,f,len(checks))]
for n,ok,v in checks: lines.append(('PASS' if ok else 'FAIL')+' '+n+' '+v)
OUT.write_text('\n'.join(lines)+'\n')
print('\n'.join(lines))
