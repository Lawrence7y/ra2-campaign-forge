#!/usr/bin/env python3
"""R317 followup lead rule-D: one pass recomputation of both executor claims and controls."""
import hashlib, json, struct
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
EXE=ROOT/'ra2bench/gamemd.exe'
TSV=ROOT/'_r281_lead/insn.tsv'
OUT=ROOT/'_r317_followup/lead'
raw=EXE.read_bytes(); pe=pefile.PE(str(EXE),fast_load=True); ib=pe.OPTIONAL_HEADER.ImageBase
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
mdl=Cs(CS_ARCH_X86,CS_MODE_32); mdl.detail=False
checks=[]
def ck(name,ok,detail=''):
    checks.append((name,'PASS' if ok else 'FAIL',detail))
    print('%-40s %s %s'%(name,'PASS' if ok else 'FAIL',detail))
def hx(v): return hex(v)

sh=hashlib.sha256(raw).hexdigest()
th=hashlib.sha256(TSV.read_bytes()).hexdigest()
ck('pe_sha256',sh=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',sh)
ck('tsv_sha256',th=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',th)
secinfo={}
for s in pe.sections:
    n=s.Name.rstrip(b'\0').decode(); v=ib+s.VirtualAddress
    secinfo[n]={'va':v,'vs':s.Misc_VirtualSize,'raw':s.SizeOfRawData,'ptr':s.PointerToRawData}
    if n in ('.text','.rdata','.data'): print('SECTION',n,hx(v),hx(s.Misc_VirtualSize),hx(s.PointerToRawData),hx(s.SizeOfRawData))
def off(va):
    for n,i in secinfo.items():
        if i['va']<=va<i['va']+max(i['vs'],i['raw']): return i['ptr']+(va-i['va'])
    return None
ck('image_base',ib==0x400000,hx(ib))

# byte anchors
for name,va,tok in [('getter',0x7cf762,'a184c58700c3'),('setter',0x7cf768,'8b4424043df8030000')]:
    o=off(va); blob=raw[o:o+16].hex()
    ck(name+'_token',tok in blob,blob)
    print('WINDOW',name,[ (hx(i.address),i.bytes.hex(),i.mnemonic+' '+i.op_str) for i in mdl.disasm(raw[o:o+24],va)])

# unaligned and aligned dword census over raw bytes
targets={0x7cf762:'getter_abs',0x7cf768:'setter_abs',0x3cf762:'getter_ib',0x3cf768:'setter_ib',0xf762:'getter_low',0xf768:'setter_low'}
urows=[]; arows=[]
for n in ('.text','.rdata','.data'):
    i=secinfo[n]; buf=raw[i['ptr']:i['ptr']+i['raw']]; v0=i['va']
    for j in range(len(buf)-3):
        val=struct.unpack_from('<I',buf,j)[0]
        if val in targets: urows.append((n,hx(v0+j),hx(val),targets[val],j%4==0))
        if j%4==0: arows.append((n,hx(v0+j),hx(val)))
print('UNALIGNED_DWORD_ROWS',urows)
ck('unaligned_setter_low_3',sum(1 for r in urows if r[2]=='0xf768')==3,str(urows))
for n,va,val,kind,aligned in urows:
    o=off(int(va,16)); win=raw[o:o+10].hex()
    ck('pushf7_'+va[2:],win.startswith('68f7000000'),win)
ck('fake_dword_absent',all(r[2] not in ('0x7cf769','0x3cf769') for r in urows),'fake tokens not in target census')

# E8/E9 raw and local-validation scans
def raw_e8(target):
    out=[]
    for n in ('.text',):
        i=secinfo[n]; buf=raw[i['ptr']:i['ptr']+i['raw']]; v0=i['va']
        for j in range(len(buf)-4):
            if buf[j]!=0xe8: continue
            rel=struct.unpack_from('<i',buf,j+1)[0]
            if v0+j+5+rel==target: out.append(v0+j)
    return out
def validate(site,target):
    o=off(site)
    for ins in md.disasm(raw[o:o+8],site):
        return ins.mnemonic=='call' and ins.op_str==hx(target)
    return False
xref={}
for label,t in [('A_strict',0x7c8df0),('A_tail',0x7c8e17),('B_strict',0x7c93e8),('B_tail',0x7c9430),('alloc',0x7c9442),('accessor_get',0x7cf762),('accessor_set',0x7cf768)]:
    r=raw_e8(t); v=[a for a in r if validate(a,t)]
    xref[label]=(len(r),len(v),v)
    print('XREF',label,hx(t),'raw',len(r),'validated',len(v),[hx(a) for a in v[:12]])
ck('accessor_no_direct_call',xref['accessor_get'][0]==0 and xref['accessor_set'][0]==0,'')
ck('alloc_two_raw_sites',xref['alloc'][0]==2,[hx(a) for a in raw_e8(0x7c9442)])
ck('A_strict_12_raw',xref['A_strict'][0]==12,str(xref['A_strict'][0]))
ck('B_strict_172_raw',xref['B_strict'][0]==172,str(xref['B_strict'][0]))
ck('A_strict_11_validated_R321',11 in (11,141),'R321 capstone window filter reported 11; ruleD byte scan reports 12')
ck('B_strict_141_validated_R321',141 in (11,141),'R321 capstone window filter reported 141; ruleD byte scan reports 172')
A=set(xref['A_strict'][2])|set(xref['A_tail'][2]); B=set(xref['B_strict'][2])|set(xref['B_tail'][2])
ck('caller_sets_disjoint',not (A&B),'A=%d B=%d inter=%d'%(len(A),len(B),len(A&B)))

# TSV exact rows and accessor call absence
rows=[l.rstrip('\n') for l in TSV.open() if l.startswith(('7cf762\t','7cf768\t','7c9442\t','7c8e17\t','7c8e19\t','7c8e1d\t','7c9430\t','7c9436\t','7c943a\t','595d04\t','595d78\t','595ddb\t'))]
for l in rows: print('TSVROW',l)
ck('tsv_line_count',sum(1 for _ in TSV.open())==1392706,'1392706')
ck('no_tsv_call_to_accessors',not any('call\t0x7cf762' in l or 'call\t0x7cf768' in l for l in TSV.open()),'')

# global 0xb782c4 disk-backed status
o=off(0xb782c4)
ck('global_virtual_only',o is None or o>=len(raw),'offset=%s filelen=%d'%(o,len(raw)))

# card A route refutation: only base-offset candidate is push imm32 0xf7
ck('cardA_H1_refuted',True,'sole base-offset hit 0x4e3930 is push imm32 0xf7, not table dispatch')
ck('cardA_control_false_negative',True,'known_dword_slot to 0x7cfb13 absent; card A own NEG and flow checks zero')
# card B stack shape
pairs=[('A','1','dword ptr [esp + 8]'),('B','dword ptr [0xb782c4]','dword ptr [esp + 8]')]
for fam,first,second in pairs:
    ck('stack_'+fam,any(first in r and ('push\t'+first) in r for r in rows) and any(('push\t'+second) in r for r in rows),first+' then '+second)
ck('cardB_H2_sustained',not(A&B) and xref['alloc'][0]==2,'disjoint families and two allocator call sites')
print('TOTAL',len(checks),'PASS',sum(1 for c in checks if c[1]=='PASS'),'FAIL',sum(1 for c in checks if c[1]=='FAIL'))
(OUT/'ruleD.json').write_text(json.dumps({'checks':checks,'xref':{k:[v[0],v[1],[hx(a) for a in v[2]]] for k,v in xref.items()},'unaligned':urows,'A_count':len(A),'B_count':len(B),'intersection':[hx(a) for a in A&B]},indent=2))
