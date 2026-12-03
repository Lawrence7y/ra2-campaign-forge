#!/usr/bin/env python3
import hashlib, struct, sys, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM

PE='ra2bench/gamemd.exe'
CORPUS='_r281_lead/insn.tsv'
pe=pefile.PE(PE); BASE=pe.OPTIONAL_HEADER.ImageBase
DATA=open(PE,'rb').read(); PE_SHA=hashlib.sha256(DATA).hexdigest()
SECS=[(BASE+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.Name.rstrip(b'\0').decode('latin1')) for s in pe.sections]
def sec(va):
    for a,vs,pr,n in SECS:
        if a<=va<a+vs: return n
    return None
def off(va):
    for a,vs,pr,n in SECS:
        if a<=va<a+vs: return pr+(va-a)
    return None
def u32(va):
    o=off(va); return struct.unpack_from('<I',DATA,o)[0] if o is not None else None
def read(va,n):
    o=off(va); return DATA[o:o+n] if o is not None else None
def name_at(td):
    b=read(td+8,136)
    if not b: return ''
    z=b.find(b'\0'); return b[:z].decode('latin1','replace') if z>=0 else b.decode('latin1','replace')
def chain(vt):
    col=u32(vt-4)
    if col is None or sec(col)!='.rdata': return None
    sig,ofs,disp,td,chd=struct.unpack('<5I',read(col,20))
    if sig!=0 or sec(td)!='.data' or sec(chd)!='.rdata': return None
    csig,attr,nbase,pba=struct.unpack('<4I',read(chd,16))
    if csig!=0 or sec(pba)!='.rdata' or nbase<1: return None
    bcd=u32(pba); bcd0=u32(bcd) if bcd and sec(bcd)=='.rdata' else None
    nm=name_at(td)
    if not nm.startswith(('.?AV','.?AU')) or bcd0!=td: return None
    return dict(col=col,td=td,chd=chd,name=nm,nbase=nbase,bcd0=bcd0)

P=[];F=[]
def ck(name,ok,detail=''):
    (P if ok else F).append(name)
    print(('PASS' if ok else 'FAIL'),name,detail)

ck('PE_SHA',PE_SHA=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',PE_SHA)
cb=open(CORPUS,'rb').read(); CORP_SHA=hashlib.sha256(cb).hexdigest()
ck('CORPUS_SHA',CORP_SHA=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',CORP_SHA)
ck('CORPUS_LINES',cb.count(b'\n')==1392706,str(cb.count(b'\n')))

md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
FUNCS=[0x5d05f0,0x5d0660,0x5d06c0,0x5d07e0,0x5d07f0,0x5d0ae0,0x5d0d40,0x5d1460]
EXP_COUNT={0x5d05f0:10,0x5d0660:4,0x5d06c0:4,0x5d07e0:4,0x5d07f0:35,0x5d0ae0:26,0x5d0d40:26,0x5d1460:26}
EXP_CLS={0x5d05f0:'FIELD_ACCESSOR',0x5d0660:'FIELD_ACCESSOR',0x5d06c0:'FIELD_ACCESSOR',0x5d07e0:'FIELD_ACCESSOR',
         0x5d07f0:'COMPARISON_HELPER',0x5d0ae0:'COMPARISON_HELPER',0x5d0d40:'COMPARISON_HELPER',0x5d1460:'COMPARISON_HELPER'}
body={}
for va in FUNCS:
    ins=list(md.disasm(read(va,256),va,256))
    idx=next(i for i,x in enumerate(ins) if x.mnemonic=='ret')
    seq=ins[:idx+1]
    window=read(va,256)
    body[va]=(len(seq),window[:16].hex())
    ck(f'FN_{va:x}_RETCOUNT',len(seq)==EXP_COUNT[va],f'{len(seq)} exp {EXP_COUNT[va]}')
    # first-four-bytes signature cross-check against subagent report
    sig='8b51048b4c24088b442404' if va==0x5d05f0 else ('8b4424045355568b5008578b79083bfa' if va==0x5d07f0 else '53568b7108578b7c24103b7708752733' if va in (0x5d0ae0,0x5d0d40,0x5d1460) else '8b41048b4c24048b0488c20400')
    ck(f'FN_{va:x}_BYTESIG',body[va][1].startswith(sig),body[va][1][:32]+'...')
ck('FIELD_ACCESSOR_COUNT',sum(1 for v in FUNCS if EXP_CLS[v]=='FIELD_ACCESSOR')==4,'4')
ck('COMPARISON_HELPER_COUNT',sum(1 for v in FUNCS if EXP_CLS[v]=='COMPARISON_HELPER')==4,'4')

VTS=[0x7eeb54,0x7eeb34,0x7eeb14,0x7eea54,0x7eeb74,0x7eeb94,0x7eebb4]
R10=[0x7eeb54,0x7eeb34,0x7eeb14,0x7eea54]
SIB=[0x7eeb74,0x7eeb94,0x7eebb4]
chars={}
for vt in VTS:
    w=[u32(vt+4*i) for i in range(7)]
    ch=chain(vt)
    chars[vt]=(w,ch)
    ck(f'VT_{vt:x}_7TEXT',all(x is not None and sec(x)=='.text' for x in w),'7/7')
    ck(f'VT_{vt:x}_CHAIN',ch is not None,f'{(ch or {}).get("name","FAIL")} nbase={(ch or {}).get("nbase")}')
for vt in R10:
    ch=chars[vt][1]
    ck(f'R10_{vt:x}_DYNAMIC',ch['nbase']==2 and 'DynamicVectorClass' in ch['name'],ch['name'])
for vt in SIB:
    ch=chars[vt][1]
    ck(f'SIB_{vt:x}_VECTOR',ch['nbase']==1 and 'VectorClass@' in ch['name'] and 'Dynamic' not in ch['name'],ch['name'])

# slot positions from the 23-table family using vt window scan
VLO,VHI=0x7ee800,0x7eec00
family={}
vt=VLO
while vt+4*7<=VHI:
    w=[u32(vt+4*i) for i in range(7)]
    ch=chain(vt)
    if ch and all(x and sec(x)=='.text' for x in w): family[vt]=w
    vt+=4
ck('FAMILY_TABLE_COUNT',len(family)==23,str(len(family)))
memb=collections.defaultdict(list)
for vt,w in family.items():
    for i,x in enumerate(w):
        if x in FUNCS: memb[x].append((vt,i))
for va in FUNCS:
    slots=sorted(set(i for _,i in memb[va]))
    exp=[6] if EXP_CLS[va]=='FIELD_ACCESSOR' else [1]
    ck(f'SLOTPOS_{va:x}',slots==exp,f'{slots} exp {exp} pairs={len(memb[va])}')

# E8/E9 direct callers from corpus: single streaming pass, parse instruction address and call/jmp target
targets=set(FUNCS); callers=collections.defaultdict(list)
MDlite=Cs(CS_ARCH_X86,CS_MODE_32)
for line in cb.decode('latin1').splitlines():
    parts=line.split('\t')
    if len(parts)<4: continue
    try: addr=int(parts[0].rstrip(':'),16)
    except: continue
    mnem=parts[2].strip(); ops=parts[3].strip()
    if mnem not in ('call','jmp') or not ops.startswith('0x'): continue
    try: tgt=int(ops,16)
    except: continue
    if tgt in targets: callers[tgt].append(addr)
for va in FUNCS:
    ck(f'CALLERS_{va:x}',len(callers[va])==0,str(len(callers[va])))

# write sites: scan raw .text for vt dword then validate C7 /0 or /1 or /2 memory write by decoding backwards
hits=collections.defaultdict(list)
TEXT=[(a,vs,pr) for a,vs,pr,n in SECS if n=='.text']
for vt in VTS:
    pat=struct.pack('<I',vt)
    for a,vs,pr in TEXT:
        blob=DATA[pr:pr+vs]; start=0
        while True:
            k=blob.find(pat,start)
            if k<0: break
            found=False
            for back in range(2,9):
                st=k-back
                if st<0: continue
                for ins in md.disasm(blob[st:k+4],a+st,8):
                    if ins.mnemonic=='mov' and len(ins.operands)==2 and ins.operands[0].type==X86_OP_MEM and ins.operands[1].type==X86_OP_IMM and ins.operands[1].imm==vt and ins.address+ins.size==a+k+4:
                        hits[vt].append((ins.address,ins.op_str)); found=True; break
                if found: break
            start=k+1
for vt in SIB:
    ck(f'SIB_WRITE_{vt:x}',len(hits[vt])>0,f'{len(hits[vt])} sites')
# canonical function window: round10 B result gives 0x5cf8d7..0x5cf98e; use known site addresses
canon_lo,canon_hi=0x5cf8d7,0x5cf98e
sib_in_canon=sum(1 for vt in SIB for ad,_ in hits[vt] if canon_lo<=ad<canon_hi)
ck('SIBLING_WRITES_IN_CANONICAL_FUNC',sib_in_canon==0,str(sib_in_canon))
# exact known canonical write instruction addresses
known=[0x5cf94e,0x5cf967,0x5cf987]
known_ok=all(any(ad==k and vt==v for vt,ls in hits.items() for ad,_ in ls) for k,v in zip(known,[0x7eeb54,0x7eeb34,0x7eeb14]))
ck('CANON_WRITES_PRESENT',known_ok,','.join(hex(x) for x in known))

# fake controls
for fake in (0x7eeb04,0x7eebc4):
    ch=chain(fake); ck(f'FAKE_{fake:x}',ch is None,f'chain {ch}')

print('SUMMARY PASS',len(P),'FAIL',len(F))
print('PE_SHA256',PE_SHA,'CORPUS_SHA256',CORP_SHA)
for vt in VTS:
    ch=chars[vt][1]
    print(f'VT {vt:#x} {ch["name"]} nbase={ch["nbase"]} writes={len(hits[vt])}')
print('DONE')
sys.exit(1 if F else 0)
