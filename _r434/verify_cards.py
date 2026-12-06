#!/usr/bin/env python3
# R434 Rule D independent recomputation. Single run, all checks with positive/negative controls.
import io, os, re, hashlib, struct, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
R14=ROOT+'/lead/next_re_20261117_r14'
EXE=ROOT+'/ra2bench/gamemd.exe'
EXP='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
from capstone import *
md=Cs(CS_ARCH_X86,CS_MODE_32)
res=[]
def ck(name, cond, detail=''):
    res.append((name, bool(cond), detail))
    print(('PASS' if cond else 'FAIL'), name, detail)
raw=open(EXE,'rb').read()
ck('EXE_sha', hashlib.sha256(raw).hexdigest()==EXP, hashlib.sha256(raw).hexdigest()[:16])
# map VA to file offset; PE section .text
import pefile
pe=pefile.PE(EXE, fast_load=True)
def va2off(va):
    for s in pe.sections:
        st=pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress
        if st<=va<st+max(s.Misc_VirtualSize,s.SizeOfRawData):
            return s.PointerToRawData+(va-st)
    return va-pe.OPTIONAL_HEADER.ImageBase
# E8/E9 direct call/jmp scan for targets, rel32 verify
def direct_refs(target):
    hits=[]
    for i in range(len(raw)-5):
        op=raw[i]
        if op in (0xe8,0xe9):
            rel=struct.unpack_from('<i',raw,i+1)[0]
            base=pe.OPTIONAL_HEADER.ImageBase+va2off(va_target_dummy) if False else None
    return hits
# proper: ra2 VA = file VA mapping is VA-0x400000 for .text per card
def e8_to(target):
    hits=[]
    for off in range(0,len(raw)-5):
        if raw[off] in (0xe8,0xe9):
            rel=struct.unpack_from('<i',raw,off+1)[0]
            src=pe.OPTIONAL_HEADER.ImageBase+(off)  # only correct .text is identity-ish; use image base + file offset
            # safer: use section-aware mapping via reverse of va2off
            # compute src VA: find section containing off
            srcva=None
            for s in pe.sections:
                if s.PointerToRawData<=off<s.PointerToRawData+s.SizeOfRawData:
                    srcva=pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress+(off-s.PointerToRawData)
                    break
            if srcva is None: continue
            dest=srcva+5+rel
            if dest==target: hits.append((srcva,off,rel,raw[off]))
    return hits
for tgt,label in [(0x431b80,'pos_431b80'),(0x47AAC0,'cardA_A'),(0x47ADC0,'cardA_B'),(0x47AAC1,'neg_47AAC1')]:
    h=e8_to(tgt)
    e8=sum(1 for x in h if x[3]==0xe8); e9=sum(1 for x in h if x[3]==0xe9)
    print('REFS',label,'total',len(h),'E8',e8,'E9',e9,'first',[(hex(x[0]),x[2]) for x in h[:3]])
    ck(label+'_count', len(h)>0 if label=='pos_431b80' else (len(h)==0 if label=='neg_47AAC1' else len(h)==1),
       'E8=%d E9=%d'%(e8,e9))
# Card A claimed call VAs and rel32
for tgt,va in [(0x47AAC0,0x004A837F),(0x47ADC0,0x006BEA61)]:
    h=e8_to(tgt)
    ck('cardA_va_%x'%tgt, any(x[0]==va for x in h), [(hex(x[0]),x[2]) for x in h])
# rel32 expected: 0x47AAC0-(0x4A837F+5) = -186564; 0x47ADC0-(0x6BEA61+5)=-2374822
ck('cardA_rel32', (-186564 in [x[2] for x in e8_to(0x47AAC0)]) and (-2374822 in [x[2] for x in e8_to(0x47ADC0)]))
# Indirect FF15/FF25 to function address constants: search u32 little-endian of ttgt in whole raw near FF15/FF25
for tgt in (0x47AAC0,0x47ADC0):
    pat=struct.pack('<I',tgt)
    cnt=raw.count(pat)
    ck('cardA_imm_const_%x'%tgt, cnt==0, 'u32 occurrences=%d'%cnt)
# Card B: field offsets and function bytes
def off(va): return va2off(va)
fa=raw[off(0x47AAC0):off(0x47AB10)]
fb=raw[off(0x47ADC0):off(0x47AE02)]
print('CARD_B lens',len(fa),len(fb),'tailA',fa[-8:].hex(),'tailB',fb[-8:].hex())
ck('cardB_A_tail_jmp', any(i.bytes[0]==0xe9 for i in md.disasm(fa,0x47AAC0)) or any(i.bytes[0]==0xff for i in md.disasm(fa,0x47AAC0)), 'tailA='+fa[-8:].hex())
ck('cardB_B_tail_ret', 0xc3 in fb[-6:], 'tailB='+fb[-6:].hex())
# field offsets via capstone (md initialized at top)
def mnemonic_bytes(buf, startva):
    return [(i.mnemonic,i.op_str,i.bytes.hex()) for i in md.disasm(buf,startva)]
ma,mb=mnemonic_bytes(fa,0x47AAC0),mnemonic_bytes(fb,0x47ADC0)
def fields(ins):
    s=set()
    for _m,ops,_b in ins:
        for x in re.findall(r'\[esi(?: \+ (\d+))?\]',ops): s.add(int(x) if x else 0)
    return s
sa,sb=fields(ma),fields(mb)
ck('cardB_fields_equal', sa==sb and 0 in sa and 4 in sa, 'A=%s B=%s'%([hex(x) for x in sa],[hex(x) for x in sb]))
# release call sequence rel32 to 0x7C93E8 / 0x7C8B3D within each function
def call_targets_in(buf, startva):
    out=[]
    for i in range(len(buf)-5):
        if buf[i]==0xe8:
            dest=startva+i+5+struct.unpack_from('<i',buf,i+1)[0]
            out.append(dest)
    return out
ta=call_targets_in(fa,0x47AAC0); tb=call_targets_in(fb,0x47ADC0)
ck('cardB_release_seq', 0x7C93E8 in ta and 0x7C8B3D in ta and 0x7C93E8 in tb and 0x7C8B3D in tb,
   'A=%s B=%s'%([hex(x) for x in ta],[hex(x) for x in tb]))
# Card B head writes: A only mov [0x89e410],0 (c7 05 10 e4 89 00 00..); B has both [head],edi and [head],0
pat_zero=bytes.fromhex('c70510e4890000000000')
pat_edi=bytes.fromhex('893d10e48900')
ck('cardB_A_head_zero_only', pat_zero in fa and pat_edi not in fa, 'A zero=%d edi=%d'%(fa.count(pat_zero),fa.count(pat_edi)))
ck('cardB_B_head_both', pat_zero in fb and pat_edi in fb, 'B zero=%d edi=%d'%(fb.count(pat_zero),fb.count(pat_edi)))
# C11b gap and gate state from check_disc.py constants + run gate
sys.path.insert(0,R14)
import importlib.util
spec=importlib.util.spec_from_file_location('cd',R14+'/check_disc.py')
# don't import gate (has side effects); parse source text
src=io.open(R14+'/check_disc.py',encoding='utf-8',errors='replace').read()
m=re.search(r'C11B_PIN_GAP\s*=\s*\[([^\]]+)\]',src)
pin=[int(x) for x in re.findall(r'\d+',m.group(1))]
ck('gov_pin_gap', pin==[3,4,11,12,13,14,15,17,22,26,27,28], str(pin))
# parse DISC_RECHECK.tsv claims-none rows
rows=[l.split('\t') for l in io.open(R14+'/DISC_RECHECK.tsv',encoding='utf-8',errors='replace').read().split('\n') if l]
land=set(pin)
cn=[r for r in rows if len(r)==7 and r[0].strip().isdigit() and int(r[0]) in land]
noneids=sorted(int(r[0]) for r in cn if not r[6].strip().startswith('有'))
ck('gov_gap_12', noneids==sorted(pin), str(noneids))
# for each id: product path exists, check expr true (approx by importing recheck_verify and running simple), self-desc line count
import recheck_verify as rv
prod_ok=[]
for r in cn:
    n=int(r[0]); p=os.path.join(ROOT,r[4].strip().replace('\\','/'))
    exists=os.path.isfile(p)
    txt=io.open(p,encoding='utf-8',errors='replace').read() if exists else ''
    hits=len(re.findall(r'^DISC_RECHECK discipline=%d\b'%n,txt,re.M))
    ok,det=rv.verify_recheck_line(ROOT,r)
    prod_ok.append((n,exists,hits,str(det)[:30]))
print('GOV per-id (id,exists,selfdesc_hits,verify_detail):',prod_ok)
# Card claimed: 12/12 exists + check true + 0 selfdesc; verify_recheck_line for claims-none likely returns detail with R1 line_count=0 -> ok False; card said "校验式在真产物上为真" refers r[5] run_expr not recheck line
# Check r[5] run_expr truth via cd module's run_expr - replicate minimal
def run_expr_local(path, expr):
    ap=os.path.join(ROOT,path.replace('\\','/'))
    if not os.path.isfile(ap): return False,'FILE_MISSING'
    head=expr.split(' ')[0]
    txt=None
    def gettxt():
        nonlocal txt
        if txt is None: txt=io.open(ap,encoding='utf-8',errors='replace').read()
        return txt
    if head.startswith('grep='):
        pat=expr[len('grep='):].strip()
        try: n=len(re.findall(pat,gettxt(),re.M))
        except re.error as e: return False,'BAD_REGEX'
        return n>=1,'grep hits=%d'%n
    if head.startswith('grepcount='):
        rest=expr[len('grepcount='):].strip(); m0=re.match(r'^(.*)=(\d+)$',rest,re.S)
        if not m0: return False,'BAD_GREPCOUNT'
        pat,want=m0.group(1),int(m0.group(2))
        try: n=len(re.findall(pat,gettxt(),re.M))
        except re.error: return False,'BAD_REGEX'
        return n==want,'grepcount %d vs %d'%(n,want)
    m3=re.fullmatch(r'rows=(\d+)',head)
    if m3:
        n=0; hdr=0
        for ln in io.open(ap,encoding='utf-8',errors='replace'):
            s=ln.strip()
            if s.startswith('DISC_RECHECK '): continue
            if hdr==0: hdr=1; continue
            n+=1
        return n==int(m3.group(1)),'rows=%d'%n
    m2=re.fullmatch(r'bytes=(\d+)',head)
    if m2: return os.path.getsize(ap)==int(m2.group(1)),'bytes=%d'%os.path.getsize(ap)
    if head=='none': return None,'none'
    return None,'UNSUPPORTED'
expr_truth=[]
for r in cn:
    n=int(r[0]); expr=r[5].strip(); p=r[4].strip()
    ok,det=run_expr_local(p,expr) if expr and not expr.startswith('none') else (None,'SKIP')
    expr_truth.append((n,ok,det,expr[:30]))
    print('GOV expr id',n,'=',ok,det,'expr',expr[:35])
ck('gov_exprs_all_true', sum(1 for n,o,d,e in expr_truth if o is True)==12, str(expr_truth))
# negative control: fake id 9999 not in any table
ck('gov_neg_fake', 9999 not in land and 9999 not in {int(r[0]) for r in rows if r[0].strip().isdigit()})
print('TOTAL',sum(1 for _,c,_ in res if c),'/',len(res))
if not all(c for _,c,_ in res): sys.exit(1)
