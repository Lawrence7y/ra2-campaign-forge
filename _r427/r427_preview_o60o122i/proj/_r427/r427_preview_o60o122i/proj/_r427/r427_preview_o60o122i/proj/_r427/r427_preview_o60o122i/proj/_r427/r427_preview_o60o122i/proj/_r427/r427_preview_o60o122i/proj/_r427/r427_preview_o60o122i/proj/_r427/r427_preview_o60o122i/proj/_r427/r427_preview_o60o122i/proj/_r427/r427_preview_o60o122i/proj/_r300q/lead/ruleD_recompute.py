#!/usr/bin/env python3
# R300Q lead rule-D recomputation: independent check of executor A/B claims.
from pathlib import Path
import hashlib, re, struct, sys

BASE = Path('/home/t628/projects/ra2-campaign-forge')
PEP = BASE / 'ra2bench/gamemd.exe'
TSVP = BASE / '_r281_lead/insn.tsv'
PE = PEP.read_bytes()
TSV = TSVP.read_bytes()
IB = 0x400000
SECS = [
    ('.text',  0x1000,   0x3df38d, 0x1000,   0x3e0000),
    ('.rdata', 0x3e1000, 0x30074,  0x3e1000, 0x31000),
    ('.data',  0x412000, 0x367be4, 0x412000, 0x6c000),
    ('.rsrc',  0x77a000, 0x18128,  0x47e000, 0x19000),
    ('.detour',0x793000, 0x2718,   0x497000, 0x3000),
]
P = F = 0
def chk(name, cond, detail=''):
    global P, F
    if cond: P+=1; print(f'PASS {name} {detail}')
    else: F+=1; print(f'FAIL {name} {detail}')

def sec_of(va):
    r = va - IB
    for n,rv,vs,ro,rs in SECS:
        if rv <= r < rv+vs:
            o = ro+(r-rv)
            return n,r,o,(ro<=o<ro+rs and o+32<=len(PE))
    return None

ROWS=[]
with TSVP.open() as f:
    for ln in f:
        a=ln.rstrip('\n').split('\t')
        if len(a)>=4: ROWS.append(a)
BYADDR={int(r[0],16):r for r in ROWS}

def refs(tok):
    pat=re.compile(r'(?<![0-9a-f])'+re.escape(tok)+r'(?![0-9a-f])')
    return [r for r in ROWS if pat.search(r[3])]

def classify(r,tok):
    o=r[3].lower().replace(' ','')
    if r[2].lower()=='lea' or o.startswith('lea'): return 'lea'
    if o.startswith('dwordptr[') and tok in o and '],' in o:
        rhs=o.split('],',1)[1]
        if rhs in ('eax','ecx','edx','esi','edi','ebx','esp','ebp') or re.fullmatch(r'0x[0-9a-f]+',rhs): return 'store'
    # mov reg, immediate: operands column is 'reg, 0x...'
    if re.match(r'^[a-z]{3},0x[0-9a-f]+$',o) and tok in o: return 'immediate'
    return 'load'

SAMPLES={0x40570e:'c78198000000b8e18700',0x405be2:'c7410c94e28700',0x406b2e:'c7053ce78700c0e28700',
         0x4293b2:'c702e8f78700',0x4e4f50:'c705303f8b00c42b8200'}

def main():
    chk('tsv_sha',hashlib.sha256(TSV).hexdigest()=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
    chk('pe_sha',hashlib.sha256(PE).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
    chk('tsv_lines',len(ROWS)==1392706,str(len(ROWS)))
    # A claims
    rr=refs('0xb78bc4')
    chk('A_refs_b78bc4_19',len(rr)==19,str(len(rr)))
    addrs=sorted(int(r[0],16) for r in rr)
    expected=[0x7cb277,0x7cb290,0x7cb2d2,0x7cb365,0x7cb37e,0x7cb397,0x7d2dc3,0x7d2dde,0x7d2e11,0x7d2e1a,0x7d2e30,0x7d2e42,0x7d3419,0x7d3442,0x7d3454,0x7d3461,0x7d57a7,0x7d57ba,0x7d57d8]
    chk('A_refs_addr_set',addrs==expected)
    kinds={k:sum(1 for r in rr if classify(r,'0xb78bc4')==k) for k in ['load','store','lea','immediate']}
    print('A_ref_kinds',kinds)
    chk('A_ref_kinds',kinds['load']==17 and kinds['store']==2 and kinds['lea']==0 and kinds['immediate']==0)
    ra=refs('0xb78a80')
    chk('A_refs_b78a80_38',len(ra)==38,str(len(ra)))
    ka={k:sum(1 for r in ra if classify(r,'0xb78a80')==k) for k in ['load','store','lea','immediate']}
    print('A_ref_kinds_b78a80',ka)
    chk('A_ref_kinds_b78a80',ka['load']==27 and ka['store']==1 and ka['lea']==8 and ka['immediate']==2)
    for va in (0xb78bc4,0xb78a80,0xb78bc0):
        s=sec_of(va); chk(f'A_bss_{va:x}',s is not None and not s[3],str(s))
    s=sec_of(0x87c2a8)
    chk('A_c2a8_bytes',s and s[3] and PE[s[2]:s[2]+8].hex()=='000000003882b700')
    chk('A_global_delta',0xb78bc4-0xb78a80==0x144)
    # Loop rows
    loopA=[
        (0x7cb390,'33c9','xor','ecx, ecx'),(0x7cb392,'b850bf8700','mov','eax, 0x87bf50'),
        (0x7cb397,'8b15c48bb700','mov','edx, dword ptr [0xb78bc4]'),(0x7cb39d,'890411','mov','dword ptr [ecx + edx], eax'),
        (0x7cb3a0,'83c020','add','eax, 0x20'),(0x7cb3a3,'83c104','add','ecx, 4'),
        (0x7cb3a6,'3dd0c18700','cmp','eax, 0x87c1d0'),(0x7cb3ab,'7cea','jl','0x7cb397')]
    for a,byt,mn,ops in loopA:
        r=BYADDR.get(a)
        chk(f'A_loopA_row_{a:x}',r is not None and r[1].lower()==byt and r[2].lower()==mn and ops.lower().replace(' ','')==r[3].lower().replace(' ',''),str(r))
    for a in (0x7cb365,0x7cb37e):
        r=BYADDR.get(a); chk(f'A_store_row_{a:x}',r is not None and r[1].lower()=='a3c48bb700' and r[3].lower().replace(' ','')=='dwordptr[0xb78bc4],eax',str(r))
    # B claims
    writers=[]
    for r in ROWS:
        if r[2].lower()=='mov' and r[1].lower().startswith('c7') and 'dword ptr' in r[3].lower():
            m=re.search(r',\s*(0x[0-9a-f]+)',r[3])
            if m and 0x800000<=int(m.group(1),16)<=0x8fffff: writers.append((r,int(m.group(1),16)))
    chk('B_writer_total_192',len(writers)==192,str(len(writers)))
    dest=[];imm=[]
    for r,v in writers:
        m=re.search(r'dword ptr \[([^\]]+)\]',r[3])
        if 0x87bf50<=v<=0x87c1d0: imm.append(r)
        if m:
            nums=re.findall(r'0x[0-9a-f]+',m.group(1))
            if nums and 0x87bf50<=int(nums[-1],16)<=0x87c1d0: dest.append(r)
    chk('B_dest_subset_empty',len(dest)==0,str(len(dest)))
    chk('B_imm_subset_empty',len(imm)==0,str(len(imm)))
    chk('B_c2a8_refs_4',len(refs('0x87c2a8'))==4)
    chk('B_negctrl_87c2a9_refs_0',len(refs('0x87c2a9'))==0)
    chk('B_negctrl_87c2a9_writer_imm_0',sum(1 for r,v in writers if v==0x87c2a9)==0)
    # sample writers byte anchors and their body has no 87c2a8 ref
    all_c2a8_addrs=[int(r[0],16) for r in refs('0x87c2a8')]
    for a,expect in SAMPLES.items():
        r=BYADDR.get(a); chk(f'B_writer_{a:x}_row',r is not None and r[1].lower()==expect,str(r))
        # body: from writer to first ret at or after writer address with same instruction stream is too strict;
        # verify no 87c2a8 reference address lies between nearest preceding ret and next ret containing writer
        prev=[x for x in sorted(BYADDR) if x<a and BYADDR[x][2].lower()=='ret']
        nxt=[x for x in sorted(BYADDR) if x>a and BYADDR[x][2].lower()=='ret']
        lo=prev[-1] if prev else 0; hi=nxt[0] if nxt else a
        shared=[x for x in all_c2a8_addrs if lo<x<hi]
        chk(f'B_writer_{a:x}_no_c2a8_in_body',not shared,f'body {lo:x}..{hi:x} shared={shared}')
    # summary line claims
    sa=(BASE/'_r300q/cardA/SUMMARY_A.md').read_bytes()
    sb=(BASE/'_r300q/cardB/SUMMARY_B.md').read_bytes()
    chk('A_summary_LF',b'\r' not in sa and b'`' not in sa)
    chk('B_summary_LF',b'\r' not in sb and b'`' not in sb)
    chk('A_summary_verdict_H1',b'VERDICT: H1' in sa)
    chk('B_summary_verdict_H2',b'VERDICT=H2' in sb)
    print(f'RULE_D_RECOMPUTE_SUMMARY PASS={P} FAIL={F}')
    return 0 if F==0 else 1

if __name__=='__main__': sys.exit(main())
