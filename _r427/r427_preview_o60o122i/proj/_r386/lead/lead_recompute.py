#!/usr/bin/env python3
# R386 lead independent recompute of audited disputes (rules D). Static-only, bounded local linear decode.
import hashlib, struct, json, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM

ROOT='/home/t628/projects/ra2-campaign-forge'
P=ROOT+'/ra2bench/gamemd.exe'
d=open(P,'rb').read()
pe=pefile.PE(P)
IB=pe.OPTIONAL_HEADER.ImageBase
secs=[]
for s in pe.sections:
    n=s.Name.rstrip(b'\0').decode(errors='replace')
    secs.append((n,IB+s.VirtualAddress,IB+s.VirtualAddress+s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData))
def v2o(va):
    for n,a,b,r,sz in secs:
        if a<=va<b:
            o=r+va-a
            return o if o<len(d) and o<r+sz else None
    return None
def o2v(o):
    for n,a,b,r,sz in secs:
        if r<=o<r+sz:return a+o-r,n
    return None,'?'
def hx(va,n):
    o=v2o(va);return d[o:o+n].hex() if o is not None else 'UNMAPPED'
md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
def lin(start,end):
    o=v2o(start);out=[]
    if o is None:return out
    for ins in md.disasm(d[o:o+(end-start)],start):
        if ins.address>=end:break
        out.append(dict(a=hex(ins.address),b=ins.bytes.hex(),m=ins.mnemonic,o=ins.op_str,
            ops=[(op.type, op.imm if op.type==X86_OP_IMM else (op.mem.disp if op.type==X86_OP_MEM else None)) for op in ins.operands]))
    return out
def rawdword(val):
    pat=struct.pack('<I',val);res=[];st=0
    while True:
        i=d.find(pat,st)
        if i<0:break
        va,sn=o2v(i);res.append((va,sn,i));st=i+1
    return res
def e8to(tgt):
    r=[]
    for n,a,b,ro,sz in secs:
        if n!='.text':continue
        for o in range(ro,min(ro+sz,len(d))-5):
            if d[o]==0xe8:
                va=a+o-ro;rel=struct.unpack_from('<i',d,o+1)[0]
                if va+5+rel==tgt:r.append(va)
    return r
C=[]
def ck(name,cond,ev=''):C.append((name,bool(cond),str(ev)))

# baseline
ck('sha256',hashlib.sha256(d).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',hashlib.sha256(d).hexdigest())
ck('imagebase',IB==0x400000,hex(IB))
ck('text_range',(0x401000,0x7e038d) in [(a,b) for n,a,b,r,s in secs])
for va,n,e in [(0x7d86d1,16,'5083ec2cdb7c240cdb3c24e8fff7ffff'),(0x7cef82,16,'833da081b700017404def1eb05e83d97'),
               (0x7ceb0e,16,'6870987f0050ff1550127e0085c07405'),(0x7d947c,16,'8d0c9d808ab7008d908004000089013b'),
               (0x7d94b5,5,'e89c45ffff')]:
    ck('bytes_%x'%va,hx(va,n)==e,hx(va,n))
ck('dword_b781a0_count',len(rawdword(0xb781a0))==2,str(len(rawdword(0xb781a0))))
ck('dword_b78a80_count',len(rawdword(0xb78a80))==38,str(len(rawdword(0xb78a80))))
ck('dword_87c2a8_count',len(rawdword(0x87c2a8))==4,str(len(rawdword(0x87c2a8))))
ck('dword_87c368_count',len(rawdword(0x87c368))==1,str(len(rawdword(0x87c368))))
ck('E8_to_7d86d1',e8to(0x7d86d1)==[0x7cef8f],str(list(map(hex,e8to(0x7d86d1)))))
ck('E8_to_7ceaff',e8to(0x7ceaff)==[0x7c8f4b],str(list(map(hex,e8to(0x7ceaff)))))
ck('E8_to_7c8f46',len(e8to(0x7c8f46))==0,str(len(e8to(0x7c8f46))))

# A2: 0x7d86d1 body (truncate at first ret, not arbitrary +256 span)
callee_all=lin(0x7d86d1,0x7d86d1+256)
ret_found=next((x for x in callee_all if x['m']=='ret'),None)
callee=[x for x in callee_all if ret_found is None or int(x['a'],16)<=int(ret_found['a'],16)]
ck('A2_callee_rets_within_256',ret_found is not None,str(ret_found))
ck('A2_callee_no_abs_dword',not any(any(t==X86_OP_IMM and isinstance(v,int) and 0x400000<=v<0xc00000 for t,v in x['ops']) for x in callee if x['m']!='call'))
ck('A2_callee_no_indirect_call',not any(x['m']=='call' and x['o'].startswith(('dword','qword','word')) for x in callee))
calls=[x for x in callee if x['m']=='call']
ck('A2_callee_direct_call_7d7ee0',len(calls)==1 and '0x7d7ee0' in calls[0]['o'],str(calls))
# transitive callee 0x7d7ee0 (truncate at first ret)
sub_all=lin(0x7d7ee0,0x7d7ee0+256)
subret=next((x for x in sub_all if x['m']=='ret'),None)
sub=[x for x in sub_all if subret is None or int(x['a'],16)<=int(subret['a'],16)]
ck('A4_transitive_7d7ee0_ret',subret is not None,str(subret))
subabs=[(x['a'],x['o']) for x in sub if any(t==X86_OP_IMM and isinstance(v,int) and 0x400000<=v<0xc00000 for t,v in x['ops'])]
ck('A4_7d7ee0_no_global_abs',not any(any(k in o for k in ('0xb781a0','0x87','0xb78')) for a,o in subabs),str(subabs))
submem=[(x['a'],x['o']) for x in sub if any(t==X86_OP_MEM and isinstance(v,int) and 0x812000<=v<0xb79be4 for t,v in x['ops'])]
ck('A4_7d7ee0_no_global_mem',len(submem)==0,str(submem))
ck('A4_no_probe_chain_in_sub',not any(any(k in x['o'] for k in ('0xb781a0','0x7ceaff','0x7c8f46')) for x in sub))

# A3: guarded path aligned decode
g=lin(0x7cef00,0x7cf050)
gaddrs=[int(x['a'],16) for x in g]
ck('A3_7cef70_mid_instruction',0x7cef70 not in gaddrs and 0x7cef6e in gaddrs)
for a in (0x7cef82,0x7cef89,0x7cef8f):
    ck('A3_boundary_%x'%a,a in gaddrs)
gmem=[(x['a'],x['o']) for x in g if any(t==X86_OP_MEM and isinstance(v,int) and v in (0x87c4f0,0x87c4fa) for t,v in x['ops'])]
ck('A3_globals_87c4f0_87c4fa',any('0x87c4f0' in o for a,o in gmem) and any('0x87c4fa' in o for a,o in gmem),str(gmem))
ck('A3_rawcount_87c4f0',len(rawdword(0x87c4f0))==6,str(len(rawdword(0x87c4f0))))
ck('A3_rawcount_87c4fa',len(rawdword(0x87c4fa))==1,str(len(rawdword(0x87c4fa))))

# B3 dispute: writer at 0x7d3186 vs 0x7d3187 (linear from prologue)
w=lin(0x7d3164,0x7d31a0)
wa={int(x['a'],16):x for x in w}
ck('B3_0x7d3186_mov_writer',0x7d3186 in wa and wa[0x7d3186]['m']=='mov' and '0xb78a80' in wa[0x7d3186]['o'],str(wa.get(0x7d3186)))
ck('B3_0x7d3187_is_continuation',0x7d3187 not in wa)
ck('B3_next_init_0x7d318c',any(x['a']=='0x7d318c' and '0xb78b80' in x['o'] for x in w),str([x for x in w if x['a']=='0x7d318c']))
# second misaligned hit 0x7d32a6
w2=lin(0x7d32a0,0x7d32c0)
w2a={int(x['a'],16):x for x in w2}
ck('B3_0x7d32a6_mov_ecx',0x7d32a6 in w2a and w2a[0x7d32a6]['m']=='mov' and '0xb78a80' in w2a[0x7d32a6]['o'],str(w2a.get(0x7d32a6)))
ck('B3_0x7d32a7_not_start',0x7d32a7 not in w2a)

# B2 dispute: ebx definitions in 0x7d93a1..0x7d947c
b=lin(0x7d93a1,0x7d947c+8)
ck('B2_ebx_xor_at_93b1',any(x['a']=='0x7d93b1' and x['m']=='xor' and 'ebx' in x['o'] for x in b),str([x for x in b if x['a']=='0x7d93b1']))
ck('B2_ebx_lea_at_9405',any(x['a']=='0x7d9405' and x['m']=='lea' and 'ebx' in x['o'] for x in b),str([x for x in b if x['a']=='0x7d9405']))
ck('B2_ebx_inc_at_9452',any(x['a']=='0x7d9452' and x['m']=='inc' and 'ebx' in x['o'] for x in b),str([x for x in b if x['a']=='0x7d9452']))
ck('B2_target_7d947c_aligned',any(x['a']=='0x7d947c' for x in b))
ck('B2_b78a80_lea_scale4',any(x['a']=='0x7d947c' and 'ebx*4' in x['o'] and '0xb78a80' in x['o'] for x in b))

# C3 dispute: 0x87c2a8 hits are cmp/push reads, writer is register-indirect
c3=lin(0x7cd9f5,0x7cda80)
c3by={int(x['a'],16):x for x in c3}
for a in (0x7cd9fc,0x7cda04,0x7cda38,0x7cda5c):
    ck('C3_insn_%x_present'%a,a in c3by,str(c3by.get(a)))
ck('C3_87c2a8_writer_register_indirect',0x7cda38 in c3by and c3by[0x7cda38]['m']=='mov' and '[esi]' in c3by[0x7cda38]['o'])

# negatives
p1=0x7d947c+0x10000
mapped=v2o(p1)
ck('NEG_plus10000_not_text',mapped is not None and o2v(mapped)[1]!='.text',str(o2v(mapped)) if mapped else 'unmapped')
ck('NEG_deadbeef_unmapped',v2o(0xdeadbeef) is None)
ck('NEG_bss_b78a80_no_raw',v2o(0xb78a80) is None)
ck('NEG_b781a0_no_raw',v2o(0xb781a0) is None)
sym=json.load(open(ROOT+'/out/reverse/symbols.json'))
ck('NEG_fabricated_symbol_zero',('R386_Fabricated_Writer_b78a80_0000' not in json.dumps(sym)))

out=dict(checks=[dict(name=n,pass_=p,evidence=e) for n,p,e in C],
         callee=callee,write_region=w,write_region2=w2,
         ebx_region=b,c3_region=c3,guard_window=g,
         total=len(C),passed=sum(1 for _,p,_ in C if p))
json.dump(out,open(ROOT+'/_r386/lead/lead_recompute.json','w'),indent=1)
npass=sum(1 for _,p,_ in C if p)
print('TOTAL',len(C),'PASS',npass,'FAIL',len(C)-npass)
for n,p,e in C:
    if not p:print('FAIL',n,e)
print('--- callee 0x7d86d1 ---')
for x in callee:print(x['a'],x['b'],x['m'],x['o'])
print('--- writer region 0x7d3164 ---')
for x in w:print(x['a'],x['b'],x['m'],x['o'])
print('--- region 0x7d32a0 ---')
for x in w2:print(x['a'],x['b'],x['m'],x['o'])
print('--- ebx region selected ---')
for x in b:
    if 'ebx' in x['o'] or x['a'] in ('0x7d947c','0x7d94b5'):print(x['a'],x['b'],x['m'],x['o'])
print('--- C3 region ---')
for x in c3:print(x['a'],x['b'],x['m'],x['o'])
