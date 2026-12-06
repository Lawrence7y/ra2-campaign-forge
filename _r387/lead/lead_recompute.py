#!/usr/bin/env python3
# R387 lead independent recompute of audited disputes (rule D). Static-only, bounded local linear decode.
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
        va,sn=o2v(i);res.append((hex(va),sn,hex(i)));st=i+1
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
sec_map={n:(a,b) for n,a,b,r,s in secs}
ck('text_range',sec_map.get('.text')==(0x401000,0x7e038d),str(sec_map.get('.text')))
ck('rdata_range',sec_map.get('.rdata')==(0x7e1000,0x811074),str(sec_map.get('.rdata')))
ck('data_range',sec_map.get('.data')==(0x812000,0xb79be4),str(sec_map.get('.data')))

# positive control bytes
for va,n,e in [(0x7d3186,16,'8935808ab700c705808bb70020000000'),
               (0x7d3196,16,'8d86800400003bf0731e80660400830e'),
               (0x7d31af,15,'a1808ab70083c6240580040000ebde'),
               (0x7d93b1,16,'33db59895c2410895c2414bd808ab700'),
               (0x7d9452,16,'4381fd808bb700895c24100f8c5effff'),
               (0x7d947c,16,'8d0c9d808ab7008d908004000089013b'),
               (0x7cd9f5,16,'558bec8b450856833c85a8c28700008d'),
               (0x7cda04,16,'8d3485a8c28700753e576a18e81bbaff'),
               (0x7cda2b,16,'833e005957750aff15f4117e00893eeb'),
               (0x7cda38,16,'893eeb06e8a7b9ffff596a11e80d0000'),
               (0x7cda56,14,'558bec8b4508ff3485a8c28700ff')]:
    got=hx(va,n)
    ck('bytes@'+hex(va),got==e,got)

# raw dword counts
for val,cnt in [(0xb78a80,38),(0xb78b80,21),(0x87c2a8,4),(0x87c368,1),(0x87c4d4,4)]:
    hits=rawdword(val)
    ck('dword_count@'+hex(val),len(hits)==cnt,str(len(hits)))
ck('arith_0x480_div_0x24',(0x480//0x24==32 and 0x480%0x24==0),f'{0x480//0x24},{0x480%0x24}')
ck('arith_0x480_div_4',0x480//4==288,str(0x480//4))
ck('arith_0xc0_div_4',(0x87c368-0x87c2a8)==0xc0 and (0x87c368-0x87c2a8)//4==48,hex(0x87c368-0x87c2a8))

# Card A loop decode
L=lin(0x7d3186,0x7d31c2)
bya={int(k,16):v for k,v in ((i['a'],i) for i in L)}
ck('A_loop_start',bya.get(0x7d3186,{}).get('b')=='8935808ab700',str(bya.get(0x7d3186)))
ck('A_loop_sentinel_write',bya.get(0x7d318c,{}).get('b')=='c705808bb70020000000',str(bya.get(0x7d318c)))
ck('A_loop_lea_480',bya.get(0x7d3196,{}).get('b')=='8d8680040000',str(bya.get(0x7d3196)))
ck('A_loop_add_24',bya.get(0x7d31b4,{}).get('b')=='83c624',str(bya.get(0x7d31b4)))
ck('A_loop_add_480',bya.get(0x7d31b7,{}).get('b')=='0580040000',str(bya.get(0x7d31b7)))
ck('A_loop_backedge',bya.get(0x7d31bc,{}).get('b')=='ebde' and '0x7d319c' in bya.get(0x7d31bc,{}).get('o',''),str(bya.get(0x7d31bc)))
ck('A_loop_exit',0x7d31be in bya,str([hex(a) for a in sorted(bya) if a>=0x7d31be]))
ck('A_loop_count',len(L)>=13,str(len(L)))

# Card A ebx window and lea context
E=lin(0x7d93a0,0x7d94b8)
eba={int(k,16):v for k,v in ((i['a'],i) for i in E)}
ck('A_boundary_ret',eba.get(0x7d93a0,{}).get('b')=='c3',str(eba.get(0x7d93a0)))
ck('A_xor_ebx',eba.get(0x7d93b1,{}).get('b')=='33db',str(eba.get(0x7d93b1)))
ck('A_mov_ebp',eba.get(0x7d93bc,{}).get('b')=='bd808ab700',str(eba.get(0x7d93bc)))
ck('A_inc_ebx',eba.get(0x7d9452,{}).get('b')=='43',str(eba.get(0x7d9452)))
cmp54=eba.get(0x7d9453,{})
ck('A_cmp_ebx_imm',cmp54.get('b','').startswith('81fd808bb700'),str(cmp54))
ck('A_lea_scale4',eba.get(0x7d947c,{}).get('b')=='8d0c9d808ab700',str(eba.get(0x7d947c)))
# no EBX write in 0x7d93b1..0x7d947c other than xor/inc/mov esp restore
ebx_w=[i for i in E if 0x7d93b1<=int(i['a'],16)<=0x7d947c and
       (i['m'] in ('mov','xor','inc','dec','add','sub','or','and','pop','lea','imul') and
        ('ebx' in i['o'].split(',')[0] or i['m']=='pop' and 'ebx' in i['o']))]
ck('A_ebx_write_set',set(int(i['a'],16) for i in ebx_w)=={0x7d93b1,0x7d9405,0x7d941c,0x7d9446,0x7d9452},
   str([hex(int(i['a'],16)) for i in ebx_w]))

# Card B init decode
B=lin(0x7cd9f5,0x7cda56)
bba={int(k,16):v for k,v in ((i['a'],i) for i in B)}
ck('B_init_start',bba.get(0x7cd9f5,{}).get('b')=='55',str(bba.get(0x7cd9f5)))
ck('B_init_cmp_table',bba.get(0x7cd9fc,{}).get('b')=='833c85a8c2870000',str(bba.get(0x7cd9fc)))
ck('B_init_lea_table',bba.get(0x7cda04,{}).get('b')=='8d3485a8c28700',str(bba.get(0x7cda04)))
ck('B_init_writer',bba.get(0x7cda38,{}).get('b')=='893e',str(bba.get(0x7cda38)))
ck('B_init_recursive_call',bba.get(0x7cda26,{}).get('o')=='0x7cd9f5',str(bba.get(0x7cda26)))
ck('B_init_call_cda56',bba.get(0x7cda44,{}).get('o')=='0x7cda56',str(bba.get(0x7cda44)))
ck('B_init_ret',bba.get(0x7cda55,{}).get('b')=='c3',str(bba.get(0x7cda55)))
# only one write to indexed slot: scan all instructions in B for memory destination using 0x87c2a8
writes=[i for i in B if i['m']=='mov' and i['o'].startswith('dword ptr [esi]')]
ck('B_single_writer',len(writes)==1 and int(writes[0]['a'],16)==0x7cda38,str([(i['a'],i['o']) for i in writes]))
# no literal 48/0x30 bound in initializer window
bound_lits=[i for i in B if '0x30' in i['o'] or ',0x30' in i['o'] or '0xc0' in i['o'] or '0x87c368' in i['o']]
ck('B_no_bound_literal_in_init',len(bound_lits)==0,str([(i['a'],i['o']) for i in bound_lits]))

# import resolution for three IAT slots
try:
    imports={}
    for ent in pe.DIRECTORY_ENTRY_IMPORT:
        dll=ent.dll.decode(errors='replace')
        for imp in ent.imports:
            if imp.address is not None:
                imports[imp.address]=(dll,imp.name.decode(errors='replace') if imp.name else f'ord{imp.ordinal}')
except Exception as ex:
    imports={}
    ck('import_parse',False,str(ex))
for va in [0x7e11f4,0x7e11e8,0x7e11ec]:
    got=imports.get(va)
    ck('iat@'+hex(va),got is not None,str(got))

# negatives
ck('neg_shift_text',0x7d947c+0x10000>=0x7e1000,'shifted to rdata')
ck('neg_deadbeef_unmapped',v2o(0xdeadbeef) is None,str(v2o(0xdeadbeef)))
ck('neg_bss_no_raw',v2o(0xb78a80) is None and v2o(0xb78b80) is None,'b78a80/b78b80 no raw')
syms=json.load(open(ROOT+'/out/reverse/symbols.json'))
ck('neg_fabricated_symbol','ZZZ_R387_FABRICATED_SYMBOL' not in str(syms),'no fabricated symbol')
ck('neg_e8_to_cda56_count',len(e8to(0x7cda56))>=1,str(e8to(0x7cda56)[:10]))

# executor artifacts presence (advisory, not verdict)
import os
for p in ['_r387/carda/result.json','_r387/cardb/result.json','_r387/carda/SUMMARY_A.md','_r387/cardb/SUMMARY_B.md']:
    ck('artifact:'+p,os.path.exists(ROOT+'/'+p),'exists' if os.path.exists(ROOT+'/'+p) else 'missing')


# Auditor dispute recomputation (rule D)
A_ebx_confirmed={0x7d93b1,0x7d9405,0x7d941c,0x7d9446,0x7d9452}
ck('AUDIT_A3_ebx_multiple_writes_confirmed',
   set(int(i['a'],16) for i in ebx_w)==A_ebx_confirmed,
   str(sorted(hex(x) for x in set(int(i['a'],16) for i in ebx_w))))
ck('AUDIT_A2_bound_dual_path',
   bya.get(0x7d3196,{}).get('b')=='8d8680040000' and bya.get(0x7d31af,{}).get('b')=='a1808ab700' and bya.get(0x7d31b7,{}).get('b')=='0580040000',
   f"first={bya.get(0x7d3196,{}).get('b')} reload={bya.get(0x7d31af,{}).get('b')} add={bya.get(0x7d31b7,{}).get('b')}")
ck('AUDIT_A4_bss_only_no_runtime',v2o(0xb78a80) is None,'b78a80 BSS-only, no runtime claim permitted')
# B bound in sibling teardown 0x7cd9ca cmp / 0x7cd9d0 jl
T=lin(0x7cd9c0,0x7cd9d2)
tba={int(k,16):v for k,v in ((i['a'],i) for i in T)}
ck('AUDIT_B3_bound_in_teardown',
   tba.get(0x7cd9ca,{}).get('b')=='81fe68c38700' and tba.get(0x7cd9d0,{}).get('o')=='0x7cd996',
   f"cmp={tba.get(0x7cd9ca)} jl={tba.get(0x7cd9d0)}")
ck('AUDIT_B4_single_writer_H2_consistent',len(writes)==1 and int(writes[0]['a'],16)==0x7cda38 and len(bound_lits)==0,
   'single writer but no in-init bound -> H2 consistent')

passed=sum(1 for _,c,_ in C if c)
out={'checks':[{'name':n,'pass':c,'evidence':e} for n,c,e in C],'passed':passed,'total':len(C),
     'card_a_loop':L,'card_a_ebx':E,'card_b_init':B}
with open(ROOT+'/_r387/lead/lead_recompute.json','w') as f:json.dump(out,f,indent=2)
with open(ROOT+'/_r387/lead/lead_recompute.out','w') as f:
    for n,c,e in C:f.write(('PASS' if c else 'FAIL')+' '+n+' :: '+e+'\n')
    f.write(f'SUMMARY {passed}/{len(C)}\n')
print(f'RECOMPUTE {passed}/{len(C)}')
for n,c,e in C:
    if not c:print('FAIL',n,e)
