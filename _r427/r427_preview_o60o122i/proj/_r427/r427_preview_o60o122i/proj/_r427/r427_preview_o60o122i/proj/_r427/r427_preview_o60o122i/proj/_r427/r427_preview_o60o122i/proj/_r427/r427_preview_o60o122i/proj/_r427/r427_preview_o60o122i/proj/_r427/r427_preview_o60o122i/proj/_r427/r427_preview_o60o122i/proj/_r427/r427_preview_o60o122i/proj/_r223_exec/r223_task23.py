#!/usr/bin/env python3
# R223 Tasks 2 & 3: independent 0x7c6620 review + 0x8759a4 writer census
import hashlib, sys, re
from collections import defaultdict
import capstone, pefile

BINARY='ra2bench/gamemd.exe'; EXPECT='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
h=hashlib.sha256(open(BINARY,'rb').read()).hexdigest()
if h!=EXPECT: print('ABORT',h); sys.exit(1)
pe=pefile.PE(BINARY); IB=pe.OPTIONAL_HEADER.ImageBase; D=open(BINARY,'rb').read()
TEXT=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text'][0]
TV=IB+TEXT.VirtualAddress; TO=TEXT.PointerToRawData; TE=TO+TEXT.SizeOfRawData
def va2fo(va):
    r=va-IB
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            return s.PointerToRawData+r-s.VirtualAddress
    return None
def fo2va(fo):
    for s in pe.sections:
        if s.PointerToRawData<=fo<s.PointerToRawData+s.SizeOfRawData:
            return IB+s.VirtualAddress+(fo-s.PointerToRawData)
    return None
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); MD.detail=True
MDL=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); MDL.detail=False

def disasm_range(va,end): return list(MD.disasm(D[va2fo(va):va2fo(end)],va))

A=[]
def chk(name,cond,detail=''):
    A.append((name,bool(cond))); print(('PASS' if cond else 'FAIL'),name,detail)

print('='*72); print('R223 TASK 2 - 0x7c6620 INDEPENDENT REVIEW'); print('='*72)
print('sha256',h)
ins=disasm_range(0x7c6620,0x7c6740)
for i in ins: print('  %08x  %-22s %-7s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))

# T1: body [0x7c6620,0x7c672a), int3 at 0x7c672a
first_int3=next(i.address for i in ins if i.mnemonic=='int3')
last_ret=max(i.address for i in ins if i.mnemonic=='ret')
t1=(first_int3==0x7c672a and last_ret==0x7c6729 and len([i for i in ins if i.address<first_int3])>0)
chk('T1 body [0x7c6620,0x7c672a) 0x10a bytes, int3 at 0x7c672a',first_int3==0x7c672a and 0x7c672a-0x7c6620==0x10a, 'first_int3=0x%x'%first_int3)

# T2 rec = dword[0xb0b6ec] + (arg1 + arg2 * dword[0x8759a4])*8
# instructions: 0x7c662a mov eax,[ebp+0xc] (arg2); 0x7c662d mov esi,[0xb0b6ec];
# 0x7c6633 imul eax,[0x8759a4]; 0x7c663a add eax,[ebp+8] (arg1); 0x7c663d lea esi,[esi+eax*8]
t2_pattern=(any(i.address==0x7c662d and i.mnemonic=='mov' and '[0xb0b6ec]' in i.op_str for i in ins) and
            any(i.address==0x7c6633 and i.mnemonic=='imul' and '[0x8759a4]' in i.op_str for i in ins) and
            any(i.address==0x7c663d and i.mnemonic=='lea' and 'eax*8' in i.op_str for i in ins))
chk('T2 rec=dword[0xb0b6ec]+(arg1+arg2*dword[0x8759a4])*8, step from global',t2_pattern)

# T3: fields [rec+0] value, [rec+4] flags; bit0 test at 0x7c667d, bit1 or at 0x7c66c7/0x7c66dc
t3=(any(i.address==0x7c667d and 'test' in i.mnemonic and '[esi + 4]' in i.op_str and ', 1' in i.op_str for i in ins)
    and any(i.mnemonic=='or' and '[esi + 4]' in i.op_str and ', 2' in i.op_str for i in ins)
    and any(i.mnemonic=='mov' and i.op_str.startswith('eax, dword ptr [esi]') for i in ins))
chk('T3 fields [rec+0] value / [rec+4] flags, bit0 & bit1 separate',t3)

# T4: edi=ecx=0xffffffff; cmp reg,2 / jl; or eax,ecx + test at 0x7c6651
t4=(any(i.address==0x7c6645 and i.op_str=='edi, 0xffffffff' for i in ins) and
    any(i.address==0x7c664a and i.op_str=='ecx, 0xffffffff' for i in ins) and
    any(i.address==0x7c6651 and i.mnemonic=='or' and i.op_str=='eax, ecx' for i in ins) and
    any(i.address==0x7c6653 and i.mnemonic=='test' and i.op_str=='eax, eax' for i in ins) and
    any(i.mnemonic=='jl' for i in ins))
# count cmp reg,2 / jl pairs
cmps=[i.address for i in ins if i.mnemonic=='cmp' and i.op_str.endswith(', 2')]
jls=[i.address for i in ins if i.mnemonic=='jl']
chk('T4 dual loop edi/ecx=0xffffffff, cmp reg,2/jl, (0,0) early exit at 0x7c6651',t4 and len(cmps)>=2 and len(jls)>=2, 'cmp,2@%s jl@%s'%([hex(x) for x in cmps],[hex(x) for x in jls]))

# T5: single recursive call at 0x7c66ee, call 0x7c6620, lea esp,[esp+0x10]
calls=[i for i in ins if i.mnemonic=='call']
rec_calls=[i for i in calls if i.op_str=='0x7c6620']
t5=(len(rec_calls)==1 and rec_calls[0].address==0x7c66ee and any(i.address==0x7c66f3 and i.mnemonic=='lea' and '[esp + 0x10]' in i.op_str for i in ins))
pushargs=[i.address for i in ins if 0x7c66e2<=i.address<=0x7c66eb and i.mnemonic=='push']
chk('T5 single recursive call 0x7c66ee, 4 args, lea esp,[esp+0x10]',t5 and len(pushargs)==4, 'calls=%d pushargs=%d'%(len(calls),len(pushargs)))

# T6: two cmp eax,0xc compare abs(neighbor - current)
cmpc=[i.address for i in ins if i.mnemonic=='cmp' and i.op_str=='eax, 0xc']
# abs pattern: cdq/xor eax,edx/sub eax,edx before each cmp
abspat=all(any(j.mnemonic=='cdq' for j in ins if c-16<=j.address<c) for c in cmpc)
chk('T6 two cmp eax,0xc on abs(neighbor-current)',len(cmpc)==2 and abspat,'cmpc=%s'%([hex(x) for x in cmpc]))

# T7: 3 rets, values 0/1 only
rets=[i for i in ins if i.mnemonic=='ret']
zxor=[i.address for i in ins if i.mnemonic=='xor' and i.op_str=='eax, eax']
m1=[i.address for i in ins if i.mnemonic=='mov' and i.op_str=='eax, 1']
chk('T7 exactly 3 ret, returns only 0 or 1',len(rets)==3 and len(zxor)>=2 and len(m1)>=1,'rets=%d xor0=%d mov1=%d'%(len(rets),len(zxor),len(m1)))

# T8: no external callers - full .text e8/e9 rel32 scan + dword literal + push imm32
# disasm_lite full .text, find call/jmp targeting 0x7c6620
target_hits=[]
for va,sz,mn,op in MDL.disasm_lite(D[TO:TE],TV):
    if mn in ('call','jmp') and op.endswith('0x7c6620'):
        target_hits.append(va)
# raw E8 relative call: e8 rel32 where va+5+rel32==0x7c6620
for i in range(TO,TE-5):
    if D[i]==0xe8:
        rel=int.from_bytes(D[i+1:i+5],'little',signed=True)
        if fo2va(i)+5+rel==0x7c6620: target_hits.append(fo2va(i))
# raw dword literal little-endian 20 66 7c 00 count in whole file
lit=bytes.fromhex('20667c00')
lit_count=D.count(lit)
push_imm=bytes.fromhex('6820667c00')
push_count=D.count(push_imm)
chk('T8 no external callers: only self-recursive call, no dword literal, no push imm32',
    set(target_hits)=={0x7c66ee} and lit_count==0 and push_count==0,
    'target_hits=%s lit=%d push=%d'%([hex(x) for x in target_hits],lit_count,push_count))

print('\n'+'='*72); print('R223 TASK 3 - 0x8759a4 CENSUS'); print('='*72)
# raw dword occurrences of a4 59 87 00
needle=bytes.fromhex('a4598700')
occ=[]
pos=0
while True:
    k=D.find(needle,pos)
    if k<0: break
    occ.append(k); pos=k+1
print('raw_dword 0x8759a4 occurrences in whole file:',len(occ))
print('VAs:', ' '.join(hex(fo2va(o)) for o in occ))
chk('T3 census: raw dword 0x8759a4 count == 18',len(occ)==18,'count=%d'%len(occ))

# classify each occurrence by disassembling containing instruction (use nearby sync)
def insn_at_fo(fo):
    va=fo2va(fo)
    # try back up to 12 bytes for instruction start
    for back in range(12,0,-1):
        sfo=fo-back
        if sfo<TO: continue
        try: ii=next(MD.disasm(D[sfo:sfo+back+12],fo2va(sfo)),None)
        except Exception: ii=None
        if ii and ii.address<=va<ii.address+ii.size:
            return ii
    try: return next(MD.disasm(D[fo:fo+12],va),None)
    except Exception: return None

classified=[]
for fo in occ:
    va=fo2va(fo); ii=insn_at_fo(fo)
    if ii:
        # determine R/W: memory operand with disp 0x8759a4
        rw='?'
        for oi,op in enumerate(ii.operands):
            if op.type==capstone.x86.X86_OP_MEM and op.mem.disp==0x8759a4:
                if ii.mnemonic in ('cmp','test','push'): rw='R'
                else:
                    dst=len(ii.operands)>0 and ii.operands[0].type==capstone.x86.X86_OP_MEM and ii.operands[0].mem.disp==0x8759a4
                    rw='W' if dst else 'R'
        classified.append((va,ii.mnemonic,ii.op_str,rw,ii.bytes.hex()))
    else:
        classified.append((va,'?','?','?','?'))
for va,mn,ops,rw,raw in classified:
    print('  va=0x%-8x %-6s %-4s %-7s %s'%(va,mn,rw,raw,ops))
writes=[c for c in classified if c[3]=='W']
reads=[c for c in classified if c[3]=='R']
print('reads=%d writes=%d unknown=%d'%(len(reads),len(writes),len([c for c in classified if c[3]=='?'])))
chk('T3: all 18 occurrences classified R or W',all(c[3] in ('R','W') for c in classified))

# context for each write: 24 instructions before/after
for va,mn,ops,rw,raw in writes:
    print('\n--- WRITE at 0x%x context (+/-24 insns) ---'%va)
    start=max(0x401000,va-0x100); startfo=va2fo(start)
    ctx=list(MD.disasm(D[startfo:va2fo(va)+0x80],start))
    idx=next((k for k,i in enumerate(ctx) if i.address==va),None)
    if idx is not None:
        for i in ctx[max(0,idx-24):idx+25]:
            print('   %08x %-20s %-6s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))

# find function entry containing each write: walk backwards for int3 boundary + push ebp/mov ebp,esp
def find_entry(va):
    fo=va2fo(va)
    # scan back for int3 run (0xcc) followed by push ebp 55 8bec
    for back in range(fo-1,max(TO,fo-0x4000),-1):
        if D[back]==0xcc and D[back+1]!=0xcc:
            # look for push ebp/mov ebp,esp in next 8 bytes
            for k in range(back+1,min(back+8,TE)):
                if D[k]==0x55 and D[k+1:k+3]==bytes.fromhex('8bec'):
                    return fo2va(k),fo2va(back)
    return None,None
for va,mn,ops,rw,raw in writes:
    ent,bound=find_entry(va)
    print('WRITE 0x%x -> function entry 0x%s (preceded by int3 at 0x%s)'%(va,('%x'%ent) if ent else '?',('%x'%bound) if bound else '?'))

print('\nassertions_total',len(A),'passed',sum(c for _,c in A),'failed',sum(not c for _,c in A))
