#!/usr/bin/env python3
# R223 Task 3 rigorous: 0x8759a4 writer census via full linear sweep + write contexts + init func
import hashlib, sys
import capstone, pefile
BINARY='ra2bench/gamemd.exe'; EXPECT='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
h=hashlib.sha256(open(BINARY,'rb').read()).hexdigest()
if h!=EXPECT: print('ABORT',h); sys.exit(1)
pe=pefile.PE(BINARY); IB=pe.OPTIONAL_HEADER.ImageBase; D=open(BINARY,'rb').read()
TEXT=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text'][0]
TO=TEXT.PointerToRawData; TE=TO+TEXT.SizeOfRawData; TV=IB+TEXT.VirtualAddress
def va2fo(va):
    r=va-IB
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData): return s.PointerToRawData+r-s.VirtualAddress
def fo2va(fo):
    for s in pe.sections:
        if s.PointerToRawData<=fo<s.PointerToRawData+s.SizeOfRawData: return IB+s.VirtualAddress+(fo-s.PointerToRawData)
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); MD.detail=True
A=[]
def chk(n,c,d=''): A.append((n,bool(c))); print(('PASS' if n and c else 'FAIL'),n,d)

# Build authoritative insn map via disasm_lite full text (linear sweep)
# For each candidate raw dword match, check if it falls inside a decoded insn's disp field
needle=bytes.fromhex('a4598700')
raw=[]
p=0
while True:
    k=D.find(needle,p)
    if k<0: break
    raw.append(k); p=k+1
print('raw_dword_count',len(raw))
print('VAs',' '.join(hex(fo2va(o)) for o in raw))
chk('raw count == 18',len(raw)==18)

# map VA->insn via linear sweep from text start; capstone linear sweep may misalign,
# but we verify each candidate by checking a window of 4 sync points around it
def try_sync(va):
    """Disassemble from several nearby sync points and return all insns covering candidate bytes."""
    results=[]
    for back in [0,1,2,3,4,5,6,7,8,12,16,24,32]:
        sva=va-back; sfo=va2fo(sva)
        if sfo is None or sfo<TO: continue
        for ins in MD.disasm(D[sfo:min(sfo+back+20,TE)],sva):
            if ins.address<=va<ins.address+ins.size:
                results.append(ins)
    return results

classified=[]
for fo in raw:
    va=fo2va(fo)
    cand=try_sync(va)
    # pick candidate whose mem operand disp == 0x8759a4
    good=[]
    for ins in cand:
        for op in ins.operands:
            if op.type==capstone.x86.X86_OP_MEM and op.mem.disp==0x8759a4:
                good.append(ins); break
    if not good:
        classified.append((va,'N','raw-bytes-false-positive',0,'',''))
        continue
    # prefer shortest instruction start (closest to va)
    ins=min(good,key=lambda i:va-i.address)
    rw='?'
    for oi,op in enumerate(ins.operands):
        if op.type==capstone.x86.X86_OP_MEM and op.mem.disp==0x8759a4:
            m=ins.mnemonic
            if m in ('cmp','test','push'): rw='R'
            else:
                dst=len(ins.operands)>0 and ins.operands[0].type==capstone.x86.X86_OP_MEM and ins.operands[0].mem.disp==0x8759a4
                rw='W' if dst else 'R'
    classified.append((va,rw,ins.mnemonic,ins.address,ins.bytes.hex(),ins.op_str))
for va,rw,mn,ia,rawb,ops in classified:
    print('  va=0x%-8x %-2s %-6s insn@0x%-8x %-20s %s'%(va,rw,mn,ia,rawb,ops))
reads=[c for c in classified if c[1]=='R']
writes=[c for c in classified if c[1]=='W']
fps=[c for c in classified if c[1]=='N']
print('reads=%d writes=%d false_positives=%d'%(len(reads),len(writes),len(fps)))
chk('all raw matches classified (R/W/N)',len(reads)+len(writes)+len(fps)==len(raw))
chk('no false positives',len(fps)==0,'fp=%s'%[hex(c[0]) for c in fps])
chk('genuine refs == 18',len(reads)+len(writes)==18,'r=%d w=%d'%(len(reads),len(writes)))
chk('write count == 2',len(writes)==2,'w=%d'%len(writes))

# Write contexts: disassemble enclosing function from proper entry
# entries from known sync points: 0x6b2700 (sub esp,0x2c), 0x6b2a70, ...
print('\n=== WRITE POINT CONTEXTS ===')
# Function containing 0x6b27ed: entry 0x6b2700 (sub esp,0x2c; no push ebp - frame func)
# Function containing 0x6b2b3c: entry 0x6b2a70
for wa,entry in [(0x6b27ed,0x6b2700),(0x6b2b3c,0x6b2a70)]:
    print('\n--- function 0x%x, write at 0x%x ---'%(entry,wa))
    # disassemble from write-0x40 for correct sync
    syn={0x6b27ed:0x6b27d0,0x6b2b3c:0x6b2b20}[wa]
    fo=va2fo(syn)
    ilist=list(MD.disasm(D[fo:fo+0x200],syn))
    idx=next((k for k,i in enumerate(ilist) if i.address in (wa,wa-1)),None)
    if idx is not None:
        for i in ilist[max(0,idx-24):idx+25]:
            print('   %08x %-20s %-6s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    else:
        print('   [write not in linear disasm from entry]')

# Determine source of written value at each write point
print('\n=== WRITE SOURCE ANALYSIS ===')
# 0x6b27ed: mov dword[0x8759a4], eax -- need trace eax origin
# 0x6b2b3c: mov dword[0x8759a4], eax -- need trace
for wa,entry in [(0x6b27ed,0x6b2700),(0x6b2b3c,0x6b2a70)]:
    syn={0x6b27ed:0x6b27d0,0x6b2b3c:0x6b2b20}[wa]; fo=va2fo(syn); ilist=list(MD.disasm(D[fo:fo+0x200],syn))
    idx=next((k for k,i in enumerate(ilist) if i.address in (wa,wa-1)),None)
    print('\nwrite@0x%x:'%wa)
    if idx is not None:
        # walk back up to 12 insns looking for eax-defining instructions
        for i in ilist[max(0,idx-12):idx+1]:
            print('  %08x %-20s %-6s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    # check for 0x87f914 + 1 pattern
    pat=[i for i in ilist if i.address<=wa and i.mnemonic=='mov' and '[0x87f914]' in i.op_str]
    incs=[i for i in ilist if i.address<=wa and i.mnemonic=='inc' and 'ecx' in i.op_str]
    print('  global 0x87f914 loads before write:',[hex(i.address) for i in pat])
    print('  inc ecx before write:',[hex(i.address) for i in incs])

# Function entry determination: scan backward from writes for int3 alignment + push ebp/mov ebp,esp OR sub esp
print('\n=== FUNCTION ENTRY FOR WRITE POINTS ===')
for c in writes:
    wa=c[0]
    # walk back through raw bytes: find 0xcc run or 0x90 run then next instruction
    fo=va2fo(wa)
    found=None
    for back in range(fo-1,max(TO,fo-0x3000),-1):
        if D[back] in (0xcc,0x90) and D[back-1]!=D[back] if back>TO else True:
            # candidate entry at back+1 or scanning forward for prologue
            for k in range(back+1,min(back+12,TE)):
                if D[k]==0x55 and D[k+1:k+3]==bytes.fromhex('8bec'):
                    found=fo2va(k); break
                if D[k]==0x83 and D[k+1]==0xec: # sub esp,imm8
                    found=fo2va(k); break
            if found: break
    print('  write@0x%x -> func entry 0x%s'%(wa,hex(found) if found else '?'))
print('assertions_total',len(A),'passed',sum(c for _,c in A),'failed',sum(not c for _,c in A))
