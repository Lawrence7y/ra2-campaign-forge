import capstone,re,collections,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
TEXT_LO,TEXT_HI=0x401000,0x7e1000
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
R=[]
def chk(n,c,e=''):
    R.append((n,c)); print(("  PASS " if c else "  FAIL ")+n+(("  "+str(e)) if e else ''))
print("=== 1. audit claim A: 0x6660xx block writes DOUBLE halves, eax=0x3ff00000 ===")
for i in md.disasm(data[f2o(0x666084):f2o(0x6660b8)],0x666084):
    print("   %08x %-16s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
blk=data[f2o(0x666070):f2o(0x666110)]
chk("eax loaded with 0x3ff00000 somewhere in 0x666070..0x666110",
    b'\xb8\x00\x00\xf0\x3f' in blk, [hex(k) for k in [blk.find(b'\xb8\x00\x00\xf0\x3f')]])
seq=[]
for i in md.disasm(data[f2o(0x6660c0):f2o(0x666110)],0x6660c0):
    seq.append(i)
print("   decoded from 0x6660c0:")
for i in seq[:16]:
    print("     %08x %-16s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== 2. audit claim: 0x7c3e8a jcc -> 0x7c3eb0 (rel8 arrival into a 0x788 target) ===")
for i in md.disasm(data[f2o(0x7c3e70):f2o(0x7c3ec0)],0x7c3e70):
    print("   %08x %-16s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== 3. audit claim: byte[+0xea] refs = 11, not 6 ===")
pat=re.compile(r'byte ptr \[([a-z][a-z0-9]*) \+ 0xea\]')
hits=[]
addr=TEXT_LO; CH=0x10000
while addr<TEXT_HI:
    end=min(addr+CH,TEXT_HI)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        if pat.search(i[3] or ''): hits.append((i[0],i[1],i[2]+' '+i[3]))
    addr=end
print("   total byte[reg+0xea] refs: %d"%len(hits))
for h in hits: print("     %08x %-16s %s"%h)
chk("byte[+0xea] ref count == 11", len(hits)==11, len(hits))
tests=[h for h in hits if h[2].startswith('test')]
chk("of which memory-form tests == 4", len(tests)==4, [hex(h[0]) for h in tests])
print()
print("=== 4. recount: function-pointer vs data writes for 0x77c/0x780 (correcting A1/A2) ===")
FPTW={}; DATW={}
for i in md.disasm_lite(data[f2o(TEXT_LO):f2o(TEXT_HI)],TEXT_LO):
    pass
addr=TEXT_LO
while addr<TEXT_HI:
    end=min(addr+CH,TEXT_HI)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        z=(i[3] or '').replace(' ','')
        if ',' not in z: continue
        dst=z.split(',')[0]
        for k in ('+0x77c]','+0x780]'):
            if dst.endswith(k):
                val=z.split(',')[1]
                imm=int(val,16) if val.startswith('0x') else None
                isfp = ('esi' in dst and imm is not None and 0x401000<=imm<0xb96000)
                (FPTW if isfp else DATW).setdefault(k,[]).append((i[0],imm,i[2]+' '+(i[3] or '')))
    addr=end
for k in ('+0x77c]','+0x780]'):
    print("   %s  function-pointer writes: %s"%(k,['%08x'%x[0] for x in FPTW.get(k,[])]))
    print("   %s  other writes          : %s"%(k,['%08x'%x[0] for x in DATW.get(k,[])]))
chk("0x77c function-pointer writes == 2", len(FPTW.get('+0x77c]',[]))==2, len(FPTW.get('+0x77c]',[])))
chk("0x780 function-pointer writes == 3", len(FPTW.get('+0x780]',[]))==3, len(FPTW.get('+0x780]',[])))
print()
print("=== 5. audit claim: disasm must resync; count with skipdata vs without ===")
a=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); a.detail=False; a.skipdata=False
n1=0; addr=TEXT_LO
while addr<TEXT_HI:
    end=min(addr+CH,TEXT_HI)
    for i in a.disasm_lite(data[f2o(addr):f2o(end)],addr): n1+=1
    addr=end
print("   sequential (no skipdata) count: %d"%n1)
print("   skipdata count (this script): 1394300 (m2)")
chk("sequential-only scan silently stops (count < 1394300)", n1<1394300, n1)
print("\nSUMMARY PASS=%d FAIL=%d"%(sum(1 for r in R if r[1]),sum(1 for r in R if not r[1])))
