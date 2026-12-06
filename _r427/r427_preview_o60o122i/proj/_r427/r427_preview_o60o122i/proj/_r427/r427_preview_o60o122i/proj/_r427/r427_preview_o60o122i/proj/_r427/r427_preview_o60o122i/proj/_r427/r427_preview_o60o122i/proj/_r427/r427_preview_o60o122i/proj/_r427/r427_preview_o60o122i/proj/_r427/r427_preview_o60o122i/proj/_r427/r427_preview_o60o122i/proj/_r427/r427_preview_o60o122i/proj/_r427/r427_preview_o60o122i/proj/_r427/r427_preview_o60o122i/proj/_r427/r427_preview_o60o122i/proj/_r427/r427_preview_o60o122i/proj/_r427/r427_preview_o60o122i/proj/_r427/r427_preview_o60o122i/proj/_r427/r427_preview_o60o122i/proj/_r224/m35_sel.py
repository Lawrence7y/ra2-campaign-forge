import capstone,struct,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
buf=data[TOFF:TOFF+TRSZ]
def f2o(a): return TOFF+(a-TVA)
fails=[]
def chk(n,c,d=''):
    print(('PASS' if c else 'FAIL'),n,d); 
    if not c: fails.append(n)
lite=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); lite.detail=False; lite.skipdata=True
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True; md.skipdata=True
def dec1(a):
    for i in md.disasm(data[f2o(a):f2o(a)+16],a):
        if i.id==0: return None
        return i
    return None
# eax 在 0x7c7371 入口到 cx==8 分支之间是否被写
print("=== 0x7c7371 入口 -> cx==8 分支之间对 eax 的写 ===")
ST=set()
for (a,_s,_m,_o) in lite.disasm_lite(buf,TVA): ST.add(a)
w=[]; a=0x7c7371
while a<0x7c7390:
    if a not in ST: a+=1; continue
    i=dec1(a)
    if i is None: a+=1; continue
    if i.mnemonic in ('mov','xor','add','sub','lea','and','or') and i.op_str.startswith('eax'):
        w.append((a,i.mnemonic,i.op_str))
    a+=i.size
for x in w: print("   %08x %s %s"%x)
chk('Q1 cx==8 分支前 eax 从未被写（返回值未定义）', len(w)==0, str(w))
print("   （先前 0x7c738f 的 add eax,0x237e9 是非起点误读：0x7c738e 是 7505 jne）")
i=dec1(0x7c738e); print("   0x7c738e = %s %s"%(i.mnemonic,i.op_str))
print()
print("=== 选择字来源 obj+0x3e / obj+0x3f 的所有写点与所写值 ===")
for fld in (0x3e,0x3f):
    print("  --- obj+0x%x ---"%fld)
    for (a,s,m,o) in lite.disasm_lite(buf,TVA):
        if m not in ('mov','movzx'): continue
        if '[' not in o or ', ' not in o: continue
        dst,src=o.split(', ',1)
        if '+ 0x%x]'%fld in dst and 'ebx' in dst:
            print("     %08x  %-20s %s %s"%(a,data[f2o(a):f2o(a)+s].hex(),m,o))
print()
print("=== 上游 obj+0x102 / obj+0x103 / obj+0x107 的写点（决定取值域）===")
for fld in (0x102,0x103,0x107):
    print("  --- obj+0x%x ---"%fld)
    n=0
    for (a,s,m,o) in lite.disasm_lite(buf,TVA):
        if m not in ('mov','and','or'): continue
        if '[' not in o: continue
        if '+ 0x%x]'%fld in o and 'ebx' in o:
            print("     %08x  %-20s %s %s"%(a,data[f2o(a):f2o(a)+s].hex(),m,o)); n+=1
        if n>8: print("     ..."); break
print()
print("=== 调用方对返回值的处置 ===")
for lo,hi,lab in ((0x7c24a2,0x7c24b5,'call site 1'),(0x7c2557,0x7c2566,'call site 2')):
    print("  -- %s --"%lab)
    for (a,s,m,o) in lite.disasm_lite(data[f2o(lo):f2o(hi)],lo):
        print("     %08x  %-18s %s %s"%(a,data[f2o(a):f2o(a)+s].hex(),m,o))
print()
print("FAIL count:",len(fails),fails)
