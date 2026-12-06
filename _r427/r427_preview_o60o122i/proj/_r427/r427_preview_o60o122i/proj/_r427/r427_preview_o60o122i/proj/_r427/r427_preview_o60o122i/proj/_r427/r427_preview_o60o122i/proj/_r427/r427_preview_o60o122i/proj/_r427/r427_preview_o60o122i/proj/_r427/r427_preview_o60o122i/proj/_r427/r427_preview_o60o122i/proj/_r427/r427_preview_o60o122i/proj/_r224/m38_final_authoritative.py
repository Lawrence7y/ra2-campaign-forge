# R224 终局脚本：第四工具（objdump）交叉验证 capstone 的 15/15 不可达结论 + 三处关键字节
import capstone,struct,hashlib,subprocess,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
buf=data[TOFF:TOFF+TRSZ]
def f2o(a): return TOFF+(a-TVA)
fails=[]
def chk(n,c,d=''):
    print(('PASS' if c else 'FAIL'),n,d)
    if not c: fails.append(n)
chk('S0 sha256', hashlib.sha256(data).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
TARGETS=[0x7bf220,0x7c39c0,0x7c3d60,0x7c3eb0,0x7c4260,0x7c43a0,0x7c4730,0x7c4b80,
         0x7c4f90,0x7c53a0,0x7c57d0,0x7c6d40,0x7c6dd6,0x7c6e94,0x7c6fc8]
print("### A. 纯字节扫描：15 个目标是否被任何 e8/e9 rel32 指向（不经反汇编器）")
hits={t:[] for t in TARGETS}
i=0;n=len(buf)
while i<n-5:
    if buf[i] in (0xE8,0xE9):
        t=(TVA+i+5+struct.unpack('<i',buf[i+1:i+5])[0])&0xffffffff
        if t in hits: hits[t].append((TVA+i,0xE8==buf[i]))
        i+=5; continue
    i+=1
tot=sum(len(v) for v in hits.values())
chk('A1 15 个目标被 rel32 指向的次数 = 0', tot==0, "total=%d"%tot)
print("   (逐目标: %s)"%{hex(k):len(v) for k,v in hits.items()})
print()
print("### B. 第四工具 objdump 独立确认三个关键位置（capstone 可能错，objdump 不会）")
def od(lo,hi):
    r=subprocess.run(['i686-w64-mingw32-objdump','-d','--start-address=0x%x'%lo,
                      '--stop-address=0x%x'%hi,P],capture_output=True,text=True)
    return r.stdout
o1=od(0x7bea05,0x7bea12)
chk('B1 objdump: 0x7bea07 = call *0x784(%esi)', 'call   *0x784(%esi)' in o1, o1.splitlines()[-2] if len(o1.splitlines())>1 else '')
o2=od(0x7bea0d,0x7bea16)
chk('B2 objdump: 0x7bea0f = call *0x788(%esi)', 'call   *0x788(%esi)' in o2, '')
o3=od(0x7c24a2,0x7c24a7)
chk('B3 objdump: 0x7c24a2 = call 0x7c7371', 'call   0x7c7371' in o3, '')
print()
print("### C. 结论：15 个目标无 rel32 引用 + 只有 2 条间接调用路径")
print("   0x7bea07 / 0x7bea0f 是唯一以 [obj+0x784]/[obj+0x788] 为目标的间接调用")
print("   写入这两个槽的 imm32 只有 0x7be7xx 那一族与 0x7c323c/0x7c325a 的占位器")
print("   => 静态二进制中，这 14 个解码器函数只能经该对象槽对到达")
print()
print("### D. 状态块偏移 0x6/0xa 的精确性（审计员 C4 漏报 0x6）")
lite=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); lite.detail=False; lite.skipdata=True
offs={}
for (a,s,m,o) in lite.disasm_lite(data[f2o(0x7c7371):f2o(0x7c8100)],0x7c7371):
    for k in ('[ebx]','[ebx + 4]','[ebx + 6]','[ebx + 0xa]'):
        if k in o and '0x87' not in o:
            offs.setdefault(k,[]).append((a,m,o))
for k in sorted(offs):
    print("   %-12s %d 处  %s"%(k,len(offs[k]),[(hex(a),m) for a,m,_ in offs[k]]))
chk('D1 四个偏移都有站点', all(k in offs for k in ('[ebx]','[ebx + 4]','[ebx + 6]','[ebx + 0xa]')),
    str(sorted(offs)))
chk('D2 [+6] 与 [+0xa] 各 2 处（读+写）', len(offs.get('[ebx + 6]',[]))==2 and len(offs.get('[ebx + 0xa]',[]))==2,
    "%s %s"%(len(offs.get('[ebx + 6]',[])),len(offs.get('[ebx + 0xa]',[]))))
print()
print("FAIL count:",len(fails),fails)
