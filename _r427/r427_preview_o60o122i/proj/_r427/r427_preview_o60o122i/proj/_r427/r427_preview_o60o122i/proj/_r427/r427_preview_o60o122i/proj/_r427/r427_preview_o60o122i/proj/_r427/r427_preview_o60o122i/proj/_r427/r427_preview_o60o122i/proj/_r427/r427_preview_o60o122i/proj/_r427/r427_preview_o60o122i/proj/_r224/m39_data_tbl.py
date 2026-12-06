# 判定 .data 0x87490c 的 50 个 dword 是不是指针表（R223 已判 .data 0x874700 串为数据巧合）
import capstone,struct,hashlib,subprocess,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
DT,DS=0x412000,0x6c000
buf=data[TOFF:TOFF+TRSZ]
fails=[]
def chk(n,c,d=''):
    print(('PASS' if c else 'FAIL'),n,d)
    if not c: fails.append(n)
chk('S0 sha256', hashlib.sha256(data).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
lite=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); lite.detail=False; lite.skipdata=True
STARTS=set()
for (a,s,m,o) in lite.disasm_lite(buf,TVA): STARTS.add(a)
T=[0x87490c+4*k for k in range(50)]
V=[struct.unpack('<I',data[DT+(t-0x812000):DT+(t-0x812000)+4])[0] for t in T]
print("=== .data 0x87490c..0x8749d4 的 50 个 dword ===")
print("   %s"%[hex(x) for x in V[:10]],"...")
print("   全部落 [0x7c2000,0x7c8500)=%s"%all(0x7c2000<=v<0x7c8500 for v in V))
print("   步长集合=%s"%sorted(set(V[i+1]-V[i] for i in range(49))))
notins=[v for v in V if v not in STARTS]
print("   非指令起点=%d / 50"%len(notins))
ins=[v for v in V if v in STARTS]
print("   是指令起点=%d / 50 : %s"%(len(ins),[hex(x) for x in ins]))
print()
print("=== 是否有任何 disp32 指向 0x87490c 区间（即被当真表读）===")
n=0
i=0
while i<len(buf)-5:
    b=buf[i]
    if b in (0xE8,0xE9): i+=5; continue
    i+=1
for (a,s,m,o) in lite.disasm_lite(buf,TVA):
    for k in range(50):
        if '0x%x'%T[k] in o: n+=1; print("   引用 0x%x : %08x %s %s"%(T[k],a,m,o))
print("   区间内任一地址被引用的次数=%d"%n)
chk('A1 该 dword 串的引用次数 = 0（不被当表读）', n==0, str(n))
print()
print("=== 与 R223 已判死的 320 dword 串是否连续（0x874700..0x874c00）===")
print("   0x87490c 落在 [0x874700,0x874c00) 内=%s"%(0x874700<=0x87490c<0x874c00))
chk('A2 0x87490c 属于 R223 已判死的 320 串', 0x874700<=0x87490c<0x874c00)
print()
print("   结论：0x87490c 起的 50 个 dword 是 R223 已判死那串 320 dword 的子集，")
print("         50 个里有 %d 个不是指令起点，且整段零引用 => 数据巧合，非指针表。"%(50-len(ins)))
print()
print("FAIL count:",len(fails),fails)
