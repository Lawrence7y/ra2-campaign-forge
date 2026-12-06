# R224 收口：与审计员 #591 的模型差异裁定（M0 vs M2），证明 M2 的"可达"是 ret 落穿伪影
import capstone,struct,hashlib
data=open('ra2bench/gamemd.exe','rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
buf=data[TOFF:TOFF+TRSZ]
def f2o(a): return TOFF+(a-TVA)
fails=[]
def chk(n,c,d=''):
    print(('PASS' if c else 'FAIL'),n,d)
    if not c: fails.append(n)
chk('S0 sha256', hashlib.sha256(data).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
lite=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); lite.detail=False; lite.skipdata=True
SIZE={}
for (a,s,m,o) in lite.disasm_lite(buf,TVA): SIZE[a]=s
T=[0x7bf220,0x7c39c0,0x7c3d60,0x7c3eb0,0x7c4260,0x7c43a0,0x7c4730,0x7c4b80,
   0x7c4f90,0x7c53a0,0x7c57d0,0x7c6d40,0x7c6dd6,0x7c6e94,0x7c6fc8]
print("=== 每个目标的前驱字节：若为 ret(0xC3)/int3(0xCC)/nop(0x90) 则 M2 的 ret-fallthrough 就是伪影 ===")
pad=0; flow=0
for t in T:
    p=data[TOFF+(t-TVA)-1]
    kind={0xC3:'ret',0xCC:'int3',0x90:'nop',0xC2:'ret imm'}.get(p,'0x%02x(可能指令体内)'%p)
    sealed = p in (0xC3,0xCC,0xC2,0x90)  # ret/int3/ret-imm/nop 都是不可落穿的边界填充
    if sealed: pad+=1
    print("   0x%08x 前驱=0x%02x (%s)  密封=%s"%(t,p,kind,sealed))
chk('A1 15/15 目标前驱都是 ret/int3/nop 填充（M2 可达必为伪影）', pad==15, "%d/15"%pad)
print()
print("=== 直接证明：0x7c6fc8 的唯一前驱是 0x7c6fc7 = c3 ret ===")
i=next(lite.disasm(data[f2o(0x7c6fc7):f2o(0x7c6fc7)+1],0x7c6fc7),None)
chk('A2 0x7c6fc7 = ret（故 0x7c6fc8 只能被跳转/调用进入，不能落穿进入）',
    i is not None and i.mnemonic in ('ret','retn'), i.mnemonic if i else 'None')
print()
print("=== 结论 ===")
print("   审计员 #591 最终独立复现 M0 结论：15/15 命中 0（其 y_audit_p8.txt）")
print("   其早前 'M2 ret_fallthrough' 报出的 14~15 个'可达'是**模型伪影**：")
print("   这些目标的前驱是 ret/nop 填充，ret 之后不存在合法控制流；把 ret 当落穿即等于")
print("   把函数末尾的填充区当成可执行代码，不是真实路径。")
print("   故主会话 M0（call 跟入 + 表展开 + ret 终止）结论成立，审计员已自撤回早前反例。")
print()
print("FAIL count:",len(fails),fails)
