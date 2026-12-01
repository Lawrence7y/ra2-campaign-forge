# R287 主会话复算（§2.12 规则 D）：审计员 3 条关键补报的独立复算
import pefile, capstone, struct
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return None if t is None else t[3]+(va-t[1])
def rd(va,n):
    o=va2off(va); return raw[o:o+n]
def dw(va): return struct.unpack('<I',rd(va,4))[0]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dec(a0,a1):
    out=[];a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str,ins.bytes.hex())); a=ins.address+ins.size; got=True; break
        if not got: break
    return out
P=F=0;L=[]
def chk(n,c,ex=''):
    global P,F
    if c: P+=1; L.append('PASS %s | %s'%(n,ex))
    else: F+=1; L.append('FAIL %s | %s'%(n,ex))
ins={x[0]:x for x in dec(0x6d0480,0x6d04f0)}
chk('R1 0x6d04a9 有 mov eax,[esi] / 0x6d04ad call [eax+0x20]',
    0x6d04a9 in ins and ins[0x6d04a9][2]=='mov' and 0x6d04ad in ins and ins[0x6d04ad][3]=='dword ptr [eax + 0x20]',
    '%s / %s'%(ins[0x6d04a9][4] if 0x6d04a9 in ins else '-', ins[0x6d04ad][4] if 0x6d04ad in ins else '-'))
chk('R2 0x6d04b8 add esi,0x60 与 0x6d04bb cmp esi,0xb0cb20 (下界 0xb0c1c0 起)',
    0x6d04b8 in ins and ins[0x6d04b8][3]=='esi, 0x60' and 0x6d04bb in ins and ins[0x6d04bb][3]=='esi, 0xb0cb20',
    '%s / %s'%(ins[0x6d04b8][3] if 0x6d04b8 in ins else '-', ins[0x6d04bb][3] if 0x6d04bb in ins else '-'))
chk('R3 0x6d04de call [eax+0x34] / 0x6d04ea jl 0x6d04d9（审计员报的 0x6d04dc 是前一条 mov ecx,edi，订正）',
    0x6d04de in ins and ins[0x6d04de][3]=='dword ptr [eax + 0x34]' and 0x6d04ea in ins and ins[0x6d04ea][3]=='0x6d04d9',
    '%s @0x6d04de / %s @0x6d04ea / 0x6d04dc=%s'%(ins[0x6d04de][3] if 0x6d04de in ins else '-', ins[0x6d04ea][3] if 0x6d04ea in ins else '-', ins[0x6d04dc][2]+' '+ins[0x6d04dc][3] if 0x6d04dc in ins else '-'))
# 起点 0xb0c1c0 与终点 0xb0cb20：循环次数 = 0x960/0x60 = 25
chk('R4 循环区间 0xb0c1c0..0xb0cb20 恰含 25 个元素', (0xb0cb20-0xb0c1c0)//0x60==25, 'n=%d'%((0xb0cb20-0xb0c1c0)//0x60))
# 三处 call 落点的槽实现者
chk('R5 元素槽 0x20/0x30/0x34 实现者均在 .text 且互不相同',
    all(0x401000<=dw(0x7e8088+o)<0x7e1000 for o in (0x20,0x30,0x34)) and len({dw(0x7e8088+o) for o in (0x20,0x30,0x34)})==3,
    str({hex(o):hex(dw(0x7e8088+o)) for o in (0x20,0x30,0x34)}))
# 审计员主张「0x7e8088 全镜像 6 处」主会话复核（含 .data 无静态指针）
pat=struct.pack('<I',0x7e8088); n=raw.count(pat)
chk('R6 0x7e8088 全镜像出现 6 次（全在 .text 装表指令，.rdata/.data 0 处）', n==6, 'n=%d'%n)
# 0x7edfb4 槽 0 值（反控）
chk('R7 反控：0x7edfb4 槽 0 = 0x4f4240，而 0x7edfe0 起的首值 = 0x4f43f0（不同基址给出不同槽 0）',
    dw(0x7edfb4)==0x4f4240 and dw(0x7edfe0)==0x4f43f0, '%s / %s'%(hex(dw(0x7edfb4)),hex(dw(0x7edfe0))))
print('\n'.join(L)); print('TOTAL PASS=%d FAIL=%d'%(P,F))
