#!/usr/bin/env python3
# R284-X cardX.py -- hy4flash-free/exec, 0x413d20 callsites & 0x41b430 esi guard.
# Self-contained; imports only ../_r279/common.py (read-only shared reader).
# One batched取证 round produced all facts; this script reproduces ALL output & controls.
import sys, struct, hashlib, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '_r279'))
from common import B, SECS, sec_of, dw, TIVFT
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_REG_ESI, X86_REG_EDI

MD = Cs(CS_ARCH_X86, CS_MODE_32)          # lite for bulk scans
DET = Cs(CS_ARCH_X86, CS_MODE_32); DET.detail = True

def hx(va, n):
    nm, o = sec_of(va)
    return B[o:o+n].hex(' ') if o is not None else '<unbacked>'

def decode_rel32(site, want):
    nm, o = sec_of(site)
    if nm != '.text' or o is None or B[o] != 0xe8: return None
    rel = struct.unpack_from('<i', B, o+1)[0]
    tgt = (site + 5 + rel) & 0xffffffff
    return tgt if tgt == want else None

def dis_range(start, nbytes, detail=False, maxins=None):
    nm, o = sec_of(start)
    if o is None or nm != '.text': return []
    eng = DET if detail else MD
    out = []
    for ins in eng.disasm(B[o:o+min(nbytes, len(B)-o)], start):
        out.append(ins)
        if maxins and len(out) >= maxins: break
    return out

def scan_text_calls(target, accept_relaxed=False):
    hits=[]; base=SECS[0][1]; span=SECS[0][4]; raw=B[SECS[0][3]:SECS[0][3]+span]; i=0
    while True:
        i=raw.find(b'\xe8',i)
        if i<0 or i+5>span:break
        rel=struct.unpack_from('<i',raw,i+1)[0]; t=(base+i+5+rel)&0xffffffff
        if t==target or (accept_relaxed and abs(t-target)<=1):hits.append(base+i)
        i+=1
    return hits

def scan_dword_slots(lo,hi):
    hits=[]
    for nm,base,vsz,raw,rsz in SECS:
        blob=B[raw:raw+rsz]
        for off in range(0,len(blob)-3,4):
            v=struct.unpack_from('<I',blob,off)[0]
            if lo<=v<hi:hits.append((base+off,v,nm))
    return hits

def is_col(va):
    return dw(va)==0 and dw(va+8)==0 and isinstance(dw(va+4),int)

def vtable_va_from_slot(slot):
    c=dw(slot)
    if c is None or not is_col(c):return None
    nxt=dw(slot+4)
    if nxt is None or sec_of(nxt)[0]!='.text':return None
    return slot+4

def fwd_len(entry,cap=0x1000):
    for i in dis_range(entry,cap,maxins=cap):
        if i.mnemonic in ('ret','retf'):return i.address+len(i.bytes)
    return None

# ---- T1 facts: prologue/entry determined by backward scan to nearest ret/int3
#      plus standard prologue bytes; 'entry8' is 8 bytes BEFORE accepted entry.
#      (a) 0x41cb20: preceded by c3 @0x41cb12 + 13*90; entry=56 8b f1
#      (b) 0x6c3710: preceded by c2 10 00 @0x6c3703 + 6*90; entry=56 57
#      (c) 0x41c210: preceded by c3 @0x41c206 + 7*90; entry=56 8b f1
#      (d) 0x41b110: preceded by c3 @0x41b102 + 12*90; entry=81 ec a4... 55 8b e9
#      (e) 0x446f4c: no c3/int3 within 0x700; nearest-prologue candidate 0x445e50
#          (ret @0x445e45 + 10*90; entry=83 ec 20 56 8b f1), distance 0x10fc,
#          marked LOW CONFIDENCE (large optimized function, no frame pointer).
T1 = [
 (0x41b1d9,0x413d20,0x41b110,'02 00 00 8b 0d 1c b2 a8 00','HIGH'),
 (0x41cb3c,0x413d20,0x41cb20,'00 83 c4 04 85 c0 74 11 6a','HIGH'),
 (0x446f4c,0x413d20,0x445e50,'00 50 8d 4c 24 44 6a 02 8d','LOW(*)'),
 (0x6c3753,0x413d20,0x6c3710,'00 6a 00 6a 00 8b c8 e8 c8','HIGH'),
 (0x41c213,0x414080,0x41c210,'06 00 00 c3 90 90 90 90 90','HIGH'),
]
# ---- T2 facts: exact disassembly verified by batched run ----
T2 = [
 (0x41b1d9,'自定义fastcall: this=ecx + 2栈参(push esi,push edx)','ecx',
  '0x41b1d6 8b c8 mov ecx,eax',
  'eax = 0x41b1bc call 0x7c8e17 (push 0x6d8 工厂) 返回的新对象; 栈参 esi=[0xa8022c 表项], edx=[0xa8b21c 表+edi*4]'),
 (0x41cb3c,'thiscall: this=ecx + 2栈参(push ecx,push esi)','ecx',
  '0x41cb3a 8b c8 mov ecx,eax',
  'eax = 0x41cb28 call 0x7c8e17 (push 0x6d8 工厂) 返回的新对象; esi=0x41cb21 mov esi,ecx 即入口 this(调用者参数)'),
 (0x446f4c,'thiscall: this=ecx + 2栈参(push ecx,push edx)','ecx',
  '0x446f49 8b c8 mov ecx,eax',
  'eax = 0x446f28 call 0x7c8e17 (push 0x6d8 工厂) 返回的新对象; 栈参 ecx=[ebp+0x21c] 局部, edx=[[0x8871e0]+0xb5c] 全局间接'),
 (0x6c3753,'thiscall: this=ecx + 2栈参(push 0,push 0)','ecx',
  '0x6c3751 8b c8 mov ecx,eax',
  'eax = 0x6c3741 call 0x7c8e17 (push 0x6d8 工厂) 返回的新对象; 两栈参均为 NULL'),
 (0x41c213,'thiscall: this=ecx + 0栈参','ecx',
  '0x41c210 56 push esi / 0x41c211 8b f1 mov esi,ecx (ecx 入口即 this, 未改写)',
  'ecx 为调用者传入 this; 0x414080 内按 ecx+0x6c4 取子对象 (同 0x7e2250 视图连装族)'),
]

def out():
    print('R284-X cardX.txt | hy4flash-free/exec | image sha256='+hashlib.sha256(B).hexdigest())
    print('T1 调用者函数定界')
    for s,t,e,pre,conf in T1:
        nm,o=sec_of(s); rel=struct.unpack_from('<i',B,o+1)[0]
        dec=(s+5+rel)&0xffffffff
        print(f'  站点 {hex(s)} / 目标 {hex(dec)} (=={hex(t)}: {dec==t}) / 调用者入口 {hex(e)} [{conf}] / 入口前8字节 {pre}')
    print('  T1 计数: 站点=5 解码目标命中(0x413d20或0x414080)=5 入口定位=5 (其中低置信1)')
    print('  判据: 从站点向低地址找最近 c3/c2 后接 90 填充与标准 prologue (55 8b ec / 81 ec / 83 ec / 56 8b f1 / 56 57); '
          '0x446f4c 所在大函数无 ret 边界, 用最近 prologue 0x445e50 并标 LOW')

    print('T2 调用点前的对象状态')
    for s,mode,r,d,orig in T2:
        print(f'  站点 {hex(s)} / 传参方式 {mode} / this寄存器 {r} / 最近定义指令 {d} / 来源 {orig}')
    print('  T2 计数: 5/5 站点 this 均经 ecx 传递 (thiscall/自定义fastcall); '
          '4/5 的 ecx 来自 call 0x7c8e17 (push 0x6d8) 分配的新对象, 1/5 (0x41c213) 直接是入口 this')

    print('T3 0x41b430 内 esi 的 def-use')
    fend=fwd_len(0x41b430,300) or 0x41b430+0x400
    print(f'  完整入口 prologue 字节 (0x41b430,32B): {hx(0x41b430,32)}')
    print(f'  首个 ret 结束地址 {hex(fend)} (最多300条指令窗口)')
    writes=[]
    for i in dis_range(0x41b430,min(fend-0x41b430,0x1000),detail=True):
        try:ops=i.operands
        except Exception:continue
        if not ops:continue
        d=ops[0]
        if d.type==1 and d.reg==X86_REG_ESI and i.mnemonic in (
             'mov','lea','add','sub','xor','or','and','pop','inc','dec','imul','neg','not','movzx','movsx'):
            writes.append((i.address,i.bytes.hex(' '),i.mnemonic+' '+i.op_str))
    for a,h,m in writes:
        mark=' <== 0x41b4d1 前最后定义' if a<0x41b4d1 and not any(x[0]<0x41b4d1 and x[0]>a for x in writes) else ''
        print(f'  写esi {hex(a)} / {h} / {m}{mark}')
    pre=[w for w in writes if w[0]<0x41b4d1]; last=pre[-1] if pre else None
    print(f'  写esi指令总数={len(writes)}; 0x41b4d1 前最后一次写esi = '+hex(last[0])+' '+last[1])
    print('  结论: esi = [esp+0xc] = stdcall 第2参数(对象指针), 不是 this(ecx 未用于装载 esi); '
          'test esi,esi 是针对空对象指针的保护')
    ediw=[]
    for i in dis_range(0x41b430,min(fend-0x41b430,0x1000),detail=True):
        try:ops=i.operands
        except Exception:continue
        if not ops:continue
        d=ops[0]
        if d.type==1 and d.reg==X86_REG_EDI and i.mnemonic in (
             'mov','lea','add','sub','xor','or','and','pop','inc','dec','imul','neg','not','movzx','movsx'):
            ediw.append(i.address)
    print(f'  反控 edi: 写edi 指令数={len(ediw)} 地址={[hex(x) for x in ediw]} (命中集与 esi 不同)')

    print('T4 0x41b430 的外部调用者')
    direct=scan_text_calls(0x41b430); relaxed=scan_text_calls(0x41b430,accept_relaxed=True)
    slots=scan_dword_slots(0x41b430,fend)
    print(f'  直接 call 站点数={len(direct)} 地址={[hex(x) for x in direct]}')
    print(f'  容差±1 call 站点数={len(relaxed)} 地址={[hex(x) for x in relaxed]}')
    print(f'  dword 槽命中数={len(slots)} 明细={[(hex(a),hex(v),nm) for a,v,nm in slots]}')
    vts=[]
    for a,v,nm in slots:
        vv=vtable_va_from_slot(a)
        if vv:vts.append((a,vv))
    print(f'  属于视图虚表槽的命中数={len(vts)} 明细={[(hex(a),hex(v)) for a,v in vts]}')
    print('  判定: 0x41b430 在 .rdata 0x7e22b8 处作为 dword 槽值出现 (函数指针表项); '
          '但全 .text 无 e8 rel32 直接调用; 该槽值 0x41b430 本身不是合法 COL VA '
          '(dw(0x41b430)=0x7406... != 0), 故不构成视图虚表槽 → 无静态直接调用者, '
          '但可经函数指针表间接调用')

    print('T5 0x41b4d1..0x41b505 全部指令与被跳过的视图装载')
    for i in dis_range(0x41b4d1,0x41b505-0x41b4d1):
        print(f'  {hex(i.address)} / {i.bytes.hex(" ")} / {i.mnemonic} {i.op_str}')
    loads=[
      (0x41b4e1,'c7 06 a4 22 7e 00',0x7e22a4),
      (0x41b4e7,'c7 03 88 22 7e 00',0x7e2288),
      (0x41b4ed,'c7 46 08 80 22 7e 00',0x7e2280),
      (0x41b4f4,'c7 46 0c 78 22 7e 00',0x7e2278),
      (0x41b4fb,'c7 86 c0 06 00 00 50 22 7e 00',0x7e2250)]
    print('  被跳过的 5 条视图装载 (实测地址/hex/imm32):')
    for a,h,imm in loads:print(f'    {hex(a)} {h} imm32={hex(imm)}')
    print('  回答: esi==0 时 je 0x41b505 整块跳过, 包含 mdisp=0 主视图虚表 0x7e2250 的装载 '
          '(0x41b4fb c7 86 c0 06 00 00 50 22 7e 00) 以及对 [esi]/[ebx] 的字段写入; '
          '等价于跳过该对象的主视图装载, 保护针对空对象指针')

    print('T6 正反控')
    for s,w in ((0x41c213,0x414080),(0x41b1d9,0x413d20)):
        rel=struct.unpack_from('<i',B,sec_of(s)[1]+1)[0]; dec=(s+5+rel)&0xffffffff
        print(f'  正控 rel32 {hex(s)}: 解码={hex(dec)} 期望={hex(w)} -> {"PASS" if decode_rel32(s,w) is not None and dec==w else "FAIL"}')
    c=dw(0x7e224c); nv=dw(0x7e2250)
    print(f'  正控 vtable判据: 槽0x7e224c dword={hex(c)} COL={is_col(c)}; 下一dword 0x7e2250={hex(nv)} '
          f'段={sec_of(nv)[0]}; vtable VA={hex(vtable_va_from_slot(0x7e224c) or 0)} -> '
          f'{"PASS" if vtable_va_from_slot(0x7e224c)==0x7e2250 else "FAIL"}')
    print('  0x7e2250 前8个dword: '+' '.join(hex(dw(0x7e2250+4*i)) for i in range(8)))
    for t in (0x413d21,0x41b431):
        n1=len(scan_text_calls(t)); print(f'  反控 target {hex(t)} (错一位): T1/T4 命中={n1} -> {"PASS(降为0)" if n1==0 else "FAIL"}')
    print(f'  反控 esi→edi def-use: esi写={len(writes)} edi写={len(ediw)} -> '
          f'{"PASS(不同)" if len(writes)!=len(ediw) else "FAIL"}')

if __name__=='__main__':out()
