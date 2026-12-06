# -*- coding: utf-8 -*-
"""R208 判据套件 m47（主会话独立复算 + 正反控）。
覆盖第二段：House 三容器 TypeList 双 vfptr 链 + 0x511650 重装器 + strtok 0x7c9cc2
        + SideClass 全局向量 0x8b4120 布局 + 三名字解析器 + slot11/12 尺寸 getter。
口径：disasm_lite 64KB 分块逐字节重同步；体 count=1 递归。红线：整段不开 detail=True。"""
import sys, re, hashlib, struct
ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

md = Cs(CS_ARCH_X86, CS_MODE_32)
S = [x for x in P.SECS if x['name'] == '.text'][0]
TLO = S['lo']; TRAW = P.RAW[S['rawptr']:S['rawptr'] + S['rawsize']]
LIN = {}; cur = 0; rst = 0
while cur < len(TRAW):
    n = min(0x10000, len(TRAW) - cur)
    buf = TRAW[cur:cur + n]; consumed = 0
    for a, sz, mn, op in md.disasm_lite(buf, TLO + cur):
        consumed = a + sz - (TLO + cur); LIN[a] = (sz, mn, op)
    if consumed < n: cur += consumed + 1 if consumed > 0 else 1; rst += 1
    else: cur += n
KS = sorted(LIN)
OK = []; F = []

def chk(name, cond, detail=''):
    (OK if cond else F).append(name)
    print('%-6s %-62s %s' % ('[OK]' if cond else '[FAIL]', name, detail))

def rec(entry, cap=0x1000):
    seen = set(); work = [entry]; ins = {}
    while work:
        a = work.pop()
        while a < entry + cap:
            if a in seen: break
            o = P.r2o(a)
            if o is None: break
            b = list(md.disasm(P.RAW[o:o + 16], a, count=1))
            if not b: break
            i = b[0]; seen.add(a); ins[a] = i; mn = i.mnemonic
            if mn.startswith('ret'): break
            if mn == 'jmp' and re.match(r'^0x[0-9a-f]+$', i.op_str):
                t = int(i.op_str, 16)
                if entry <= t < entry + cap: work.append(t)
                break
            if mn.startswith('j'):
                m = re.match(r'^0x([0-9a-f]+)$', i.op_str)
                if m and entry <= int(m.group(1), 16) < entry + cap: work.append(int(m.group(1), 16))
            a += i.size
    return ins

def meta(ins):
    ks = sorted(ins)
    return (ks[0], ins[ks[-1]].address + ins[ks[-1]].size, len(ins),
            [(a, ins[a].bytes.hex(), struct.unpack('<H', ins[a].bytes[1:3])[0] if ins[a].bytes[:1] == b'\xc2' else 0)
             for a in ks if ins[a].mnemonic.startswith('ret')])

def calls_of(t):
    s = '0x%x' % t
    return [a for a in KS if LIN[a][1] in ('call', 'jmp') and LIN[a][2] == s]

def sgn(x): return x - 2 ** 32 if x >= 2 ** 31 else x

def rtti(vt):
    col = P.dw(vt - 4); td = P.dw(col + 0xc); chd = P.dw(col + 0x10)
    nm = P.cstr(td + 8, 200) if td else None
    nb = P.dw(chd + 8); arr = P.dw(chd + 0xc)
    bases = []
    for i in range(min(nb or 0, 12)):
        bcd = P.dw(arr + 4 * i)
        if not bcd: break
        ptd = P.dw(bcd); bn = P.cstr(ptd + 8, 160) if ptd else None
        bases.append((sgn(P.dw(bcd + 4)), bn.decode('latin1') if bn else None))
    return (nm.decode('latin1') if nm else None, nb, bases)

print('gamemd.exe sha256=%s' % hashlib.sha256(P.RAW).hexdigest())
print('linear ins=%d restarts=%d' % (len(KS), rst))

# ---------- T1 House 三容器：VectorClass 版构造器 51 条 / 1 ret 4，装的两张表
for ct, prim, dyn in ((0x5138f0, 0x7eac28, 0x7eac88), (0x513940, 0x7eac48, 0x7eaca8), (0x513990, 0x7eac68, 0x7eacc8)):
    lo, hi, n, rets = meta(rec(ct, 0x200))
    ops = [i.op_str for a, i in sorted(rec(ct, 0x200).items())]
    chk('T1a/0x%x 27 条 / 2 ret8 / 装 0x%x' % (ct, prim), n == 27 and len(rets) == 2 and all(r[2] == 8 for r in rets)
        and ('dword ptr [esi], 0x%x' % prim) in ops, 'n=%d rets=%s' % (n, rets))
    chk('T1b/0x%x 不装 %s（只装 VectorClass 版）' % (ct, hex(dyn)), ('dword ptr [esi], 0x%x' % dyn) not in ops)
# 三构造器各自调用点数
CN = {0x5138f0: 8, 0x513940: 5, 0x513990: 3}
chk('T1c/VectorClass 版构造器调用点 8/5/3', [len(calls_of(c)) for c in CN] == [8, 5, 3], str({hex(c): len(calls_of(c)) for c in CN}))
chk('T1d/DynamicVectorClass 版构造器调用点 8/7/2',
    [len(calls_of(c)) for c in (0x512dc0, 0x513190, 0x513560)] == [8, 7, 2],
    str({hex(c): len(calls_of(c)) for c in (0x512dc0, 0x513190, 0x513560)}))

# ---------- T2 0x511650 = 第 4 个 House vfptr 重装器
ins4 = rec(0x511650, 0x200)
lo4, hi4, n4, rets4 = meta(ins4)
ops4 = [i.op_str for a, i in sorted(ins4.items())]
chk('T2a/0x511650 15 条 / 1 ret4', n4 == 15 and len(rets4) == 1 and rets4[0][2] == 4, 'n=%d rets=%s' % (n4, rets4))
chk('T2b/0x511650 重装三容器 TypeList 表', [
    'dword ptr [esi + 0x14c], 0x7eac08', 'dword ptr [esi + 0x168], 0x7eabe8', 'dword ptr [esi + 0x184], 0x7eabc8'] ==
    [o for o in ops4 if '0x14c]' in o or '0x168]' in o or '0x184]' in o], str([o for o in ops4 if '0x1' in o]))
chk('T2c/0x511650 唯一调用点 0x5122e8', [hex(a) for a in calls_of(0x511650)] == ['0x5122e8'], str([hex(a) for a in calls_of(0x511650)]))
chk('T2d/0x511650 读 1 个栈参 + call 0x410960',
    ops4[0] == 'eax, dword ptr [esp + 4]' and any(o == '0x410960' for o in ops4), str(ops4[:4]))

# ---------- T3 TypeList 三表 RTTI 三基类链
for vt, cls in ((0x7eac08, 'InfantryTypeClass'), (0x7eabe8, 'UnitTypeClass'), (0x7eabc8, 'AircraftTypeClass')):
    nm, nb, bases = rtti(vt)
    chk('T3a/0x%x TypeList %s numBase=3' % (vt, cls), nb == 3 and ('$TypeList@PBV%s' % cls) in (nm or ''), '%s nb=%s' % (nm, nb))
    names = [b[1] or '' for b in bases]
    chk('T3b/0x%x 基类链 TypeList<-Dynamic<-Vector' % vt,
        len(names) == 3 and '$TypeList@PBV' in names[0] and '$DynamicVectorClass@PBV' in names[1] and '$VectorClass@PBV' in names[2],
        str(names))
    chk('T3c/0x%x mdisp 2/1/0' % vt, [b[0] for b in bases] == [2, 1, 0], str([b[0] for b in bases]))
# 反控：DynamicVectorClass 版 numBase 必须是 2
chk('T3d/ctrl Dyn numBase=2 / Vector=1', rtti(0x7eac88)[1] == 2 and rtti(0x7eac28)[1] == 1,
    '%s/%s' % (rtti(0x7eac88)[1], rtti(0x7eac28)[1]))

# ---------- T4 0x7c9cc2 = strtok 家族
ins5 = rec(0x7c9cc2, 0x200)
lo5, hi5, n5, rets5 = meta(ins5)
ops5 = [i.op_str for a, i in sorted(ins5.items())]
chk('T4a/0x7c9cc2 78 条 / 1 ret', n5 == 78 and len(rets5) == 1, 'n=%d %s' % (n5, rets5))
chk('T4b/0x7c9cc2 调 0x7d140b 取线程状态', '0x7d140b' in ops5 and any('0x18]' in o for o in ops5), str([o for o in ops5 if '0x18' in o][:3]))
chk('T4c/0x7c9cc2 8 个 dword 位图 (rep stosd 7 + push 8)',
    'edi' in ops5[6] and any(o == '8' for o in ops5) and any(o == '7' for o in ops5), str(ops5[:12]))
# 反控：0x7c9cc2 在 .text，且不是导入；站点数 459
chk('T4d/0x7c9cc2 站点点数 459', len(calls_of(0x7c9cc2)) == 459, str(len(calls_of(0x7c9cc2))))

# ---------- T5 SideClass 全局向量 0x8b4120 = DynamicVectorClass<SideClass*>
nm, nb, bases = rtti(0x7ea024)
chk('T5a/0x7ea024 DynamicVectorClass<PAVSideClass> numBase2',
    nb == 2 and '$DynamicVectorClass@PAVSideClass' in (nm or ''), '%s nb=%s' % (nm, nb))
chk('T5b/0x7ea044 VectorClass<PAVSideClass> numBase1',
    rtti(0x7ea044)[1] == 1 and '$VectorClass@PAVSideClass' in (rtti(0x7ea044)[0] or ''), str(rtti(0x7ea044)[0]))
_g = [a for a in KS if '0x8b4120' in LIN[a][2]]
chk('T5c/0x8b4120 装 0x7ea024(构造/扩容) 与 0x7ea044(析构) 两处',
    [LIN[a][2] for a in _g if LIN[a][2].startswith('dword ptr [0x8b4120],')] ==
    ['dword ptr [0x8b4120], 0x7ea024', 'dword ptr [0x8b4120], 0x7ea044'],
    str([('%08x' % a, LIN[a][2]) for a in _g if LIN[a][2].startswith('dword ptr [0x8b4120],')]))
opc = [a for a in KS if '0x8b412d' in LIN[a][2]]
chk('T5d/0x8b412c 置 1 紧随 0x8b412d', LIN[0x4e6f71][2] == 'byte ptr [0x8b412c], 1' and LIN[0x4e6f78][2] == 'byte ptr [0x8b412d], al')
chk('T5e/0x8b4138 是另一个全局（TubeClass）',
    LIN[0x4e677d][2] == 'dword ptr [0x8b4138], 0x7e9ca4' and '$DynamicVectorClass@PAVTubeClass' in (rtti(0x7e9ca4)[0] or ''),
    str(rtti(0x7e9ca4)[0]))
# 反控：0x8b4120 家族 8 个地址全部落 .data 或 .bss（无 raw）
chk('T5f/ctrl 8 全局全在 .data raw 之后', all(P.r2o(g) is None or P.sec_of(g) == '.data' for g in
    (0x8b4120, 0x8b4124, 0x8b4128, 0x8b412c, 0x8b412d, 0x8b4130, 0x8b4134, 0x8b4138)),
    str([P.where(g) for g in (0x8b4120, 0x8b4138)]))

# ---------- T6 三个名字解析器
for f, size, garr, gcnt in ((0x524cb0, 0xed0, 0xa8e34c, 0xa8e358), (0x7480d0, 0xe78, 0xa83ce4, 0xa83cf0),
                            (0x41cef0, 0xe10, 0xa8b21c, 0xa8b228)):
    ins = rec(f, 0x200)
    lo, hi, n, rets = meta(ins)
    ops = [i.op_str for a, i in sorted(ins.items())]
    chk('T6a/0x%x 3 ret / 末路 xor eax,eax 后返 0' % f, len(rets) == 3
        and any(i.mnemonic == 'xor' and i.op_str == 'eax, eax' for a, i in ins.items()), 'n=%d %s' % (n, rets))
    chk('T6b/0x%x 排除 <none>/none' % f, any('0x817474' in o for o in ops) and any('0x817694' in o for o in ops))
    chk('T6c/0x%x 数组 0x%x / 计数 0x%x' % (f, garr, gcnt),
        any('0x%x' % garr in o for o in ops) and any('0x%x' % gcnt in o for o in ops),
        str([o for o in ops if '0xa8' in o][:3]))
    chk('T6d/0x%x 未命中 push 0x%x 新建' % (f, size), any(o == '0x%x' % size for o in ops),
        str([o for o in ops if o == '0x%x' % size]))
    chk('T6e/0x%x 名字比较取 +0x24 且用 0x7c8d20' % f, any('ecx, 0x24' in o for o in ops) and any(o == '0x7c8d20' for o in ops))

# ---------- T7 SideClass vtable slot11/slot12 = 尺寸 getter
chk('T7a/0x7f2ec0 slot11=0x6a4920 / slot12=0x6a4910',
    P.dw(0x7f2ec0 + 44) == 0x6a4920 and P.dw(0x7f2ec0 + 48) == 0x6a4910,
    '%x/%x' % (P.dw(0x7f2ec0 + 44), P.dw(0x7f2ec0 + 48)))
chk('T7b/0x6a4920 返回 0x1c', P.RAW[P.r2o(0x6a4920):P.r2o(0x6a4920) + 6].hex() == 'b81c000000c3')
chk('T7c/0x6a4910 返回 0xb4', P.RAW[P.r2o(0x6a4910):P.r2o(0x6a4910) + 6].hex() == 'b8b4000000c3')
chk('T7d/0xb4 与 0x6a4550 的分配点 push 0xb4 一致', LIN[0x475729][2] == '0xb4')
# 反控：两 getter 静态无调用者（纯虚表槽）
chk('T7e/ctrl 两 getter 静态直接 call = 0', len(calls_of(0x6a4920)) == 0 and len(calls_of(0x6a4910)) == 0)

# ---------- T8 slot3 = GUID 返回
chk('T7f/0x7f2ec0 slot3=0x6a4740 返回固定 16 字节 GUID',
    P.dw(0x7f2ec0 + 12) == 0x6a4740 and P.RAW[P.r2o(0x6a4740):P.r2o(0x6a4740) + 4].hex() == '8b442408'
    and P.RAW[P.r2o(0x6a4748):P.r2o(0x6a4748) + 5].hex() == 'b803400080')
chk('T7g/GUID 常量 0x7e9910 16 字节', P.RAW[P.r2o(0x7e9910):P.r2o(0x7e9910) + 16].hex() == '72d33dc51e15d2118175006008055bb5',
    P.RAW[P.r2o(0x7e9910):P.r2o(0x7e9910) + 16].hex())

# ---------- T9 Side 键读入路径（0x4756f0）四步
chk('T9a/0x4756f0 push 0x80 缓冲 + 0x889f64 默认串', LIN[0x4756fe][2] == '0x80' and LIN[0x47570b][2] == '0x889f64')
chk('T9b/0x4756f0 用 0x528a10 读串(5 参)', LIN[0x475712][2] == '0x528a10')
chk('T9c/0x4756f0 查下标 0x6a46d0 后 cmp -1', LIN[0x47571f][2] == '0x6a46d0'
    and LIN[0x475724][1] == 'cmp' and LIN[0x475724][0] == 3 and LIN[0x475724][2] in ('eax, -1', 'eax, 0xffffffff'),
    '%s | %s' % (LIN[0x47571f][2], LIN[0x475724][1] + ' ' + LIN[0x475724][2]))
chk('T9d/0x4756f0 未命中 push 0xb4 新建 + 0x6a4550', LIN[0x475729][2] == '0xb4' and LIN[0x475741][2] == '0x6a4550')
chk('T9e/0x4756f0 ret 0xc 三处', meta(rec(0x4756f0, 0x200))[3] ==
    [(0x475773, 'c20c00', 12), (0x47577f, 'c20c00', 12), (0x47578f, 'c20c00', 12)], str(meta(rec(0x4756f0, 0x200))[3]))

print('\n断言 %d 项 / FAIL %d 项' % (len(OK) + len(F), len(F)))
if F: print('FAILED:', F)
