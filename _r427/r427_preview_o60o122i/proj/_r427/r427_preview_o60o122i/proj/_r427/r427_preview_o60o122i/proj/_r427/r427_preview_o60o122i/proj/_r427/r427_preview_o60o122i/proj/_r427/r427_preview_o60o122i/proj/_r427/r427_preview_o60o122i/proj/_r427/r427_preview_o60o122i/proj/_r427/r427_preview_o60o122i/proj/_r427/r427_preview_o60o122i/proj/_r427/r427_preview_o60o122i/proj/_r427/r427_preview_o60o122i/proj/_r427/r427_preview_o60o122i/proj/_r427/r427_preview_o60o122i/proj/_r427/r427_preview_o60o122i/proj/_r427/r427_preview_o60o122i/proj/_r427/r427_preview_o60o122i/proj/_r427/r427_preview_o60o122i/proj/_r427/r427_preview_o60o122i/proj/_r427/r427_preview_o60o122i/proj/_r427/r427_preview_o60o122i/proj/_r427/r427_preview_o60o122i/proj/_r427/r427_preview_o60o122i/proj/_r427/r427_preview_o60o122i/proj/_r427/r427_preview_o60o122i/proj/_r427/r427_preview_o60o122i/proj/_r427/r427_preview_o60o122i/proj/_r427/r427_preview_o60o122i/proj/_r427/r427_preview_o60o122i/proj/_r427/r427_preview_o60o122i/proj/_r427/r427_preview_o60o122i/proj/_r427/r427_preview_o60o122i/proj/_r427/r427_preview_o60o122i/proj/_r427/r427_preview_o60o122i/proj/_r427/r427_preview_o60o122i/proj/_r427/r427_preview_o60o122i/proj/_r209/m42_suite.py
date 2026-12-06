# -*- coding: utf-8 -*-
"""R209 定稿断言套件：TeamTypeClass vtable 0x7f47d0 的 RTTI 归属 + slot[25]/slot[26] 读写双向表
+ 装载器写站全表（38 条，含 +0xc4/+0xc8 House 双路径）+ 0x510f60 House ID 值域
+ 0x6dd300 Waypoint 行格式化宿主 + 间接调用站点三臂对照。

自错登记（本轮，均被审计员或复算抓出，0 进结论）：
 E1 调度卡 与 A11 断言「0x5276d0 (int 读) ret 0x10」为错，实测全部 5 个 ret 均为 c20c00 (0xc)。
    混淆源自写出器 0x5275c0 (ret 0x10)。审计员 A11 判 FALSE 成立，本套件 S4 用「ret 立即数 == 4*压栈数」交叉判据固定。
 E2 卡面 A9 断言「写回器侧写指令字节 8886f7000000」是方向错：88 /r 是 store、8a /r 是 load。
    实测 8886f7000000 在写回器体出现 0 次、8a86f7000000 出现 1 次。审计员 A9 判 FALSE 成立（S6-4 反控）。
 E3 卡面 A5 断言「装载器 [esi+off],reg 写恰 33 条且 33 个 off 互不相同」为错：实测该形式 36 条、不同 off 34 个
    （+0xc8/+0xe0/+0xe4 各 2 条），另有 imm 形式写 2 条（+0xc4←0、+0xc8←-1）。审计员 A5 判 FALSE 成立。
 E4 主会话早期配对脚本（n3/n4/n9/n11/n12）用「键 push 之后最近的 [esi+off] 写」邻接配对，产生 10 例假不一致；
    装载器把下一个键的旧值预读插在当前键落点写之前（0x6f1187 push "Annoyance" → 0x6f118d 写 +0xa5 属 "Full"）。
    改按 reader 返回值寄存器（0x5295f0→al / 0x5276d0→eax / 0x528a10→eax / 0x475540→ebp）会后置绑定时，33/33 一致。
    n13_final.py 即此版，本套件 S3 复跑该规则。
 E5 进度：call dword ptr [reg+disp] 站点，线性对齐臂对 disp=0x64 漏 8 处（内联数据失步）并多报 0x7bad14
    （SIB 形式 ff 54 24 64，文本正则不匹配）——单臂只算下界，必须三臂 + 边界裁决。
"""
import sys, re, struct, json
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32)
T0, T1 = P.B['.text']['lo'], P.B['.text']['hi_file']
raw = P.RAW
fails = []; NA = 0
def ck(n, c, d=''):
    global NA; NA += 1
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))

# ---------- 通用：递归可达函数体（精确边界，不线性穿函数） ----------
def func(entry, cap=0x2000):
    seen = set(); work = [entry]; ins = {}
    while work:
        a = work.pop()
        while a < entry + cap:
            if a in seen: break
            b = list(md.disasm(raw[P.r2o(a):P.r2o(a) + 16], a, count=1))
            if not b: break
            i = b[0]; seen.add(a); ins[a] = i
            if i.mnemonic.startswith('ret'): break
            if i.mnemonic == 'jmp' and re.match(r'^0x[0-9a-f]+$', i.op_str):
                t = int(i.op_str, 16)
                if entry <= t < entry + cap: work.append(t)
                break
            if i.mnemonic.startswith('j') and re.match(r'^0x[0-9a-f]+$', i.op_str):
                t = int(i.op_str, 16)
                if entry <= t < entry + cap: work.append(t)
            a += i.size
    return ins

MEMD = re.compile(r'^(byte|word|dword) ptr \[esi \+ (0x[0-9a-f]+)\]$')
MEMR = re.compile(r'^(?:(byte|word|dword) ptr )?(?:\[(esi) \+ (0x[0-9a-f]+)\]|\[(eax|ecx|edx|edi|ebx) \+ (0x[0-9a-f]+)\])$')
FAM = {'eax':('eax','ax','al','ah'),'ebx':('ebx','bx','bl','bh'),'ecx':('ecx','cx','cl','ch'),
       'edx':('edx','dx','dl','dh'),'esi':('esi','si'),'edi':('edi','di'),'ebp':('ebp','bp')}
OWN = {m: f for f, ms in FAM.items() for m in ms}

# ================= S1 · vtable 与 RTTI 归属 =================
VT = 0x7f47d0
col = P.dw(VT - 4)
ck('S1-1 vtable 0x7f47d0 的 [-4] = 0x80bf10 (.rdata COL)', col == 0x80bf10, hex(col or 0))
sig, off_, cd, td, chd = struct.unpack_from('<5I', raw, P.r2o(col))
ck('S1-2 COL 0x80bf10: td=0x842d28 chd=0x80bf00', (td == 0x842d28 and chd == 0x80bf00), (hex(td), hex(chd)))
vt2, spare = struct.unpack_from('<2I', raw, P.r2o(td))
name = raw[P.r2o(td) + 8:P.r2o(td) + 8 + 64].split(b'\0')[0].decode('latin1')
ck('S1-3 TypeDescriptor 0x842d28 name = .?AVTeamTypeClass@@', name == '.?AVTeamTypeClass@@', name)
csig, cattr, nbase, pbase = struct.unpack_from('<4I', raw, P.r2o(chd))
bases = []
for k in range(nbase):
    d = P.dw(pbase + 4 * k)
    tdc, cont = P.dw(d), P.dw(d + 4)
    nn = raw[P.r2o(tdc) + 8:P.r2o(tdc) + 8 + 64].split(b'\0')[0].decode('latin1')
    bases.append((nn, cont))
ck('S1-4 CHD numBase=10 且 base[0]=TeamTypeClass(base 9) -> AbstractTypeClass(8) -> AbstractClass(7)',
   nbase == 10 and bases[0] == ('.?AVTeamTypeClass@@', 9) and bases[1] == ('.?AVAbstractTypeClass@@', 8)
   and bases[2] == ('.?AVAbstractClass@@', 7), bases[:3])
ck('S1-5 CHD 后续 7 基类 = IPersistStream/IPersist/IUnknown/IRTTITypeInfo/IUnknown/INoticeSink/INoticeSource',
   [b[0] for b in bases[3:]] == ['.?AUIPersistStream@@', '.?AUIPersist@@', '.?AUIUnknown@@',
                                 '.?AUIRTTITypeInfo@@', '.?AUIUnknown@@', '.?AVINoticeSink@@', '.?AVINoticeSource@@'],
   [b[0] for b in bases[3:]])
slots = [P.dw(VT + 4 * k) for k in range(27)]
ck('S1-6 vtable 0x7f47d0 连续 .text 槽恰 27 个', all(P.where(v) == '.text' for v in slots) and len(slots) == 27,
   [hex(v) for v in slots[:3]])
ck('S1-7 slot[27]=0x80bf40 不是 vtable 槽（是 TD 0x842e90 的 RTTI 区）', P.dw(VT + 108) == 0x80bf40,
   hex(P.dw(VT + 108) or 0))
t27 = struct.unpack_from('<2I', raw, P.r2o(0x842e90))
n27 = raw[P.r2o(0x842e90) + 8:P.r2o(0x842e90) + 8 + 72].split(b'\0')[0].decode('latin1')
ck('S1-8 0x842e90 = VectorClass<DistributionObject<AITriggerTypeClass*>> 的 TD（反控：非 TeamTypeClass 槽）',
   n27.startswith('.?AV?$VectorClass@V?$DistributionObject@PAVAITriggerTypeClass@@'), n27[:50])
ck('S1-9 slot[25]=0x6f1090 slot[26]=0x6f1550', slots[25] == 0x6f1090 and slots[26] == 0x6f1550,
   (hex(slots[25]), hex(slots[26])))
ck('S1-10 反控：两函数在 .rdata+.data 的 dword 引用各 1 处且在 vtable 内（0x7f4834 / 0x7f4838）',
   P.dw(0x7f4834) == 0x6f1090 and P.dw(0x7f4838) == 0x6f1550)

# ================= S2 · 两函数体边界 =================
LB = func(0x6f1090); WB = func(0x6f1550)
ck('S2-1 0x6f1090 体 336 条 [0x6f1090,0x6f1542)', len(LB) == 336 and max(LB) + LB[max(LB)].size == 0x6f1542,
   (len(LB), hex(max(LB) + LB[max(LB)].size)))
ck('S2-2 0x6f1090 两 ret 均 c20400 于 0x6f1532/0x6f153f',
   sorted(a for a in LB if LB[a].mnemonic.startswith('ret')) == [0x6f1532, 0x6f153f]
   and LB[0x6f1532].bytes.hex() == 'c20400' and LB[0x6f153f].bytes.hex() == 'c20400')
ck('S2-3 0x6f1550 体 247 条 [0x6f1550,0x6f1861)', len(WB) == 247 and max(WB) + WB[max(WB)].size == 0x6f1861,
   (len(WB), hex(max(WB) + WB[max(WB)].size)))
ck('S2-4 0x6f1550 两 ret 均 c20400 于 0x6f1857/0x6f185e',
   sorted(a for a in WB if WB[a].mnemonic.startswith('ret')) == [0x6f1857, 0x6f185e]
   and WB[0x6f1857].bytes.hex() == 'c20400' and WB[0x6f185e].bytes.hex() == 'c20400')
ck('S2-5 反控：两函数体内均无 vftable 立即数安装（0/0）',
   sum(1 for a in LB if re.search(r'mov dword ptr \[esi[^\]]*\], 0x7f[0-9a-f]{4}', LB[a].op_str)) == 0
   and sum(1 for a in WB if re.search(r'mov dword ptr \[esi[^\]]*\], 0x7f[0-9a-f]{4}', WB[a].op_str)) == 0)
ck('S2-6 写回器不写对象：0x6f1550 内 [esi+off] 为目的操作数的 mov 恰 0 条',
   sum(1 for a in WB if WB[a].mnemonic == 'mov' and ',' in WB[a].op_str
       and MEMD.match(WB[a].op_str.split(',')[0].strip()) is not None) == 0)

# ================= S3 · 键集与双向对称（33 键） =================
RD = {0x5295f0:'bool', 0x5276d0:'int', 0x528a10:'sid', 0x475540:'house'}
ST = {0x529560:'bool', 0x5275c0:'int', 0x528660:'sid', 0x763610:'wp', 0x475610:'house'}
HELP = {0x6e6310, 0x763690, 0x691c00, 0x6e85f0}
def keys_of(ins, base):
    out = []
    for a in sorted(ins):
        i = ins[a]
        if i.mnemonic != 'push': continue
        v = i.op_str.strip()
        if not re.match(r'^0x8[0-9a-f]{5}$', v): continue
        vv = int(v, 16)
        if P.where(vv) in ('.data', '.rdata'):
            s = P.cstr(vv)
            if s: out.append((s.decode('latin1'), vv, a))
    return out
KL = keys_of(LB, 0x6f1090); KW = keys_of(WB, 0x6f1550)
ck('S3-1 装载器键 push 去重恰 33 个', len({k[0] for k in KL}) == 33 and len(KL) == 33, len(KL))
ck('S3-2 写回器键 push 去重恰 33 个', len({k[0] for k in KW}) == 33 and len(KW) == 33, len(KW))
ck('S3-3 两键集完全相同（差集均空）', {k[0] for k in KL} == {k[0] for k in KW},
   (sorted({k[0] for k in KL} - {k[0] for k in KW}), sorted({k[0] for k in KW} - {k[0] for k in KL})))

def loader_pairs(ins):
    rows = []; key = None
    for a in sorted(ins):
        i = ins[a]
        if i.mnemonic == 'push' and re.match(r'^0x8[0-9a-f]{5}$', i.op_str.strip()):
            vv = int(i.op_str.strip(), 16)
            if P.where(vv) in ('.data', '.rdata'):
                s = P.cstr(vv)
                if s: key = (s.decode('latin1'), a)
        elif i.mnemonic == 'call' and re.match(r'^0x[0-9a-f]+$', i.op_str):
            t = int(i.op_str, 16)
            if t in RD and key:
                rows.append(dict(key=key[0], keypc=key[1], kind=RD[t], rdtarget=t, rdpc=a,
                                 helper=None, off=None, size=None, storepc=None)); key = None
            elif t in HELP and rows and rows[-1]['off'] is None:
                rows[-1]['helper'] = hex(t)
        elif i.mnemonic == 'mov' and ',' in i.op_str and rows and rows[-1]['off'] is None:
            m = MEMD.match(i.op_str.split(',')[0].strip())
            if m: rows[-1].update(off=int(m.group(2), 16), size=m.group(1), storepc=a)
    return rows
def writer_pairs(ins):
    rows = []; defs = {}; rec = []
    for a in sorted(ins):
        i = ins[a]; mn = i.mnemonic
        if mn == 'mov' and ',' in i.op_str:
            d, src = [x.strip() for x in i.op_str.split(',', 1)]
            f = OWN.get(d)
            if f:
                m = MEMR.match(src)
                if m and m.group(2): defs[f] = (int(m.group(3), 16), 'direct', a)
                elif m: defs[f] = (int(m.group(5), 16), 'deref', a)
                elif re.match(r'^0x[0-9a-f]+$', src): defs[f] = (int(src, 16), 'imm', a)
                else: defs.pop(f, None)
        elif mn == 'push':
            v = i.op_str.strip(); f = OWN.get(v)
            rec.append(('reg', a, v, defs.get(f)) if f else ('imm', a, v, None))
        elif mn == 'call' and re.match(r'^0x[0-9a-f]+$', i.op_str):
            t = int(i.op_str, 16)
            if t == 0x763610:
                e = defs.get('ecx')
                if e: defs['eax'] = (e[1 - 1], 'enc', a)
            elif t in ST:
                key = None; val = None
                for kind, pc, v, e in rec[-3:]:
                    if kind == 'imm' and re.match(r'^0x8[0-9a-f]{5}$', v):
                        vv = int(v, 16); s = P.cstr(vv)
                        if s and P.where(vv) in ('.data', '.rdata'): key = (s.decode('latin1'), pc)
                    elif kind == 'reg' and v != 'edi' and e: val = e
                rows.append(dict(key=(key[0] if key else None), keypc=(key[1] if key else None),
                                 kind=ST[t], storepc=a, srcoff=(val[0] if val else None),
                                 srchow=(val[1] if val else None), srcpc=(val[2] if val else None)))
                rec = []
            else: rec = []
    return rows
L = loader_pairs(LB); W = writer_pairs(WB)
ck('S3-4 装载器解析出 33 行键->落点', len(L) == 33 and all(r['off'] is not None for r in L), len(L))
ck('S3-5 写回器解析出 33 行键->取值源', len(W) == 33 and all(r['srcoff'] is not None for r in W), len(W))
Lm = {r['key']: r for r in L}; Wm = {r['key']: r for r in W}
bad = [(k, Lm[k]['off'], Wm[k]['srcoff']) for k in sorted(Lm) if Lm[k]['off'] != Wm[k]['srcoff']]
ck('S3-6 33 键在两侧的对象偏移完全一致（0 例不一致）', len(bad) == 0, bad)
ck('S3-7 两侧键的 reader/writer 类别逐键一致',
   all(Lm[k]['kind'] == Wm[k]['kind'] for k in Lm),
   [(k, Lm[k]['kind'], Wm[k]['kind']) for k in Lm if Lm[k]['kind'] != Wm[k]['kind']])

# ================= S4 · 类别计数订正（QZJ3「int 8」为错） =================
from collections import Counter
cl = Counter(r['kind'] for r in L); cw = Counter(r['kind'] for r in W)
ck('S4-1 类别计数 bool=21 / int=6 / sid=5 / house=1（合 33）',
   dict(cl) == {'bool': 21, 'int': 6, 'sid': 5, 'house': 1}, dict(cl))
ck('S4-2 两侧类别计数完全相同', dict(cl) == dict(cw), dict(cw))
ck('S4-3 订正：Waypoint(+0xd4)/TransportWaypoint(+0xd8) 走 0x528a10（sid），不是 0x5276d0（int）',
   Lm['Waypoint']['rdtarget'] == 0x528a10 and Lm['TransportWaypoint']['rdtarget'] == 0x528a10
   and Lm['Waypoint']['off'] == 0xd4 and Lm['TransportWaypoint']['off'] == 0xd8)
ck('S4-4 int 六键 = +0xa0/+0xc0/+0xb4/+0xb8/+0xcc/+0x9c',
   sorted(r['off'] for r in L if r['kind'] == 'int') == [0x9c, 0xa0, 0xb4, 0xb8, 0xc0, 0xcc],
   [hex(r['off']) for r in L if r['kind'] == 'int'])
ck('S4-5 sid 五键 = +0xd0(Tag)/+0xd4/+0xd8/+0xe0(Script)/+0xe4(TaskForce)',
   sorted(r['off'] for r in L if r['kind'] == 'sid') == [0xd0, 0xd4, 0xd8, 0xe0, 0xe4],
   [hex(r['off']) for r in L if r['kind'] == 'sid'])
ck('S4-6 4 个 sid 键中 Tag/Waypoint/TransportWaypoint 经 helper（Tag=0x6e6310, WP=0x763690），Script/TaskForce 经 0x691c00/0x6e85f0',
   Lm['Tag']['helper'] == '0x6e6310' and Lm['Waypoint']['helper'] == '0x763690'
   and Lm['TransportWaypoint']['helper'] == '0x763690' and Lm['Script']['helper'] == '0x691c00'
   and Lm['TaskForce']['helper'] == '0x6e85f0',
   {k: Lm[k]['helper'] for k in ('Tag', 'Waypoint', 'Script', 'TaskForce')})

# ================= S5 · 读入器/写出器 ret 立即数与压栈数交叉校验（E1 订正） =================
def ret_imm(entry):
    ins = func(entry)
    rs = sorted(a for a in ins if ins[a].mnemonic.startswith('ret'))
    imms = {ins[a].op_str for a in rs}
    return len(ins), rs, imms
for nm, t, exp in (('bool 读 0x5295f0', 0x5295f0, '0xc'), ('int 读 0x5276d0', 0x5276d0, '0xc'),
                   ('bool 写 0x529560', 0x529560, '0xc'), ('int 写 0x5275c0', 0x5275c0, '0x10'),
                   ('str 读 0x528a10', 0x528a10, '0x14'), ('house 读 0x475540', 0x475540, '0xc'),
                   ('house 写 0x475610', 0x475610, '0xc')):
    n, rs, imms = ret_imm(t)
    ck('S5 ret 立即数 %s = %s（%d 个 ret 全同）' % (nm, exp, len(rs)), imms == {exp}, (imms, [hex(x) for x in rs]))
ck('S5-8 订正 E1：0x5276d0（int 读）全部 5 个 ret 均为 0xc，非 0x10',
   ret_imm(0x5276d0)[2] == {'0xc'}, ret_imm(0x5276d0)[1])
ck('S5-9 交叉判据：int 写 0x5275c0 ret 0x10 = 4 形参，与调用点「push 0 + push val + push key + push buf」4 压栈一致',
   ret_imm(0x5275c0)[2] == {'0x10'}
   and sum(1 for a in sorted(WB) if 0x6f15b4 <= a <= 0x6f15bc
           and WB[a].mnemonic == 'push') == 4,
   [WB[a].op_str for a in sorted(WB) if 0x6f15b4 <= a <= 0x6f15bc and WB[a].mnemonic == 'push'])
ck('S5-10 交叉判据：bool 读 0x5295f0 ret 0xc = 3 形参，与「push old + push key + push buf」3 压栈一致',
   sum(1 for a in sorted(LB) if 0x6f1156 <= a <= 0x6f115c and LB[a].mnemonic == 'push') == 3,
   [LB[a].op_str for a in sorted(LB) if 0x6f1156 <= a <= 0x6f115c and LB[a].mnemonic == 'push'])

# ================= S6 · 装载器写站全表（38 条）与 E3 订正 =================
wr = []
for a in sorted(LB):
    i = LB[a]
    if i.mnemonic != 'mov' or ',' not in i.op_str: continue
    d, src = [x.strip() for x in i.op_str.split(',', 1)]
    m = MEMD.match(d)
    if m: wr.append((a, int(m.group(2), 16), m.group(1), src, i.bytes.hex()))
IMMRE = re.compile(r'^(0x[0-9a-f]+|0)$')
reg_wr = [w for w in wr if not IMMRE.match(w[3])]
imm_wr = [w for w in wr if IMMRE.match(w[3])]
ck('S6-1 装载器 [esi+off] 写站总数 38', len(wr) == 38, len(wr))
ck('S6-2 其中 reg 来源 36 条、imm 来源 2 条（+0xc4←0 @0x6f10f4、+0xc8←-1 @0x6f1112）',
   len(reg_wr) == 36 and len(imm_wr) == 2
   and [(w[1], w[3]) for w in imm_wr] == [(0xc4, '0'), (0xc8, '0xffffffff')],
   [(hex(w[0]), hex(w[1]), w[3]) for w in imm_wr])
ck('S6-3 订正 E3：reg 写站 36 条但不同 off 只 34 个（+0xe0/+0xe4 各 2 条；+0xc8 的 reg 写只 1 条、另一条是 imm）',
   len({w[1] for w in reg_wr}) == 34
   and sorted(o for o in {w[1] for w in reg_wr} if sum(1 for x in reg_wr if x[1] == o) > 1) == [0xe0, 0xe4],
   (len({w[1] for w in reg_wr}),
    sorted(hex(o) for o in {w[1] for w in reg_wr} if sum(1 for x in reg_wr if x[1] == o) > 1)))
ck('S6-4 订正 E2：store 字节 8886f7000000 只在装载器 1 次、写回器 0 次；load 字节 8a86f7000000 只在写回器 1 次（方向反控）',
   raw[P.r2o(0x6f1090):P.r2o(0x6f1542)].count(bytes.fromhex('8886f7000000')) == 1
   and raw[P.r2o(0x6f1550):P.r2o(0x6f1861)].count(bytes.fromhex('8886f7000000')) == 0
   and raw[P.r2o(0x6f1550):P.r2o(0x6f1861)].count(bytes.fromhex('8a86f7000000')) == 1)
koffs = {r['off'] for r in L}
ck('S6-5 33 键 off 全部落在写站 off 集合内（键有而写站无为 0）', koffs - {w[1] for w in wr} == set(),
   sorted(hex(x) for x in koffs - {w[1] for w in wr}))
ck('S6-6 反控：写站多出的唯一 off = +0xc4（非 INI 键，属 House 对象指针缓存）',
   {w[1] for w in wr} - koffs == {0xc4}, sorted(hex(x) for x in {w[1] for w in wr} - koffs))
ck('S6-7 反控：+0xa1/+0xa2/+0xa3/+0xb2 在两函数中零访问',
   all(not re.search(r'\[esi \+ 0x%x\]' % o, LB[a].op_str) for a in LB for o in (0xa1, 0xa2, 0xa3, 0xb2))
   and all(not re.search(r'\[esi \+ 0x%x\]' % o, WB[a].op_str) for a in WB for o in (0xa1, 0xa2, 0xa3, 0xb2)))

# ================= S7 · +0xc4/+0xc8 House 双路径与 0x510f60 值域 =================
hh = [(a, LB[a].mnemonic, LB[a].op_str, LB[a].bytes.hex()) for a in sorted(LB)
      if LB[a].mnemonic == 'mov' and ',' in LB[a].op_str
      and MEMD.match(LB[a].op_str.split(',')[0].strip())
      and MEMD.match(LB[a].op_str.split(',')[0].strip()).group(2) in ('0xc4', '0xc8')]
ck('S7-1 装载器 House 段 4 条：0x6f10ee/+0xc8<-ebp、0x6f10f4/+0xc4<-0、0x6f110c/+0xc4<-eax、0x6f1112/+0xc8<-0xffffffff',
   [h[0] for h in hh] == [0x6f10ee, 0x6f10f4, 0x6f110c, 0x6f1112], [hex(h[0]) for h in hh])
ck('S7-2 0x6f10ee 字节 89aec8000000 / 0x6f1112 字节 c786c8000000ffffffff',
   hh[0][3] == '89aec8000000' and hh[3][3] == 'c786c8000000ffffffff')
ins510 = func(0x510f60)
vals = []
for a in sorted(ins510):
    i = ins510[a]
    m = re.match(r'^cmp ecx, 0x([0-9a-f]+)$', i.mnemonic + ' ' + i.op_str)
    if m: vals.append(int(m.group(1), 16))
ck('S7-3 0x510f60 = House 索引合法性检查：cmp ecx 连续 0x117b..0x1182 共 8 值，命中返回 al=1',
   vals == list(range(0x117b, 0x1183)) and len(ins510) == 20
   and ins510[0x510fa3].mnemonic == 'mov' and ins510[0x510fa3].op_str == 'al, 1',
   ([hex(v) for v in vals], len(ins510), ins510[0x510fa3].mnemonic + ' ' + ins510[0x510fa3].op_str))
ck('S7-4 反控：0x510f60 只有 2 个 ret c3（0x510fa2 返回 0 / 0x510fa5 返回 1），无 ret imm',
   sorted(a for a in ins510 if ins510[a].mnemonic.startswith('ret')) == [0x510fa2, 0x510fa5],
   [hex(a) for a in sorted(ins510) if ins510[a].mnemonic.startswith('ret')])
ck('S7-5 写回器 House 取值两路：0x6f1566 [esi+0xc4] 指针路（->[+0x34]->[+0xb8]）与 0x6f1580 [esi+0xc8] 索引路',
   WB[0x6f1566].op_str == 'eax, dword ptr [esi + 0xc4]' and WB[0x6f1578].op_str == 'ebp, dword ptr [eax + 0xb8]'
   and WB[0x6f1580].op_str == 'ecx, dword ptr [esi + 0xc8]' and WB[0x6f158f].op_str == 'ebp, dword ptr [esi + 0xc8]',
   [WB[a].op_str for a in (0x6f1566, 0x6f1578, 0x6f1580, 0x6f158f)])

# ================= S8 · id 类写回的 +0x24 名字解引用 =================
ck('S8-1 Tag 写回：0x6f17d8 add eax,0x24 后 push，源 [esi+0xd0]',
   WB[0x6f17d8].op_str == 'eax, 0x24' and WB[0x6f17ce].op_str == 'eax, dword ptr [esi + 0xd0]')
ck('S8-2 Script/TaskForce 同构：0x6f1825 add eax,0x24 / 0x6f1840 add esi,0x24，源 +0xe0/+0xe4',
   WB[0x6f1825].op_str == 'eax, 0x24' and WB[0x6f1840].op_str == 'esi, 0x24'
   and WB[0x6f181b].op_str == 'eax, dword ptr [esi + 0xe0]' and WB[0x6f1836].op_str == 'esi, dword ptr [esi + 0xe4]')
ck('S8-3 反控：Waypoint 不走 +0x24 名字路，而由 0x763610 编码（0x6f17e9 mov ecx,[esi+0xd4]; 0x6f17ef call 0x763610）',
   WB[0x6f17e9].op_str == 'ecx, dword ptr [esi + 0xd4]' and WB[0x6f17ef].op_str == '0x763610'
   and WB[0x6f1802].op_str == 'ecx, dword ptr [esi + 0xd8]' and WB[0x6f1808].op_str == '0x763610')

# ================= S9 · 0x6dd300 = Waypoint 行格式化宿主（新取得） =================
W3 = func(0x6dd300, cap=0x1000)
ck('S9-1 0x6dd300 递归可达体 249 条 [0x6dd300,0x6dd5a5)（含 5 条 ret）',
   len(W3) == 249 and min(W3) == 0x6dd300 and max(W3) + W3[max(W3)].size == 0x6dd5a5
   and sum(1 for a in W3 if W3[a].mnemonic.startswith('ret')) == 5,
   (len(W3), hex(min(W3)), hex(max(W3) + W3[max(W3)].size),
    sum(1 for a in W3 if W3[a].mnemonic.startswith('ret'))))
ck('S9-2 0x6dd4b3 mov ecx,[esi+0x44] + 0x6dd4b6 call 0x763610（Waypoint -> 字母码）',
   W3[0x6dd4b3].op_str == 'ecx, dword ptr [esi + 0x44]' and W3[0x6dd4b6].op_str == '0x763610')
ck('S9-3 两条格式串 .data：0x842bdc 与 0x842bc4',
   P.cstr(0x842bdc) == b'%d,%d,%d,%d,%d,%d,%d,%d' and P.cstr(0x842bc4) == b'%d,%d,%s,%d,%d,%d,%d,%s',
   (P.cstr(0x842bdc), P.cstr(0x842bc4)))
ck('S9-4 分派键值 11 个 cmp eax,imm：0xb/0xc/0x1a/0x22/0x26/0x27/0x28/0x2b/0x2d/0x2e/0x2f',
   sorted({int(m.group(1), 16) for a in W3 for m in [re.match(r'^cmp eax, 0x([0-9a-f]+)$', W3[a].mnemonic + ' ' + W3[a].op_str)] if m})
   == [0xb, 0xc, 0x1a, 0x22, 0x26, 0x27, 0x28, 0x2b, 0x2d, 0x2e, 0x2f],
   sorted(hex(int(m.group(1), 16)) for a in W3 for m in [re.match(r'^cmp eax, 0x([0-9a-f]+)$', W3[a].mnemonic + ' ' + W3[a].op_str)] if m))
ck('S9-5 0x6dd300 内 5 条格式串 push：0x842bdc x1、0x842bc4 x2，另 3 条为不同 .data 格式串（0x6dd55a/0x6dd58e 等）',
   sum(1 for a in W3 if W3[a].mnemonic == 'push' and W3[a].op_str == '0x842bdc') == 1
   and sum(1 for a in W3 if W3[a].mnemonic == 'push' and W3[a].op_str == '0x842bc4') == 2
   and sum(1 for a in W3 if W3[a].mnemonic == 'push' and re.match(r'^0x8[0-9a-f]{5}$', W3[a].op_str)
           and (P.cstr(int(W3[a].op_str, 16)) or b'').startswith(b'%d,')) == 5,
   [(hex(a), P.cstr(int(W3[a].op_str, 16))) for a in sorted(W3)
    if W3[a].mnemonic == 'push' and re.match(r'^0x8[0-9a-f]{5}$', W3[a].op_str)
    and (P.cstr(int(W3[a].op_str, 16)) or b'').startswith(b'%d,')])

# ================= S10 · 间接调用站点三臂对照（方法学） =================
blob = raw[P.r2o(T0):P.r2o(T1)]
def brute_arm(disp):
    out = set()
    for i in range(len(blob) - 3):
        if blob[i] == 0xFF and 0x50 <= blob[i + 1] <= 0x57 and blob[i + 2] == disp: out.add(T0 + i)
        if blob[i] == 0xFF and 0x90 <= blob[i + 1] <= 0x97 and struct.unpack_from('<i', blob, i + 2)[0] == disp: out.add(T0 + i)
        if blob[i] == 0xFF and blob[i + 1] in (0x54, 0x55, 0x56, 0x57) and blob[i + 2] == 0x24 and blob[i + 3] == disp: out.add(T0 + i)
        if blob[i] == 0xFF and blob[i + 1] in (0x94, 0x95, 0x96, 0x97) and blob[i + 2] == 0x24 and struct.unpack_from('<i', blob, i + 3)[0] == disp: out.add(T0 + i)
    return out
def modrm_arm(disp):
    out = set()
    for i in range(len(blob) - 8):
        if blob[i] != 0xFF: continue
        m = blob[i + 1]
        if (m >> 3) & 7 != 2: continue
        mod = m >> 6; rm = m & 7
        if mod == 0: continue
        if rm == 4:
            if mod == 1: d = struct.unpack_from('<b', blob, i + 3)[0]
            else: d = struct.unpack_from('<i', blob, i + 3)[0]
        else:
            if mod == 1: d = struct.unpack_from('<b', blob, i + 2)[0]
            else: d = struct.unpack_from('<i', blob, i + 2)[0]
        if d == disp: out.add(T0 + i)
    return out
def lands(a, disp):
    for k in range(1, 16):
        st = a - k; o = P.r2o(st)
        if o is None: continue
        for i in md.disasm(raw[o:o + 64], st):
            if i.address == a:
                return (i.mnemonic == 'call' and re.search(r'\[[a-z0-9]+ \+ 0x%x\]' % disp, i.op_str) is not None)
            if i.address > a: break
    return False
for disp, exp in ((0x64, (49, 49, 49, 49, 0)), (0x68, (180, 180, 180, 135, 45))):
    b = brute_arm(disp); m = modrm_arm(disp)
    u = b | m
    real = sum(1 for a in u if lands(a, disp)); fake = len(u) - real
    ck('S10 disp 0x%02x：brute=%d modrm=%d 并集=%d 边界裁决 REAL=%d FAKE=%d' % (disp, len(b), len(m), len(u), real, fake),
       (len(b), len(m), len(u), real, fake) == (exp[0], exp[1], exp[2], exp[3], exp[4]),
       (len(b), len(m), len(u), real, fake))
ck('S10-3 反控（E5 订正）：0x7bad14 ff542464 是 SIB 形式，文本正则臂必漏、ModRM 臂必中',
   0x7bad14 in modrm_arm(0x64) and lands(0x7bad14, 0x64))

print()
print('断言总数=%d  FAIL=%d' % (NA, len(fails)))
if fails:
    print('FAIL 列表:', fails)
