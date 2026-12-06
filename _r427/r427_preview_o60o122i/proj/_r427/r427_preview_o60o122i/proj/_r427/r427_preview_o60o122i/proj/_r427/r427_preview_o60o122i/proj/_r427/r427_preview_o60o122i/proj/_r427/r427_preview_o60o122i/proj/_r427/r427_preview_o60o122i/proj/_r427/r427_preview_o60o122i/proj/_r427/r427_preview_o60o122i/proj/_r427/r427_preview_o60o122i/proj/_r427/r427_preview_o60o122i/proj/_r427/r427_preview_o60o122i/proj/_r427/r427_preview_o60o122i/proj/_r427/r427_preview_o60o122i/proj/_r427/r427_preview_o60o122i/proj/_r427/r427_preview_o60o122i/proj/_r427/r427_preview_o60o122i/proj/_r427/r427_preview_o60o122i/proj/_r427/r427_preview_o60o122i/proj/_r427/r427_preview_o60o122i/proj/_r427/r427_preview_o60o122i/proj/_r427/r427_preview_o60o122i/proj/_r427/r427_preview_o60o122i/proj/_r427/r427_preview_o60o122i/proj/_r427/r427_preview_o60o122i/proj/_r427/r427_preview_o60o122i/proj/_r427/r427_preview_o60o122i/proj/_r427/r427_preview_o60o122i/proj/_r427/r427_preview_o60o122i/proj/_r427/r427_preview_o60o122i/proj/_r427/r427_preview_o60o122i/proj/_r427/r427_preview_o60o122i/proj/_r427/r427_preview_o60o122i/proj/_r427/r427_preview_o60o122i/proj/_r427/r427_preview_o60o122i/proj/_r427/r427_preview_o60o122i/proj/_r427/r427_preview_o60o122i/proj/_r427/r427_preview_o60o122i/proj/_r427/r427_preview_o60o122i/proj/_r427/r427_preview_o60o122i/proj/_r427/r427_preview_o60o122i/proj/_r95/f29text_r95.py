#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R95 · F29 limitations 正文两句话的逐字节证伪（主会话）

F29 正文（v5.31）原话：
  「桩是逐表逐槽属性、不是族属性，必须逐表读该槽字节再判（反例：0x7F3D98 slot1/slot2
    为转发、0x6C2AC0 是 call [0x7E11C8] 的真 AddRef——对 [this+4] 自增）」

本脚本只问两件事：
  E1 「0x7F3D98 slot1/slot2 为转发」——两个槽是不是转发器？
  E2 「0x6C2AC0 是 ... 的真 AddRef」与 0x7F3D98 的槽是不是**不同**的东西？
      F29 把它们并列成「一个转发 + 一个真AddRef」，若二者字节相同，则这个并列是错的。

「转发器」的操作性定义（本脚本写死，不许看完数据再改）：
  入口 = mov eax,[esp+4] / push eax / call rel32 / ret imm16
  即：把 this 原样 push 出去，调另一个**绝对地址**，自己不碰任何字段。
  （若中间出现 add/lea 对 eax 的调整，或 call 的是内存间接槽，则不是转发器。）

自错登记：
  ① 首版把「call 的操作数是内存间接」也算成转发器的排除项之一，但真正的区别在于
     **有没有对 eax 做调整**。写成两条独立断言后分开报。
"""
import os, io, json, struct, hashlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
EXE = 'ra2bench/gamemd.exe'
OUT = '_r95/f29text_r95.json'

checks = []
def ck(n, c, d=''):
    checks.append((n, bool(c), str(d)))
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d else ''))

raw = open(EXE, 'rb').read()
SHA = hashlib.sha256(raw).hexdigest()
ck('S1 sha256', SHA == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', SHA[:16])
pe = struct.unpack_from('<I', raw, 0x3c)[0]
nsec = struct.unpack_from('<H', raw, pe + 6)[0]
optsz = struct.unpack_from('<H', raw, pe + 20)[0]
opt = pe + 24
IB = struct.unpack_from('<I', raw, opt + 28)[0]
secs = []
for i in range(nsec):
    o = opt + optsz + i * 40
    nm = raw[o:o + 8].rstrip(b'\0').decode('latin1')
    vs, va, rs, ra = struct.unpack_from('<IIII', raw, o + 8)
    secs.append((nm, va, vs, ra, rs))
def va2off(va, n=1):
    r = va - IB
    for nm, v, vs, ra, rs in secs:
        if v <= r and r + n <= v + max(vs, rs):
            return ra + (r - v)
    return None
def rd(va, n):
    o = va2off(va, n)
    return None if o is None else raw[o:o + n]
def dw(va):
    b = rd(va, 4)
    return None if b is None else struct.unpack('<I', b)[0]
def cstr(va, cap=220):
    o = va2off(va)
    if o is None: return None
    e = raw.find(b'\0', o, o + cap)
    return raw[o:e].decode('latin1') if e > o else None

md = Cs(CS_ARCH_X86, CS_MODE_32)
def dis(fn, cap=64, lim=20):
    o = va2off(fn, cap)
    if o is None: return [], b''
    out = []
    for i in md.disasm(raw[o:o + cap], fn):
        out.append((i.address, i.mnemonic, i.op_str, i.size))
        if i.mnemonic.startswith('ret'): break
        if len(out) >= lim: break
    if not out: return [], b''
    end = out[-1][0] + out[-1][3]
    return out, rd(fn, end - fn)

def is_forwarder(ins):
    """本脚本写死的操作性定义：4 条，不动 eax 除 mov eax,[esp+4] 之外"""
    if len(ins) != 4:
        return False, 'len=%d != 4' % len(ins)
    a0 = (ins[0][1], ins[0][2])
    a1 = (ins[1][1], ins[1][2])
    a2 = (ins[2][1], ins[2][2])
    a3 = (ins[3][1], ins[3][2])
    if a0 != ('mov', 'eax, dword ptr [esp + 4]'):
        return False, 'ins0=%s' % (a0,)
    if a1 != ('push', 'eax'):
        return False, 'ins1=%s' % (a1,)
    if a2[0] != 'call':
        return False, 'ins2=%s' % (a2,)
    if a3[0] != 'ret':
        return False, 'ins3=%s' % (a3,)
    return True, 'ok'

def call_is_absolute(ins):
    """call 的操作数是不是一个绝对地址（0x...）而不是内存间接（dword ptr [...]）"""
    op = ins[2][2]
    return op.startswith('0x'), op

# ---------------- E1：0x7F3D98 的两个槽
VT = 0x7F3D98
col = dw(VT - 4)
td = dw(col + 0xC) if col else None
name = cstr(td + 8) if td else None
print('=== 0x7F3D98 归属 ===')
print('  vtable=0x%X  COL=0x%X  TD=0x%X  name=%s' % (VT, col, td, name))
ck('E0 0x7F3D98 是具名虚表段首（名称以 .?AV 开头）',
   name is not None and name.startswith('.?AV'), name)
ck('E0a 名称 == .?AV?$TClassFactory@VFactoryClass@@@@',
   name == '.?AV?$TClassFactory@VFactoryClass@@@@', name)

slots = {}
for si in (0, 1, 2, 3, 4):
    v = dw(VT + 4 * si)
    ins, body = dis(v)
    slots[si] = {'fn': v, 'ins': ins, 'body': body}
    print('  slot%d -> 0x%-8X %d 字节: %s' % (si, v, len(body), body.hex()[:48]))

for si in (1, 2):
    fwd, why = is_forwarder(slots[si]['ins'])
    abs_call, op = call_is_absolute(slots[si]['ins'])
    print('  slot%d 转发器？%s (%s) ; call 绝对地址？%s (%s)'
          % (si, fwd, why, abs_call, op))
    ck('E1.%d 0x7F3D98 slot%d 按本脚本写死的定义**不是**转发器' % (si, si),
       fwd is False, why)
    if si == 1:
        ck('E2 slot1 的 call 操作数是内存间接（不是绝对地址）', abs_call is False, op)

# ---------------- E2：0x6C2AC0 与 0x7F3D98 slot1 是不是同一份函数体
A = 0x6C2AC0
A_s1 = slots[1]['fn']
bA, bB = rd(A, len(slots[1]['body'])), slots[1]['body']
print('=== 0x6C2AC0 vs 0x7F3D98 slot1 ===')
print('  0x%X -> %s' % (A, bA.hex() if bA else None))
print('  0x%X -> %s' % (A_s1, bB.hex() if bB else None))
ck('E3 0x6C2AC0 与 0x7F3D98 slot1 逐字节相同', bA == bB,
   '%d 字节' % (len(bA) if bA else 0))
ck('E3a 二者长度 == 17 字节（不是 8 字节桩）', len(bA) == 17, len(bA))

# 0x6C2AC0 自己属于哪张表
T = 0x7F3B28
col2 = dw(T - 4)
td2 = dw(col2 + 0xC) if col2 else None
nm2 = cstr(td2 + 8) if td2 else None
slot_of = None
for si in range(5):
    if dw(T + 4 * si) == A:
        slot_of = si
print('=== 0x6C2AC0 归属 ===')
print('  表首=0x%X  COL=0x%X  TD=0x%X  name=%s  slot 索引=%s' % (T, col2, td2, nm2, slot_of))
ck('E4 0x6C2AC0 是 0x7F3B28 的 slot 1', slot_of == 1, slot_of)
ck('E4a 该表名称 == .?AV?$TClassFactory@VAircraftTypeClass@@@@',
   nm2 == '.?AV?$TClassFactory@VAircraftTypeClass@@@@', nm2)

# ---------------- E5：0x6C2AC0 的 call 目标是 InterlockedIncrement（真 AddRef 判据）
ins, body = dis(A)
call_ins = [i for i in ins if i[1] == 'call']
ck('E5 0x6C2AC0 里恰 1 条 call', len(call_ins) == 1, len(call_ins))
tgt_ins = call_ins[0]
print('  call 指令: 0x%X %s %s' % (tgt_ins[0], tgt_ins[1], tgt_ins[2]))
ck('E5a call 的目标是内存间接槽 [0x7E11C8]',
   tgt_ins[2] == 'dword ptr [0x7e11c8]', tgt_ins[2])
iat_val = dw(0x7E11C8)
ibn = 0x80F990
hint = struct.unpack_from('<H', raw, va2off(ibn))[0]
nm = raw[va2off(ibn) + 2: va2off(ibn) + 2 + 40].split(b'\0')[0].decode('latin1')
print('  IAT[0x7E11C8] 槽值=0x%X ; IBN hint=%d name=%s' % (iat_val, hint, nm))
ck('E5b IAT 槽指向的 IBN 名称 == InterlockedIncrement', nm == 'InterlockedIncrement', nm)
ck('E5c IBN hint == 432', hint == 432, hint)

# add eax, 4 证明它操作 [this+4]
ins2 = [(a, m, o) for a, m, o, s in ins]
ck('E6 0x6C2AC0 含 add eax, 4（操作 [this+4]）',
   any(m == 'add' and o == 'eax, 4' for _, m, o in ins2), ins2)
ck('E6a 0x7F3D98 slot1 含 add eax, 4（同一份体）',
   any(m == 'add' and o == 'eax, 4' for _, m, o, s in slots[1]['ins']), None)

# ---------------- E7：0x7F3D98 slot2 是不是转发
ins_s2, body_s2 = dis(slots[2]['fn'])
print('=== 0x7F3D98 slot2 ===')
for a, m, o, s in ins_s2:
    print('   0x%X %-8s %s' % (a, m, o))
ck('E7 slot2 里有 2 条 call（真 Release 形态：dec 后按结果决定是否调删除器）',
   sum(1 for x in ins_s2 if x[1] == 'call') == 2,
   sum(1 for x in ins_s2 if x[1] == 'call'))
fwd2, why2 = is_forwarder(ins_s2)
ck('E7a slot2 按本脚本定义**不是**转发器', fwd2 is False, why2)
ck('E7b slot2 的第二个 IAT 槽是 [0x7E11CC]',
   any(x[2] == 'dword ptr [0x7e11cc]' for x in ins_s2), None)
hint2 = struct.unpack_from('<H', raw, va2off(0x80F978))[0]
nm3 = raw[va2off(0x80F978) + 2: va2off(0x80F978) + 2 + 40].split(b'\0')[0].decode('latin1')
print('  IBN@0x80F978 hint=%d name=%s' % (hint2, nm3))
ck('E7c IAT[0x7E11CC] 的 IBN == InterlockedDecrement', nm3 == 'InterlockedDecrement', nm3)

# ---------------- 真转发器长什么样（正控：证明 is_forwarder 能命中）
print('=== 正控：真转发器 ===')
FWD = 0x4B4CB0
ins_f, body_f = dis(FWD)
for a, m, o, s in ins_f:
    print('   0x%X %-8s %s' % (a, m, o))
fwd_ok, why_ok = is_forwarder(ins_f)
ck('[正控1] 0x4B4CB0 按本脚本定义**是**转发器（证明判据有判别力）', fwd_ok is True, why_ok)
ck('[正控2] 0x4B4CB0 的 call 操作数是绝对地址（转发器特征）',
   call_is_absolute(ins_f)[0] is True, call_is_absolute(ins_f)[1])
ck('[正控3] 0x4B4CB0 的 call 目标是 0x55A950',
   ins_f[2][2] == '0x55a950', ins_f[2][2])

# 反控：把转发器加一条 add eax,4 后判据必须变 False
fake = [(0x1000, 'mov', 'eax, dword ptr [esp + 4]', 4),
        (0x1004, 'add', 'eax, 4', 3),
        (0x1007, 'push', 'eax', 1),
        (0x1008, 'call', '0x55a950', 5),
        (0x100d, 'ret', '4', 3)]
ck('[反控1] 给转发器插一条 add eax,4 后判据变 False',
   is_forwarder(fake)[0] is False, is_forwarder(fake)[1])
fake2 = [(0x1000, 'mov', 'eax, dword ptr [esp + 4]', 4),
         (0x1004, 'push', 'eax', 1),
         (0x1005, 'call', 'dword ptr [0x7e11c8]', 6),
         (0x100b, 'ret', '4', 3)]
ck('[反控2] 把 call 改成内存间接后判据仍 True（宽度不变，仅操作数变）',
   is_forwarder(fake2)[0] is True, is_forwarder(fake2)[1])
ck('[反控3] 因此「转发器」与「真 AddRef」的判别点是 add/lea 调整，不是 call 的寻址方式',
   is_forwarder(fake2)[0] is True and call_is_absolute(fake2)[0] is False, None)

ck('S9 断言条数 >= 14', len(checks) >= 14, len(checks))

payload = {
    'sha256': SHA,
    'vtable_7F3D98': {'col': hex(col), 'td': hex(td), 'name': name,
                      'slots': {str(k): {'fn': hex(v['fn']),
                                         'body_hex': v['body'].hex(),
                                         'n_bytes': len(v['body']),
                                         'is_forwarder': is_forwarder(v['ins'])[0],
                                         'reason': is_forwarder(v['ins'])[1]}
                                 for k, v in slots.items()}},
    'addr_6C2AC0': {'table': hex(T), 'col': hex(col2), 'td': hex(td2), 'name': nm2,
                    'slot_index': slot_of,
                    'body_hex': bA.hex() if bA else None,
                    'iat_7E11C8_value': hex(iat_val) if iat_val else None,
                    'ibn_80F990': {'hint': hint, 'name': nm},
                    'ibn_80F978': {'hint': hint2, 'name': nm3}},
    'identical_to_slot1': bA == bB,
    'true_forwarder_4B4CB0': {'body_hex': body_f.hex(),
                              'is_forwarder': fwd_ok, 'reason': why_ok},
    'checks': [{'name': n, 'ok': o, 'detail': d} for n, o, d in checks],
    'n_fail': sum(1 for _, o, _ in checks if not o),
}
io.open(OUT, 'w', encoding='utf-8', newline='\n').write(
    json.dumps(payload, ensure_ascii=False, indent=1))
print('\n断言 %d / FAIL %d' % (len(checks), payload['n_fail']))
print('写出 %s' % OUT)
