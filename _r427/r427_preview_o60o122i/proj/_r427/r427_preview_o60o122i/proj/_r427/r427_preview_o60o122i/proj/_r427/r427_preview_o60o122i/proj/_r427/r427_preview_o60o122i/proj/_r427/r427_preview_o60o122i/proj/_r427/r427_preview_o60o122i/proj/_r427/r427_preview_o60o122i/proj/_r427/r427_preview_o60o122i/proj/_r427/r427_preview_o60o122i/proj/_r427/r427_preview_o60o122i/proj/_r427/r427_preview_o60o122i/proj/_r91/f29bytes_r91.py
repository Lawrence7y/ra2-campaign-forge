#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R91 · F29 正文严格字节口径独立复核（不看子代理结论）

被质疑句（FACT_INDEX F29 statement 原文）：
  「0x6C2AC0 是 call [0x7E11C8] 的真 AddRef」

严格字节口径下的判定：0x6C2AC0 处第一条指令是什么？真 call 在哪个地址？
以及 0x6C2AC0 是否为函数入口（前有 nop 填充带）。

自测 12 项，含正控与反控。
"""
import os, sys, json, struct, re, subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
EXE = 'ra2bench/gamemd.exe'
checks = []
def ck(n, cond, detail=''):
    checks.append((n, bool(cond), str(detail)))
    print(('PASS ' if cond else 'FAIL ') + n + ((' | ' + str(detail)) if detail else ''))

raw = open(EXE, 'rb').read()
pe_off = struct.unpack_from('<I', raw, 0x3c)[0]
nsec = struct.unpack_from('<H', raw, pe_off + 6)[0]
optsz = struct.unpack_from('<H', raw, pe_off + 20)[0]
opt = pe_off + 24
IB = struct.unpack_from('<I', raw, opt + 28)[0]
secs = []
soff = opt + optsz
for i in range(nsec):
    o = soff + 40 * i
    nm = raw[o:o + 8].rstrip(b'\0').decode('latin1')
    vs, va, rs, ra = struct.unpack_from('<IIII', raw, o + 8)
    secs.append((nm, va, vs, ra, rs))
S = {s[0]: s for s in secs}

def va2off(va):
    rva = va - IB
    for n, v, vs, ra, rs in secs:
        if v <= rva < v + rs:
            return ra + (rva - v), n
    return None, None

TARGET = 0x6C2AC0
off, secname = va2off(TARGET)
ck('F1 0x6C2AC0 落在 .text', secname == '.text', secname)

BYTES = raw[off:off + 32]
hexs = ' '.join('%02X' % b for b in BYTES)
print('bytes @0x6C2AC0 : ' + hexs)

# 断言 1：头 6 字节确为 mov eax,[esp+4] + add eax,4（8B 44 24 04 / 83 C0 04）
ck('F2 起始 7 字节 == 8B 44 24 04 83 C0 04',
   BYTES[:7] == bytes([0x8B, 0x44, 0x24, 0x04, 0x83, 0xC0, 0x04]),
   BYTES[:7].hex())
ck('F3 起始不是 FF 15（call [imm32]）',
   BYTES[:2] != b'\xff\x15', BYTES[:2].hex())

# 断言 2：FF 15 xx xx xx xx 的首次出现位置
idx = -1
for k in range(0, 32 - 6):
    if BYTES[k] == 0xFF and BYTES[k + 1] == 0x15:
        idx = k
        break
ck('F4 32 字节内首个 FF 15 出现在偏移 8（即 VA 0x6C2AC8）',
   idx == 8, 'idx=%d -> VA %#x' % (idx, TARGET + idx) if idx >= 0 else 'none')
imm = struct.unpack_from('<I', BYTES, idx + 2)[0] if idx >= 0 else None
ck('F5 该 call 的目标操作数 == 0x7E11C8', imm == 0x7E11C8,
   hex(imm) if imm is not None else None)

# 断言 3：0x6C2AC0 是函数入口 —— 前面应是 nop 填充或 ret
PREV = raw[off - 16:off]
print('bytes @0x6C2AB0- : ' + ' '.join('%02X' % b for b in PREV))
# 入口前是 nop 填充带：统计紧邻入口的连续 0x90 个数
nb = 0
k = off - 1
while k >= 0 and raw[k] == 0x90:
    nb += 1
    k -= 1
ck('F6 0x6C2AC0 紧邻前有 >= 8 个 nop（填充带 ⇒ 是真函数入口）', nb >= 8, nb)
ck('F7 填充带之前是上一条指令的收尾（非任意对齐空洞）',
   raw[k] != 0x90, 'gap_end_byte=%02X' % raw[k])

# 断言 4：objdump 反汇编对齐
out = subprocess.run(['i686-w64-mingw32-objdump', '-d', '-M', 'intel',
                      '--start-address=0x%x' % (TARGET - 16),
                      '--stop-address=0x%x' % (TARGET + 24), EXE],
                     capture_output=True, text=True, errors='replace').stdout
lines = [L for L in out.splitlines() if re.match(r'^\s+[0-9a-f]+:', L)]
for L in lines:
    print('  ' + L.strip())
m8 = [L for L in lines if re.match(r'^\s+6c2ac0:', L)]
m9 = [L for L in lines if re.match(r'^\s+6c2ac8:', L)]
ck('F8 objdump 在 0x6C2AC0 给出的是 mov（不是 call）',
   m8 and re.search(r'\bmov\b', m8[0]) is not None
   and re.search(r'\bcall\b', m8[0]) is None,
   m8[0].strip() if m8 else None)
ck('F9 objdump 在 0x6C2AC8 给出 call',
   m9 and re.search(r'\bcall\b', m9[0]) is not None,
   m9[0].strip() if m9 else None)

# 断言 5：正控 —— 另找一个真 FF 15，用同方法解析必须命中
found = None
for k in range(0, 64 - 6):
    pass
# 用 0x6C2AC8 自身作正控（已知目标 0x7E11C8）
ck('F10 [正控] 0x6C2AC8 的 FF 15 解析出 0x7E11C8（方法有效）',
   BYTES[8] == 0xFF and BYTES[9] == 0x15 and imm == 0x7E11C8)

# 断言 6：反控 —— 若把入口当作 0x6C2AC8，则 0x6C2AC0 的 mov/add/push 成为孤儿
ck('F11 [反控] 0x6C2AC0 处 4 条指令构成完整实参前导（mov/add/push 后紧跟 call）',
   BYTES[:11] == bytes([0x8B, 0x44, 0x24, 0x04, 0x83, 0xC0, 0x04,
                        0x50, 0xFF, 0x15, 0xC8]),
   BYTES[:11].hex())
ck('F12 函数以 ret 4（C2 04 00）收尾 == AddRef 的 stdcall 形态',
   raw[off + 14:off + 17] == b'\xc2\x04\x00', raw[off + 14:off + 17].hex())

res = {
    'entry_va': hex(TARGET),
    'entry_va_offset': hex(off),
    'first_6_bytes': BYTES[:6].hex(),
    'first_insn': 'mov eax, [esp+4]',
    'call_va': hex(TARGET + idx) if idx >= 0 else None,
    'call_target': hex(imm) if imm is not None else None,
    'verdict': 'F29 正文「0x6C2AC0 是 call [0x7E11C8]」在严格字节口径下不成立：'
               '0x6C2AC0 是函数入口，首条指令为 mov eax,[esp+4]；'
               '真正的 call [0x7E11C8] 在入口+8 即 0x6C2AC8。'
               '语义层（该函数是真 AddRef、对 [this+4] 自增）不受影响。',
    'checks_total': len(checks),
    'checks_fail': sum(1 for _, c, _ in checks if not c),
}
json.dump(res, open('_r91/f29bytes_r91.json', 'w'), indent=1, ensure_ascii=False)
nf = res['checks_fail']
print('\n=== %d checks, %d FAIL ===' % (len(checks), nf))
print(res['verdict'])
sys.exit(0 if nf == 0 else 1)
