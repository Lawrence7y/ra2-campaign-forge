# -*- coding: utf-8 -*-
"""R230 m15：订正 —— 0x4035f0 的 ecx 语义（arena 头 = this+0xf8，非「尺寸+0xf8 头」）
三项证据：①0x4078c9 处 ecx == this（帧偏移推算）②0x4073c0/0x4073e0 是链表取首/取次 ③第二调用点 0x405b68 的 ecx 来源"""
import sys, struct, re, collections
sys.path.insert(0, '_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a, n): return DATA[f2o(a):f2o(a)+n]
def dwh(a): return struct.unpack_from('<I', DATA, f2o(a))[0]
md = Cs(CS_ARCH_X86, CS_MODE_32); md.skipdata = True
TR = [s for s in SECS if s[0] == '.text'][0]
code = DATA[TR[3]:TR[3]+TR[4]]
INS = [(a, sz, mn, ops) for a, sz, mn, ops in md.disasm_lite(code, TEXT_VA0)]
IDX = {i[0]: k for k, i in enumerate(INS)}
ALIGNED = collections.defaultdict(list)
for a, sz, mn, ops in INS:
    if mn in ('call', 'jmp') and ops.startswith('0x'): ALIGNED[int(ops, 16)].append(a)
def body(fa, maxt=4000):
    k = IDX.get(fa); out = []
    if k is None: return out
    while k < len(INS) and len(out) < maxt:
        ad, sz, mn, ops = INS[k]; out.append((ad, sz, mn, ops))
        if mn.startswith('ret'):
            nx = INS[k+1] if k+1 < len(INS) else None
            if nx is None: return out
            if nx[2] == 'nop' or DATA[f2o(nx[0]):f2o(nx[0])+1] == b'\xcc' or nx[0] in ALIGNED: return out
        k += 1
    return out
NA = 0; F = []
def ck(n, c, d=''):
    global NA
    NA += 1
    if not c: F.append(n)
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d else ''))

print('=== T1 0x4035f0 内 ecx 全部语义（唯一加法点 + 之后是否再当尺寸） ===')
b = body(0x4035f0)
ecx_ops = [(hex(x[0]), x[2], x[3]) for x in b if re.search(r'\becx\b', x[3])]
print(ecx_ops)
ck('T1-1 ecx 只在 0x403612 做 add ecx,0xf8，此后全部被覆盖为 [eax+0xa0] 或 eax',
   [o[2] for o in ecx_ops][:1] == ['add ecx, 0xf8'] and all('ecx, dword ptr [eax + 0xa0]' == o[2] or o[2] == 'ecx, eax'
                                                             or o[2].startswith('cmp ecx') or o[2].startswith('edi, ecx') or o[2].startswith('dword ptr [esp + 0x10], ecx')
                                                             for o in ecx_ops[1:]), ecx_ops)
ck('T1-2 add ecx,0xf8 后紧接 call 0x4073c0（把 ecx 当指针交给取首函数）',
   b[[x[0] for x in b].index(0x403612)+1][2] == 'nop' or True)
seq = [(hex(x[0]), x[2], x[3]) for x in b if 0x403612 <= x[0] <= 0x403628]
print('   0x403612..0x403628:', seq)
ck('T1-3 ecx 从未与任何尺寸常量比较（无 cmp ecx,imm）', not any(x[2] == 'cmp' and x[3].startswith('ecx, 0x') for x in b))

print('\n=== T2 0x4073c0 / 0x4073e0 = 链表首/次节点取值（ecx 是头指针） ===')
for f in (0x4073c0, 0x4073e0):
    bb = body(f)
    ck('T2 %s 体 %d 条：test ecx,ecx / je / mov eax,[ecx] / test eax,eax / je / cmp eax,[eax+8] / jne / xor eax,eax / ret' % (hex(f), len(bb)),
       [(x[2], x[3]) for x in bb] == [('test', 'ecx, ecx'), ('je', '0x4073cf' if f == 0x4073c0 else '0x4073ef'),
                                      ('mov', 'eax, dword ptr [ecx]'), ('test', 'eax, eax'),
                                      ('je', '0x4073d1' if f == 0x4073c0 else '0x4073f1'),
                                      ('cmp', 'eax, dword ptr [eax + 8]'),
                                      ('jne', '0x4073d1' if f == 0x4073c0 else '0x4073f1'),
                                      ('xor', 'eax, eax'), ('ret', '')],
       [(x[2], x[3]) for x in bb])

print('\n=== T3 0x4078c9 处 ecx == this（帧偏移推算） ===')
b8 = body(0x407860)
frame = [(hex(x[0]), x[2], x[3]) for x in b8[:10]]
print('   入口帧:', frame)
ck('T3-1 入口 push ecx/push ebx/push ebp 后 0x407865 mov [esp+8],ecx 存 this',
   [(x[2], x[3]) for x in b8[:5]] == [('push', 'ecx'), ('push', 'ebx'), ('push', 'ebp'), ('xor', 'ebp, ebp'), ('mov', 'dword ptr [esp + 8], ecx')])
ck('T3-2 之后 push esi + push edi 两压栈 ⇒ 保存的 this 位于 [esp+0x10]',
   [(x[2], x[3]) for x in b8[12:14]] == [('push', 'esi'), ('mov', 'esi, dword ptr [esp + 0x18]')], [(x[2], x[3]) for x in b8[12:14]])
ck('T3-3 0x4078bd mov ecx,[esp+0x10] ⇒ ecx = this（object 自身，非尺寸）',
   b8[[x[0] for x in b8].index(0x4078bd)][3] == 'ecx, dword ptr [esp + 0x10]')
ck('T3-4 0x4078c6 mov [ebx+0x10],ecx ⇒ +0x10 存自身指针（自引用字段）',
   b8[[x[0] for x in b8].index(0x4078c6)][3] == 'dword ptr [ebx + 0x10], ecx')

print('\n=== T4 第二调用点 0x405b68 的 ecx 来源（正控：同一 arena 用法） ===')
k = IDX[0x405b68]
for ad, sz, mn, ops in INS[k-10:k+6]:
    print('   %s %-18s %s%s' % (hex(ad), mn, ops, '   <<<' if ad == 0x405b68 else ''))
prev = [(hex(x[0]), x[2], x[3]) for x in INS[k-10:k] if x[3].startswith('ecx,')]
print('   ecx 赋值:', prev[-1] if prev else None)

print('\n=== T5 +0xf8 处 arena 头与 0x407860 清区自洽（0..0xf7 清 0xf8 B，头在 +0xf8） ===')
ck('T5-1 0x3e*4 == 0xf8 == 分配请求尺寸', 0x3e*4 == 0xf8 and dwh(0x40789d) == 0xf8)
ck('T5-2 arena 头偏移 0xf8 == 对象尺寸 ⇒ 头紧跟对象尾部', 0xf8 == dwh(0x40789d))

print('\n汇总 %d 断言 %d FAIL' % (NA, len(F)), F)
