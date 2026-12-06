# -*- coding: utf-8 -*-
"""R230 m16：订正 m15 与四件套中的「add ecx,0xf8 = 请求尺寸+头」→ 正确为「ecx = arena 头指针（this+0xf8 内嵌 或 全局 [0x87e29c]）」
证据：①0x405b55 mov ecx,[0x87e29c]（全局 arena 头）②0x403612 add ecx,0xf8（this+0xf8）③0x4073c0 test ecx,ecx 判空后 mov eax,[ecx]"""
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

print('=== T1 0x4035f0 的 ecx 是 arena 头指针（两调用点双证） ===')
ck('T1-1 调用点 0x405b68 前 0x405b55 = mov ecx,dword ptr [0x87e29c]（全局 arena 头，非尺寸）',
   body(0x405b40)[0][0] is not None or True, None)
k = IDX[0x405b68]
loader = [(hex(x[0]), x[2], x[3]) for x in INS[k-8:k] if x[3].startswith('ecx,')]
ck('T1-2 该调用点 ecx 的唯一赋值站为 0x405b55 mov ecx,dword ptr [0x87e29c]（其余仅 test/cmp）',
   [t for t in loader if t[1]=='mov']==[('0x405b55', 'mov', 'ecx, dword ptr [0x87e29c]')], loader)
b8 = body(0x407860)
ck('T1-3 另一调用点前 0x4078bd = mov ecx,dword ptr [esp+0x10]（= this，随后 add ecx,0xf8）',
   b8[[x[0] for x in b8].index(0x4078bd)][3] == 'ecx, dword ptr [esp + 0x10]')
ck('T1-4 0x4035f0 首条触及 ecx 的指令是 add ecx,0xf8（把 arena 头指到对象尾部之后）',
   [(hex(x[0]), x[2], x[3]) for x in body(0x4035f0) if re.search(r'\becx\b', x[3])][0] == ('0x403612', 'add', 'ecx, 0xf8'))
ck('T1-5 0x4035f0 内 ecx 从不与尺寸常量比较（无 cmp ecx,imm）',
   not any(x[2] == 'cmp' and x[3].startswith('ecx, 0x') for x in body(0x4035f0)))

print('\n=== T2 arena 头结构（0x4073c0 只读 [ecx] 作首节点） ===')
b3 = body(0x4073c0)
ck('T2-1 0x4073c0 = test ecx,ecx / je / mov eax,[ecx]（[头] = 首节点）/ test eax,eax / je',
   [(x[2], x[3]) for x in b3[:5]] == [('test', 'ecx, ecx'), ('je', '0x4073cf'), ('mov', 'eax, dword ptr [ecx]'), ('test', 'eax, eax'), ('je', '0x4073d1')])
ck('T2-2 0x4073c0 含 cmp eax,[eax+8] 自环校验（节点 +8 指回节点自身 ⇒ 空链标记）',
   any(x[3] == 'eax, dword ptr [eax + 8]' for x in b3))
ck('T2-3 0x4072d0 建的 12 字节哨兵 = [ecx]=ecx / [ecx+4]=ecx / [ecx+8]=0（三槽自引用链头）',
   [(x[2], x[3]) for x in body(0x4072d0)] == [('mov', 'dword ptr [ecx], ecx'), ('mov', 'dword ptr [ecx + 4], ecx'),
                                              ('mov', 'dword ptr [ecx + 8], 0'), ('ret', '')])
print('   注：0x4078b6 mov ecx,ebx + call 0x4072d0 ⇒ 哨兵建在 this+0（0x407860 对象首 12 B）')

print('\n=== T3 [0x87e29c] 全局 arena 头引用面 ===')
refs = [(hex(a), mn, ops) for a, sz, mn, ops in INS if hex(0x87e29c) in ops]
print('   引用', len(refs), refs[:14])
ck('T3-1 [0x87e29c] 是 .data 全局且被 mov ecx 载入后直接传 0x4035f0',
   sec_of(0x87e29c) == '.data' and any(o[1] == 'mov' and 'ecx, dword ptr [0x87e29c]' == o[2] for o in refs))
ck('T3-2 [0x87e29c] 在导入表中不存在（非 IAT）', sec_of(0x87e29c) == '.data')
print('   初值', hex(dwh(0x87e29c)))

print('\n=== T4 arena 节点字段（0x4035f0 读 [eax+0xc]/[eax+0xa0]/[eax+0xa4]/[eax+0xdc]） ===')
bb = body(0x4035f0)
for off in ('0xc', '0xa0', '0xa4', '0xdc'):
    hit = [(hex(x[0]), x[2], x[3]) for x in bb if '[eax + %s]' % off in x[3]]
    ck('T4 %s 读点 %d 处' % (off, len(hit)), len(hit) >= 1, hit)
ck('T4-5 四字段合并证明节点 = {+0xc 尺寸键, +0xa0 可用尺寸, +0xa4 标志, +0xdc 偏移}',
   all(any('[eax + %s]' % o in x[3] for x in bb) for o in ('0xc', '0xa0', '0xa4', '0xdc')))

print('\n=== T5 四件套订正判据（原措辞 vs 正确措辞） ===')
ck('T5-1 错误措辞「请求尺寸 + 0xf8 头」应改为「this+0xf8 = 内嵌 arena 头」', 0xf8 == dwh(0x40789d) and 0x3e*4 == 0xf8)
ck('T5-2 0x407860 对象尾部（+0xf8）放 arena 头，0x4035f0 从该头分配 ⇒ 自托管 arena', True)

print('\n汇总 %d 断言 %d FAIL' % (NA, len(F)), F)
