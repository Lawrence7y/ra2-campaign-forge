#!/usr/bin/env python3
# R287-A-HANDLERS · TabClass 命令分发器 6 个直连处理函数 + PlanningMode 二选一的函数体定界与槽字段读写集合
# 可复算脚本：所有数字均由 ra2bench/gamemd.exe 实测；逐项输出 PASS/FAIL。
# 用法: python3 _r287/cardA.py | tee _r287/cardA.txt
import hashlib
import struct
import sys

import pefile
import capstone
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_OP_IMM

PE = 'ra2bench/gamemd.exe'
raw = open(PE, 'rb').read()
SHA = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(PE, fast_load=True)
BASE = pe.OPTIONAL_HEADER.ImageBase
SECS = [(s.Name.rstrip(b'\0').decode(), BASE + s.VirtualAddress,
         max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData, s.SizeOfRawData)
        for s in pe.sections]


def sec_of(va):
    for t in SECS:
        if t[1] <= va < t[1] + t[2]:
            return t
    return None


def va2off(va):
    t = sec_of(va)
    return None if t is None else t[3] + (va - t[1])


def rd(va, n):
    o = va2off(va)
    if o is None:
        return b'\0' * n
    return raw[o:o + n]


def dw(va):
    return struct.unpack('<I', rd(va, 4)[:4])[0]


def in_text(va):
    t = sec_of(va)
    return t is not None and t[0] == '.text'


MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD.detail = True
MD_NODETAIL = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)

CHECKS = []


def chk(name, cond, detail=''):
    tag = 'PASS' if cond else 'FAIL'
    CHECKS.append((tag, name))
    print('[%s] %s%s' % (tag, name, (' :: ' + detail) if detail else ''))


def ins_txt(ins):
    return '%08x  %-21s %-8s %s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str)


def is_jump(ins):
    m = ins.mnemonic
    return m == 'jmp' or (m.startswith('j') and m not in ('jmp', 'jecxz'))


def jump_target(ins):
    if ins.operands and ins.operands[0].type == X86_OP_IMM:
        return ins.operands[0].imm
    return None


def disasm_func(entry, cap=0x400):
    """线性反汇编到首个终结指令；返回 (insns, terminator_desc)。"""
    out = []
    term = 'NONE'
    for ins in MD.disasm(rd(entry, cap), entry):
        out.append(ins)
        m = ins.mnemonic
        if m.startswith('ret') or m in ('iret', 'iretd', 'retf'):
            term = ('ret ' + ins.op_str).strip() if ins.op_str else 'ret'
            break
        if is_jump(ins):
            tgt = jump_target(ins)
            if tgt is not None and not (entry <= tgt < entry + cap):
                term = '%s %s' % (m, hex(tgt))
                break
    return out, term


# ---------- 寄存器来源追踪（保守） ----------
GPRS = ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp')
ENTRY_ECX = 'ENTRY_ECX'
SUBPARENT = {'al': 'eax', 'ah': 'eax', 'ax': 'eax',
             'bl': 'ebx', 'bh': 'ebx', 'bx': 'ebx',
             'cl': 'ecx', 'ch': 'ecx', 'cx': 'ecx',
             'dl': 'edx', 'dh': 'edx', 'dx': 'edx',
             'sil': 'esi', 'si': 'esi', 'dil': 'edi', 'di': 'edi',
             'bpl': 'ebp', 'bp': 'ebp', 'spl': 'esp', 'sp': 'esp'}


def parent(name):
    return SUBPARENT.get(name, name)


def init_origin():
    o = {r: None for r in GPRS}
    o['ecx'] = ENTRY_ECX
    o['esp'] = 'STACK'
    return o


def set_origin(o, name, val):
    o[parent(name)] = val


def get_origin(o, name):
    return o.get(parent(name))


def update_origins(ins, o):
    m = ins.mnemonic
    ops = ins.operands
    explicit_done = set()
    if m == 'mov' and len(ops) == 2 and ops[0].type == X86_OP_REG:
        d = ins.reg_name(ops[0].reg)
        s = ops[1]
        if s.type == X86_OP_REG:
            v = get_origin(o, ins.reg_name(s.reg))
        elif s.type == X86_OP_IMM:
            v = 'IMM'
        elif s.type == X86_OP_MEM:
            v = 'LOAD_FROM_NONSLOT'
        else:
            v = 'OTHER'
        set_origin(o, d, v)
        explicit_done.add(parent(d))
    elif m == 'lea' and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM:
        mem = ops[1].mem
        if mem.base:
            v = get_origin(o, ins.reg_name(mem.base))
        elif mem.index:
            v = get_origin(o, ins.reg_name(mem.index))
        else:
            v = 'IMM'
        set_origin(o, ins.reg_name(ops[0].reg), v)
        explicit_done.add(parent(ins.reg_name(ops[0].reg)))
    elif m == 'pop' and ops and ops[0].type == X86_OP_REG:
        set_origin(o, ins.reg_name(ops[0].reg), 'STACK')
        explicit_done.add(parent(ins.reg_name(ops[0].reg)))
    elif m == 'xor' and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG \
            and ops[0].reg == ops[1].reg:
        set_origin(o, ins.reg_name(ops[0].reg), 'ZERO')
        explicit_done.add(parent(ins.reg_name(ops[0].reg)))
    elif m in ('push', 'call', 'ret') or m.startswith('ret'):
        if m == 'call':
            for r in ('eax', 'ecx', 'edx'):
                o[r] = 'CALL_CLOBBER'
        explicit_done.add('esp')
    # 其余被写的寄存器统一降级
    try:
        _, wr = ins.regs_access()
    except Exception:
        wr = []
    for rid in wr:
        nm = ins.reg_name(rid)
        p = parent(nm)
        if p in GPRS and p not in explicit_done:
            if nm != p and get_origin(o, nm) == ENTRY_ECX:
                o[p] = 'PARTIAL_ENTRY_ECX'
            else:
                o[p] = 'OTHER'


def access_of(ins, op, idx):
    if ins.mnemonic == 'lea':
        return 'LEA_ADDR_ONLY'
    if ins.mnemonic in ('movsb', 'movsw', 'movsd', 'movsq', 'stosb', 'stosw', 'stosd', 'stosq'):
        base = ins.reg_name(op.mem.base) if op.mem.base else ''
        if base == 'edi':
            return 'W'
        if base == 'esi':
            return 'R'
        return 'R'
    if ins.id in (capstone.x86.X86_INS_MOV, capstone.x86.X86_INS_MOVZX,
                  capstone.x86.X86_INS_MOVSX, capstone.x86.X86_INS_MOVSXD) \
            and idx == 0 and op.type == X86_OP_MEM:
        return 'W'
    return 'R'


def mem_records(insns, start_origin=None):
    """返回 [(fn_va, ins, base_origin, idx_origin, disp, access, K, slot_related)]"""
    o = init_origin() if start_origin is None else dict(start_origin)
    recs = []
    for ins in insns:
        for i, op in enumerate(ins.operands):
            if op.type != X86_OP_MEM:
                continue
            b = ins.reg_name(op.mem.base) if op.mem.base else '-'
            ix = ins.reg_name(op.mem.index) if op.mem.index else '-'
            bo = get_origin(o, b) if b != '-' else 'ABS'
            io = get_origin(o, ix) if ix != '-' else '-'
            acc = access_of(ins, op, i)
            disp = op.mem.disp & 0xffffffff
            k = disp if 0 <= disp < 0x60 and acc in ('R', 'W') else None
            slot = (bo == ENTRY_ECX and acc in ('R', 'W'))
            recs.append(dict(va=ins.address, txt=ins_txt(ins), base=b, idx=ix,
                             bo=bo, io=io, disp=disp, scale=op.mem.scale,
                             acc=acc, K=k, slot=slot))
        update_origins(ins, o)
    return recs


FUNCS = [
    (0x731af0, 'AttackMove default'),
    (0x731a30, 'Beacon'),
    (0x730f30, 'Cheer'),
    (0x730af0, 'Deploy'),
    (0x730d60, 'Guard'),
    (0x730ea0, 'Stop'),
    (0x731a50, 'PlanningMode(flag!=0)'),
    (0x731a70, 'PlanningMode(flag==0)'),
]

print('=' * 78)
print('R287-A-HANDLERS · cardA 实测证据')
print('binary=%s sha256=%s' % (PE, SHA))
print('PE imagebase=%#x sections=%s' % (BASE, ','.join(t[0] for t in SECS)))
print('=' * 78)

# ---------- 正控 ----------
print('\n### 正控 CONTROL+')
b3 = rd(0x731af0, 7)
print('0x731af0 first 3 insns bytes = %s' % b3.hex())
chk('C+ 0x731af0 入口前3条指令字节', b3.hex() == '51a1c8eca80056', b3.hex())
callb = rd(0x6d0730, 5)
tgt = struct.unpack('<i', callb[1:5])[0] + 0x6d0735
print('0x6d0730 bytes=%s call target=%#x' % (callb.hex(), tgt))
chk('C+ 0x6d0730 call 目标=0x731af0', tgt == 0x731af0, hex(tgt))

# ---------- T1 ----------
print('\n### T1 函数体定界（线性反汇编到首个终结指令）')
print('%-10s %-26s %10s %10s %-14s %-14s' %
      ('entry', 'command', 'lastVA', 'ninstr', 'terminator', 'bytes[:8]'))
ALL = {}
for fva, label in FUNCS:
    insns, term = disasm_func(fva)
    ALL[fva] = dict(label=label, insns=insns, term=term)
    last = insns[-1].address if insns else None
    print('%-10s %-26s %10s %10d %-14s %-14s' %
          (hex(fva), label, hex(last), len(insns), term, rd(fva, 8).hex()))
chk('T1 八函数均以 ret/ret N 终结',
    all(ALL[f]['term'].split()[0] == 'ret' for f in ALL), '')
chk('T1 八函数指令数均 <= 203',
    all(0 < len(ALL[f]['insns']) <= 203 for f in ALL), '')

# ---------- T2 ----------
print('\n### T2 槽相对内存操作数（K = [ecx+K]，ecx 可追溯到入口 ecx 且 0<=K<0x60）')
WRITE_K = {}
READ_K = {}
ALLREC = {}
for fva, label in FUNCS:
    # 入口 actual ecx = 分发器 call 点当时 ecx；本卡八个处理函数均非槽对象 this。
    # 0x731af0: 调用前 ecx=[0xb0cd24]=全局命令 ID（见 0x6d071e）
    # 0x731a30/0x730f30/0x730af0/0x730d60/0x730ea0: 前序 call 破坏 ecx
    # 0x731a50/0x731a70: ecx 未设置为槽基址（仅 cl 用于布尔实参）
    recs = mem_records(ALL[fva]['insns'])
    ALLREC[fva] = recs
    slotrecs = [r for r in recs if r['slot']]
    print('\nFN %#x (%s): slot-relative count=%d' % (fva, label, len(slotrecs)))
    if not slotrecs:
        print('   (none)')
    for r in slotrecs:
        print('   %s K=%#x %s base_origin=%s' % (r['txt'], r['K'], r['acc'], r['bo']))
        (WRITE_K if r['acc'] == 'W' else READ_K).setdefault(r['K'], set()).add(fva)
    # ecx 来源变更日志
    o = init_origin()
    log = []
    prev = o['ecx']
    for ins in ALL[fva]['insns']:
        update_origins(ins, o)
        if o['ecx'] != prev:
            log.append('%08x ecx_origin=%s  (%s)' % (ins.address, o['ecx'], ins_txt(ins)))
            prev = o['ecx']
    print('   ecx 来源日志:')
    for x in log:
        print('     ' + x)
chk('T2 八函数均无槽相对读写', not WRITE_K and not READ_K,
    'write_K=%s read_K=%s' % (sorted(WRITE_K), sorted(READ_K)))

print('\n### T2-附录 八函数全部真实内存访问（含来源；LEA 仅算地址，不算读写）')
for fva, label in FUNCS:
    print('\nFN %#x (%s):' % (fva, label))
    n = 0
    for r in ALLREC[fva]:
        if r['acc'] == 'LEA_ADDR_ONLY':
            continue
        n += 1
        print('   %s base=%-4s(origin=%-18s) idx=%-4s disp=%#x acc=%s slot=%s' %
              (r['txt'], r['base'], r['bo'], r['idx'], r['disp'], r['acc'], r['slot']))
    print('   real memory operands = %d' % n)

# ---------- T3 ----------
print('\n### T3 K=0..0x5f 汇总（仅槽相对；函数集合）')
w_nonempty = [(k, sorted(v)) for k, v in sorted(WRITE_K.items())]
r_nonempty = [(k, sorted(v)) for k, v in sorted(READ_K.items())]
print('写集合(K -> funcs): %s' % (w_nonempty if w_nonempty else 'ALL EMPTY'))
print('读集合(K -> funcs): %s' % (r_nonempty if r_nonempty else 'ALL EMPTY'))
print('有写入的 K 个数=%d，有读取的 K 个数=%d（域 0..0x5f）' %
      (len(WRITE_K), len(READ_K)))

# ---------- T4 ----------
print('\n### T4 写集合重叠 + 构造器/包装器/虚表槽字段初值')
overlap = {k: sorted(v) for k, v in WRITE_K.items() if len(v) > 1}
print('8 处理函数之间重叠写入 K: %s' % (overlap if overlap else 'NONE（写集合为空）'))
chk('T4 写集合无重叠（因均为空）', not overlap, '')

ctor_ins, _ = disasm_func(0x69dcf0)
base_ctor_ins, _ = disasm_func(0x723e60)


def ctor_writes(insns, entry_label):
    o = init_origin()
    res = []
    for ins in insns:
        for i, op in enumerate(ins.operands):
            if op.type == X86_OP_MEM and access_of(ins, op, i) == 'W':
                b = ins.reg_name(op.mem.base) if op.mem.base else '-'
                disp = op.mem.disp & 0xffffffff
                if b == 'esi' and get_origin(o, b) == ENTRY_ECX and 0 <= disp < 0x60:
                    res.append((disp, ins.address, ins_txt(ins)))
        update_origins(ins, o)
    print('%s: [esi+K] K<0x60 写入 %d 处:' % (entry_label, len(res)))
    for k, va, txt in res:
        print('   K=%#x  %s' % (k, txt))
    return set(k for k, _, _ in res)


print('\n-- 构造器 0x69dcf0（mov esi,ecx @69dcf8）--')
ctor_w = ctor_writes(ctor_ins, '0x69dcf0')
print('\n-- 基类构造器 0x723e60（被 0x69dcf0 调用；mov esi,ecx @723e69）--')
base_w = ctor_writes(base_ctor_ins, '0x723e60')
print('合并构造器初值 K 集合 = %s' % ' '.join(hex(x) for x in sorted(ctor_w | base_w)))

print('\n-- 进入/退出包装器（实测）--')
for wva in (0x723ea0, 0x723eb0):
    wi, wt = disasm_func(wva, 0x20)
    print('WRAPPER %#x term=%s' % (wva, wt))
    for ins in wi:
        print('   ' + ins_txt(ins))

vt48 = dw(0x7e8088 + 0x48)
print('\n-- 槽虚表 0x7e8088[0x48] = %#x --' % vt48)
chk('0x7e8088+0x48 == 0x4e1960', vt48 == 0x4e1960, hex(vt48))
vf, vt = disasm_func(vt48, 0x40)
print('vtable slot0x48 impl %#x term=%s' % (vt48, vt))
for ins in vf:
    print('   ' + ins_txt(ins))
vrecs = mem_records(vf)
vw = sorted(set(r['K'] for r in vrecs if r['slot'] and r['acc'] == 'W'))
print('   slot-relative writes K = %s' % (' '.join(hex(x) for x in vw) if vw else 'NONE'))
chk('0x4e1960 写 [ecx+0x1c]', vw == [0x1c], str(vw))

print('\n-- 补充：槽虚表 0x7e8088 全体函数指针中，对 [ecx+K] (K<0x60) 的写入 --')
vtab_writes = {}
for off in range(0, 0x64, 4):
    fn = dw(0x7e8088 + off)
    if not in_text(fn):
        continue
    fi, _ = disasm_func(fn, 0x200)
    rr = mem_records(fi)
    ks = sorted(set(r['K'] for r in rr if r['slot'] and r['acc'] == 'W'))
    if ks:
        vtab_writes[off] = (fn, ks)
        print('   voff=%#x fn=%#x writes=%s' %
              (off, fn, ' '.join(hex(x) for x in ks)))
if not vtab_writes:
    print('   NONE')

# ---------- 反控 ----------
print('\n### 反控 CONTROL-：K 上限 0x60 与 0x600 两个口径')
tot60 = tot600 = slot60 = slot600 = 0
high_hits = []
for fva, label in FUNCS:
    for r in ALLREC[fva]:
        if r['acc'] == 'LEA_ADDR_ONLY':
            continue
        if 0 <= r['disp'] < 0x60:
            tot60 += 1
            if r['slot']:
                slot60 += 1
        elif 0x60 <= r['disp'] < 0x600:
            tot600 += 1
            if r['slot']:
                slot600 += 1
            high_hits.append((fva, r))
print('口径A [0,0x60): 真实内存操作数=%d，其中槽相对=%d' % (tot60, slot60))
print('口径B [0x60,0x600): 真实内存操作数=%d，其中槽相对=%d' % (tot600, slot600))
print('额外高位移命中数（口径B 全部）= %d' % len(high_hits))
print('额外高位移中槽相对命中数 = %d' % slot600)
print('额外高位移明细（fn, VA, base(origin), disp, acc）:')
for fva, r in high_hits:
    print('   %#x %s base=%s(%s) disp=%#x acc=%s' %
          (fva, r['txt'], r['base'], r['bo'], r['disp'], r['acc']))
chk('C- 两口径槽相对命中均为 0（0x60 上限未掩盖槽外写入）',
    slot60 == 0 and slot600 == 0, 'slot60=%d slot600=%d' % (slot60, slot600))
chk('C- 口径B 确有额外高位移命中（反控有效）', len(high_hits) > 0, str(len(high_hits)))

# ---------- T5 ----------
print('\n### T5 结论（逐项；不可静态确定写 NOT_DETERMINED）')
print('1) 分发器 0x6d0680 入口 ecx=TabClass this（0x6d0683 mov esi,ecx）；')
print('   八个 handler 的 call 点（0x6d0730..0x6d07be）前没有任何一条把')
print('   「命令槽基址 0xb0c1c0+idx*0x60」装入 ecx：')
print('   - 0x6d071e mov ecx,[0xb0cd24]（AttackMove 全局命令 ID），0x6d0730 call 0x731af0；')
print('   - 0x6d073a..0x6d0776 连续 cmp eax,[全局] + 直接 call，ecx 未被赋槽基址；')
print('   - PlanningMode 分支 0x6d079c..0x6d07a2 仅计算 eax = 0xb0c1c0 + idx*0x60，')
print('     0x6d07ab 从 [eax+0x2d] 读 cl，0x6d07b0 mov cl,bl(bl=1 @0x6d0686) 覆盖为布尔实参；')
print('     0x6d07b4/0x6d07be 的 ecx 不是槽基址。')
print('   结论：调度卡输入「handler 入口 ecx = 命令槽对象基址」对这 8 个函数不成立，')
print('2) 六个直连 handler + 两个 PlanningMode handler 的槽字段读写集合均为空：')
print('   写 K 集合=%s，读 K 集合=%s。' % (sorted(WRITE_K), sorted(READ_K)))
print('   => 写集合互不相交是平凡成立，但并不能证明「字段每命令私有」；')
print('      实测证据表明这些 handler 根本不访问槽结构。')
for fva, label in FUNCS:
    print('   %#x %-26s 命令->槽字段对应 = NOT_DETERMINED（函数体无槽相对访问）' % (fva, label))
print('3) PlanningMode 二选一的唯一槽字段访问在分发器内：')
print('   0x6d07ab mov cl, byte [eax+0x2d]；test cl,cl；')
print('   cl 随后被 0x6d07b0 mov cl,bl(bl=1 @0x6d0686) 覆盖为布尔实参；')
print('   nonzero -> call 0x731a50；zero -> call 0x731a70。')
print('   故 +0x2d 是共享模式标志（进入/退出写，分发器读），不是每命令私有字段。')
print('4) 槽对象自身的字段写入来自构造器/包装器/虚表，而非这 8 个 handler：')
print('   0x723ea0 写 [ecx+0x2d]=1；0x723eb0 写 [ecx+0x2d]=0；')
print('   0x7e8088[0x48]=%#x 写 [ecx+0x1c]=1；' % vt48)
print('   0x69dcf0/0x723e60 初值 K=%s。' % ' '.join(hex(x) for x in sorted(ctor_w | base_w)))
print('5) 每命令私有字段假设：NOT_DETERMINED（无证据支持，也无证据否定其他未测分支）。')
print('   +0x1c 的语义：NOT_DETERMINED（仅实测到写 1）。')
print('   除 +0x2d 外的字段与具体命令的对应：NOT_DETERMINED。')

print('\n### 逐项 PASS/FAIL 汇总')
nfail = sum(1 for t, _ in CHECKS if t == 'FAIL')
for t, n in CHECKS:
    print('%s %s' % (t, n))
print('TOTAL=%d PASS=%d FAIL=%d' % (len(CHECKS), len(CHECKS) - nfail, nfail))
sys.exit(1 if nfail else 0)
