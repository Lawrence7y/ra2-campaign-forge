import os, hashlib, time, platform
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_READ, CS_AC_WRITE
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM

T0 = time.time()
ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = ROOT + '/ra2bench/gamemd.exe'
OUTDIR = ROOT + '/_r429/S429-R429-C'
os.makedirs(OUTDIR, exist_ok=True)
OUT = OUTDIR + '/EVIDENCE.md'
EXPECTED = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'

data = open(EXE, 'rb').read()
sha = hashlib.sha256(data).hexdigest()
L = []
def A(s=''):
    L.append(str(s))

pe = pefile.PE(EXE)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    secs.append(dict(name=s.Name.decode('latin1').rstrip('\x00'), rva=s.VirtualAddress,
                     va=IB + s.VirtualAddress, vsz=s.Misc_VirtualSize,
                     raw=s.PointerToRawData, rsz=s.SizeOfRawData, ch=s.Characteristics))

def rva2off(rva):
    for s in secs:
        if s['rva'] <= rva < s['rva'] + max(s['vsz'], s['rsz']):
            return s['raw'] + (rva - s['rva'])
    return None

def va2off(va):
    return rva2off(va - IB)

def sec_of_va(va):
    for s in secs:
        if s['va'] <= va < s['va'] + max(s['vsz'], s['rsz']):
            return s['name']
    return None

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def build(i):
    ops = []
    for op in i.operands:
        d = dict(type=op.type, access=op.access)
        if op.type == X86_OP_REG:
            d['reg'] = i.reg_name(op.reg)
            d['text'] = d['reg']
        elif op.type == X86_OP_IMM:
            d['imm'] = op.imm
            d['text'] = hex(op.imm)
        elif op.type == X86_OP_MEM:
            d['base'] = i.reg_name(op.mem.base) if op.mem.base else None
            d['index'] = i.reg_name(op.mem.index) if op.mem.index else None
            d['disp'] = op.mem.disp
            d['text'] = i.op_str
        else:
            d['text'] = i.op_str
        ops.append(d)
    return dict(va=i.address, b=i.bytes.hex(), size=i.size, mnem=i.mnemonic,
                ops_str=i.op_str, ops=ops, text=(i.mnemonic + ' ' + i.op_str).strip())

def decode(va, n, maxn=100000):
    off = va2off(va)
    if off is None:
        return [], 'NO_RAW_MAPPING'
    out = []
    for i in md.disasm(data[off:off + n], va):
        out.append(build(i))
        if len(out) >= maxn:
            break
    return out, ('slice_end' if len(out) >= maxn else 'disasm_end')

def reg_written(r, name):
    n = name.lower()
    return any(o['type'] == X86_OP_REG and (o['access'] & CS_AC_WRITE) and o['reg'].lower() == n
               for o in r['ops'])

def reg_read(r, name):
    n = name.lower()
    return any(o['type'] == X86_OP_REG and (o['access'] & CS_AC_READ) and o['reg'].lower() == n
               for o in r['ops'])

EAXSET = ('eax', 'ax', 'al', 'ah')
def writes_eax(r): return any(reg_written(r, x) for x in EAXSET)
def reads_eax(r): return any(reg_read(r, x) for x in EAXSET)
def mem_eax_base(r):
    return any(o['type'] == X86_OP_MEM and
               ((o.get('base') or '').lower() == 'eax' or (o.get('index') or '').lower() == 'eax')
               for o in r['ops'])
def is_ret(r): return r['mnem'] in ('ret', 'retf', 'iret', 'iretd', 'retn')
def is_int3(r): return r['mnem'] in ('int3', 'int') or r['b'].startswith('cc')
def op0(r): return r['ops'][0] if r['ops'] else None
def is_direct_jcc(r):
    return r['mnem'].startswith('j') and r['mnem'] != 'jmp' and op0(r) and op0(r)['type'] == X86_OP_IMM
def is_direct_jmp(r):
    return r['mnem'] == 'jmp' and op0(r) and op0(r)['type'] == X86_OP_IMM
def is_indirect_jmp(r):
    return r['mnem'] == 'jmp' and op0(r) and op0(r)['type'] in (X86_OP_REG, X86_OP_MEM)
def is_direct_call(r):
    return r['mnem'] == 'call' and op0(r) and op0(r)['type'] == X86_OP_IMM
def is_call_mem(r):
    return r['mnem'] == 'call' and op0(r) and op0(r)['type'] == X86_OP_MEM
def is_call_reg(r):
    return r['mnem'] == 'call' and op0(r) and op0(r)['type'] == X86_OP_REG
def is_mov_reg_mem_eax(r):
    return (r['mnem'] == 'mov' and len(r['ops']) >= 2 and r['ops'][0]['type'] == X86_OP_REG
            and r['ops'][1]['type'] == X86_OP_MEM
            and (r['ops'][1].get('base') or '').lower() == 'eax')

def flags_of(r):
    f = []
    if is_ret(r): f.append('RET')
    if is_int3(r): f.append('INT3')
    if is_direct_jcc(r): f.append('JCC_DIRECT')
    if is_direct_jmp(r): f.append('JMP_DIRECT')
    if is_indirect_jmp(r): f.append('JMP_INDIRECT')
    if is_direct_call(r): f.append('CALL_DIRECT')
    if is_call_mem(r): f.append('CALL_MEM')
    if is_call_reg(r): f.append('CALL_REG')
    if is_mov_reg_mem_eax(r): f.append('MOV_REG_[EAX]')
    if mem_eax_base(r): f.append('EAX_MEMBASE')
    if writes_eax(r): f.append('W:EAX')
    if reads_eax(r): f.append('R:EAX')
    if any(o['type'] == X86_OP_IMM and o['imm'] in (0x7e1668, 0x7e3a2c, 0xbe1668, 0xbe3a2c)
           for o in r['ops']):
        f.append('TABLE_IMM')
    return ' '.join(f)

TABLE_RANGES = [
    (0x7e1668, 0x7e16b4, 'literal:0x7e1668'),
    (0x7e3a2c, 0x7e3a4c, 'literal:0x7e3a2c'),
    (0xbe1668, 0xbe16b4, 'RVA+IB:0xbe1668'),
    (0xbe3a2c, 0xbe3a4c, 'RVA+IB:0xbe3a2c'),
]
def in_table(x):
    for a, b, n in TABLE_RANGES:
        if a <= x <= b:
            return n
    return None

def table_desc():
    return '; '.join('[%#x..%#x] %s' % (a, b, n) for a, b, n in TABLE_RANGES)

def aligned_before(end_va, span):
    for k in range(0, 16):
        st = end_va - span + k
        ins, _ = decode(st, (end_va - st) + 16)
        ins = [r for r in ins if r['va'] < end_va]
        if ins and ins[-1]['va'] + ins[-1]['size'] == end_va:
            return ins, k
    return [], None

def trace_reg(reg, before_va, span=0x100, depth=0, seen=None):
    if seen is None:
        seen = set()
    if depth > 4 or (reg.lower(), before_va) in seen:
        return dict(kind='UNDECIDABLE', va=before_va, text='trace depth/loop limit', chain=[])
    seen.add((reg.lower(), before_va))
    ins, k = aligned_before(before_va, span)
    hit = None
    for r in reversed(ins):
        if reg_written(r, reg) or (reg.lower() == 'eax' and r['mnem'] == 'call'):
            hit = r
            break
    if hit is None:
        return dict(kind='NOT_FOUND', va=before_va,
                    text='no write to %s in [%#x,%#x)' % (reg, before_va - span, before_va),
                    chain=[], align=k)
    chain = ['%#x: %s | %s' % (hit['va'], hit['text'], hit['b'])]
    if reg.lower() == 'eax' and hit['mnem'] == 'call' and not reg_written(hit, 'eax'):
        return dict(kind='UNDECIDABLE', va=hit['va'],
                    text=hit['text'] + ' (implicit eax=return value)', chain=chain, align=k)
    ops = hit['ops']
    if (hit['mnem'] == 'mov' and len(ops) >= 2 and ops[0]['type'] == X86_OP_REG
            and ops[0]['reg'].lower() == reg.lower()):
        src = ops[1]
        if src['type'] == X86_OP_IMM:
            t = in_table(src['imm'])
            if t:
                return dict(kind='TABLE_HIT', va=hit['va'], text=hit['text'], table=t,
                            imm=hex(src['imm']), chain=chain, align=k)
            return dict(kind='IMM_OTHER', va=hit['va'], text=hit['text'],
                        imm=hex(src['imm']), chain=chain, align=k)
        if src['type'] == X86_OP_MEM and not src.get('base') and not src.get('index'):
            t = in_table(src['disp'])
            if t:
                return dict(kind='TABLE_HIT_MEM', va=hit['va'], text=hit['text'], table=t,
                            chain=chain, align=k)
            return dict(kind='MEM_ABS_OTHER', va=hit['va'], text=hit['text'], chain=chain, align=k)
        if src['type'] == X86_OP_REG:
            sr = src['reg']
            if sr.lower() == 'esp':
                return dict(kind='STACK', va=hit['va'], text=hit['text'], chain=chain, align=k)
            sub = trace_reg(sr, hit['va'], span, depth + 1, seen)
            sub['chain'] = chain + sub.get('chain', [])
            return sub
        if src['type'] == X86_OP_MEM and (src.get('base') or '').lower() == 'esp':
            return dict(kind='STACK', va=hit['va'], text=hit['text'], chain=chain, align=k)
    if (hit['mnem'] == 'lea' and len(ops) >= 2 and ops[0]['type'] == X86_OP_REG
            and ops[0]['reg'].lower() == reg.lower()):
        if any(o['type'] == X86_OP_MEM and (o.get('base') or '').lower() in ('esp', 'ebp')
               for o in ops):
            return dict(kind='STACK', va=hit['va'], text=hit['text'], chain=chain, align=k)
    if hit['mnem'] == 'pop':
        return dict(kind='UNDECIDABLE', va=hit['va'],
                    text=hit['text'] + ' (stack pop source)', chain=chain, align=k)
    return dict(kind='UNDECIDABLE', va=hit['va'], text=hit['text'], chain=chain, align=k)

def find_candidates(ins):
    out = []
    seen = set()
    def add(c):
        key = (c['kind'], c['va'], c.get('call_va'))
        if key not in seen:
            seen.add(key)
            out.append(c)
    for idx, r in enumerate(ins):
        if is_call_mem(r) and (op0(r).get('base') or '').lower() == 'eax':
            add(dict(kind='CALL_[EAX+disp]', va=r['va'], call_va=r['va'],
                     text=r['text'], base='eax', trace_va=r['va']))
        if is_call_reg(r):
            reg = op0(r)['reg']
            for j in range(idx - 1, -1, -1):
                p = ins[j]
                if is_mov_reg_mem_eax(p) and p['ops'][0]['reg'].lower() == reg.lower():
                    add(dict(kind='MOV_REG,[EAX+disp] -> CALL REG', va=p['va'], call_va=r['va'],
                             text=p['text'] + ' ; ' + r['text'], base='eax', trace_va=p['va'], reg=reg))
                    break
                if reg_written(p, reg) or reg_read(p, reg):
                    break
    return out

POINTS = [
    (0x778abb, '0x778aaf: mov eax, esi', 'H3-2 / call 0x778a3d'),
    (0x779daa, '0x779d7a: lea eax, [esp + 0xc]', 'H3-4 / call 0x779b63'),
    (0x77a02a, '0x779ffa: lea eax, [esp + 0xc]', 'H3-6 / call 0x779f23'),
]

results = []
for va, r428_text, origin in POINTS:
    one, _ = decode(va, 16)
    merge = one[0] if one else None
    ins, reason = decode(va, 0x200)
    used, stop = [], None
    for r in ins:
        used.append(r)
        if is_ret(r):
            stop = r
            break
    expanded = (stop['va'] + stop['size'] - va) if stop else sum(r['size'] for r in used)
    eax_w = [r for r in used if writes_eax(r)]
    eax_r = [r for r in used if reads_eax(r)]
    indirect_like = [r for r in used if is_call_mem(r) or is_call_reg(r) or is_mov_reg_mem_eax(r) or is_indirect_jmp(r)]
    ctrl = [r for r in used if is_ret(r) or is_int3(r) or is_direct_jcc(r) or is_direct_jmp(r)
            or is_indirect_jmp(r) or is_direct_call(r) or is_call_mem(r) or is_call_reg(r)]
    cands = find_candidates(used)
    for c in cands:
        c['trace'] = trace_reg('eax', c['trace_va'], 0x100)
    merge_trace = trace_reg('eax', va, 0x100)
    first_chain = merge_trace.get('chain', [''])[0]
    last_explicit = None
    for r in reversed(used):
        if writes_eax(r):
            last_explicit = r
            break
    if last_explicit and last_explicit['va'] >= va:
        last_explicit_text = '%#x: %s' % (last_explicit['va'], last_explicit['text'])
    else:
        last_explicit_text = 'NONE (无显式写 eax 指令；窗口直接继承汇合点前 eax 值)'
    ret_va = stop['va'] if stop else None
    ind_ctrl = [r for r in used if is_indirect_jmp(r) or is_call_mem(r) or is_call_reg(r)]
    if ret_va and ind_ctrl:
        f = min(ind_ctrl, key=lambda r: r['va'])
        boundary = (ret_va, 'RET', ret_va) if ret_va <= f['va'] else (f['va'], 'INDIRECT', f['text'])
    elif ret_va:
        boundary = (ret_va, 'RET', ret_va)
    elif ind_ctrl:
        b = min(ind_ctrl, key=lambda r: r['va'])
        boundary = (b['va'], 'INDIRECT', b['text'])
    else:
        boundary = None
    table_cands = [c for c in cands if c['trace']['kind'] in ('TABLE_HIT', 'TABLE_HIT_MEM')]
    if stop or any(is_indirect_jmp(r) for r in used):
        verdict = 'H3'
    elif table_cands:
        verdict = 'H1'
    elif not cands and merge_trace['kind'] in ('STACK', 'IMM_OTHER', 'MEM_ABS_OTHER', 'NOT_FOUND',
                                               'TABLE_HIT', 'TABLE_HIT_MEM'):
        verdict = 'H2'
    else:
        verdict = 'H3'
    results.append(dict(va=va, origin=origin, r428_text=r428_text, merge=merge, ins=ins, used=used,
                        stop=stop, expanded=expanded, reason=reason, eax_w=eax_w, eax_r=eax_r,
                        indirect_like=indirect_like, ctrl=ctrl, cands=cands, merge_trace=merge_trace,
                        first_chain=first_chain, last_explicit_text=last_explicit_text,
                        early_ret=bool(stop), boundary=boundary, verdict=verdict,
                        table_cands=table_cands))

pos, _ = decode(0x778abb, 8)
pos_text = pos[0]['text'] if pos else 'NONE'
pos_bytes = pos[0]['b'] if pos else ''
pos_ok = pos_text.replace(' ', '') == 'leaecx,[esp+0x40]' and pos_bytes.startswith('8d4c2440')
neg, _ = decode(0x778abc, 8)
neg_text = neg[0]['text'] if neg else 'NONE'
neg_bytes = neg[0]['b'] if neg else ''
neg_ok = neg_text.replace(' ', '') != 'leaecx,[esp+0x40]'

textsec = [s for s in secs if s['name'] == '.text'][0]
buf = data[textsec['raw']:textsec['raw'] + textsec['rsz']]
# NOP control: longest run of 0x90 in .text (upstream S429-R429-B used VA=0x5601e5 len=0x17).
def longest_nop_run(bs):
    best_start, best_len, s, n = 0, 0, None, 0
    for i, b in enumerate(bs):
        if b == 0x90:
            if s is None:
                s = i
            n += 1
            if n > best_len:
                best_len, best_start = n, s
        else:
            s, n = None, 0
    return best_start, best_len
nop_off, nop_len = longest_nop_run(buf)
nop_va = textsec['va'] + nop_off if nop_len else None
nop_ins, _ = decode(nop_va, 0x200) if nop_va is not None else ([], 'NONE')
nop_cands = find_candidates(nop_ins)
nop_eax_w = [r for r in nop_ins if writes_eax(r)]

A('# S429-R429-C EVIDENCE — R428 三 eax 汇合点后 0x200 字节的间接调用追踪')
A()
A('- Task: S429-R429-C (hy4 executor, t628 static-only)')
A('- EXE: `ra2bench/gamemd.exe`')
A('- sha256 expected: `%s`' % EXPECTED)
A('- sha256 actual:   `%s`' % sha)
A('- sha256 check: **%s**' % ('PASS' if sha == EXPECTED else 'FAIL'))
A('- EXE size: %d bytes' % len(data))
A('- pefile / capstone / Python: %s / %s / %s' % (
    pefile.__version__, __import__('capstone').__version__, platform.python_version()))
A('- ImageBase: %#x' % IB)
A('- Method: single Python pass; capstone detail=True only on <=0x200-byte windows at the three hit addresses and on <=0x100-byte backtrace windows; no full-section detail disasm.')
A('- Actual rounds: __TO_BE_FILLED_BY_LEAD__')
A('- Elapsed time: __TO_BE_FILLED_BY_LEAD__')
A('- OVERTIME: __TO_BE_FILLED_BY_LEAD__')
A('- Discipline: static-only; no gamemd.exe launch; no runtime inference; no symbol/class guessing; data equivalence NOT promoted to function-pointer semantics.')
A()
A('## 0. PE 段表')
A()
A('| # | Name | VA | RVA | VSize | RawSize | RawPtr | Characteristics |')
A('|---:|---|---:|---:|---:|---:|---:|---:|')
for i, s in enumerate(secs):
    A('| %d | %s | %#010x | %#08x | %#x | %#x | %#x | %#x |' % (
        i, s['name'], s['va'], s['rva'], s['vsz'], s['rsz'], s['raw'], s['ch']))
A()
A('表范围口径声明: %s' % table_desc())
A('- literal 口径: 0x7e1668 / 0x7e3a2c 作为 VA 直接比较（二者均落在 .rdata）。')
A('- RVA+IB 口径: 按 R428-A 的双口径要求同时比较 0xbe1668 / 0xbe3a2c（本机段表无 raw mapping，仅作保守比较）。')
A()

A('## 1. 三个汇合点单指令复核与 eax 末写')
A()
A('| merge VA | origin | bytes | single-insn disasm | R428 eax 末写（与 R428-B 一致） | 向前 0x100 回溯首次命中（可能非 eax 写） | 窗口内显式 eax 写 | window start |')
A('|---:|---|---|---|---|---|---|---:|')
for R in results:
    mt = R['merge_trace']
    first = '%#x: %s [%s]' % (mt['va'], mt['text'], mt['kind']) if mt['va'] else 'NOT_FOUND'
    A('| %#x | %s | %s | %s | %s | %s | %s | %#x |' % (
        R['va'], R['origin'], R['merge']['b'] if R['merge'] else 'NONE',
        R['merge']['text'] if R['merge'] else 'NONE', R['r428_text'], first,
        R['last_explicit_text'], R['va']))
A()
A('- 说明: 三个汇合点自身的指令均不是 eax 写；R428 定义的 eax 末写位于汇合点之前。')
A('- "向前 0x100 回溯首次命中" 列用于展示首条 eax 定义/隐式定义；R428 指定的末次显式 eax 写见 R428 eax 末写列；"窗口内显式 eax 写" 列只统计汇合点开始的窗口，用于避免把汇合点之前的写误算作窗口内写。')
A()

for k, R in enumerate(results, 1):
    A('## 2.%d 汇合点 %#x 后 0x200 字节线性展开' % (k, R['va']))
    A()
    A('- 窗口: [%#x, %#x)' % (R['va'], R['va'] + 0x200))
    A('- 停止原因: %s; 首个 ret: %s' % (
        ('early_ret@%#x' % R['stop']['va']) if R['stop'] else R['reason'],
        ('%#x: %s | %s' % (R['stop']['va'], R['stop']['text'], R['stop']['b'])) if R['stop'] else 'NONE'))
    A('- 实际展开字节数: **%d** (0x%x); 展开指令数: %d' % (R['expanded'], R['expanded'], len(R['used'])))
    A('- 反汇编器终止原因（未截 ret 时）: %s' % R['reason'])
    A()
    A('| VA | bytes | mnemonic | operands | flags |')
    A('|---:|---|---|---|---|')
    for r in R['used']:
        A('| %#x | %s | %s | %s | %s |' % (
            r['va'], r['b'], r['mnem'], r['ops_str'].replace('|', '\\|'), flags_of(r)))
    A()
    A('### 控制流标记（全部）')
    A()
    if R['ctrl']:
        for r in R['ctrl']:
            A('- %#x: %s | %s | %s' % (r['va'], r['b'], r['text'], flags_of(r)))
    else:
        A('- NONE')
    A()
    A('### 写 eax / 读 eax（全部）')
    A()
    A('- 写 eax: %s' % ('; '.join('%#x %s' % (r['va'], r['text']) for r in R['eax_w']) if R['eax_w'] else 'NONE'))
    A('- 读 eax: %s' % ('; '.join('%#x %s' % (r['va'], r['text']) for r in R['eax_r']) if R['eax_r'] else 'NONE'))
    A('- 窗口内 eax 末次写: %s' % (
        ('%#x %s' % (R['eax_w'][-1]['va'], R['eax_w'][-1]['text'])) if R['eax_w'] else 'NONE (继承汇合点前末写)'))
    A()
    A('### 形如 call [reg+disp] / call reg / mov reg,[eax+disp] / 间接 jmp（全部）')
    A()
    if R['indirect_like']:
        for r in R['indirect_like']:
            A('- %#x: %s | %s | %s' % (r['va'], r['b'], r['text'], flags_of(r)))
    else:
        A('- NONE')
    A()
    A('### eax 间接调用候选与 0x100 回溯')
    A()
    if R['cands']:
        A('| kind | VA | text | trace base | trace verdict | table | first undecidable | chain |')
        A('|---|---:|---|---|---|---|---|---|')
        for c in R['cands']:
            t = c['trace']
            A('| %s | %#x | %s | %s @%#x | %s | %s | %s | %s |' % (
                c['kind'], c['va'], c['text'], c['base'], c['trace_va'], t['kind'],
                t.get('table', '-'),
                ('%#x' % t['va']) if t['kind'] == 'UNDECIDABLE' else '-',
                ' <- '.join(t['chain'])))
    else:
        A('- eax 间接调用候选: **0** (NOT_FOUND; 无候选可回溯)')
    A()
    A('### 汇合点 eax 来源 0x100 回溯')
    A()
    mt = R['merge_trace']
    A('- 回溯链首条（0x100 窗口内回溯首次命中）: %s' % (R['first_chain'] if R['first_chain'] else 'NONE'))
    A('- 来源回溯结论: **%s**%s' % (mt['kind'], (' / table=%s' % mt['table']) if mt.get('table') else ''))
    A('- chain: %s' % (' <- '.join(mt['chain']) if mt['chain'] else 'NONE'))
    A('- 可判/不可判新分界: %s' % (
        ('%#x (%s, %s)' % (R['boundary'][0], R['boundary'][1], R['boundary'][2]))
        if R['boundary'] else 'NONE (0x200 内无 ret 与不可解析间接控制流)'))
    A()

A('## 3. 结论表')
A()
A('| merge VA | 窗口内 eax 间接调用候选 | 候选回溯落表 | 汇合 eax 来源回溯 | 提前 ret | 判据 | 新分界 |')
A('|---:|---:|---|---|---|---|---|')
for R in results:
    A('| %#x | %d | %s | %s | %s | **%s** | %s |' % (
        R['va'], len(R['cands']),
        ('YES' if R['table_cands'] else ('NO' if R['cands'] else 'N/A')),
        R['merge_trace']['kind'],
        ('%#x' % R['stop']['va']) if R['stop'] else 'NO',
        R['verdict'],
        ('%#x %s' % (R['boundary'][0], R['boundary'][1])) if R['boundary'] else 'NONE'))
A()
cnt = {k: sum(1 for R in results if R['verdict'] == k) for k in ('H1', 'H2', 'H3')}
A('- 聚合计数: H1=%d / H2=%d / H3=%d (总计 %d)' % (cnt['H1'], cnt['H2'], cnt['H3'], len(results)))
A('- 判据使用说明: 提前 ret 视为跨函数边界，按卡片 H3 优先；即便提前 ret 之前的短窗内无 eax 间接调用，也不把"未观察到"升格为"不存在于其他路径"。')
A('- 仍缺证据: 运行期 eax 实际值、[esi]/[esp+0xc] 指向的对象内容、0x7e1668/0x7e3a2c 表项是否作为虚表被使用，均需 win-main 动态取证；本轮不推断。')
A('- 语义边界: 数据地址等价不构成函数指针语义；本轮未作任何符号名/类名猜测。')
A()

A('## 4. 正反控（同命令输出，仅作控制不采信）')
A()
A('| 控制 | VA | bytes | 解码 | 期望 | 结果 |')
A('|---|---|---|---|---|---|')
A('| 正控: 汇合点单指令 | %#x | %s | %s | lea ecx, [esp + 0x40] | %s |' % (
    0x778abb, pos_bytes, pos_text, 'PASS' if pos_ok else 'FAIL'))
fcp = results[0]['first_chain']
fc_parts = [p.strip() for p in fcp.split(' | ')] if fcp else []
head = fc_parts[0] if fc_parts else ''
fc_va = head.split(':')[0].strip() if head else 'NONE'
fc_text = head.split(':', 1)[1].strip() if ':' in head else '-'
fc_bytes = fc_parts[1] if len(fc_parts) >= 2 else '-'
A('| 正控补充: 向前回溯链首条 eax 写 | %s | %s | %s | mov eax, esi (R428) | %s |' % (
    fc_va, fc_bytes, fc_text,
    'PASS' if 'mov eax, esi' in results[0]['first_chain'] else 'FAIL'))
A('| 反控: 错锚 1 字节 | %#x | %s | %s | 不得等于 lea ecx, [esp + 0x40] | %s |' % (
    0x778abc, neg_bytes, neg_text, 'PASS' if neg_ok else 'FAIL'))
A()
A('- 反控 nop 区: .text 最长连续 0x90 串起点 VA=%s (file off=%s, section=%s, 长度=%d 字节); 上游 S429-R429-B 口径锚点=0x5601e5 长度=0x17' % (
    ('%#x' % nop_va) if nop_va is not None else 'NOT_FOUND',
    ('%#x' % nop_off) if nop_len else 'NOT_FOUND',
    sec_of_va(nop_va) if nop_va is not None else 'N/A', nop_len))
A('- nop 区 0x200 窗口 eax 间接调用候选计数: %d (期望 0, %s)' % (
    len(nop_cands), 'PASS' if len(nop_cands) == 0 else 'FAIL'))
A('- nop 区 0x200 窗口写 eax 指令数: %d' % len(nop_eax_w))
A('- 控制说明: 正/反控仅验证锚点与解码口径，不参与 H1/H2/H3 判定。')
A()
A('## 5. 轮次回填占位')
A()
A('| 字段 | 值 |')
A('|---|---|')
A('| actual_rounds | __TO_BE_FILLED_BY_LEAD__ |')
A('| elapsed | __TO_BE_FILLED_BY_LEAD__ |')
A('| OVERTIME | __TO_BE_FILLED_BY_LEAD__ |')
A()

text = '\n'.join(L) + '\n'
open(OUT, 'w', encoding='utf-8').write(text)
ev_sha = hashlib.sha256(text.encode('utf-8')).hexdigest()

print('=== S429-R429-C FINAL ONE-PASS SUMMARY ===')
print('sha256_exe=%s expected_match=%s size=%d' % (sha, sha == EXPECTED, len(data)))
print('sections=%d text_va=%#x imagebase=%#x' % (len(secs), textsec['va'], IB))
print('pos_control=%s bytes=%s text=%s' % (pos_ok, pos_bytes, pos_text))
print('neg_control=%s bytes=%s text=%s' % (neg_ok, neg_bytes, neg_text))
print('nop_control_va=%s len=%d cands=%d eax_writes=%d' % (
    ('%#x' % nop_va) if nop_va else 'NONE', nop_len, len(nop_cands), len(nop_eax_w)))
for R in results:
    print('PT %#x merge=%s/%s r428_eax=%s last_explicit=%s trace=%s@%s cands=%d table_cands=%d eax_w=%d eax_r=%d ind_like=%d ctrl=%d stop=%s expanded=%d(%#x) verdict=%s boundary=%s' % (
        R['va'], R['merge']['b'] if R['merge'] else 'NONE',
        R['merge']['text'] if R['merge'] else 'NONE', R['r428_text'], R['last_explicit_text'],
        R['merge_trace']['kind'], ('%#x' % R['merge_trace']['va']) if R['merge_trace']['va'] else 'NONE',
        len(R['cands']), len(R['table_cands']), len(R['eax_w']), len(R['eax_r']),
        len(R['indirect_like']), len(R['ctrl']),
        ('%#x' % R['stop']['va']) if R['stop'] else 'NONE', R['expanded'], R['expanded'],
        R['verdict'], ('%#x/%s' % (R['boundary'][0], R['boundary'][1])) if R['boundary'] else 'NONE'))
print('aggregate H1=%d H2=%d H3=%d' % (cnt['H1'], cnt['H2'], cnt['H3']))
print('evidence=%s lines=%d bytes=%d sha256=%s' % (
    OUT, len(text.splitlines()), len(text.encode('utf-8')), ev_sha))
print('elapsed=%.2fs' % (time.time() - T0))
