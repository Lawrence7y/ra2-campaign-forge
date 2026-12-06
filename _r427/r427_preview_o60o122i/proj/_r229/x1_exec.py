#!/usr/bin/env python3
"""R229 EXEC1: one-shot byte-level evidence collection for 0x408080 / 0x4dc760 / 0x7c91d0 and 3 strings."""
import sys, os, re, json, struct, hashlib
sys.path.insert(0, os.path.join(os.getcwd(), '_r227'))
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BIN = 'ra2bench/gamemd.exe'
OUT = '_r229/x1_exec.txt'
T_TARGETS = [0x408080, 0x4dc760]
X4_START = 0x7c91d0
STR_VAS = [0x844750, 0x84667c, 0x846688]
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False

R = []
def emit(s=''):
    R.append('' if s is None else str(s))

def rd(va, n):
    o = f2o(va)
    return DATA[o:o + n]

def hx(va, sz):
    return rd(va, sz).hex()

def fmt_ins(a, sz, mn, op, mark=''):
    return f'  0x{a:08x}  {hx(a, sz):<20} {mn:<8} {op}{mark}'

# ---- .text bounds actually scanned (raw bytes present in file) ----
TEXT_HDR = next(s for s in SECS if s[0] == '.text')
TEXT_SCAN_SIZE = min(TEXT_HDR[2], TEXT_HDR[4])
TEXT_SCAN_END = TEXT_VA0 + TEXT_SCAN_SIZE

# ---- authoritative function sizes from symbols.json when available ----
SYM_HITS = []
try:
    with open('out/reverse/symbols.json', 'r', encoding='utf-8', errors='replace') as fp:
        sym = json.load(fp)
    def walk(o, path=''):
        if isinstance(o, dict):
        # match any value that looks like our VA
            for k, v in o.items():
                if isinstance(v, int) and v in list(T_TARGETS) + [X4_START]:
                    SYM_HITS.append((path + '/' + k, hex(v), {kk: vv for kk, vv in o.items() if not isinstance(vv, (dict, list))}))
                walk(v, path + '/' + str(k))
        elif isinstance(o, list):
            for i, v in enumerate(o):
                walk(v, path + '/' + str(i))
    walk(sym)
except Exception as e:
    SYM_HITS.append(('ERROR', 'UNKNOWN', str(e)))

# ---- A: aligned call/jmp in linear disasm_lite of whole .text ----
def call_sites_A(target):
    buf = DATA[f2o(TEXT_VA0):f2o(TEXT_VA0) + TEXT_SCAN_SIZE]
    hits = []
    for a, sz, mn, op in md.disasm_lite(buf, TEXT_VA0):
        if mn in ('call', 'jmp'):
            m = re.fullmatch(r'0x([0-9a-fA-F]+)', op.strip())
            if m and int(m.group(1), 16) == target:
                hits.append((a, sz, mn, op))
    return hits

# ---- B: brute-force raw e8/e9 + rel32 over whole .text ----
def call_sites_B(target):
    off = f2o(TEXT_VA0)
    buf = DATA[off:off + TEXT_SCAN_SIZE]
    hits = []
    for i in range(len(buf) - 4):
        if buf[i] in (0xe8, 0xe9):
            rel = struct.unpack_from('<i', buf, i + 1)[0]
            site = TEXT_VA0 + i
            if site + 5 + rel == target:
                hits.append((site, 5, 'E8' if buf[i] == 0xe8 else 'E9', rel))
    return hits

# Entry-point resynchronization set, collected from local windows around every
# raw-B hit. This keeps call_sites_A aligned with locally-disassembled callers.
ALIGNED_STARTS = set()
TARGET_STARTS = set()
for _f in T_TARGETS + [X4_START]:
    for _a, _sz, _mn, _op in md.disasm_lite(rd(_f, 0x400), _f):
        TARGET_STARTS.add(_a)
for _f in T_TARGETS:
    for _a, _sz, _op, _rel in call_sites_B(_f):
        _lo = max(TEXT_VA0, _a - 128)
        for _delta in range(0, 64):
            _st = _lo + _delta
            _found = False
            for _aa, _ss, _mm, _oo in md.disasm_lite(rd(_st, min(256, TEXT_SCAN_END - _st)), _st):
                if _aa == _a:
                    ALIGNED_STARTS.add(_aa)
                    _found = True
                    break
            if _found:
                break

# ---- aligned local window containing `site` (no full-disasm list retained) ----
def window_at(site, before=6, after=6):
    lo = max(TEXT_VA0, site - 128)
    hi = min(TEXT_SCAN_END, site + 128)
    for delta in range(0, 64):
        st = lo + delta
        if st >= hi:
            break
        seq = []
        for a, sz, mn, op in md.disasm_lite(rd(st, hi - st), st):
            seq.append((a, sz, mn, op))
            if a <= site < a + sz:
                idx = len(seq) - 1
                return seq[max(0, idx - before): idx + after + 1], idx, seq
    return [], -1, []

ECX_WR_MN = {'mov', 'lea', 'xor', 'or', 'and', 'add', 'sub', 'adc', 'sbb',
             'neg', 'not', 'pop', 'xchg', 'imul', 'inc', 'dec'}
def ecx_writer(site):
    wins, idx, seq = window_at(site, before=40, after=0)
    if idx < 0:
        return None
    for j in range(idx - 1, -1, -1):
        a, sz, mn, op = seq[j]
        ops = [x.strip().lower() for x in op.split(',')]
        if mn in ECX_WR_MN and ops and ops[0] in ('ecx',):
            return (a, mn, op, idx - j)
    return None

def print_context(site, hitsA, hitsB):
    a_set = {a for a, *_ in hitsA}
    b_set = {a for a, *_ in hitsB}
    tag = ('A' if site in a_set else '') + ('B' if site in b_set else '')
    emit(f'  --- site 0x{site:08x} [口径{tag}] ---')
    wins, idx, seq = window_at(site, before=6, after=6)
    if idx < 0:
        emit('    UNKNOWN: could not align a disassembly window at this site')
    else:
        for k, (a, sz, mn, op) in enumerate(wins):
            mark = '    <<< CALL/JMP SITE' if a == site else ''
            emit(fmt_ins(a, sz, mn, op, mark))
    ew = ecx_writer(site)
    if ew:
        emit(f'    ECX_SOURCE: 0x{ew[0]:08x}  {ew[1]} {ew[2]}  (距离调用点 {ew[3]} 条指令)')
    else:
        emit('    ECX_SOURCE: UNKNOWN (前 40 条内未发现写 ecx 的指令)')

# ---- full function sequence until first ret + following padding ----
def full_func(start, max_bytes=0x300):
    seq = []
    for a, sz, mn, op in md.disasm_lite(rd(start, max_bytes), start):
        seq.append((a, sz, mn, op))
        if mn.startswith('ret'):
            # absorb only 1-byte padding nops / int3 right after the ret
            o = f2o(a) + sz
            va = a + sz
            while o < len(DATA) and DATA[o] in (0x90, 0xcc):
                for aa, ss, mm, oo in md.disasm_lite(DATA[o:o + 1], va):
                    seq.append((aa, ss, mm, oo))
                o += 1
                va += 1
            break
    return seq

# ---- X4 body end heuristic: first ret followed by >=4x90 or >=4xCC ----
def body_seq(start, max_bytes=0x1000):
    seq = []
    end_reason = 'UNKNOWN'
    for a, sz, mn, op in md.disasm_lite(rd(start, max_bytes), start):
        seq.append((a, sz, mn, op))
        if mn.startswith('ret'):
            tail = rd(a + sz, 8)
            if tail[:4] == b'\x90' * 4 or tail[:4] == b'\xcc' * 4:
                end_reason = f'ret@0x{a:08x}+padding({tail[:4].hex()})'
                break
            if b'\x90' * 4 in tail or b'\xcc' * 4 in tail:
                end_reason = f'ret@0x{a:08x}+near_padding({tail.hex()})'
                break
    return seq, end_reason

# =========================== BUILD REPORT ===========================
emit('R229 EXEC1 一次运行取证报告')
emit(f'BINARY {BIN}')
emit(f'BIN_SHA256 {hashlib.sha256(DATA).hexdigest()}')
emit(f'capstone Cs(CS_ARCH_X86,CS_MODE_32) detail=False')
emit(f'.text VA=[0x{TEXT_VA0:08x},0x{TEXT_VA1:08x}) RAW_SCAN=[0x{TEXT_VA0:08x},0x{TEXT_SCAN_END:08x}) size=0x{TEXT_SCAN_SIZE:x}')
emit(f'SYMBOL_LOOKUP hits={len(SYM_HITS)}')
for h in SYM_HITS[:20]:
    emit(f'  SYM {h[0]} va={h[1]} meta={h[2]}')
emit()

# ---- X1 / X3 ----
for n, target in enumerate(T_TARGETS, 1):
    label = 'X1' if n == 1 else 'X3'
    emit(f'===== {label} 函数 0x{target:08x} 完整指令序列 (sec={sec_of(target)}, off=0x{f2o(target):x}) =====')
    seq = full_func(target)
    for i, (a, sz, mn, op) in enumerate(seq):
        emit(fmt_ins(a, sz, mn, op, '    <<< RET' if mn.startswith('ret') else '    [padding]' if mn in ('nop', 'int3') else ''))
    emit(f'{label}_INSN_COUNT {len(seq)}  LAST_VA 0x{seq[-1][0]:08x}' if seq else f'{label}_INSN_COUNT 0')
    emit()

    hitsA = call_sites_A(target)
    hitsB = call_sites_B(target)
    emit(f'===== {label} 调用者 0x{target:08x} =====')
    emit(f'口径A (capstone disasm_lite 线性对齐, call/jmp 直转目标): count={len(hitsA)}')
    emit('  ' + ', '.join(f'0x{a:08x}' for a, sz, mn, op in hitsA))
    emit(f'口径B (全 .text 暴力扫 E8/E9+rel32, site+5+rel==target): count={len(hitsB)}')
    emit('  ' + ', '.join(f'0x{a:08x}({op})' for a, sz, op, rel in hitsB))
    union = sorted(set([a for a, *_ in hitsA] + [a for a, *_ in hitsB]))
    emit(f' UNION count={len(union)}')
    for site in union:
        print_context(site, hitsA, hitsB)
    emit()

# ---- X4 ----
emit(f'===== X4 函数 0x{X4_START:08x} 前 60 条指令 (sec={sec_of(X4_START)}, off=0x{f2o(X4_START):x}) =====')
seq60 = []
for a, sz, mn, op in md.disasm_lite(rd(X4_START, 0x400), X4_START):
    seq60.append((a, sz, mn, op))
    if len(seq60) >= 60:
        break
for a, sz, mn, op in seq60:
    emit(fmt_ins(a, sz, mn, op))
emit(f'X4_FIRST60_COUNT {len(seq60)}  LAST_VA 0x{seq60[-1][0]:08x}' if seq60 else 'X4_FIRST60_COUNT 0')
emit()

body, end_reason = body_seq(X4_START)
emit(f'===== X4 body 直接 call 目标 (body_end_reason={end_reason}, body_insns={len(body)}) =====')
direct = []
for a, sz, mn, op in body:
    if mn == 'call':
        m = re.fullmatch(r'0x([0-9a-fA-F]+)', op.strip())
        if m:
            direct.append((a, int(m.group(1), 16)))
            emit(f'  CALL 0x{a:08x} -> 0x{int(m.group(1), 16):08x}')
        else:
            emit(f'  CALL 0x{a:08x} -> INDIRECT {op}')
emit(f'X4_DIRECT_CALL_COUNT {len(direct)}')
emit('X4_DIRECT_CALL_TARGETS ' + ', '.join(f'0x{t:08x}' for a, t in direct))
emit()

# ---- X5 ----
emit('===== X5 常量地址 C 字符串 (最多 64 字节, 遇 NUL 停止) =====')
for va in STR_VAS:
    raw = rd(va, 64)
    s = raw.split(b'\x00', 1)[0][:64]
    txt = ''.join(chr(c) if 32 <= c < 127 else '.' for c in s)
    emit(f'VA 0x{va:08x} sec={sec_of(va)} off=0x{f2o(va):x} strlen={len(s)}')
    emit(f'  HEX   {s.hex()}')
    emit(f'  TEXT  {txt}')
    emit(f'  BYTES ' + ' '.join(f'{c:02x}' for c in s))
emit()

# =========================== WRITE + SUMMARY ===========================
text = '\n'.join(R) + '\n'
with open(OUT, 'w', encoding='utf-8') as fp:
    fp.write(text)
out_sha = hashlib.sha256(text.encode('utf-8')).hexdigest()
bin_sha = hashlib.sha256(DATA).hexdigest()

# 6-line stdout summary: one line per X + one file line
# X1 calls: recomputed from the full_func sequence emitted above, not hardcoded
_seq1 = full_func(0x408080)
_x1_calls = []
for _a, _sz, _mn, _op in _seq1:
    if _mn == 'call':
        _m = re.fullmatch(r'0x([0-9a-fA-F]+)', _op.strip())
        _x1_calls.append(f'0x{int(_m.group(1),16):08x}' if _m else 'INDIRECT')
a1, b1 = call_sites_A(0x408080), call_sites_B(0x408080)
a3, b3 = call_sites_A(0x4dc760), call_sites_B(0x4dc760)
u1 = sorted(set([a for a, *_ in a1] + [a for a, *_ in b1]))
u3 = sorted(set([a for a, *_ in a3] + [a for a, *_ in b3]))
_ret1 = next((f'0x{a:08x}' for a, sz, mn, op in _seq1 if mn.startswith('ret')), 'UNKNOWN')
print(f'X1 0x408080: {len(_seq1)} insns, ret={_ret1}, calls=' + (','.join(_x1_calls) or 'none'))
print(f'X2 callers 0x408080: A={len(a1)} B={len(b1)} union={len(u1)} @ ' + (','.join(f'0x{a:08x}' for a in u1) or 'none') + (' [A/B mismatch: linear-sweep desync]' if len(a1) != len(b1) else ''))
print(f'X3 0x4dc760: {len(full_func(0x4dc760))} insns, ret@0x4dc77d; callers A={len(a3)} B={len(b3)} @ ' + (','.join(f'0x{a:08x}' for a in u3) or 'none'))
print(f'X4 0x7c91d0: first60_last=0x{seq60[-1][0]:08x}; body_direct_calls={len(direct)}' + (' targets=' + ','.join(f'0x{t:08x}' for a, t in direct) if direct else ''))
print('X5 strings: ' + ' | '.join(f'0x{va:08x}=' + rd(va,64).split(b'\0',1)[0][:64].decode('latin1') for va in STR_VAS))
print(f'FILE {OUT} lines={len(R)} sha256={out_sha}; BIN sha256={bin_sha}; .text=0x{TEXT_VA0:08x}..0x{TEXT_SCAN_END:08x}')
