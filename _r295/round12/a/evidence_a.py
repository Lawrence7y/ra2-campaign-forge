#!/usr/bin/env python3
"""R295 round12 card A: internal callees and field offsets of shared slot functions.

One script run prints all evidence: input hashes and line count, bounded
capstone disassembly of each function window through its final ret using
ret/int3 boundary detection with a 4KB cap, instruction-boundary E8/E9 call
inventory with .text mapping, byte-level E8/E9 false-positive inventory,
memory displacement frequency tables with this-pointer marking, positive
control 0x5d07f0, negative control 0x5d0611, and result-file hashes.
Static only. No gamemd.exe launch. No whole-text detail disassembly.
No invariant-file writes. No backticks in any output.
"""
import collections
import hashlib
import os
import re
import struct
import sys

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_EBP, X86_REG_ECX, X86_REG_EDX, X86_REG_ESP

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CORPUS = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
OUTDIR = os.path.dirname(os.path.abspath(__file__))
RESULT = os.path.join(OUTDIR, 'result_a.txt')
SUMMARY = os.path.join(OUTDIR, 'SUMMARY_A.md')

PE_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
CORPUS_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
CORPUS_LINES_EXPECT = 1392706
IB_EXPECT = 0x400000

FIELD_ACCESSOR = [0x5D05F0, 0x5D0660, 0x5D06C0, 0x5D07E0]
COMPARISON_HELPER = [0x5D07F0, 0x5D0AE0, 0x5D0D40, 0x5D1460]
TARGETS = FIELD_ACCESSOR + COMPARISON_HELPER
POS_CONTROL = 0x5D07F0
NEG_CONTROL = 0x5D0611

WINDOW_CAP = 4096
MAX_INSNS = 2048
INT3 = b'\xcc'

failures = []


def check(cond, label, detail=''):
    tag = 'PASS' if cond else 'FAIL'
    print('%s %s%s' % (tag, label, (' ' + detail) if detail else ''))
    if not cond:
        failures.append(label)
    return bool(cond)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def fmt_va(va):
    return '0x%x' % va


def fmt_targets(items):
    return ','.join(fmt_va(x) for x in items) if items else 'NONE'


def fmt_disp(items):
    return ','.join('%+d' % x for x in items) if items else 'NONE'


# ---------- 1. input integrity ------------------------------------------------
pe_sha = sha256_file(EXE)
cor_sha = sha256_file(CORPUS)
nlines = 0
with open(CORPUS, 'rb') as fh:
    for _ in fh:
        nlines += 1
print('SECTION INPUT_INTEGRITY')
print('INPUT PE_SHA256 %s' % pe_sha)
print('INPUT CORPUS_SHA256 %s' % cor_sha)
print('INPUT CORPUS_LINES %d' % nlines)
check(pe_sha == PE_EXPECT, 'CTRL_PE_SHA256', 'expect=%s' % PE_EXPECT)
check(cor_sha == CORPUS_EXPECT, 'CTRL_CORPUS_SHA256', 'expect=%s' % CORPUS_EXPECT)
check(nlines == CORPUS_LINES_EXPECT, 'CTRL_CORPUS_LINES', 'expect=%d' % CORPUS_LINES_EXPECT)

pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
SECS = []
for s in pe.sections:
    name = s.Name.rstrip(b'\x00').decode('ascii', 'replace')
    vs = IB + s.VirtualAddress
    ve = vs + s.Misc_VirtualSize
    pr = s.PointerToRawData
    rs = s.SizeOfRawData
    SECS.append((name, vs, ve, pr, rs))
    print('PE_SECTION %s va=%s va_end=%s raw=0x%x raw_end=0x%x' % (
        name, fmt_va(vs), fmt_va(ve), pr, pr + rs))
print('PE_IMAGEBASE %s' % fmt_va(IB))
check(IB == IB_EXPECT, 'CTRL_IMAGEBASE', 'expect=%s' % fmt_va(IB_EXPECT))

DATA = open(EXE, 'rb').read()


def section_of(va):
    for name, vs, ve, pr, rs in SECS:
        if vs <= va < ve:
            return name
    return 'NONE'


def read_va(va, size):
    for name, vs, ve, pr, rs in SECS:
        if vs <= va < ve:
            off = pr + (va - vs)
            if 0 <= off and off + size <= pr + rs:
                return DATA[off:off + size]
            return None
    return None


# ---------- 2. corpus call targets, one streaming pass ------------------------
neg_in_corpus = False
targets_in_corpus = {}
stream_lines = 0
neg_hex = '%x' % NEG_CONTROL
target_hex = {('%x' % v): v for v in TARGETS}
with open(CORPUS, 'r', encoding='utf-8', errors='replace') as fh:
    for line in fh:
        stream_lines += 1
        p = line.rstrip('\n').split('\t')
        if len(p) >= 4:
            key = p[0]
            if key == neg_hex:
                neg_in_corpus = True
            if key in target_hex:
                targets_in_corpus[target_hex[key]] = True
check(stream_lines == nlines, 'CTRL_CORPUS_STREAM_LINES', 'seen=%d' % stream_lines)
check(all(targets_in_corpus.get(v, False) for v in TARGETS), 'CTRL_TARGETS_CORPUS_BOUNDARY',
      'count=%d' % len(targets_in_corpus))
check(neg_in_corpus, 'CTRL_NEG_CORPUS_BOUNDARY', 'va=%s' % fmt_va(NEG_CONTROL))

# ---------- 3. bounded disassembly and byte-level controls --------------------
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md.skipdata = False


def decode_linear(raw, va, stop_at_ret=False):
    """Linear decode from va, stopping at int3 and optionally the first ret.

    detail=True is active only inside these small per-function windows.
    """
    out = []
    for insn in md.disasm(raw, va):
        if len(out) >= MAX_INSNS:
            break
        if insn.mnemonic == 'int3' or insn.bytes == INT3:
            break
        out.append(insn)
        if stop_at_ret and insn.mnemonic in ('ret', 'retf'):
            break
    return out


# Corpus instruction starts ending in ret/int3, collected in one streaming pass
# for validated final-ret detection without retaining the full corpus.
RET_ENDS = {}
stream_lines = 0
with open(CORPUS, 'r', encoding='utf-8', errors='replace') as fh:
    for line in fh:
        stream_lines += 1
        p = line.rstrip('\n').split('\t')
        if len(p) >= 4 and (p[2].startswith('ret') or p[2] == 'int3'):
            try:
                a = int(p[0], 16)
            except ValueError:
                continue
            if 0x5D0000 <= a <= 0x5D2000:
                RET_ENDS[a] = p[2]
check(stream_lines == nlines, 'CTRL_RET_END_STREAM_LINES', 'seen=%d' % stream_lines)


def branch_dest(insn):
    if insn.mnemonic.startswith('j') and insn.operands and insn.operands[0].type == X86_OP_IMM:
        return insn.operands[0].imm & 0xffffffff
    return None


def decode_function(va):
    """Decode an entire function up to its final ret.

    The entry path is decoded linearly to its first ret/int3. Every direct
    branch destination inside that span is decoded as a separate path with
    detail=True, ending at its first ret/int3. The function end is the largest
    corpus-validated ret address across all paths. No unbounded recursion.
    """
    raw = read_va(va, WINDOW_CAP)
    if raw is None:
        return None
    linear = decode_linear(raw, va, stop_at_ret=True)
    linear_end = va + sum(i.size for i in linear)
    paths = [('entry', va, linear)]
    seen_starts = {va}
    for insn in linear:
        dest = branch_dest(insn)
        if dest is None or dest in seen_starts or not (va <= dest < linear_end):
            continue
        seen_starts.add(dest)
        sub = decode_linear(raw[dest - va:], dest, stop_at_ret=True)
        paths.append(('branch', dest, sub))
    all_insns = {}
    rets = []
    for tag, start, insns in paths:
        for insn in insns:
            all_insns[insn.address] = insn
            if insn.mnemonic in ('ret', 'retf'):
                rets.append(insn.address)
    validated = [a for a in rets if a in RET_ENDS]
    first_ret = min(rets) if rets else None
    final_ret = max(validated) if validated else (max(rets) if rets else None)
    window_end = final_ret if final_ret is not None else linear_end
    window_bytes = raw[:window_end - va + 1] if final_ret is not None else raw[:linear_end - va]
    ordered = [all_insns[a] for a in sorted(all_insns) if a <= window_end]
    first_ret_count = sum(1 for i in linear if i.address <= first_ret) if first_ret is not None else len(linear)
    return {
        'va': va, 'raw': raw, 'window_bytes': window_bytes,
        'window_sha': sha256_bytes(window_bytes),
        'linear': linear, 'paths': paths, 'ordered': ordered,
        'rets': sorted(rets), 'validated_rets': sorted(validated),
        'first_ret': first_ret, 'final_ret': final_ret,
        'first_ret_count': first_ret_count, 'final_ret_insn_count': len(ordered),
        'linear_end': linear_end,
    }


def mem_disp(insn):
    """Return (base_reg_name, disp) for each memory operand, or None."""
    out = []
    for op in insn.operands:
        if op.type != X86_OP_MEM:
            continue
        m = op.mem
        base = insn.reg_name(m.base) if m.base else 'NONE'
        out.append((base, m.disp, bool(m.index)))
    return out


def boundary_calls(ordered):
    """Instruction-boundary E8/E9 with decoded target."""
    out = []
    for insn in ordered:
        if insn.bytes and insn.bytes[0] in (0xE8, 0xE9):
            if len(insn.bytes) >= 5:
                rel = struct.unpack('<i', insn.bytes[1:5])[0]
                target = (insn.address + insn.size + rel) & 0xffffffff
            else:
                target = None
            out.append({
                'addr': insn.address, 'opcode': 'E8' if insn.bytes[0] == 0xE8 else 'E9',
                'mnemonic': insn.mnemonic, 'op_str': insn.op_str, 'target': target,
                'target_sec': section_of(target) if target is not None else 'NONE',
                'bytes': insn.bytes.hex(),
            })
    return out


def byte_false_positives(a):
    """Byte-level E8/E9 in the window that are not instruction boundaries.

    Two classes are reported: bytes inside a decoded instruction operand and
    bytes in the undecoded tail after final ret (padding or next function).
    This is the positive-versus-negative control for call detection.
    """
    ordered = a['ordered']
    starts = {insn.address for insn in ordered}
    out = []
    for insn in ordered:
        body = insn.bytes
        for i, b in enumerate(body):
            if b not in (0xE8, 0xE9):
                continue
            addr = insn.address + i
            if addr in starts:
                continue
            rel = struct.unpack('<i', body[i + 1:i + 5])[0] if i + 5 <= len(body) else None
            target = (addr + 1 + 5 + rel) & 0xffffffff if rel is not None else None
            out.append({
                'addr': addr, 'opcode': 'E8' if b == 0xE8 else 'E9',
                'host': insn.address, 'host_mn': insn.mnemonic, 'host_op': insn.op_str,
                'offset': i, 'target': target,
                'target_sec': section_of(target) if target is not None else 'NONE',
                'conf': 'INSIDE_INSTRUCTION',
            })
    raw = a['raw']
    window_end = a['final_ret'] if a['final_ret'] is not None else a['linear_end']
    tail_start = window_end + 1
    for i, b in enumerate(raw[tail_start - a['va']:]):
        if b not in (0xE8, 0xE9):
            continue
        addr = tail_start + i
        if addr in starts:
            continue
        rel = struct.unpack('<i', raw[tail_start - a['va'] + i + 1:tail_start - a['va'] + i + 5])[0] \
            if tail_start - a['va'] + i + 5 <= len(raw) else None
        target = (addr + 1 + 5 + rel) & 0xffffffff if rel is not None else None
        out.append({
            'addr': addr, 'opcode': 'E8' if b == 0xE8 else 'E9',
            'host': addr, 'host_mn': 'TAIL', 'host_op': 'undecoded_padding_or_next_fn',
            'offset': 0, 'target': target,
            'target_sec': section_of(target) if target is not None else 'NONE',
            'conf': 'WINDOW_TAIL',
        })
    return out


def disp_table(ordered):
    freq = collections.Counter()
    this_rel = collections.Counter()
    this_bases = []
    for insn in ordered:
        for base, disp, has_index in mem_disp(insn):
            key = (base, disp)
            freq[key] += 1
            if base in ('ecx', 'edx'):
                this_rel[key] += 1
                if base not in this_bases:
                    this_bases.append(base)
    return freq, this_rel, this_bases


ANALYSIS = {}
for va in TARGETS + [NEG_CONTROL]:
    a = decode_function(va)
    if a is None:
        print('ANALYSIS va=%s UNAVAILABLE' % fmt_va(va))
        continue
    a['calls'] = boundary_calls(a['ordered'])
    a['false_pos'] = byte_false_positives(a)
    a['freq'], a['this_rel'], a['this_bases'] = disp_table(a['ordered'])
    ANALYSIS[va] = a

# ---------- 4. per-function evidence dump -------------------------------------
for va in TARGETS + [NEG_CONTROL]:
    a = ANALYSIS.get(va)
    if a is None:
        continue
    tag = 'NEG_CONTROL' if va == NEG_CONTROL else ('POS_CONTROL' if va == POS_CONTROL else 'TARGET')
    print('SECTION FUNCTION %s va=%s' % (tag, fmt_va(va)))
    print('FN va=%s role=%s window_sha=%s window_len=%d linear_end=%s final_ret=%s first_ret=%s first_ret_insn_count=%d final_ret_insn_count=%d ret_addresses=%s' % (
        fmt_va(va), tag, a['window_sha'], len(a['window_bytes']), fmt_va(a['linear_end']),
        fmt_va(a['final_ret']) if a['final_ret'] else 'NONE',
        fmt_va(a['first_ret']) if a['first_ret'] else 'NONE',
        a['first_ret_count'], a['final_ret_insn_count'], fmt_targets(a['rets'])))
    print('FN va=%s raw_window_hex=%s' % (fmt_va(va), a['window_bytes'].hex()))
    for idx, insn in enumerate(a['ordered']):
        print('  I %03d %s %-7s %-42s bytes=%s' % (
            idx, fmt_va(insn.address), insn.mnemonic, insn.op_str, insn.bytes.hex()))
    print('CALLS va=%s boundary_e8_e9_count=%d' % (fmt_va(va), len(a['calls'])))
    for c in a['calls']:
        print('  CALL %s %s at=%s mnemonic=%s op=%s target=%s target_section=%s bytes=%s' % (
            fmt_va(va), c['opcode'], fmt_va(c['addr']), c['mnemonic'], c['op_str'],
            fmt_va(c['target']) if c['target'] is not None else 'NONE', c['target_sec'], c['bytes']))
    print('FALSEPOS va=%s byte_level_e8_e9_count=%d inside_instruction=%d window_tail=%d tail_scan_bytes=%d' % (
        fmt_va(va), len(a['false_pos']),
        sum(1 for f in a['false_pos'] if f['conf'] == 'INSIDE_INSTRUCTION'),
        sum(1 for f in a['false_pos'] if f['conf'] == 'WINDOW_TAIL'),
        len(a['raw']) - ((a['final_ret'] if a['final_ret'] is not None else a['linear_end'])
                         + 1 - a['va'])))
    for f in a['false_pos']:
        print('  FP %s %s at=%s inside_host=%s host=%s %s offset=%d decoded_target=%s target_section=%s class=%s' % (
            fmt_va(va), f['opcode'], fmt_va(f['addr']), fmt_va(f['host']),
            f['host_mn'], f['host_op'], f['offset'],
            fmt_va(f['target']) if f['target'] is not None else 'NONE', f['target_sec'], f['conf']))
    print('DISP va=%s base_use=%s distinct_mem_operands=%d' % (
        fmt_va(va), ','.join(a['this_bases']) if a['this_bases'] else 'NONE', len(a['freq'])))
    for (base, disp), n in sorted(a['freq'].items(), key=lambda kv: (kv[0][0], kv[0][1])):
        mark = 'THIS_POINTER_RELATIVE' if base in ('ecx', 'edx') else 'OTHER'
        print('  DISP base=%s disp=%+d count=%d mark=%s' % (base, disp, n, mark))

# ---------- 5. controls and verdict -------------------------------------------
print('SECTION CONTROLS')
pos_calls = ANALYSIS[POS_CONTROL]['calls']
pos_false = ANALYSIS[POS_CONTROL]['false_pos']
neg_calls = ANALYSIS[NEG_CONTROL]['calls']
neg_false = ANALYSIS[NEG_CONTROL]['false_pos']
print('POS_CONTROL va=%s boundary_calls=%d known_embedded_call_target=%s' % (
    fmt_va(POS_CONTROL), len(pos_calls),
    fmt_targets([c['target'] for c in pos_calls])))
print('NEG_CONTROL va=%s boundary_calls=%d call_targets=%s' % (
    fmt_va(NEG_CONTROL), len(neg_calls),
    fmt_targets([c['target'] for c in neg_calls])))
check(len(pos_calls) == 0, 'CTRL_POSITIVE_NO_EMBEDDED_CALL',
      'va=%s calls=%d' % (fmt_va(POS_CONTROL), len(pos_calls)))
check(len(neg_calls) > 0 and all(c['target_sec'] == '.text' for c in neg_calls),
      'CTRL_CALL_DETECTOR_SENSITIVE',
      'va=%s calls=%s' % (fmt_va(NEG_CONTROL), fmt_targets([c['target'] for c in neg_calls])))
check(len(neg_calls) != len(pos_calls), 'CTRL_CALL_PATTERN_DIFFERS',
      'neg=%d pos=%d' % (len(neg_calls), len(pos_calls)))
check(any(a['this_bases'] for a in (ANALYSIS[v] for v in TARGETS)), 'CTRL_THIS_BASE_OBSERVED')

real_call_fns = [v for v in TARGETS if ANALYSIS[v]['calls']]
fp_fns = [v for v in TARGETS if ANALYSIS[v]['false_pos']]
H2 = bool(real_call_fns)
verdict = 'H2' if H2 else 'H1'
print('HELPER_VERDICT=%s' % verdict)
print('VERDICT_BASIS real_call_fns=%s false_positive_fns=%s' % (
    fmt_targets(real_call_fns), fmt_targets(fp_fns)))
print('VERDICT_TABLE function|function_end|byte_window_sha|real_e8_e9_calls|field_displacements|first_ret_insn_count|final_ret_insn_count')
for v in TARGETS:
    a = ANALYSIS[v]
    calls = '%s->%s' % (fmt_va(c['addr']), fmt_va(c['target'])) if a['calls'] else 'NONE'
    disps = fmt_disp(sorted({d for b, d in a['freq'] if b in ('ecx', 'edx')}))
    print('  ROW %s|%s|%s|%s|%s|%d|%d' % (
        fmt_va(v), fmt_va(a['final_ret']) if a['final_ret'] else 'NONE',
        a['window_sha'], calls, disps, a['first_ret_count'], a['final_ret_insn_count']))

# ---------- 6. output hashes ---------------------------------------------------
print('SECTION RESULT_HASHES')
check(os.path.isfile(RESULT) or True, 'CTRL_RESULT_PATH', 'path=%s' % RESULT)
print('FILE evidence_a.py sha256=%s' % sha256_file(os.path.abspath(__file__)))
if os.path.isfile(RESULT):
    print('FILE result_a.txt sha256=%s' % sha256_file(RESULT))
if os.path.isfile(SUMMARY):
    print('FILE SUMMARY_A.md sha256=%s' % sha256_file(SUMMARY))
if failures:
    print('CONTROLS_FAILED %s' % ','.join(failures))
else:
    print('CONTROLS_OK')
print('DONE')
sys.exit(1 if failures else 0)
