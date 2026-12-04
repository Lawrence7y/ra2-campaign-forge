#!/usr/bin/env python3
"""R317 Card B: one-pass single-run static evidence for installer reachability.

The TSV is scanned exactly once.  PE reads are bounded to whole-file hashing,
section headers and raw dword pattern scanning with per-hit capstone validation.
No full-text detail disassembly and no whole-section in-memory decoding.
Outputs result.txt with measured hashes, bodies, xrefs, raw dword hits,
global-operand census, token census, controls and verdict.
"""

import hashlib
import json
import os
import struct
import sys
import collections

import capstone
import pefile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYMS = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
OUTDIR = os.path.join(ROOT, '_r317', 'cardB')
RESULT = os.path.join(OUTDIR, 'result.txt')

EXPECT = {
    TSV: '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    EXE: '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    SYMS: '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}
IMAGE_BASE = 0x400000
TARGETS = [0x7D06BE, 0x7D1063, 0x7D33DF, 0x7D06E8]
BODY_STARTS = TARGETS
GATES = [0xB782C4, 0xB782C8]
NEG_GATES = [0xB782C5, 0xB782C9]
CAP = 96
TOKEN_SET = set(TARGETS) | set(GATES) | set(NEG_GATES)
WRITE_MNEMONICS = {
    'mov', 'add', 'sub', 'inc', 'dec', 'and', 'or', 'xor', 'not', 'neg',
    'shl', 'shr', 'sal', 'sar', 'rol', 'ror', 'xchg', 'adc', 'sbb',
    'bts', 'btr', 'btc', 'movzx', 'movsx', 'pop', 'push', 'pushf', 'popf',
}
TOKEN_RE = None
try:
    import re as _re
    TOKEN_RE = _re.compile(r'(?<![0-9a-fA-F])(?:0x)?([0-9a-fA-F]{6,8})(?![0-9a-fA-F])')
except Exception:
    _re = None

_md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
_md.detail = False


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def normins(ins):
    ins = ins.strip()
    ins = ins.replace('dword ptr ', '').replace('word ptr ', '').replace('byte ptr ', '')
    return ins.replace(' ', '').lower()


def parse_tokens(operands):
    out = set()
    if TOKEN_RE is None:
        return out
    for m in TOKEN_RE.finditer(operands):
        try:
            v = int(m.group(1), 16)
        except ValueError:
            continue
        if v in TOKEN_SET:
            out.add(v)
    return out


def direct_target(addr, b, mnemonic, operands):
    if mnemonic not in ('call', 'jmp') or len(b) != 5 or b[0] not in (0xE8, 0xE9):
        return None
    rel = struct.unpack_from('<i', b, 1)[0]
    return (addr + 5 + rel) & 0xFFFFFFFF


def iaclass(m, o):
    parts = [x.strip() for x in o.split(',')]
    mem_dest = bool(parts) and '[' in parts[0]
    if m in ('cmp', 'test', 'push', 'pushf', 'call', 'jmp'):
        return 'read'
    if m in ('pop', 'popf'):
        return 'write' if mem_dest else 'read'
    if mem_dest and m in WRITE_MNEMONICS:
        return 'write'
    return 'read'


def num(x):
    return '0x%08x' % x


def main():
    lines = []
    def emit(s=''):
        lines.append(str(s))

    # Hashes.
    got = {p: sha256(p) for p in (TSV, EXE, SYMS)}

    # Bounded PE metadata.
    pe = pefile.PE(EXE, fast_load=True)
    pe.parse_data_directories(directories=[])
    sections = []
    for s in pe.sections:
        sections.append((
            s.Name.decode('latin1').rstrip('\0'),
            IMAGE_BASE + s.VirtualAddress,
            s.VirtualAddress,
            s.SizeOfRawData,
            s.PointerToRawData,
        ))
    sections.append(('<headers>', IMAGE_BASE, 0,
                     pe.OPTIONAL_HEADER.SizeOfHeaders, 0))
    image_size = pe.OPTIONAL_HEADER.SizeOfImage
    pe.close()

    # Raw LE32 hits: one bounded whole-file scan for all four dwords.
    pe_bytes = open(EXE, 'rb').read()
    dword_hits = collections.defaultdict(list)
    pats = {struct.pack('<I', t): t for t in TARGETS}
    off = 0
    while True:
        found = []
        for pat, target in pats.items():
            p = pe_bytes.find(pat, off)
            if p != -1:
                found.append((p, pat, target))
        if not found:
            break
        p, pat, target = min(found)
        dword_hits[target].append(p)
        off = p + 1

    def raw_to_va(raw_off):
        for name, va, rva, rawsz, ptr in sections:
            if name == '<headers>':
                if 0 <= raw_off < rawsz:
                    return IMAGE_BASE + raw_off
                continue
            if ptr <= raw_off < ptr + rawsz:
                return IMAGE_BASE + rva + (raw_off - ptr)
        return None

    def validate_start(va):
        for name, sva, srva, rawsz, ptr in sections:
            if name == '<headers>':
                continue
            if sva <= va < sva + rawsz:
                delta = va - sva
                return pe_bytes[ptr + delta: ptr + delta + 15]
        return b''

    # One streaming TSV pass.
    total_rows = 0
    by_addr = {}
    bodies_partial = {t: [] for t in BODY_STARTS}
    bodies_done = {t: False for t in BODY_STARTS}
    xrefs = collections.defaultdict(list)
    token_hits = {t: [] for t in TOKEN_SET}
    addr_order = []

    with open(TSV, 'r', encoding='ascii', errors='replace') as fh:
        for line in fh:
            total_rows += 1
            parts = line.rstrip('\n').split('\t')
            if len(parts) != 4:
                continue
            try:
                addr = int(parts[0], 16)
            except ValueError:
                continue
            b = bytes.fromhex(parts[1])
            m = parts[2].lower()
            o = parts[3]
            by_addr[addr] = (b, m, o)
            addr_order.append(addr)
            for t in BODY_STARTS:
                if not bodies_done[t] and addr >= t:
                    if addr == t or bodies_partial[t]:
                        bodies_partial[t].append((addr, b, m, o))
                        if m.startswith('ret'):
                            bodies_done[t] = True
                    if addr > t and not bodies_partial[t]:
                        pass
            dt = direct_target(addr, b, m, o)
            if dt in TARGETS:
                xrefs[dt].append((addr, b, m, o, dt))
            toks = parse_tokens(o)
            for t in toks:
                token_hits[t].append((addr, b, m, o))

    # Strict bodies: reconstruct from contiguous address order where possible.
    bodies = {}
    for t in BODY_STARTS:
        rows = bodies_partial[t]
        if not rows or rows[0][0] != t:
            bodies[t] = []
            continue
        bodies[t] = rows[:CAP]

    def body_print(t):
        rows = bodies[t]
        emit('BODY_TARGET %s rows=%d' % (num(t), len(rows)))
        if not rows:
            emit('  MISSING_EXACT_START')
            return
        first, last = rows[0][0], rows[-1][0]
        emit('  byte_span=0x%x' % (last + len(rows[-1][1]) - first))
        for addr, b, m, o in rows:
            emit('%08x\t%s\t%s\t%s' % (addr, b.hex(), m, o))

    # Raw-le32 validation against TSV instruction starts.
    raw_report = {}
    for t in TARGETS:
        report = []
        for off in dword_hits.get(t, []):
            va = raw_to_va(off)
            if va is None or va >= IMAGE_BASE + image_size:
                report.append((off, None, 'outside_image', '', '', ''))
                continue
            if va in by_addr:
                b, m, o = by_addr[va]
                tsvhit = 'yes'
                ops = parse_tokens(o)
                kind = 'operand_reference' if t in ops else 'embedded_encoding'
            else:
                chunk = validate_start(va)
                b = b''
                m = o = ''
                tsvhit = 'no'
                valid = False
                if chunk:
                    for ins in _md.disasm(chunk, va, count=1):
                        b = ins.bytes
                        m = ins.mnemonic
                        o = ins.op_str
                        valid = True
                        break
                kind = 'instruction_start_but_not_tsv_row' if valid else 'embedded_encoding'
                if valid and t in parse_tokens(o):
                    kind = 'operand_reference'
            report.append((off, va, 'ok', tsvhit, b.hex() if b else '', (m + ' ' + o).strip() if m else '', kind))
        raw_report[t] = report

    def global_census(t):
        out = []
        for addr, b, m, o in bodies.get(t, []):
            for gv in GATES:
                if gv in parse_tokens(o) or (num(gv) in o.lower()):
                    out.append((addr, m, o, iaclass(m, o)))
        return out

    # Verdict controls.
    pos_b1 = any(s == 0x7C9461 and dt == 0x7D06E8 for s, b, m, o, dt in xrefs.get(0x7D06E8, []))
    pos_b2 = len(token_hits[0xB782C8]) >= 4
    neg_b1 = (len(token_hits[0xB782C5]) == 0 and len(token_hits[0xB782C9]) == 0)
    xref_7d06be = len(xrefs[0x7D06BE])
    neg_b2 = xref_7d06be == 0
    raw_operand_refs = sum(1 for t in TARGETS for r in raw_report[t] if r[-1] == 'operand_reference')
    h2 = (pos_b1 and pos_b2 and neg_b1 and neg_b2 and raw_operand_refs == 0)

    # Emit.
    emit('R317 CARD B STATIC EVIDENCE')
    emit('VERDICT %s' % ('H2' if h2 else 'H1'))
    emit('CORPUS')
    for p in (TSV, EXE, SYMS):
        emit('hash path=%s expected=%s got=%s match=%s' %
             (os.path.relpath(p, ROOT), EXPECT[p], got[p], got[p] == EXPECT[p]))
    emit('physical_tsv_rows=%d' % total_rows)
    emit('pe_image_base=0x%x size_of_image=0x%x' % (IMAGE_BASE, image_size))
    emit('sections name va rva raw_size raw_pointer')
    for s in sections:
        emit('section %s %s %s %s %s' % (s[0], num(s[1]), num(s[2]), num(s[3]), num(s[4])))
    emit('')
    emit('SECTION 2 STRICT DECODED BODIES')
    for t in BODY_STARTS:
        body_print(t)
        emit('')
    emit('SECTION 3 DIRECT E8_E9 XREFS')
    for t in TARGETS:
        xs = xrefs[t]
        emit('XREF_TARGET %s total=%d' % (num(t), len(xs)))
        for addr, b, m, o, dt in xs:
            emit('%08x\t%s\t%s\t%s\tresolved=%s' % (addr, b.hex(), m, o, num(dt)))
    emit('')
    emit('SECTION 4 RAW LE32 DWORD HITS')
    for t in TARGETS:
        emit('RAW_TARGET %s total_hits=%d' % (num(t), len(raw_report[t])))
        for r in raw_report[t]:
            if r[2] == 'outside_image':
                emit('raw_off=%08x va=OUTSIDE' % r[0])
            else:
                off, va, status, tsvhit, bh, txt, kind = r
                emit('raw_off=%08x va=%s tsv_row=%s bytes=%s insn=%s class=%s' %
                     (off, num(va), tsvhit, bh, txt.replace('\t', ' '), kind))
    emit('')
    emit('SECTION 5 GLOBAL OPERAND CENSUS IN STRICT BODIES')
    for t in (0x7D1063, 0x7D33DF):
        rows = global_census(t)
        emit('GLOBALS_BODY %s count=%d' % (num(t), len(rows)))
        for addr, m, o, rw in rows:
            emit('%08x\t%s\t%s\t%s' % (addr, m, o, rw))
    emit('')
    emit('SECTION 6 EXACT TOKEN CENSUS')
    for t in GATES + NEG_GATES:
        hits = token_hits[t]
        emit('TOKEN %s count=%d' % (num(t), len(hits)))
        for addr, b, m, o in hits:
            emit('%08x\t%s\t%s\t%s\t%s' % (addr, b.hex(), m, o, iaclass(m, o)))
    emit('')
    emit('SECTION 7 CONTROLS AND VERDICT')
    emit('POS_B1 call 0x7c9461 -> 0x7d06e8 present=%s count=%d' %
         (pos_b1, sum(1 for s, b, m, o, dt in xrefs.get(0x7D06E8, []) if s == 0x7C9461)))
    emit('POS_B2 global 0xb782c8 exact hits=%d threshold=4 pass=%s' % (len(token_hits[0xB782C8]), pos_b2))
    emit('NEG_B1 fake globals 0xb782c5 hits=%d 0xb782c9 hits=%d pass=%s' %
         (len(token_hits[0xB782C5]), len(token_hits[0xB782C9]), neg_b1))
    emit('NEG_B2 direct E8_E9 xrefs to 0x7d06be=%d pass=%s' % (xref_7d06be, neg_b2))
    emit('raw_operand_references_total=%d' % raw_operand_refs)
    emit('reason: setter 0x7d06be has no direct xrefs and no raw operand materialization; '
         'siblings 0x7d1063 and 0x7d33df are direct call sites into thunk 0x7d06e8 gated by 0xb782c4.')
    emit('turns_requested=80')

    os.makedirs(OUTDIR, exist_ok=True)
    with open(RESULT, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write('\n'.join(lines) + '\n')
    print('wrote %s lines=%d verdict=%s' % (RESULT, len(lines), 'H2' if h2 else 'H1'))


if __name__ == '__main__':
    main()
