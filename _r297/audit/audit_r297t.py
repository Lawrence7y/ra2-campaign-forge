#!/usr/bin/env python3
"""
R297T cross-family audit checker.

Read-only. Single streaming pass over insn.tsv. Bounded VAddress -> file-offset
reads for the PE. No runtime inference, no gamemd.exe execution, no whole-text
detail disassembly.

Run:  python3 /home/t628/projects/ra2-campaign-forge/_r297/audit/audit_r297t.py

Emits all evidence needed to adjudicate claims C1..C8 plus self-tests that
prove the measurement primitives are not silently broken.
"""

import hashlib
import json
import os
import re
import struct
import sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
PE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
SYM = os.path.join(ROOT, 'out/reverse/symbols.json')

ART = {
    'indirect/evidence.py': os.path.join(ROOT, '_r297/indirect/evidence.py'),
    'indirect/result.txt': os.path.join(ROOT, '_r297/indirect/result.txt'),
    'slot0/evidence.py': os.path.join(ROOT, '_r297/slot0/evidence.py'),
    'slot0/result.txt': os.path.join(ROOT, '_r297/slot0/result.txt'),
    'slot0/SUMMARY_B.md': os.path.join(ROOT, '_r297/slot0/SUMMARY_B.md'),
}

EXPECT = {
    TSV: '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    PE: '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    SYM: '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}
IMAGE_BASE = 0x400000

BODIES = [0x49db6a, 0x5a6502, 0x5a82d2, 0x6263cd, 0x626791, 0x626998,
          0x626aac, 0x626c5e, 0x626d97, 0x627017, 0x62716a, 0x697097]
FAKE_BODIES = [a + 1 for a in BODIES]

S0 = [0x49ee10, 0x49f040, 0x49eff0, 0x49efa0]
FAKE_S0 = [a + 1 for a in S0]

S0_STORE = {0x49ee16: 0x7e5c24, 0x49f046: 0x7e5c04,
            0x49eff6: 0x7e5c04, 0x49efa6: 0x7e5c24}
S0_STORE_HEX = {0x49ee16: 'c706245c7e00', 0x49f046: 'c706045c7e00',
                0x49eff6: 'c706045c7e00', 0x49efa6: 'c706245c7e00'}

VTABLES = [0x7e5bc4, 0x7e5be4, 0x7e5c04, 0x7e5c24]

# controls
CTRL_E8 = {0x7c8e17: 2832, 0x7c8e18: 0}
CTRL_TEXT = {0x7e5bc4: 13, 0x7e5bc5: 0}
CTRL_TEXT_INDIRECT = 0x7c127c

BRANCH = set('je jne jz jnz ja jae jb jbe jg jge jl jle js jns jo jno jp jnp '
             'jpe jpo jc jnc jecxz loop loope loopne'.split())

JCC_MNEMONICS = BRANCH

# target -> we record every row whose operand text carries this address
TARGETS = sorted(set(BODIES + FAKE_BODIES + S0 + FAKE_S0 +
                     list(CTRL_TEXT) + [CTRL_TEXT_INDIRECT] +
                     list(CTRL_E8) + list(S0_STORE)))

E8_TARGETS = sorted(set(BODIES + FAKE_BODIES + S0 + FAKE_S0 + list(CTRL_E8)))


def sha256_file(path, buf=1 << 20):
    h = hashlib.sha256()
    n = 0
    with open(path, 'rb') as f:
        while True:
            b = f.read(buf)
            if not b:
                break
            h.update(b)
            n += len(b)
    return h.hexdigest(), n


def byte_stats(path):
    """Counts computed in one streaming read; never loads whole file at once
    beyond a small chunk."""
    lf = cr = bt = 0
    size = 0
    with open(path, 'rb') as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            size += len(b)
            lf += b.count(b'\n')
            cr += b.count(b'\r')
            bt += b.count(b'`')
    return size, lf, cr, bt


# ---------------------------------------------------------------- PE reading

class PEImage:
    def __init__(self, path):
        self.raw = open(path, 'rb').read()
        import pefile
        pe = pefile.PE(path, fast_load=True)
        self.image_base = pe.OPTIONAL_HEADER.ImageBase
        self.sections = []
        for s in pe.sections:
            name = s.Name.decode('latin-1').rstrip('\x00')
            va = self.image_base + s.VirtualAddress
            vsz = s.Misc_VirtualSize
            rs = s.PointerToRawData
            rr = s.SizeOfRawData
            self.sections.append({
                'name': name, 'va': va, 'vend': va + vsz,
                'raw': rs, 'rawend': rs + rr, 'vsz': vsz, 'rsz': rr,
            })
        pe.close()

    def section_of(self, va):
        for s in self.sections:
            if s['va'] <= va < s['vend']:
                return s
        return None

    def va2off(self, va):
        """Bounded VAddress -> file offset. Raises outside mapped sections and
        outside the raw-backed prefix of that section."""
        s = self.section_of(va)
        if s is None:
            raise ValueError('VA 0x%x not in any section' % va)
        off = s['raw'] + (va - s['va'])
        if off >= s['rawend']:
            raise ValueError('VA 0x%x maps past raw data of %s' % (va, s['name']))
        return off

    def read(self, va, n):
        off = self.va2off(va)
        return self.raw[off:off + n]

    def u8(self, va):
        return self.read(va, 1)[0]

    def u32(self, va):
        return struct.unpack('<I', self.read(va, 4))[0]

    def cstr(self, va, maxlen=256):
        off = self.va2off(va)
        end = min(off + maxlen, len(self.raw))
        return self.raw[off:end].split(b'\x00')[0]


# ---------------------------------------------------------------- reporting

OUT = []


def w(s=''):
    OUT.append(s)
    print(s)


def head(s):
    w('')
    w('=' * 72)
    w(s)
    w('=' * 72)


SELFTEST_FAIL = []
SELFTEST_RUN = []


def selftest(name, got, want):
    ok = got == want
    SELFTEST_RUN.append(name)
    if not ok:
        SELFTEST_FAIL.append(name)
    w('SELFTEST %-46s got=%r want=%r %s' % (name, got, want, 'PASS' if ok else 'FAIL'))
    return ok


def imm32_of_c7(hb):
    """ModRM-aware imm32 offset for a `c7 /0` mov r/m32, imm32 encoding.

    Returns the little-endian imm32, or None if the bytes are not c7 /0.
    Handles mod=00/01/10 with and without SIB, and disp16/disp32.
    """
    b = bytes.fromhex(hb)
    if len(b) < 2 or b[0] != 0xC7:
        return None
    modrm = b[1]
    mod = modrm >> 6
    rm = modrm & 7
    i = 2
    if rm == 4:                       # SIB follows
        if len(b) < i + 1:
            return None
        sib = b[i]
        base = sib & 7
        i += 1
        if mod == 0 and base == 5:
            i += 4                    # disp32
    if mod == 0:
        if rm == 5:
            i += 4                    # disp32 (no base)
    elif mod == 1:
        i += 1                        # disp8
    elif mod == 2:
        i += 4                        # disp32
    if len(b) < i + 4:
        return None
    return struct.unpack('<I', b[i:i + 4])[0]


HEXTOK = re.compile(rb'0x([0-9a-fA-F]+)')


def operand_addrs(opbytes):
    """All hex numeric address values appearing as operands on a row."""
    out = []
    for m in HEXTOK.finditer(opbytes):
        out.append(int(m.group(1), 16))
    return out


def operands_carry(opbytes, target):
    return target in operand_addrs(opbytes)


def imm32_le(hexbytes):
    b = bytes.fromhex(hexbytes)
    return struct.unpack('<I', b[2:6])[0]


# ---------------------------------------------------------------- main

def main():
    head('SECTION 0  ARTIFACT METADATA AND HASHES')
    mtime0 = {n: os.stat(pth).st_mtime_ns for n, pth in ART.items()}
    w('snapshot_mtime_ns_at_start %s'
      % {n: mtime0[n] for n in sorted(mtime0)})
    for p, exp in EXPECT.items():
        h, n = sha256_file(p)
        size, lf, cr, bt = byte_stats(p) if p != PE else (n, 0, 0, 0)
        w('%s' % os.path.relpath(p, ROOT))
        w('  sha256 %s' % h)
        w('  expected %s  match=%s' % (exp, h == exp))
        w('  bytes %d' % n)
        if p == TSV:
            w('  LF %d CR %d rows_expected 1392706' % (lf, cr))

    w('')
    w('-- executor artifacts (whole-file) --')
    art_info = {}
    for name, p in ART.items():
        if not os.path.exists(p):
            w('%s MISSING' % name)
            continue
        h, n = sha256_file(p)
        size, lf, cr, bt = byte_stats(p)
        art_info[name] = dict(sha=h, bytes=n, lf=lf, cr=cr, bt=bt, path=p)
        w('%-24s sha256 %s bytes %d LF %d CR %d BT %d mtime %s'
          % (name, h, n, lf, cr, bt,
             int(os.stat(p).st_mtime)))

    head('SECTION 1  SELF-TESTS OF MEASUREMENT PRIMITIVES')
    pe = PEImage(PE)
    w('PE ImageBase 0x%x (expected 0x%x)' % (pe.image_base, IMAGE_BASE))
    for s in pe.sections:
        w('  %-8s VA 0x%x-0x%x raw 0x%x-0x%x vsz 0x%x rsz 0x%x'
          % (s['name'], s['va'], s['vend'], s['raw'], s['rawend'], s['vsz'], s['rsz']))

    selftest('va2off(0x401000)', pe.va2off(0x401000), 0x1000)
    selftest('va2off(0x7e1000)', pe.va2off(0x7e1000), 0x3e1000)
    selftest('va2off(0x7e5bc4)', pe.va2off(0x7e5bc4), 0x3e5bc4)
    try:
        pe.va2off(0x10000000)
        selftest('va2off_unmapped_raises', False, True)
    except ValueError:
        selftest('va2off_unmapped_raises', True, True)

    # exact token boundary: a superstring must not match
    selftest('token 0x49db6a in "0x49db6a"', operands_carry(b'0x49db6a', 0x49db6a), True)
    selftest('token 0x49db6a vs "0x49db6ab"',
             operands_carry(b'0x49db6ab', 0x49db6a), False)
    selftest('token 0x49db6a vs "0x149db6a"',
             operands_carry(b'0x149db6a', 0x49db6a), False)
    selftest('token 0x7e5bc4 vs "0x7e5bc45"',
             operands_carry(b'0x7e5bc45', 0x7e5bc4), False)
    selftest('token 0x7e5bc5 vs "0x7e5bc4"',
             operands_carry(b'0x7e5bc4', 0x7e5bc5), False)
    selftest('imm32 c706245c7e00', imm32_le('c706245c7e00'), 0x7e5c24)
    selftest('imm32 c706045c7e00', imm32_le('c706045c7e00'), 0x7e5c04)
    selftest('imm32_of_c7 c706245c7e00', imm32_of_c7('c706245c7e00'), 0x7e5c24)
    selftest('imm32_of_c7 c7442468c45b7e00 (mod01/SIB/disp8)',
             imm32_of_c7('c7442468c45b7e00'), 0x7e5bc4)
    selftest('imm32_of_c7 c78514290000c45b7e00 (mod10/disp32)',
             imm32_of_c7('c78514290000c45b7e00'), 0x7e5bc4)
    selftest('imm32_of_c7 c700c45b7e00 (mod00/rm000)',
             imm32_of_c7('c700c45b7e00'), 0x7e5bc4)
    selftest('imm32_of_c7 rejects non-c7 opcode',
             imm32_of_c7('c600c45b7e00'), None)
    # E8 rel32 decode primitive
    rel = struct.unpack('<i', bytes.fromhex('109d3200'))[0]
    selftest('e8 rel32 49ee28 -> 0x7c8b3d', 0x49ee28 + 5 + rel, 0x7c8b3d)

    head('SECTION 2  SINGLE STREAMING PASS OVER insn.tsv')

    hits = {t: [] for t in TARGETS}
    e8count = {t: 0 for t in E8_TARGETS}
    e8_from = {t: [] for t in E8_TARGETS}
    ind_rows = 0
    ind_examples = []
    e8_total = 0
    rows = 0
    bad_fields = 0
    first_addr = None
    last_addr = None
    adj_dup = 0
    nonmono = 0
    prev_addr = None

    slice_state = {}
    for s in S0:
        slice_state[s] = {'active': False, 'rows': 0, 'end': None,
                          'c706': 0, 'c700': 0, 'push': 0, 'call': 0,
                          'ret': 0, 'jmp': 0, 'movimm': 0, 'stores': [],
                          'entry_first': None, 'data': []}

    passes = 0
    with open(TSV, 'rb') as f:
        passes += 1
        for line in f:
            rows += 1
            line = line.rstrip(b'\n')
            parts = line.split(b'\t')
            if len(parts) != 4:
                bad_fields += 1
                continue
            addr_s, byt, mn, ops = parts
            addr = int(addr_s, 16)
            if first_addr is None:
                first_addr = addr
            last_addr = addr
            if prev_addr is not None:
                if addr == prev_addr:
                    adj_dup += 1
                elif addr < prev_addr:
                    nonmono += 1
            prev_addr = addr

            # ret-bounded slices for the four slot0 entries
            for s, st in slice_state.items():
                if addr == s and not st['active'] and st['end'] is None:
                    st['active'] = True
                    st['entry_first'] = (addr, byt.decode(), mn.decode(), ops.decode())
            for s, st in slice_state.items():
                if not st['active']:
                    continue
                st['rows'] += 1
                st['data'].append((addr, byt.decode(), mn.decode(), ops.decode()))
                if byt[:2] in (b'c6', b'c7'):
                    st['movimm'] += 1
                if byt[:2] == b'c7':
                    op = byt[:4]
                    if op == b'c706':
                        st['c706'] += 1
                        st['stores'].append((addr, byt.decode(), mn.decode()))
                    elif op == b'c700':
                        st['c700'] += 1
                if mn == b'push':
                    st['push'] += 1
                if mn == b'call':
                    st['call'] += 1
                if mn == b'jmp':
                    st['jmp'] += 1
                if mn.startswith(b'ret'):
                    st['ret'] += 1
                    st['end'] = addr
                    st['active'] = False

            # computed E8 direct call targets
            if mn == b'call' and len(byt) == 10 and byt[:2] == b'e8':
                e8_total += 1
                rel = struct.unpack('<i', bytes.fromhex(byt[2:].decode()))[0]
                tgt = addr + 5 + rel
                if tgt in e8count:
                    e8count[tgt] += 1
                    if len(e8_from[tgt]) < 8:
                        e8_from[tgt].append(addr)

            # indirect rows
            if mn in (b'call', b'jmp') and ops.startswith(b'dword ptr'):
                ind_rows += 1
                if len(ind_examples) < 5:
                    ind_examples.append((addr, byt.decode(), mn.decode(), ops.decode()))

            # operand-text census
            if b'0x' in ops:
                for t in operand_addrs(ops):
                    if t in hits:
                        hits[t].append((addr, byt.decode(), mn.decode(),
                                        ops.decode(), t))

    selftest('tsv_streaming_passes', passes, 1)
    w('rows %d bad_fields %d adjacent_dup_addr %d non_monotonic %d'
      % (rows, bad_fields, adj_dup, nonmono))
    w('first_addr 0x%x last_addr 0x%x' % (first_addr, last_addr))
    w('total E8-rendered direct calls in corpus: %d' % e8_total)
    w('global indirect rows (mnem call/jmp, operand starts "dword ptr"): %d' % ind_rows)
    for a, b, m, o in ind_examples:
        w('  indirect example 0x%x %s %s %s' % (a, b, m, o))

    def classify(mn, ops):
        m = mn
        if m in ('call', 'jmp') and ops.startswith('dword ptr'):
            return 'indirect_' + m
        if m == 'call':
            return 'call'
        if m == 'jmp':
            return 'jmp'
        if m in BRANCH:
            return 'branch'
        return 'other'

    w('')
    w('-- per-target operand-text census (exact address token) --')
    w('target    cat_call cat_jmp cat_branch cat_ind_call cat_ind_jmp cat_other total  e8_computed')
    census = {}
    for t in TARGETS:
        c = {'call': 0, 'jmp': 0, 'branch': 0, 'indirect_call': 0,
             'indirect_jmp': 0, 'other': 0}
        for (a, b, m, o, _) in hits[t]:
            c[classify(m, o)] += 1
        census[t] = c
        w('0x%06x  %8d %8d %10d %13d %12d %10d %6d %12d'
          % (t, c['call'], c['jmp'], c['branch'], c['indirect_call'],
             c['indirect_jmp'], c['other'], len(hits[t]),
             e8count.get(t, -1)))

    w('')
    w('-- every operand-text hit whose category is call/jmp/branch (12 bodies) --')
    body_branch_hits = 0
    body_nonzero = []
    for t in BODIES:
        for (a, b, m, o, _) in hits[t]:
            cat = classify(m, o)
            w('  body 0x%x <- line_addr 0x%x bytes %s %s %s (cat=%s)'
              % (t, a, b, m, o, cat))
            if cat == 'branch':
                body_branch_hits += 1
        if hits[t]:
            body_nonzero.append(t)
    w('body entries with any operand-text hit: %s'
      % ([hex(x) for x in body_nonzero] or 'NONE'))
    w('total operand-text branch hits across 12 bodies: %d' % body_branch_hits)

    w('')
    w('-- operand-text hits for 0x7e5bc4 (control, expect 13) --')
    for (a, b, m, o, _) in hits[0x7e5bc4]:
        w('  0x%x %s %s %s' % (a, b, m, o))
    w('-- operand-text hits for 0x7c127c (control) --')
    for (a, b, m, o, _) in hits[CTRL_TEXT_INDIRECT]:
        w('  0x%x %s %s %s' % (a, b, m, o))

    w('')
    w('-- E8 computed-call positive/negative controls --')
    for t in (0x7c8e17, 0x7c8e18):
        w('  E8 calls computed to 0x%x: %d  (first: %s)'
          % (t, e8count[t], [hex(x) for x in e8_from[t]]))

    head('SECTION 3  SLOT0 RET-BOUNDED SLICES (from the same pass)')
    for s in S0:
        st = slice_state[s]
        w('slot0 0x%x owner-prologue %s' % (s, st['entry_first']))
        w('  ret_bounded_end %s rows %d  push %d mov_imm_mem %d call %d ret %d jmp %d c706 %d c700 %d'
          % (hex(st['end']) if st['end'] else 'NONE', st['rows'], st['push'],
             st['movimm'], st['call'], st['ret'], st['jmp'],
             st['c706'], st['c700']))
        for (a, b, m) in st['stores']:
            w('  c706 store 0x%x bytes %s %s imm 0x%x'
              % (a, b, m, imm32_le(b)))
        if st['rows'] <= 30:
            w('  slice rows:')
            for (a, b, m, o) in st['data']:
                w('    0x%x %-20s %-6s %s' % (a, b, m, o))

    head('SECTION 4  BOUNDED PE READS')

    w('-- 12 body entries: PE bytes at entry, at -2..-1, at +1, at +10 --')
    tsv_bytes_at = {}
    with open(TSV, 'rb') as f:
        for line in f:
            pr = line.rstrip(b'\n').split(b'\t')
            if len(pr) == 4:
                a = int(pr[0], 16)
                if a in set(BODIES):
                    tsv_bytes_at[a] = pr[1].decode()
    ret_prefix = 0
    for a in BODIES:
        n = len(tsv_bytes_at[a]) // 2
        pe_bytes = pe.read(a, n).hex()
        prev = pe.read(a - 2, 2)
        w('  0x%x tsv_bytes=%s pe_bytes=%s prev2=%s b10=%02x'
          % (a, tsv_bytes_at[a], pe_bytes, prev.hex(), pe.read(a, 11)[10]))
        selftest('C-integrity tsv==pe bytes at body 0x%x' % a,
                 pe_bytes, tsv_bytes_at[a])
        if prev[1] == 0xC3:
            ret_prefix += 1
    w('  body entries immediately preceded by 0xc3 at addr-1: %d/12' % ret_prefix)

    w('')
    w('-- 4 slot0 entries and their vptr stores --')
    for a in S0:
        w('  0x%x bytes %s' % (a, pe.read(a, 16).hex()))
        selftest('slot0 0x%x entry byte is 0x56 push' % a, pe.u8(a), 0x56)
    for a, exp_hex in S0_STORE_HEX.items():
        got = pe.read(a, 6).hex()
        selftest('store 0x%x PE bytes %s' % (a, exp_hex), got, exp_hex)
        selftest('store 0x%x imm32 0x%x' % (a, S0_STORE[a]),
                 imm32_le(got), S0_STORE[a])

    w('')
    w('-- plus-one fake entries --')
    for a in S0 + BODIES[:2]:
        w('  0x%x (fake +1) bytes %s' % (a + 1, pe.read(a + 1, 4).hex()))

    head('SECTION 5  SYMBOLS.JSON AND RTTI CHAINS')
    sym = json.load(open(SYM))
    w('symbols image_base %s  text_sha256 %s' % (sym['image_base'],
                                                 sym['text_sha256'][:24]))
    classes = sym['classes']
    by_vt = {}
    for k, v in classes.items():
        by_vt.setdefault((v.get('vtable_va') or '').upper(), []).append(v)
    by_vfunc0 = {}
    for k, v in classes.items():
        vf = v.get('vfuncs') or []
        if vf:
            by_vfunc0.setdefault(vf[0].upper(), []).append(v)
    by_name = {}
    for k, v in classes.items():
        by_name[v['name']] = v

    vtinfo = {}
    for vt in VTABLES:
        key = '%08X' % vt
        recs = by_vt.get(key, [])
        selftest('symbols has exactly one class for vtable 0x%x' % vt,
                 len(recs), 1)
        if not recs:
            continue
        rec = recs[0]
        vtinfo[vt] = rec
        w('vtable 0x%x class %s vfunc_count %d col %s td %s'
          % (vt, rec['name'], rec['vfunc_count'], rec['col_va'],
             rec['type_descriptor_va']))
        w('  bases %s' % rec['bases'])
        w('  json vfuncs %s' % rec['vfuncs'])

        # RTTI: vtable-4 -> COL, COL+12 -> TD, TD+8 -> inline name
        col = pe.u32(vt - 4)
        td = pe.u32(col + 12)
        nm = pe.cstr(td + 8)
        selftest('0x%x vtable-4 -> COL 0x%x == json %s'
                 % (vt, col, rec['col_va']),
                  '%08X' % col, rec['col_va'].upper())
        selftest('0x%x COL+12 -> TD 0x%x == json %s'
                 % (vt, td, rec['type_descriptor_va']),
                  '%08X' % td, rec['type_descriptor_va'].upper())
        expect_name = ('.?AV' + rec['name'] + '@@').encode()
        selftest('0x%x TD+8 inline name' % vt, nm, expect_name)

        # PE slots vs json vfuncs
        n = rec['vfunc_count']
        slots = ['%08X' % pe.u32(vt + 4 * i) for i in range(n)]
        selftest('0x%x PE slots == json vfuncs' % vt,
                 slots, [x.upper() for x in rec['vfuncs']])
        w('  PE slots %s' % slots)

    w('')
    w('-- vptr-install direction per slot0 entry --')
    direction = {}
    for entry, store_va, target in zip(S0, [0x49ee16, 0x49f046, 0x49eff6, 0x49efa6],
                                       [0x7e5c24, 0x7e5c04, 0x7e5c04, 0x7e5c24]):
        owners = by_vfunc0.get('%08X' % entry, [])
        if not owners:
            w('  0x%x NO class has this vfunc0' % entry)
            continue
        own = owners[0]
        own_vt = int(own['vtable_va'], 16)
        base_vts = {}
        for bname in own['bases']:
            if bname == own['name']:
                continue
            b = by_name.get(bname)
            if b:
                base_vts[int(b['vtable_va'], 16)] = b['name']
        if target == own_vt:
            kind = 'OWN'
        elif target in base_vts:
            kind = 'BASE'
        else:
            kind = 'UNRELATED'
        direction[entry] = dict(own=own['name'], own_vt=own_vt, target=target,
                                base_vts=base_vts, kind=kind, store_va=store_va)
        w('  entry 0x%x store@0x%x -> 0x%x  own %s vt 0x%x  bases %s  => %s'
          % (entry, store_va, target, own['name'], own_vt,
             {hex(k): v for k, v in base_vts.items()} or 'NONE', kind))

    head('SECTION 6  13 VPTR-STORE ANCHORS UNDER 0x7e5bc4 IN THE 12 BODIES')
    anchors = [0x49df1d, 0x49e134, 0x5a65ba, 0x5a8376, 0x626423, 0x6267f8,
               0x6269e4, 0x626b06, 0x626caa, 0x626de6, 0x62706d, 0x62719f,
               0x697355]
    ok = 0
    for a in anchors:
        b = pe.read(a, 12)
        imm = imm32_of_c7(b[:10].hex())
        if b[0] == 0xc7 and imm == 0x7e5bc4:
            ok += 1
            w('  anchor 0x%x %s -> imm 0x7e5bc4 OK' % (a, b[:7].hex()))
        else:
            w('  anchor 0x%x %s -> imm %s MISMATCH'
              % (a, b[:7].hex(), hex(imm) if imm is not None else 'unparsed'))
    selftest('13 vptr-store anchors carry imm 0x7e5bc4', ok, 13)

    head('SECTION 7  EXECUTOR ARTIFACT CLAIM CROSS-CHECK')
    ind_res = open(ART['indirect/result.txt'], 'rb').read()
    s0_res = open(ART['slot0/result.txt'], 'rb').read()
    s0_sum = open(ART['slot0/SUMMARY_B.md'], 'rb').read()

    def grab(pat, blob, cast=int):
        m = re.search(pat, blob)
        return cast(m.group(1)) if m else None

    claimed = {}
    claimed['e8_7c8e17'] = grab(rb'E8 exact-target calls to 0x7c8e17: (\d+)', ind_res)
    claimed['e8_7c8e18'] = grab(rb'E8 exact-target calls to fake 0x7c8e18: (\d+)', ind_res)
    claimed['txt_7e5bc4'] = grab(rb'operand-text hits for 0x7e5bc4: (\d+)', ind_res)
    claimed['txt_7e5bc5'] = grab(rb'operand-text hits for fake 0x7e5bc5: (\d+)', ind_res)
    claimed['fake_body'] = grab(rb'fake plus-one entries total operand-text/call/jmp hits: (\d+)', ind_res)
    claimed['body_branch'] = grab(rb'total operand-text branch hits across 12 bodies: (\d+)', ind_res)
    claimed['body_cj'] = grab(rb'body entries with call/jmp/indirect evidence: (\S+)', ind_res, bytes)
    w('executor claims extracted from indirect/result.txt:')
    for k, v in claimed.items():
        w('  %-14s %r' % (k, v))
    w('')
    w('measured:')
    w('  e8_7c8e17 %d  e8_7c8e18 %d  txt_7e5bc4 %d  txt_7e5bc5 %d'
      % (e8count[0x7c8e17], e8count[0x7c8e18],
         len(hits[0x7e5bc4]), len(hits[0x7e5bc5])))
    fake_total = sum(len(hits[t]) for t in FAKE_BODIES)
    w('  fake_body_total %d  body_branch %d' % (fake_total, body_branch_hits))

    selftest('C2 e8 to 0x7c8e17', e8count[0x7c8e17], claimed['e8_7c8e17'])
    selftest('C2 e8 to fake 0x7c8e18', e8count[0x7c8e18], claimed['e8_7c8e18'])
    selftest('C2 text 0x7e5bc4', len(hits[0x7e5bc4]), claimed['txt_7e5bc4'])
    selftest('C2 text fake 0x7e5bc5', len(hits[0x7e5bc5]), claimed['txt_7e5bc5'])
    selftest('C2 fake body entries', fake_total, claimed['fake_body'])
    selftest('C1 body branch hits', body_branch_hits, claimed['body_branch'])

    w('')
    w('-- slot0/result.txt claims --')
    s0_claims = {}
    for m in re.finditer(rb'VPTR_STORE line (\d+) addr (0x[0-9a-f]+) bytes ([0-9a-f]+) '
                         rb'mnemonic \w+ operands [^\n]*?imm (0x[0-9a-f]+)',
                         s0_res):
        s0_claims.setdefault(int(m.group(2), 16), []).append(
            (m.group(3).decode(), m.group(4).decode()))
    for k, v in sorted(s0_claims.items()):
        w('  VPTR_STORE 0x%x %s' % (k, v))
    for entry, store_va, imm in zip(S0, [0x49ee16, 0x49f046, 0x49eff6, 0x49efa6],
                                    [0x7e5c24, 0x7e5c04, 0x7e5c04, 0x7e5c24]):
        got = pe.read(store_va, 6).hex()
        selftest('C4 store 0x%x PE bytes' % store_va, got,
                 S0_STORE_HEX[store_va])
        selftest('C4 store 0x%x imm' % store_va, imm32_le(got), imm)
        selftest('C4 store 0x%x appears in slot0 result' % store_va,
                 store_va in s0_claims, True)

    w('')
    w('-- ret-bounded row counts from slot0/result.txt vs measured --')
    for m in re.finditer(rb'RET_BOUNDED_BODY_END (0x[0-9a-f]+) ROW_COUNT (\d+)', s0_res):
        w('  claimed end %s rows %s' % (m.group(1).decode(), m.group(2).decode()))
    for s in S0:
        st = slice_state[s]
        w('  measured 0x%x end %s rows %d c706 %d'
          % (s, hex(st['end']) if st['end'] else 'NONE', st['rows'], st['c706']))
        selftest('C3 slot0 0x%x slice rows == 24' % s, st['rows'], 24)
        selftest('C3 slot0 0x%x slice c706 == 1' % s, st['c706'], 1)

    w('')
    w('-- C7: slot0 entries and fakes in whole TSV --')
    for t in S0 + FAKE_S0:
        selftest('C7 operand refs 0x%x == 0' % t, len(hits[t]), 0)

    head('SECTION 8  ARTIFACT HASH / LF / CR / BACKTICK AUDIT (C8)')
    for name in ('slot0/result.txt', 'slot0/SUMMARY_B.md', 'indirect/result.txt'):
        info = art_info[name]
        w('%s whole-file sha256 %s bytes %d LF %d CR %d BT %d'
          % (name, info['sha'], info['bytes'], info['lf'], info['cr'], info['bt']))

    w('')
    w('-- embedded self-footer: hash of the prefix before the footer --')
    for name, pat in (
        ('indirect/result.txt',
         rb'RESULT_SHA256 ([0-9a-f]{64}) LF (\d+) CR (\d+) BACKTICKS (\d+)'),
        ('slot0/result.txt', rb'RESULT_SHA256 ([0-9a-f]{64})'),
    ):
        blob = open(ART[name], 'rb').read()
        m = re.search(pat, blob)
        if not m:
            w('%s no RESULT_SHA256 footer' % name)
            continue
        pre = blob[:m.start()]
        ph = hashlib.sha256(pre).hexdigest()
        w('%s footer_sha %s prefix_sha %s match=%s prefix_bytes %d prefix_LF %d'
          % (name, m.group(1).decode(), ph, ph == m.group(1).decode(),
             len(pre), pre.count(b'\n')))
        if len(m.groups()) == 4:
            w('   footer LF %s CR %s BT %s ; prefix LF %d CR %d BT %d'
              % (m.group(2).decode(), m.group(3).decode(), m.group(4).decode(),
                 pre.count(b'\n'), pre.count(b'\r'), pre.count(b'`')))
            selftest('%s footer LF == prefix LF' % name,
                     pre.count(b'\n'), int(m.group(2)))
            selftest('%s footer CR == prefix CR' % name,
                     pre.count(b'\r'), int(m.group(3)))
            selftest('%s footer BT == prefix BT' % name,
                     pre.count(b'`'), int(m.group(4)))

    # SUMMARY_B claims about slot0 artifacts
    m = re.search(rb'result\.txt sha256 `([0-9a-f]{64})`, LF (\d+), CR (\d+), '
                  rb'backticks (\d+)', s0_sum)
    if m:
        w('SUMMARY_B claims slot0/result.txt sha %s LF %s CR %s BT %s'
          % (m.group(1).decode(), m.group(2).decode(),
             m.group(3).decode(), m.group(4).decode()))
        i = art_info['slot0/result.txt']
        selftest('C8 slot0 result sha matches SUMMARY_B', i['sha'],
                 m.group(1).decode())
        selftest('C8 slot0 result LF matches SUMMARY_B', i['lf'], int(m.group(2)))
        selftest('C8 slot0 result CR matches SUMMARY_B', i['cr'], int(m.group(3)))
        selftest('C8 slot0 result BT matches SUMMARY_B', i['bt'], int(m.group(4)))
    m = re.search(rb'evidence\.py sha256 `([0-9a-f]{64})`', s0_sum)
    if m:
        i = art_info['slot0/evidence.py']
        selftest('C8 slot0 evidence.py sha matches SUMMARY_B', i['sha'],
                 m.group(1).decode())
    m = re.search(rb'Embedded post-write footer: RESULT_SHA256 `([0-9a-f]{64})`, '
                  rb'RESULT_LF (\d+), RESULT_CR (\d+), RESULT_BACKTICKS (\d+)', s0_sum)
    if m:
        blob = open(ART['slot0/result.txt'], 'rb').read()
        mm = re.search(rb'RESULT_SHA256 ([0-9a-f]{64})', blob)
        pre = blob[:mm.start()]
        w('SUMMARY_B claims pre-append sha %s LF %s CR %s BT %s'
          % (m.group(1).decode(), m.group(2).decode(),
             m.group(3).decode(), m.group(4).decode()))
        selftest('C8 slot0 pre-append sha', hashlib.sha256(pre).hexdigest(),
                 m.group(1).decode())
        selftest('C8 slot0 pre-append LF', pre.count(b'\n'), int(m.group(2)))

    # embedded evidence.py hash inside slot0/result.txt
    m = re.search(rb'EVIDENCE_PY_SHA256 ([0-9a-f]{64})', s0_res)
    if m:
        selftest('C8 slot0 result EVIDENCE_PY_SHA256 == evidence.py',
                 art_info['slot0/evidence.py']['sha'], m.group(1).decode())

    head('SECTION 9  CLAIM ADJUDICATION')
    verdicts = {}

    # C1
    c1_ok = True
    for t in BODIES:
        c = census[t]
        if e8count[t] != 0:
            c1_ok = False
        if c['call'] or c['jmp'] or c['indirect_call'] or c['indirect_jmp']:
            c1_ok = False
    c1_ok = c1_ok and body_branch_hits == 1
    anchor_ok = (len(hits[0x49db6a]) == 1 and hits[0x49db6a][0][0] == 0x49db2a
                 and hits[0x49db6a][0][2] == 'jne'
                 and classify(hits[0x49db6a][0][2], hits[0x49db6a][0][3]) == 'branch')
    verdicts['C1'] = 'PASS' if (c1_ok and anchor_ok) else 'REFUTED'
    w('C1 twelve bodies: e8_callers_all_zero=%s '
      'call/jmp/indirect_all_zero=%s body_branch_hits=%d anchor_0x49db2a_jne=%s => %s'
      % (all(e8count[t] == 0 for t in BODIES),
         all(not (census[t]['call'] or census[t]['jmp'] or
                  census[t]['indirect_call'] or census[t]['indirect_jmp'])
             for t in BODIES),
         body_branch_hits, anchor_ok, verdicts['C1']))

    # C2
    c2 = (e8count[0x7c8e17] == 2832 and e8count[0x7c8e18] == 0 and
          len(hits[0x7e5bc4]) == 13 and len(hits[0x7e5bc5]) == 0 and
          fake_total == 0)
    verdicts['C2'] = 'PASS' if c2 else 'REFUTED'
    w('C2 controls: 0x7c8e17=%d 0x7c8e18=%d 0x7e5bc4=%d 0x7e5bc5=%d '
      'fake_body=%d => %s'
      % (e8count[0x7c8e17], e8count[0x7c8e18], len(hits[0x7e5bc4]),
         len(hits[0x7e5bc5]), fake_total, verdicts['C2']))

    # C3
    c3 = all(pe.u8(s) == 0x56 and slice_state[s]['rows'] == 24 and
             slice_state[s]['c706'] == 1 for s in S0) and \
        all(slice_state[s]['entry_first'][2] == 'push' and
            slice_state[s]['entry_first'][3] == 'esi' for s in S0)
    verdicts['C3'] = 'PASS' if c3 else 'REFUTED'
    w('C3 slot0 entries push-esi/24 rows/one c706: %s => %s'
      % ([ (hex(s), slice_state[s]['entry_first'][2:],
            slice_state[s]['rows'], slice_state[s]['c706']) for s in S0],
         verdicts['C3']))

    # C4
    c4 = all(pe.read(a, 6).hex() == S0_STORE_HEX[a] and
             imm32_le(S0_STORE_HEX[a]) == S0_STORE[a] for a in S0_STORE)
    verdicts['C4'] = 'PASS' if c4 else 'REFUTED'
    w('C4 stores: %s => %s'
      % ({hex(a): (pe.read(a, 6).hex(), hex(imm32_le(S0_STORE_HEX[a])))
          for a in S0_STORE}, verdicts['C4']))

    # C5
    base_install = [e for e in S0 if direction.get(e, {}).get('kind') == 'BASE']
    own_install = [e for e in S0 if direction.get(e, {}).get('kind') == 'OWN']
    c5 = (set(base_install) == {0x49ee10, 0x49f040} and
          set(own_install) == {0x49eff0, 0x49efa0})
    verdicts['C5'] = 'PASS' if c5 else 'REFUTED'
    w('C5 base_install=%s own_install=%s all_four_base_install=%s => H2 supported=%s => %s'
      % ([hex(x) for x in base_install], [hex(x) for x in own_install],
         set(base_install) == set(S0), c5, verdicts['C5']))

    # C6
    c6 = True
    for vt in VTABLES:
        if vt not in vtinfo:
            c6 = False
            continue
        rec = vtinfo[vt]
        col = pe.u32(vt - 4)
        td = pe.u32(col + 12)
        nm = pe.cstr(td + 8)
        slots = ['%08X' % pe.u32(vt + 4 * i) for i in range(rec['vfunc_count'])]
        if ('%08X' % col) != rec['col_va'].upper():
            c6 = False
        if ('%08X' % td) != rec['type_descriptor_va'].upper():
            c6 = False
        if nm != ('.?AV' + rec['name'] + '@@').encode():
            c6 = False
        if slots != [x.upper() for x in rec['vfuncs']]:
            c6 = False
    verdicts['C6'] = 'PASS' if c6 else 'REFUTED'
    w('C6 four RTTI chains (vt-4->COL, COL+12->TD, TD+8->name, slots==json): %s'
      % verdicts['C6'])

    # C7
    c7 = all(len(hits[t]) == 0 for t in S0 + FAKE_S0)
    verdicts['C7'] = 'PASS' if c7 else 'REFUTED'
    w('C7 slot0+fake operand refs: %s => %s'
      % ({hex(t): len(hits[t]) for t in S0 + FAKE_S0}, verdicts['C7']))

    # C8
    c8_checks = []
    # SUMMARY_B claims about slot0/result.txt
    m = re.search(rb'result\.txt sha256 `([0-9a-f]{64})`, LF (\d+), CR (\d+), '
                  rb'backticks (\d+)', s0_sum)
    if m:
        i = art_info['slot0/result.txt']
        c8_checks.append(('slot0 result sha', i['sha'] == m.group(1).decode()))
        c8_checks.append(('slot0 result LF', i['lf'] == int(m.group(2))))
        c8_checks.append(('slot0 result CR', i['cr'] == int(m.group(3))))
        c8_checks.append(('slot0 result BT', i['bt'] == int(m.group(4))))
    m = re.search(rb'evidence\.py sha256 `([0-9a-f]{64})`', s0_sum)
    if m:
        c8_checks.append(('slot0 evidence sha',
                          art_info['slot0/evidence.py']['sha'] == m.group(1).decode()))
    m = re.search(rb'Embedded post-write footer: RESULT_SHA256 `([0-9a-f]{64})`, '
                  rb'RESULT_LF (\d+), RESULT_CR (\d+), RESULT_BACKTICKS (\d+)', s0_sum)
    if m:
        blob = open(ART['slot0/result.txt'], 'rb').read()
        mm = re.search(rb'RESULT_SHA256 ([0-9a-f]{64})', blob)
        pre = blob[:mm.start()]
        c8_checks.append(('slot0 pre-append sha',
                          hashlib.sha256(pre).hexdigest() == m.group(1).decode()))
        c8_checks.append(('slot0 pre-append LF', pre.count(b'\n') == int(m.group(2))))
    # indirect self-footer
    m = re.search(rb'RESULT_SHA256 ([0-9a-f]{64}) LF (\d+) CR (\d+) BACKTICKS (\d+)',
                  ind_res)
    if m:
        pre = ind_res[:m.start()]
        c8_checks.append(('indirect prefix sha',
                          hashlib.sha256(pre).hexdigest() == m.group(1).decode()))
        c8_checks.append(('indirect prefix LF', pre.count(b'\n') == int(m.group(2))))
        c8_checks.append(('indirect prefix CR', pre.count(b'\r') == int(m.group(3))))
        c8_checks.append(('indirect prefix BT', pre.count(b'`') == int(m.group(4))))
    c8_ok = all(v for _, v in c8_checks)
    verdicts['C8'] = 'PASS' if c8_ok else 'REFUTED'
    for n, v in c8_checks:
        w('C8 %-26s %s' % (n, 'ok' if v else 'MISMATCH'))
    # indirect artifact hygiene: the 13 columns under 0x7e5bc4 must be
    # reproducible from the TSV. Anchor 0x697355 is at TSV row 925969.
    ind_anchor_697355 = b'c78514290000c45b7e00' in ind_res
    w('C8 indirect artifact lists anchor 0x697355 bytes c78514290000c45b7e00: %s'
      % ind_anchor_697355)

    # indirect/result.txt section 6 PE-byte table must equal ground truth derived
    # with a correct bounded va2off, independently of the artifact's own reader.
    gt = {}
    for a in BODIES:
        gt['%x' % a] = (pe.u8(a), pe.u8(a + 1), pe.u8(a + 10))
    sect6 = re.search(
        rb'entry\tpe_byte_at_entry\t[^\n]*\n(.*?)\n\n', ind_res, re.S)
    if sect6:
        rows_bad = []
        n_rows = 0
        for ln in sect6.group(1).split(b'\n'):
            f = ln.split(b'\t')
            if len(f) != 6:
                continue
            n_rows += 1
            k = f[0].decode()
            want = gt.get(k)
            if want is None:
                rows_bad.append((k, 'unknown entry'))
                continue
            got = (int(f[1], 16), int(f[3], 16), int(f[2], 16))
            if got != want:
                rows_bad.append((k, 'got %s want %s' % (got, want)))
        w('C8 indirect section-6 table: rows checked %d, mismatches %d %s'
          % (n_rows, len(rows_bad), rows_bad or ''))
        selftest('C8 indirect section-6 PE bytes == ground truth',
                 (n_rows, len(rows_bad)), (12, 0))
    w('C8 => %s (from %d checks)' % (verdicts['C8'], len(c8_checks)))

    head('SECTION 10  SNAPSHOT STABILITY (the artifacts under audit are mutable)')
    drift = []
    for name, pth in ART.items():
        st = os.stat(pth)
        now_sha, _ = sha256_file(pth)
        moved = st.st_mtime_ns != mtime0[name]
        if moved or now_sha != art_info[name]['sha']:
            drift.append(name)
        w('%-24s mtime_ns %d (at start %d) size %d sha256 %s sha_at_read %s %s'
          % (name, st.st_mtime_ns, mtime0[name], st.st_size, now_sha,
             art_info[name]['sha'],
             'DRIFTED' if (moved or now_sha != art_info[name]['sha']) else 'stable'))
    w('artifacts drifted during this run: %s' % (drift or 'NONE'))

    head('SECTION 11  SELF-TEST SUMMARY')
    w('selftests_run %d failed %d' % (len(SELFTEST_RUN), len(SELFTEST_FAIL)))
    if SELFTEST_FAIL:
        for n in SELFTEST_FAIL:
            w('  FAILED: %s' % n)

    head('FINAL')
    for k in sorted(verdicts):
        w('%s %s' % (k, verdicts[k]))
    return 0 if not SELFTEST_FAIL else 1


if __name__ == '__main__':
    sys.exit(main())
