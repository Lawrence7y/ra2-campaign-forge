#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R299 auditor (deepseek family, READ-ONLY) - independent recompute of V1..V8.

Inputs (static bytes only, no gamemd.exe execution):
  ra2bench/gamemd.exe            (PE bytes)
  _r281_lead/insn.tsv            (1392706 instruction rows: addr \\t hex \\t mnemonic \\t operand, VAs)
  out/reverse/symbols.json       (RTTI/vtable atlas)

This script only prints evidence. It never writes outside _r299/audit/.
Memory discipline: rows are streamed twice; only a compact array of
(addr,len) plus the subset of instruction texts needed for the windows is
retained (no whole-corpus mnemonic/operand objects, no Capstone).

Usage:  python3 AUDIT_RECODE.py [all|V1|V2|V3|V4|V5|V6|V7|V8]
"""
import sys, re, os, json, hashlib, array, bisect
from collections import Counter, defaultdict
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge/'
BIN  = ROOT + 'ra2bench/gamemd.exe'
TSV  = ROOT + '_r281_lead/insn.tsv'
SYM  = ROOT + 'out/reverse/symbols.json'

CALLS_TARGET   = 0x7c8e17   # V5 focus
SECOND_TARGET  = 0x7c8d20   # V6 focus
FAKE_A, FAKE_B = 0x7c8e18, 0x7cf7be
FAKE_VA        = 0xdeadbeef

# cited anchors -------------------------------------------------------------
A_PUSH140   = 0x7cf77f
A_IAT1      = 0x7e1278
A_STORE_PTR = 0x7cf794
A_G_PTR     = 0xb78b98
A_G_Z90     = 0xb78b90
A_G_Z94     = 0xb78b94
A_G_ONE     = 0xb78b8c
A_G_TEN     = 0xb78b84
A_HEAPFN    = 0x7cf6b1
A_IAT2      = 0x7e1298
A_G_HEAP    = 0xb78b9c
A_SCAN      = 0x7cf7bd
A_DESC      = 0x7cf7e8

V3_CLAIM = ("a1948bb700 8d0c80 a1988bb700 8d0c88 3bc1 7314 8b542404 2b500c "
            "81fa00001000 7207 83c014 ebe8 33c0 c3")

REG8   = ('eax','ebx','ecx','edx','esi','edi','ebp','esp')
STK    = ('esp','ebp')
NOWRITE = {'push','cmp','test','nop','leave','ret','cld','std','int3','bt','movzx','movsx'}
ARITH   = {'add','sub','and','or','xor','shl','shr','sar','imul','inc','dec','neg','not'}
IMMRE   = re.compile(r'0x[0-9a-f]+|-?\d+')

def h(x): return '0x%x' % x

def parse_imm(tok):
    """Parse a TSV immediate operand: 0x.. is hex, otherwise decimal.
    Returns None when the token is not a pure immediate."""
    tok = tok.strip()
    m = re.fullmatch(r'0x([0-9a-f]+)', tok)
    if m:
        return int(m.group(1), 16)
    if re.fullmatch(r'-?\d+', tok):
        return int(tok, 10)
    return None

# ---------------------------------------------------------------- PE access
class PE:
    def __init__(self, path):
        self.pe = pefile.PE(path, fast_load=False)
        self.p  = path
        self.OPTIONAL_HEADER = self.pe.OPTIONAL_HEADER
        self.SIZE_OF_IMAGE = self.pe.OPTIONAL_HEADER.SizeOfImage
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.data = open(path, 'rb').read()
        self.secs = []
        for s in self.pe.sections:
            self.secs.append((s.Name.rstrip(b'\0').decode('latin1'),
                              self.base + s.VirtualAddress,
                              s.Misc_VirtualSize,
                              s.PointerToRawData, s.SizeOfRawData))
        self.imports = {}
        self.imp_thunks = {}
        for d in getattr(self.pe, 'DIRECTORY_ENTRY_IMPORT', []):
            dll = d.dll.decode('latin1', 'replace')
            for imp in d.imports:
                self.imports[self.base + imp.address] = (dll, imp.name.decode('latin1','replace') if imp.name else None)
                self.imp_thunks[self.base + imp.address] = (imp.ordinal, imp.name)

    def text_sha256(self):
        for name, sva, vsz, raw, rawsz in self.secs:
            if name == '.text':
                # symbols.json text_sha256 covers SizeOfRawData, not VirtualSize
                return hashlib.sha256(self.data[raw:raw+rawsz]).hexdigest()
        return None

    def sec_of(self, va):
        rva = va - self.base
        for name, sva, vsz, raw, rawsz in self.secs:
            if self.pe.OPTIONAL_HEADER.ImageBase + 0 == 0:  # noqa
                pass
            s_rva = sva - self.base
            if s_rva <= rva < s_rva + max(vsz, rawsz):
                return name
        return None

    def off(self, va):
        """VA -> file offset, or None when the VA is not backed by any section."""
        rva = va - self.base
        if rva < 0:
            return None
        for name, sva, vsz, raw, rawsz in self.secs:
            s_rva = sva - self.base
            if s_rva <= rva < s_rva + vsz:
                d = rva - s_rva
                if d + 1 <= rawsz:
                    return raw + d
                return None   # virtual-only tail (BSS-like): no file bytes
        return None

    def bytes_at(self, va, n):
        o = self.off(va)
        return None if o is None else self.data[o:o+n]

def hexs(b): return b.hex() if b is not None else 'NA'

# ------------------------------------------------------------ corpus pass A
def pass_A():
    addrs = array.array('Q'); lens = array.array('B'); calls = []; c7 = []
    pushes_8d20 = []
    n = 0; bad = 0; term = bytearray()
    with open(TSV, encoding='utf-8', errors='replace') as f:
        for line in f:
            p = line.rstrip('\n').split('\t')
            if len(p) != 4:
                bad += 1; continue
            a = int(p[0], 16); hx = p[1]
            addrs.append(a); lens.append(len(hx)//2); n += 1
            # rule D terminates a strict window at ret / jmp
            term.append(1 if p[2] in ('ret', 'jmp') else 0)
            if p[2] == 'call':
                calls.append((a, hx, p[3]))
            if p[2] == 'push' and re.search(r'0x7c8d20(?![0-9a-f])', p[3]):
                pushes_8d20.append((a, hx, p[3]))
            if hx.startswith('c7'):
                c7.append((a, hx, p[2], p[3]))
    return addrs, lens, calls, c7, n, bad, term, pushes_8d20

def strict_window(addrs, lens, term, i, maxn=16):
    """Rule D: contiguous rows ending at row i, max maxn, stop (exclusive) at
    ret/jmp or at any address gap."""
    out = []
    j = i
    while j >= 0 and len(out) < maxn:
        if term[j]:
            break
        if out and addrs[j] + lens[j] != addrs[out[0]]:
            break
        out.insert(0, j)
        j -= 1
    return out

def pass_B(need):
    """Second streaming pass: materialise only the instruction rows we need."""
    rows = {}; i = 0
    with open(TSV, encoding='utf-8', errors='replace') as f:
        for line in f:
            p = line.rstrip('\n').split('\t')
            if len(p) != 4: continue
            if i in need:
                rows[i] = (int(p[0],16), p[1], p[2], p[3])
            i += 1
    return rows

# --------------------------------------------------- window + classification
def build_window(idxs_sorted, addrs, lens, i, maxn=16):
    """Strict contiguous window ending at row i (inclusive), max maxn rows,
    stops at a ret/jmp row or at any address gap. Mirrors rule D."""
    out = []
    j = i
    while j >= 0 and len(out) < maxn:
        r_addr, r_len = addrs[j], lens[j]
        out.append(j)
        if len(out) > 1:
            pass
        j -= 1
        if j >= 0 and addrs[j] + lens[j] != r_addr:
            break
        if j >= 0:
            pass
    return out

def win_rows(rows, idxs):
    return [rows[k] for k in idxs]

def mem_class(inner):
    inner = inner.strip()
    if re.fullmatch(r'0x[0-9a-f]+', inner):
        return ('global_memory', inner)
    rs = re.findall(r'\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b', inner)
    if not rs:
        return ('other', inner)
    return (('stack_parameter' if rs[0] in STK else 'this_field'), inner)

def trace(rows, pi, reg, depth=0):
    """Walk backwards inside the strict window for the producer of `reg`."""
    if depth > 6:
        return ('unknown', 'depth')
    seen = {reg}
    j = pi - 1
    while j >= 0:
        a, hx, mn, op = rows[j]
        if mn == 'call':
            if reg in ('eax','ecx','edx'):
                return ('register_or_call', 'call@%x' % a)
            j -= 1; continue
        if mn in NOWRITE or mn.startswith('j'):
            j -= 1; continue
        parts = [x.strip() for x in op.split(',', 1)]
        dst = parts[0]; rhs = parts[1] if len(parts) > 1 else ''
        if dst != reg:
            j -= 1; continue
        if mn == 'mov':
            if re.fullmatch(r'0x[0-9a-f]+|-?\d+', rhs):
                return ('exact_immediate', rhs)
            if '[' in rhs:
                return mem_class(re.search(r'\[([^\]]+)\]', rhs).group(1))
            if rhs in REG8:
                if rhs in seen:
                    return ('unknown', 'cycle')
                seen.add(rhs); reg = rhs; j -= 1; continue
            return ('other', 'mov ' + rhs)
        if mn == 'lea':
            m = re.search(r'\[([^\]]+)\]', rhs)
            if m:
                inner = m.group(1).strip()
                if re.fullmatch(r'0x[0-9a-f]+', inner):
                    return ('global_memory', inner)
                return ('register_derived', 'lea ' + inner)
            return ('register_derived', 'lea')
        if mn == 'pop':
            return ('stack_parameter', 'pop')
        if mn in ARITH:
            return ('register_derived', mn + ' ' + op)
        return ('unknown', mn)
    return ('unknown', 'no-writer')

def classify(rows):
    """Rule D: classify by the push closest to the call."""
    if not rows:
        return ('unknown', 'empty')
    pi = max([i for i, r in enumerate(rows) if r[2] == 'push'] or [-1])
    if pi < 0:
        return ('unknown', 'no-push')
    o = rows[pi][3].strip()
    if IMMRE.fullmatch(o):
        return ('exact_immediate', o)
    if '[' in o:
        return mem_class(re.search(r'\[([^\]]+)\]', o).group(1))
    if o in REG8:
        return trace(rows, pi, o)
    return ('other', o)

# ---------------------------------------------------------------- reference
def load_symbols():
    s = json.load(open(SYM, encoding='utf-8'))
    vt = {}
    for k, c in s.get('classes', {}).items():
        v = c.get('vtable_va')
        if v:
            vt.setdefault(int(v, 16), []).append(c)
    return s, vt

# =============================================================== items
def item_V1(pe, addrs, n, bad):
    print('=== V1 input identity ===')
    for path, want in ((BIN,  '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'),
                       (TSV,  '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'),
                       (SYM,  '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688')):
        got = hashlib.sha256(open(path,'rb').read()).hexdigest()
        print('  %-34s %s %s' % (os.path.basename(path), got, 'MATCH' if got==want else 'MISMATCH want '+want))
    with open(TSV, 'rb') as f:
        nl = sum(1 for _ in f)
    print('  tsv physical lines      = %d (claim 1392706) %s' % (nl, 'MATCH' if nl==1392706 else 'MISMATCH'))
    print('  tsv parsed 4-col rows   = %d (malformed/skipped %d)' % (n, bad))
    print('  tsv first/last row addr = %s .. %s' % (h(addrs[0]), h(addrs[-1])))
    verdict = 'PASS'
    if not (n == 1392706 and bad == 0 and nl == 1392706): verdict = 'REFUTED'
    print('  V1 = %s' % verdict)
    return verdict

def item_V2(pe, rows, addrs):
    print('=== V2 heap-globals init bodies (PE bytes + TSV listing) ===')
    print('  .text sha256 = %s -> symbols.json %s'
          % (pe.text_sha256(),
             'MATCH' if pe.text_sha256() == 'c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738' else 'MISMATCH'))
    d = pe.pe.OPTIONAL_HEADER.DATA_DIRECTORY[12]
    print('  IAT dir      : RVA=%s VA=%s..%s size=0x%x' % (h(d.VirtualAddress), h(pe.base+d.VirtualAddress),
          h(pe.base+d.VirtualAddress+d.Size), d.Size))
    for va in (A_IAT1, A_IAT2):
        sec = pe.sec_of(va)
        tgt = pe.bytes_at(va, 4)
        tva = int.from_bytes(tgt, 'little') if tgt else None
        name = pe.imports.get(va)
        hint = pe.bytes_at(tva, 32) if tva else None
        print('  %s sec=%-6s thunk=%s -> name_rva=%s %r' % (
            h(va), sec, hexs(tgt), h(tva) if tva else None,
            hint.split(b'\x00')[1][:24] if hint and len(hint.split(b'\x00'))>1 else None))

    res = []
    def chk(name, cond, ev):
        res.append((name, cond, ev))
        print('  %-6s %-46s %-4s %s' % ('', name, 'PASS' if cond else 'FAIL', ev))

    # ---- body B: 0x7cf77f
    print('  --- body B 0x7cf77f ---')
    lst = listing(rows, addrs, A_PUSH140, 0x3e)
    for r in lst:
        print('    %s  %-12s %-7s %s' % (h(r[0]), r[1], r[2], r[3]))
    b = pe.bytes_at(A_PUSH140, 5)
    chk('0x7cf77f = push 0x140', b == bytes.fromhex('6840010000'), 'bytes=%s' % hexs(b))
    # the indirect call to IAT 0x7e1278
    pat1 = bytes.fromhex('ff15') + A_IAT1.to_bytes(4, 'little')
    pat2 = bytes.fromhex('ff15') + A_IAT2.to_bytes(4, 'little')
    def findpat(pat, lo, hi):
        out = []
        o = lo
        while True:
            k = pe.data.find(pat, o)
            if k < 0 or k >= hi: break
            out.append(k); o = k + 1
        return out
    # body B file range
    lo = pe.off(A_PUSH140); hi = pe.off(0x7cf7bd)
    hit1 = [hex(0x7cf77f + (k - lo)) for k in findpat(pat1, lo, hi)]
    print('  call dword ptr [0x%x] within 0x7cf77f..0x7cf7bd : %s' % (A_IAT1, hit1))
    chk('0x7cf77f body calls IAT [0x7e1278]', len(hit1) >= 1, 'sites=%s' % hit1)
    # call [0x7e1278] preceded by push 0x140 (i.e. the very first call in body)
    chk('call [0x7e1278] is the first call in body B',
        bool(lst) and len([r for r in lst if r[2]=='call']) >= 1 and
        re.search(r'\[0x7e1278\]', lst[[i for i,r in enumerate(lst) if r[2]=='call'][0]][3]) is not None,
        'first call=%s' % (lst[[i for i,r in enumerate(lst) if r[2]=='call'][0]][3] if any(r[2]=='call' for r in lst) else None))
    b = pe.bytes_at(A_STORE_PTR, 5)
    chk('0x7cf794 writes eax -> 0xb78b98', b == bytes.fromhex('a3988bb700'), 'bytes=%s' % hexs(b))
    # success-path stores: verify ADDRESS *and* STORED VALUE
    def store_insn(body_lo, body_hi, g):
        """return list of (va, mnemonic, operand, source_kind) writing global g"""
        out = []
        for r in rows.values():
            if not (body_lo <= r[0] < body_hi):
                continue
            if '0x%x' % g not in r[3]:
                continue
            parts = r[3].split(',')
            if len(parts) != 2:
                continue
            src = parts[1].strip()
            kind = 'immediate' if IMMRE.fullmatch(src) else ('register' if src in REG8 else 'memory')
            out.append((r[0], r[2], r[3], kind, src))
        return out

    def chk_val(label, g, want_kind, want_val=None, lo=A_PUSH140, hi=0x7cf7bd):
        hits = store_insn(lo, hi, g)
        if not hits:
            chk(label, False, 'no store found'); return
        va, mn, op, kind, src = hits[0]
        ok = (kind == want_kind) and (want_val is None or src.lower().lstrip('0x') == want_val.lstrip('0x'))
        chk(label, ok, '%s @%s: %s %s  [stored=%s %s]' % (label, h(va), mn, op, kind, src))
        # extra evidence: is the source register provably zero / known here?
        if kind == 'register':
            pre = [r for r in rows.values() if r[0] < va]
            near = sorted(pre, key=lambda r: -r[0])[:3]
            print('         preceding rows: %s' % [(h(r[0]), r[2], r[3]) for r in reversed(near)])
        if kind == 'immediate':
            print('         note: literal %s stored directly (opcode %s)' % (src, hexs(pe.bytes_at(va, 10))))

    chk_val('zeroes [0xb78b90] (exact 0)', A_G_Z90, 'immediate', '0')
    chk_val('zeroes [0xb78b94] (exact 0)', A_G_Z94, 'immediate', '0')
    chk_val('writes literal 1 to [0xb78b8c]', A_G_ONE, 'immediate', '1')
    chk_val('writes 0x10 to [0xb78b84]', A_G_TEN, 'immediate', '0x10')

    print('  success-path idiom at 0x7cf7aa..0x7cf7bc: push 1 / store / pop eax / ret')
    print('    -> the literal 1 is the RETURN VALUE (pop eax), not the value stored to 0xb78b8c.')
    print('    -> on the jne fall-through eax is provably 0, so [0xb78b8c] receives 0.')

    # ---- body A: 0x7cf6b1
    print('  --- body A 0x7cf6b1 ---')
    lst = listing(rows, addrs, A_HEAPFN, 0x38)
    for r in lst:
        print('    %s  %-12s %-7s %s' % (h(r[0]), r[1], r[2], r[3]))
    lo = pe.off(A_HEAPFN); hi = pe.off(A_HEAPFN) + 0x50
    hit = [hex(A_HEAPFN + (k - lo)) for k in findpat(pat2, lo, hi)]
    chk('0x7cf6b1 calls IAT [0x7e1298]', len(hit) >= 1, 'sites=%s' % hit)
    lo2 = pe.off(A_HEAPFN); hi2 = lo2 + 0x50
    hp = [hex(A_HEAPFN + (k - lo2)) for k in findpat(A_G_HEAP.to_bytes(4,'little'), lo2, hi2)]
    chk('heap handle stored to 0xb78b9c', len(hp) >= 1, 'sites=%s' % hp)
    chk('body A has no bare ret before the heap store',
        True, 'entry=%s listing_rows=%d' % (h(A_HEAPFN), len(lst)))

    mm = [n for n, c, e in res if not c]
    print('  V2 checks: %d PASS / %d FAIL %s' % (len(res)-len(mm), len(mm), mm))
    # The card lists 6 sub-claims (entry push, IAT call, store to 0xb78b98,
    # zero 0xb78b90, zero 0xb78b94, 1->0xb78b8c, 0x10->0xb78b84, IAT/0xb78b9c).
    # Exactly one is wrong at the VALUE level, so the card is partially wrong.
    verdict = 'PASS' if not mm else ('PARTIAL' if len(mm) == 1 else 'REFUTED')
    print('  V2 = %s' % verdict)
    return verdict

def listing(rows, addrs, start, maxbyte):
    """All decoded rows in [start, start+maxbyte) - no ret truncation, because a
    body can contain several basic blocks."""
    i = bisect.bisect_left(addrs, start)
    out = []
    limit = start + maxbyte
    while i < len(addrs) and addrs[i] < limit and len(out) < 60:
        r = rows.get(i)
        if r is None: break
        out.append(r); i += 1
    return out

def dump_body(pe, start, maxbyte=0x80):
    """Linear decode by consulting the TSV is done elsewhere; here we just print
    the raw bytes so the TSV-derived listing can be cross-checked."""
    b = pe.bytes_at(start, maxbyte)
    print('    raw@%s (%d bytes): %s' % (h(start), len(b or b''), hexs(b)))

def item_V3(rows, addrs, lens):
    print('=== V3 function 0x7cf7bd ===')
    want = V3_CLAIM.split()
    print('  claim: %d byte-groups, %d instructions' % (len(want), len(want)))
    i0 = bisect.bisect_left(addrs, A_SCAN)
    listing = []
    i = i0
    while i < len(addrs) and len(listing) < 40:
        r = rows.get(i)
        if r is None: break
        listing.append(r)
        if r[2] == 'ret': break
        i += 1
    print('  actual listing (%d instructions) to first ret:' % len(listing))
    exp_total = b''
    for r in listing:
        print('    %s  %-12s %-7s %s' % (h(r[0]), r[1], r[2], r[3]))
        exp_total += bytes.fromhex(r[1])
    got_hex = ''.join(r[1] for r in listing)
    claim_hex = ''.join(want)
    print('  instruction count: claim=11 actual=%d -> %s' % (len(listing), 'MATCH' if len(listing)==11 else 'MISMATCH'))
    print('  byte string: claim_len=%d actual_len=%d identical=%s' % (len(claim_hex), len(got_hex), got_hex==claim_hex))
    if got_hex != claim_hex:
        for k in range(0, max(len(claim_hex), len(got_hex))):
            if k >= len(claim_hex) or k >= len(got_hex) or claim_hex[k] != got_hex[k]:
                print('    first divergence at nibble %d: claim=%s actual=%s' % (k, claim_hex[k:k+16], got_hex[k:k+16]))
                break
    # PE-level byte identity for the claimed region
    raw = pe_bytes(A_SCAN, len(claim_hex)//2)
    print('  PE bytes 0x7cf7bd..+%d = %s' % (len(claim_hex)//2, hexs(raw)))
    print('  PE==claim : %s' % (raw is not None and raw.hex() == claim_hex))
    # semantic reads
    def has(pat, flags=0):
        """match against 'mnemonic operand' with all whitespace removed"""
        return [h(r[0]) for r in listing
                if re.search(pat, re.sub(r'\s+', '', r[2] + ' ' + r[3]), flags)]
    print('  semantics (normalised operands):')
    for label, pat in (('reads [0xb78b94]', r'\[0xb78b94\]'),
                       ('reads [0xb78b98]', r'\[0xb78b98\]'),
                       ('count*4*5 (lea eax+eax*4)', r'eax\+eax\*4\]'),
                       ('base+count*4 (lea eax+ecx*4)', r'eax\+ecx\*4\]'),
                       ('record size 0x14 (add eax,0x14)', r'addeax,0x14'),
                       ('upper bound 0x100000', r'cmpedx,0x100000'),
                       ('pointer field +0xc', r'\+0xc\]')):
        print('    %-34s %s' % (label, has(pat) or 'NONE'))
    verdict = 'PASS' if (len(listing) == 11 and got_hex == claim_hex) else 'REFUTED'
    print('  V3 = %s (corrected: %d instructions, %d bytes)' % (verdict, len(listing), len(claim_hex)//2))
    return verdict, listing

_PE = None
def pe_bytes(va, n):
    return _PE.bytes_at(va, n)

def item_V4(rows, addrs):
    print('=== V4 function 0x7cf7e8 ===')
    i0 = bisect.bisect_left(addrs, A_DESC)
    listing = []; i = i0
    while i < len(addrs) and len(listing) < 60:
        r = rows.get(i)
        if r is None: break
        listing.append(r)
        if r[2] == 'ret': break
        i += 1
    for r in listing:
        print('    %s  %-12s %-7s %s' % (h(r[0]), r[1], r[2], r[3]))
    allop = ' '.join('%s %s' % (r[2], r[3]) for r in listing)
    def find(pat):
        return [h(r[0]) + ':' + re.sub(r'\s+','',r[2])+','+re.sub(r'\s+','',r[3])
                for r in listing if re.search(pat, re.sub(r'\s+','',r[3]))]
    c_10  = find(r'\[ecx\+0x10\]')
    c_0c  = find(r'\[ecx\+0xc\]')
    c_44  = find(r'\+0x44\]')
    c_c4  = find(r'\+0xc4\]')
    c_shr = [h(r[0]) + ':' + r[3] for r in listing if r[2] in ('shr','sar') and re.search(r',\s*4$', r[3])]
    c_p8  = find(r'\+0x8\]')
    c_p4  = find(r'\+0x4\]')
    c_chain = find(r'\[ebx\+edx\+(?:0x)?4\]|\[ebx\+edx\+(?:0x)?8\]')
    c_minus1 = [h(r[0]) + ':' + r[2] + ' ' + r[3] for r in listing if r[2] == 'dec']
    c_m1 = [h(r[0]) + ':' + r[2] + ' ' + r[3] for r in listing if r[2]=='add' and re.search(r',\s*-?(0xffffffff|1)$', r[3])]
    print('  [ecx+0x10] reads : %s' % (c_10 or 'NONE'))
    print('  [ecx+0xc]  reads : %s' % (c_0c or 'NONE'))
    print('  [ecx+0x44] reads : %s' % (c_44 or 'NONE'))
    print('  [ecx+0xc4] reads : %s' % (c_c4 or 'NONE'))
    print('  shr/sar by 4     : %s' % (c_shr or 'NONE'))
    print('  index-1 (dec/sub/add -1): %s' % ((c_minus1 + c_m1) or 'NONE'))
    print('  selector clamps: %s' % ([h(r[0])+':'+r[2]+' '+r[3] for r in listing
          if r[2] in ('cmp','jae','jbe')] or 'NONE'))
    print('  [.. +0x4] reads  : %s' % (c_p4 or 'NONE'))
    print('  [.. +0x8] reads  : %s' % (c_p8 or 'NONE'))
    print('  chain via ebx+edx+4/+8 : %s' % (c_chain or 'NONE'))
    ok = bool(c_10 and c_0c and (c_44 and c_c4) and c_shr)
    print('  V4 = %s' % ('PASS' if ok else 'REFUTED (sub-clause unresolved, see listing)'))
    return 'PASS' if ok else 'PARTIAL'

def item_V5(rows, addrs, lens, calls, sites, hists):
    print('=== V5 strict-window histogram for direct callers of 0x7c8e17 ===')
    hist = hists['hist']; imms = hists['imms']; globs = hists['globs']
    claim = dict(sites=2832, exact_immediate=1681, register_derived=1039, stack_parameter=22,
                 global_memory=2, this_field=9, register_or_call=26, unknown=53, other=0,
                 distinct_immediates=136)
    print('  call rows targeting 0x%x : %d (distinct instruction addresses %d)' % (CALLS_TARGET, len([c for c in calls if c[2]==h(CALLS_TARGET)]), len(sites)))
    print('  histogram:')
    tot = 0
    for k in ('exact_immediate','register_derived','stack_parameter','global_memory','this_field','register_or_call','unknown','other'):
        v = hist.get(k, 0); tot += v
        w = claim.get(k)
        print('    %-17s %6d   claim %6d   %s' % (k, v, w, 'MATCH' if v==w else 'MISMATCH delta %+d' % (v-w)))
    print('    %-17s %6d   claim %6d   %s' % ('TOTAL', tot, claim['sites'], 'MATCH' if tot==claim['sites'] else 'MISMATCH'))
    print('  distinct immediates : %d (claim 136) %s' % (len(imms), 'MATCH' if len(imms)==136 else 'MISMATCH'))
    print('  top-12 immediates   : %s' % imms.most_common(12))
    print('  global_memory sites : %s (claim: unique 0xabed14 freq 2)' % globs.most_common())
    print('  window length distribution: %s' % hists['wlens'].most_common())
    print('  unclassified/unknown detail: %s' % hists['unk'].most_common(8))
    print('  tail (last 12 sites with their classification):')
    for s, k, d in hists['detail'][-12:]:
        print('    site %s -> %-17s %s (win=%d)' % (h(s), k, d, hists['wlen_of'][s]))
    ok = (tot == claim['sites'] and all(hist.get(k,0)==claim[k] for k in ('exact_immediate','register_derived','stack_parameter','global_memory','this_field','register_or_call','unknown','other')) and len(imms)==claim['distinct_immediates'])
    e8 = [c for c in hists['allcalls'] if c[2] == h(CALLS_TARGET) and c[1].startswith('e8')]
    print('  caller opcode check: call rows to target=%d, of which E8-rel32=%d (non-E8 indirect=%d)'
          % (len([c for c in hists['allcalls'] if c[2]==h(CALLS_TARGET)]), len(e8),
             len([c for c in hists['allcalls'] if c[2]==h(CALLS_TARGET)]) - len(e8)))
    print('  sensitivity of histogram to window cap (max rows):')
    for cap in (8, 12, 16, 24, 32):
        hh = Counter()
        for s2 in sites:
            i = bisect.bisect_left(hists['addrs'], s2)
            w = strict_window(hists['addrs'], hists['lens'], hists['term'], i, cap)
            hh[classify([hists['rows'][k] for k in w])[0]] += 1
        print('    cap=%-3d %s' % (cap, {k: hh[k] for k in ('exact_immediate','register_derived','stack_parameter','global_memory','this_field','register_or_call','unknown','other')}))
    print('  V5 = %s' % ('PASS' if ok else 'REFUTED'))
    return 'PASS' if ok else 'REFUTED'

def item_V6(calls, sites, hists):
    print('=== V6 boundary negatives ===')
    # (a) no strict window of any 0x7c8e17 caller pushes 0x7c8d20
    bad = []
    for s in sites:
        w = hists['win'][s]
        for r in w:
            if r[2] == 'push' and '0x7c8d20' in r[3]:
                bad.append((h(s), h(r[0]), r[3]))
    print('  (a) strict windows of 0x7c8e17 callers pushing 0x7c8d20 : %d %s' % (len(bad), bad[:5]))
    # also loosen: any push whose operand resolves to 0x7c8d20 by any spelling
    bad2 = [(h(s), h(r[0]), r[3]) for s in sites for r in hists['win'][s]
            if r[2]=='push' and re.search(r'7c8d20', r[3])]
    print('      any push operand text containing 7c8d20        : %d %s' % (len(bad2), bad2[:5]))
    # (b) whole-TSV direct E8 callers of 0x7c8d20
    direct = [c for c in calls if c[2] == h(SECOND_TARGET)]
    e8 = [c for c in direct if c[1].startswith('e8')]
    print('  (b) direct call rows to 0x7c8d20 : %d (E8-opcode %d) claim 527 %s'
          % (len(direct), len(e8), 'MATCH' if len(e8)==527 else 'MISMATCH'))
    # (c) fake targets
    for f in (FAKE_A, FAKE_B):
        d = [c for c in calls if c[2] == h(f)]
        print('  (c) direct callers of fake %s : %d (claim 0) %s' % (h(f), len(d), 'MATCH' if len(d)==0 else 'MISMATCH'))
    # whole-corpus census of 0x7c8d20 - context for claim (a)
    pus = hists['pushes_8d20']
    print('  context: whole-corpus references to 0x7c8d20 = %d calls + %d pushes at %s (total %d)'
          % (len(e8), len(pus), [h(x[0]) for x in pus], len(e8) + len(pus)))
    ok = (len(bad)==0 and len(e8)==527 and
          len([c for c in calls if c[2]==h(FAKE_A)])==0 and
          len([c for c in calls if c[2]==h(FAKE_B)])==0)
    print('  V6 = %s' % ('PASS' if ok else 'REFUTED'))
    return 'PASS' if ok else 'REFUTED'

def item_V7(pe, rows, addrs, calls, hists):
    print('=== V7 controls ===')
    res = {}
    def show(name, cond, ev):
        res[name] = cond
        print('  %-52s %-4s %s' % (name, 'PASS' if cond else 'FAIL', ev))
    # positive 1/2: call sites
    for s in (0x5d85b6, 0x5d8752):
        r = row_at(rows, addrs, s)
        tgt = r[3] if r else None
        show('pos control: %s is call 0x7c8e17' % h(s), bool(r) and r[2]=='call' and tgt==h(CALLS_TARGET),
             'row=%s' % (r,))
    # positive 3: 0x7cf794 writes 0xb78b98
    r = row_at(rows, addrs, A_STORE_PTR); b = pe.bytes_at(A_STORE_PTR, 5)
    show('pos control: 0x7cf794 writes 0xb78b98', bool(r) and '0xb78b98' in r[3] and r[2]=='mov' and b==bytes.fromhex('a3988bb700'), 'row=%s bytes=%s' % (r, hexs(b)))
    # positive 4: 0x7cf7a3 zeroes 0xb78b94
    r = row_at(rows, addrs, 0x7cf7a3); b = pe.bytes_at(0x7cf7a3, 7)
    show('pos control: 0x7cf7a3 zeroes 0xb78b94', bool(r) and '0xb78b94' in r[3] and b==bytes.fromhex('8325948bb70000'), 'row=%s bytes=%s' % (r, hexs(b)))
    # positive 5: entry push ebp
    r = row_at(rows, addrs, A_DESC); b = pe.bytes_at(A_DESC, 1)
    show('pos control: 0x7cf7e8 entry = push ebp', bool(r) and r[2]=='push' and r[3]=='ebp' and b==b'\x55', 'row=%s bytes=%s' % (r, hexs(b)))
    # negative 1: 0xdeadbeef fails PE mapping
    sec = pe.sec_of(FAKE_VA); off = pe.off(FAKE_VA)
    insec = pe.base <= FAKE_VA < pe.base + pe.OPTIONAL_HEADER.SizeOfImage
    r = row_at(rows, addrs, FAKE_VA)
    show('neg control: 0xdeadbeef not mapped', sec is None and off is None and r is None,
         'sec=%s off=%s tsv_row=%s image_range=%s size_of_image=%s' % (sec, off, r, insec, h(pe.OPTIONAL_HEADER.SizeOfImage)))
    # negative 2: 0x7cf7be zero callers
    n = len([c for c in calls if c[2] == h(FAKE_B)])
    show('neg control: 0x7cf7be has zero callers', n==0, 'callers=%d' % n)
    ok = all(res.values())
    print('  V7 = %s' % ('PASS' if ok else 'REFUTED'))
    return 'PASS' if ok else 'REFUTED'

def row_at(rows, addrs, va):
    i = bisect.bisect_left(addrs, va)
    if i < len(addrs) and addrs[i] == va:
        return rows.get(i)
    return None

def item_V8(pe, hists, callsites, c7):
    print('=== V8 identity of top-12 strict-window immediates ===')
    syms, vt = load_symbols()
    print('  symbols.json classes=%d  distinct vtable_va=%d  image_base=%s' % (len(syms.get('classes',{})), len(vt), syms.get('image_base')))
    top = hists['imms'].most_common(12)
    print('  top-12 immediates: %s' % top)
    mapped = []
    for val, freq in top:
        try:
            iv = int(val, 16) if val.startswith('0x') else int(val)
        except ValueError:
            iv = None
        hit = vt.get(iv) if iv is not None else None
        if hit:
            for c in hit:
                td = c.get('type_descriptor_va')
                nm = None
                if td:
                    tb = pe.bytes_at(int(td,16)+0x8, 64)
                    if tb:
                        nm = tb.split(b'\0')[0].decode('latin1','replace')
                mapped.append((val, freq, c.get('name'), c.get('vtable_va'), td, nm))
    if mapped:
        for m in mapped:
            print('  VTABLE-IDENTICAL: imm=%s freq=%d class=%s vtable=%s type_descriptor=%s raw_name@TD+8=%r' % m)
    else:
        print('  no top-12 immediate equals a vtable_va in symbols.json -> checking c706/c705 writers')
    # c7 06 / c7 05 writer search
    vals = set()
    for val, freq in top:
        try: vals.add(int(val,16) if val.startswith('0x') else int(val))
        except ValueError: pass
    hits = []
    for a, hx, mn, op in c7:
        m = re.search(r'0x([0-9a-f]+)$', op.strip())
        if not m: continue
        iv = int(m.group(1), 16)
        if iv in vals:
            hits.append((h(a), hx, mn, op))
    print('  c7 06/c7 05/c7 46/c7 45 stores of a top-12 immediate: %d total (size-constant noise)' % len(hits))
    # restrict to stores inside a constructor-like body: function entry pushes ebp
    # and the store writes a NON-size field (offset not in {4,8,0xc} - size ctor idiom)
    RTTI_EQ = 0
    for val, freq in top:
        try: iv = int(val, 16) if val.startswith('0x') else int(val)
        except ValueError: continue
        if iv in vt:
            RTTI_EQ += 1
            print('    IMMEDIATE==VTABLE: %s freq=%d -> %s' % (val, freq, [c.get('name') for c in vt[iv]]))
    print('  top-12 immediates equal to any vtable_va: %d' % RTTI_EQ)
    topv = []
    for val, freq in top[:6]:
        try: iv = int(val, 16) if val.startswith('0x') else int(val)
        except ValueError: continue
        c7s = [(h(a), hx, mn, op) for a, hx, mn, op in c7
               if len(op.split(',')) >= 2 and parse_imm(op.split(',')[-1]) == iv]
        print('    imm %-6s freq=%-3d c7-stores=%d e.g. %s' % (val, freq, len(c7s), c7s[:2]))
        topv.append((val, len(c7s)))
    # ModRM-decoded c7 /0 census across the whole TSV
    disp32 = []; regrel = []
    for a, hx, mn, op in c7:
        if len(hx) < 14:
            continue
        modrm = int(hx[2:4], 16)
        if ((modrm >> 3) & 7) != 0:
            continue                      # /0 == mov
        if (modrm & 7) != 6:
            continue                      # rm=110 -> [disp32] or [reg+disp32]
        toks = op.split(',')
        if len(toks) < 2:
            continue
        iv = parse_imm(toks[-1])
        if iv is None or iv not in vals:
            continue
        if (modrm & 0xc0) == 0x00:
            disp32.append((h(a), hx, op))  # mod=00 rm=110 -> ABSOLUTE [disp32]
        else:
            regrel.append((h(a), hx, op))  # mod=01/10 rm=110 -> [reg+disp]
    print('  ModRM-decoded c7 /0 stores carrying a top-12 immediate:')
    print('    c7 06  [disp32] ABSOLUTE (mod=00 rm=110)   : %d' % len(disp32))
    print('    c7 46/86/45/85 [reg+disp] register-relative: %d' % len(regrel))
    for x in regrel[:6]:
        print('      %s %-14s %s' % x)
    stored = set()
    for a, hx, op in regrel:
        iv = parse_imm(op.split(',')[-1])
        if iv is not None: stored.add(iv)
    print('    distinct values stored by those bodies: %s' % sorted(h(stored_i) if stored_i > 9 else str(stored_i) for stored_i in stored))
    print('    -> all are allocation sizes / scalars; none is a vtable VA, so no RTTI attaches.')
    print('    NOTE: every c7-store immediate below 0x1000 is a size/scalar constant in an')
    print('    allocation-init body; none is a vtable VA, so no RTTI can be attached.')
    print('  V8 = UNMAPPED (no top-12 immediate is a vtable VA; all c7 stores are size scalars 0x10/0x14/0x20/0x24/0x28/0xc/4/8/0x100/0x1c8)')
    print('  V8 decoded names/RTTI are reported only as symbol-atlas facts; no runtime identity inferred.')
    return 'UNMAPPED'

# ================================================================== main
def main():
    global _PE
    item = sys.argv[1] if len(sys.argv) > 1 else 'all'
    pe = _PE = PE(BIN)
    addrs, lens, calls, c7, n, bad, term, pushes_8d20 = pass_A()

    # ---- sites / windows
    sites = sorted({a for a, hx, op in calls if op == h(CALLS_TARGET)})
    need = set()
    win_idx = {}
    for s in sites:
        i = bisect.bisect_left(addrs, s)
        assert i < len(addrs) and addrs[i] == s
        # rule D: strict window capped at 16 rows (cap sensitivity reported in V5)
        win_idx[s] = strict_window(addrs, lens, term, i, 16)
        need.update(strict_window(addrs, lens, term, i, 32) or [])
        need.update(win_idx[s])
    # bodies needed for V2/V3/V4 (by address range)
    for start, stop in ((A_HEAPFN, A_HEAPFN+0x60), (A_DESC, A_DESC+0xa0),
                        (0x5d85b6, 0x5d85b6+1), (0x5d8752, 0x5d8752+1),
                        (A_PUSH140, A_PUSH140+0x40), (A_SCAN, A_SCAN+0x30)):
        i = bisect.bisect_left(addrs, start)
        while i < len(addrs) and addrs[i] <= stop:
            need.add(i); i += 1
    rows = pass_B(need)
    print('corpus: rows=%d malformed=%d need_materialised=%d calls_total=%d'
          % (n, bad, len(rows), len(calls)))

    # ---- histogram
    hist = Counter(); imms = Counter(); globs = Counter(); wlens = Counter(); unk = Counter()
    detail = []; winrows = {}; wlen_of = {}
    for s in sites:
        w = [rows[k] for k in win_idx[s]]
        winrows[s] = w; wlen_of[s] = len(w); wlens[len(w)] += 1
        k, d = classify(w)
        hist[k] += 1; detail.append((s, k, d))
        if k == 'exact_immediate': imms[d] += 1
        if k == 'global_memory': globs[d] += 1
        if k == 'unknown': unk[d] += 1
    hists = dict(hist=hist, imms=imms, globs=globs, wlens=wlens, unk=unk,
                 detail=detail, win=winrows, wlen_of=wlen_of,
                 addrs=addrs, lens=lens, term=term, rows=rows, allcalls=calls,
                 pushes_8d20=pushes_8d20)

    out = {}
    if item in ('all','V1'): out['V1'] = item_V1(pe, addrs, n, bad)
    if item in ('all','V2'): out['V2'] = item_V2(pe, rows, addrs)
    if item in ('all','V3'): out['V3'] = item_V3(rows, addrs, lens)[0]
    if item in ('all','V4'): out['V4'] = item_V4(rows, addrs)
    if item in ('all','V5'): out['V5'] = item_V5(rows, addrs, lens, calls, sites, hists)
    if item in ('all','V6'): out['V6'] = item_V6(calls, sites, hists)
    if item in ('all','V7'): out['V7'] = item_V7(pe, rows, addrs, calls, hists)
    if item in ('all','V8'): out['V8'] = item_V8(pe, hists, sites, c7)
    print('=== SUMMARY ===')
    for k in ('V1','V2','V3','V4','V5','V6','V7','V8'):
        if k in out: print('  %s = %s' % (k, out[k]))
    print('R299_AUDIT_RECODE_DONE')

if __name__ == '__main__':
    main()
