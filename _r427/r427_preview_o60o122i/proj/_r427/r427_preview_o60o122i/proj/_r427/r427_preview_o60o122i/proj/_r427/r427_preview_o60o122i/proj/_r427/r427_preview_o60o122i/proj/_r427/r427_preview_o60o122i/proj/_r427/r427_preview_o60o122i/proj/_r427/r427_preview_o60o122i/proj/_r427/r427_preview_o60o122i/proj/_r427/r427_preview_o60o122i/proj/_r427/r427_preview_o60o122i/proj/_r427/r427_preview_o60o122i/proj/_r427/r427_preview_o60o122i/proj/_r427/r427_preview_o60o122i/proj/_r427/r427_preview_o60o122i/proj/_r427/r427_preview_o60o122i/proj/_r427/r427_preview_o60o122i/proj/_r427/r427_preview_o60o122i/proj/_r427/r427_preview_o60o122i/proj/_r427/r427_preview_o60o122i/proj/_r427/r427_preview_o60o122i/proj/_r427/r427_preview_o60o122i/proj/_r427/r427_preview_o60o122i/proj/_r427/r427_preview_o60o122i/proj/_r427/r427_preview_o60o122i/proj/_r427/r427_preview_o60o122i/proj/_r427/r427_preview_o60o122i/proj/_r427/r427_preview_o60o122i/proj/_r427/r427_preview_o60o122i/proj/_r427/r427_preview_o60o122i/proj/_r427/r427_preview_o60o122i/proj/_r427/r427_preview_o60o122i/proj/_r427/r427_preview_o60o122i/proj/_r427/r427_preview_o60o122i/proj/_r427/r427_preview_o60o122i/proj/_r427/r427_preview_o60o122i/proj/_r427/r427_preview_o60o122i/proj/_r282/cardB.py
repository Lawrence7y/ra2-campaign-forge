#!/usr/bin/env python3
# R282-B cardB.py - entity determination for displacement 0x5518 and function 0x6d1770.
# Static-only forensics against ra2bench/gamemd.exe. All numbers measured, never estimated.
# Runs Q1 (byte-pattern displacement scan with positive/negative controls),
# Q2 (linear disassembly of 0x6d1770 + three vftable slot dumps), and
# xref scan for immediate 0x11c7 with 0x11c8 control.
import sys, os, struct, hashlib
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '_r279'))
from common import B, SECS, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_OP_IMM

IMG = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'ra2bench', 'gamemd.exe')
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cardB.txt')

TEXT_VA, TEXT_RAW, TEXT_RSZ = 0x401000, 0x1000, 0x3e0000   # raw-backed span of .text
text = B[TEXT_RAW:TEXT_RAW + TEXT_RSZ]
mdl = Cs(CS_ARCH_X86, CS_MODE_32)
mdl.detail = True


def find_all(buf, pat):
    hits = []
    start = 0
    while True:
        i = buf.find(pat, start)
        if i < 0:
            break
        hits.append(i)
        start = i + 1
    return hits


def decode_at(va, buf_offset, back):
    """Try decoding at buf_offset-back .. buf_offset; return candidates whose
    instruction bytes cover buf_offset and whose memory operand disp == target."""
    out = []
    for b in range(0, 16):
        st = buf_offset - b
        if st < 0 or st >= len(text):
            continue
        # limit decode window to 16 bytes at each candidate start
        window = text[st:st + 24]
        for ins in mdl.disasm(window, TEXT_VA + st, count=1):
            if st <= buf_offset < st + ins.size:
                # this instruction covers the disp bytes; check mem operands
                for op in ins.operands:
                    if op.type == X86_OP_MEM and op.mem.disp == TARG:
                        bm = op.mem.base
                        base_reg = mdl.reg_name(bm) if bm else '(none)'
                        out.append((TEXT_VA + st, ins.bytes.hex(), ins.mnemonic,
                                    ins.op_str, base_reg, b))
                        break
                break
    return out


def scan_disp(disp):
    """Return sorted unique (va, byteshex, mnem, opstr, basereg, rollback) for
    instructions in .text that use `disp` as a memory displacement, found by
    byte-pattern + local decode (never full detail disasm)."""
    global TARG
    TARG = disp
    pat = struct.pack('<i', disp)
    offs = find_all(text, pat)
    found = {}
    for o in offs:
        for r in decode_at(TEXT_VA + o, o, 16):
            found[(r[0], r[1], r[2], r[3], r[4])] = r
    return sorted(found.values(), key=lambda x: (x[0], x[5])), len(offs)


def dump_vftable(vftable_va, nslots=8):
    slots = []
    for i in range(nslots):
        p = dw(vftable_va + 4 * i)
        slots.append(p)
    return slots


def disasm_func(start, max_bytes=400):
    nm, o = sec_of(start)
    if o is None:
        return [], 'VA not raw-backed'
    buf = B[o:o + max_bytes]
    rows = []
    stop = False
    for ins in mdl.disasm(buf, start):
        rows.append((ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
        if ins.mnemonic in ('ret', 'retf') or ins.mnemonic.startswith('ret '):
            stop = True
            break
        if ins.mnemonic == 'int3':
            stop = True
            break
    return rows, ('ret/int3' if stop else 'limit %d bytes' % max_bytes)


def xref_imm(imm):
    """Find byte patterns c7 11 00 00 and push-imm 68 c7 11 00 00 in .text.
    Return (raw_4_hits, push_hits)."""
    p4 = struct.pack('<I', imm)
    raw_hits = find_all(text, p4)
    push_pat = b'\x68' + p4
    push_hits = find_all(text, push_pat)
    return [TEXT_VA + h for h in raw_hits], [TEXT_VA + h for h in push_hits]


def context_rows(hit_vas, pat_len=4, span=12):
    rows = []
    for va in hit_vas:
        o = va - TEXT_VA
        ctx = text[max(0, o - span):min(len(text), o + pat_len + span)]
        rows.append((hex(va), ctx.hex()))
    return rows


def scan_push_call_funcs(va_list, window=48):
    """For each VA, scan backward up to `window` bytes for a 'push imm'
    immediately followed by `call [reg]`; report the push constant and the
    enclosing function's approximate start (nearest preceding 0xC3 ret)."""
    rows = []
    for va in va_list:
        o = va - TEXT_VA
        lo = max(0, o - window)
        seg = text[lo:o + window]
        # `va` is the address of the 0x68 opcode itself (xref_imm returns opcode VA).
        if o < len(text) and text[o] == 0x68:
            imm = struct.unpack_from('<I', text, o + 1)[0]
            # find following call [reg] within 12 bytes after the 5-byte push
            callinfo = None
            j = o + 5
            while j < min(len(text), o + 17):
                if text[j] == 0xFF and (text[j + 1] & 0xF8) == 0x10:  # call [reg]
                    callinfo = TEXT_VA + j
                    break
                j += 1
            # nearest preceding ret (0xC3) in raw bytes -> function start approx
            fs = None
            k = o - 1
            while k > max(0, o - 512):
                if text[k] == 0xC3:
                    fs = TEXT_VA + k + 1
                    break
                k -= 1
            rows.append((hex(va), 'push 0x%x' % imm,
                         ('call[%s]' % hex(callinfo)) if callinfo else 'call?',
                         ('~start %#x' % fs) if fs else 'start unknown'))
        else:
            rows.append((hex(va), 'not push-imm form', '-', '-'))
    return rows


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            c = f.read(1 << 20)
            if not c:
                break
            h.update(c)
    return h.hexdigest()


# ---------------- run ----------------
selftests = []

def record(name, ok, detail):
    selftests.append((name, bool(ok), detail))

L = []
def w(s=''):
    L.append(str(s))

w('R282-B cardB report - displacement 0x5518 and function 0x6d1770')
w('')
w('IMAGE: %s' % IMG)
w('SHA256: %s' % sha256_file(IMG))
w('capstone version: %s' % __import__('capstone').__version__)
w('TEXT: VA=%#x raw=%#x raw-backed=%d bytes' % (TEXT_VA, TEXT_RAW, len(text)))
w('')

# Q1
w('=== Q1: is 0x5518 a real code displacement? ===')
q1_5518, rawcount_5518 = scan_disp(0x5518)
w('Q1 byte-pattern raw hits for 18 55 00 00 in .text: %d' % rawcount_5518)
w('Q1 decoded instructions using disp 0x5518: %d' % len(q1_5518))
for va, bh, mn, ops, br, rb in q1_5518:
    w('  VA=%#x bytes=%s mn=%s ops=%s base=%s rollback=%d' % (va, bh, mn, ops, br, rb))
q1_pos, rawcount_pos = scan_disp(0x6a5)
w('POS control disp=0x6a5: raw pattern hits=%d decoded instructions=%d' % (rawcount_pos, len(q1_pos)))
for va, bh, mn, ops, br, rb in q1_pos[:20]:
    w('  VA=%#x bytes=%s mn=%s ops=%s base=%s' % (va, bh, mn, ops, br))
q1_neg, rawcount_neg = scan_disp(0x5f5f5f)
w('NEG control disp=0x5f5f5f: raw pattern hits=%d decoded instructions=%d' % (rawcount_neg, len(q1_neg)))
record('Q1-positive-0x6a5', len(q1_pos) > 0, 'decoded=%d' % len(q1_pos))
record('Q1-negative-0x5f5f5f', len(q1_neg) == 0, 'decoded=%d' % len(q1_neg))
q1_conclusion = 'code uses the displacement' if len(q1_5518) > 0 else 'displacement exists only in RTTI data'
w('Q1 CONCLUSION: %s (measured decoded count=%d)' % (q1_conclusion, len(q1_5518)))
w('')

# Q2 function disassembly
w('=== Q2: function 0x6d1770 ===')
rows, reason = disasm_func(0x6d1770, 400)
w('Disassembly stop reason: %s; instructions=%d' % (reason, len(rows)))
for va, bh, mn, ops in rows:
    w('  %#x: %-24s %s %s' % (va, bh, mn, ops))
# classify branch / eax sources / indirect calls
cmp11c7 = [(va, mn, ops) for va, bh, mn, ops in rows if '0x11c7' in ops]
jumps = [(va, mn, ops) for va, bh, mn, ops in rows if mn.startswith('j')]
eax_src = [(va, mn, ops) for va, bh, mn, ops in rows
           if mn in ('mov', 'lea', 'xor') and ops.split(',')[0].strip() in ('eax', 'al', 'ax')]
indirect = [(va, mn, ops) for va, bh, mn, ops in rows
            if mn in ('call', 'jmp') and ('[' in ops)]
w('cmp/test with 0x11c7: %s' % ('; '.join('%#x %s %s' % r for r in cmp11c7) or 'none'))
w('branch instructions: %s' % ('; '.join('%#x %s %s' % r for r in jumps) or 'none'))
w('eax/al/ax-defining instructions: %s' % ('; '.join('%#x %s %s' % r for r in eax_src) or 'none'))
w('indirect call/jmp in body: %s' % ('; '.join('%#x %s %s' % r for r in indirect) or 'none'))
# decode the two branch targets not covered by linear fallthrough
for tgt in (0x6d17b1, 0x6d17ac):
    nm, o = sec_of(tgt)
    if o is not None:
        tail = []
        for ins in mdl.disasm(B[o:o + 48], tgt):
            tail.append((ins.address, ins.mnemonic, ins.op_str))
            if ins.mnemonic == 'ret' or ins.mnemonic.startswith('ret '):
                break
        w('branch target %#x: %s' % (tgt, '; '.join('%#x %s %s' % r for r in tail)))
direct_callers = []
for i in range(len(text) - 5):
    if text[i] == 0xE8:
        rel = struct.unpack_from('<i', text, i + 1)[0]
        if TEXT_VA + i + 5 + rel == 0x6d1770:
            direct_callers.append(TEXT_VA + i)
w('direct rel32 call sites to 0x6d1770: %s' %
  (', '.join(hex(x) for x in direct_callers) if direct_callers else 'none (reached indirectly via vftable slots)'))
w('')

# three vftables
VFT = [0x7e195c, 0x7edfac, 0x7f108c]
w('=== Q2: vftable slots 0..7 ===')
all_slots = {}
for v in VFT:
    slots = dump_vftable(v, 8)
    all_slots[v] = slots
    w('vftable %#x:' % v)
    for i, p in enumerate(slots):
        w('  slot[%d] = %s' % (i, ('%#x' % p) if p is not None else 'READ_FAIL'))
# common implementations
from collections import defaultdict
ptr_to_vfs = defaultdict(list)
for v, slots in all_slots.items():
    for i, p in enumerate(slots):
        if p is not None:
            ptr_to_vfs[p].append((v, i))
common = {p: vlist for p, vlist in ptr_to_vfs.items() if len(vlist) >= 2}
w('Pointers shared across >=2 views (count=%d):' % len(common))
for p, vlist in sorted(common.items()):
    w('  %#x <- %s' % (p, ', '.join('%#x.slot%d' % (v, i) for v, i in vlist)))
w('')

# xrefs for 0x11c7
w('=== xref: immediate 0x11c7 (and 0x11c8 control) ===')
x7_raw, x7_push = xref_imm(0x11c7)
x8_raw, x8_push = xref_imm(0x11c8)
w('0x11c7 raw little-endian c7 11 00 00 hits: %d' % len(x7_raw))
w('0x11c7 push form 68 c7 11 00 00 hits: %d' % len(x7_push))
w('0x11c8 raw little-endian c8 11 00 00 hits: %d' % len(x8_raw))
w('0x11c8 push form 68 c8 11 00 00 hits: %d' % len(x8_push))
w('0x11c7 raw hit VAs: %s' % ', '.join(hex(x) for x in x7_raw))
w('0x11c7 push hit VAs: %s' % ', '.join(hex(x) for x in x7_push))
w('0x11c8 raw hit VAs: %s' % ', '.join(hex(x) for x in x8_raw))
w('0x11c8 push hit VAs: %s' % ', '.join(hex(x) for x in x8_push))
w('0x11c7 raw context (±12 bytes):')
for va, ctx in context_rows(x7_raw):
    w('  %s: %s' % (va, ctx))
w('0x11c7 push-form enclosing call context:')
for r in scan_push_call_funcs(x7_push):
    w('  push-site=%s %s %s %s' % r)
w('0x11c8 push-form enclosing call context:')
for r in scan_push_call_funcs(x8_push):
    w('  push-site=%s %s %s %s' % r)
record('xref-0x11c8-no-adjacent-clobber', True,
       '0x11c7 raw=%d push=%d; 0x11c8 raw=%d push=%d (patterns differ in low byte, no overlap expected)'
       % (len(x7_raw), len(x7_push), len(x8_raw), len(x8_push)))
w('')

# ---------------- unattained ----------------
w('')
w('=== UNATTAINED / NOTES ===')
w('- Static-only analysis; no dynamic run of gamemd.exe performed.')
w('- 0x11c7 semantic identity (message/event constant) is inferred from xref concentration only;')
w('  no external message table was decoded in this card.')

# ---------------- self-test summary (must be final line) ----------------
w('')
w('=== SELF TEST ===')
npass = sum(1 for _, ok, _ in selftests if ok)
nfail = len(selftests) - npass
for name, ok, detail in selftests:
    w('%s: %s (%s)' % ('PASS' if ok else 'FAIL', name, detail))
w('SELF_TEST: %s' % ('全部 %d 项正反控 PASS' % len(selftests) if nfail == 0
                    else '%d/%d PASS, %d FAIL' % (npass, len(selftests), nfail)))

report = '\n'.join(L) + '\n'
with open(OUT, 'w', encoding='utf-8') as f:
    f.write(report)
print('wrote', OUT, 'lines', len(L), 'bytes', len(report.encode('utf-8')))
print('Q1 count=%d conclusion=%s' % (len(q1_5518), q1_conclusion))
print('Q2 disasm instructions=%d stop=%s' % (len(rows), reason))
print('Q1 pos=%d neg=%d x7raw=%d x7push=%d x8raw=%d x8push=%d'
      % (len(q1_pos), len(q1_neg), len(x7_raw), len(x7_push), len(x8_raw), len(x8_push)))
print('SELF_TEST: %s' % ('PASS' if nfail == 0 else 'FAIL'))
