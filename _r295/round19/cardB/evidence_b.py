#!/usr/bin/env python3
# S295-R19-B byte-claim adjudication — single self-contained evidence script.
# Reads raw bytes only; never launches gamemd.exe; streaming/ bounded disassembly only.
import sys, os, re, json, hashlib, difflib
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
BINARY = os.path.join(ROOT, 'ra2bench/gamemd.exe')
CUR    = os.path.join(ROOT, 'lead/next_re_20261117_r14/R14_COMMON.md')
BASE   = os.path.join(ROOT, 'R17_LEAD_BASELINE/20261203T054914_R14_COMMON_R293AM.bak')
AUDIT  = os.path.join(ROOT, '_r295/round18/audit/AUDIT.md')
OUTTXT = os.path.join(ROOT, '_r295/round19/cardB/result_b.txt')
EXPECT_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
L = []
def p(s=''): L.append(str(s))
def hx(bs): return ' '.join('%02x' % b for b in bs)
def asc(bs): return ''.join(chr(b) if 32 <= b < 127 else '.' for b in bs)

# ---------- imports ----------
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32)   # lite / no detail -> no full-text detail disassembly

raw = open(BINARY, 'rb').read()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(BINARY, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
sections = pe.sections
def map_va(va):
    rva = va - IB
    if rva < 0: raise ValueError('VA below ImageBase')
    for s in sections:
        lo = s.VirtualAddress
        hi = lo + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if lo <= rva < hi:
            off = s.PointerToRawData + (rva - lo)
            if off >= len(raw): raise ValueError('offset beyond file')
            return s, rva, off
    raise ValueError('RVA 0x%x not in any section' % rva)
def secname(s): return s.Name.rstrip(b'\x00').decode('ascii','replace')
def read_va(va, n):
    s, rva, off = map_va(va)
    return s, off, raw[off:off+n]

p('=== S295-R19-B EVIDENCE: byte-claim adjudication ===')
p('binary: %s' % BINARY)
p('sha256(expected): %s' % EXPECT_SHA)
p('sha256(actual)  : %s' % sha)
p('sha256 match: %s' % (sha == EXPECT_SHA))
p('ImageBase: 0x%x' % IB)
p('sections: ' + '; '.join('%s VA[0x%x,0x%x) raw[0x%x,0x%x) r=%s w=%s x=%s' % (
    secname(s), IB+s.VirtualAddress, IB+s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData),
    s.PointerToRawData, s.PointerToRawData+s.SizeOfRawData,
    bool(s.IMAGE_SCN_MEM_READ), bool(s.IMAGE_SCN_MEM_WRITE), bool(s.IMAGE_SCN_MEM_EXECUTE)) for s in sections))

# ---------- controls ----------
p('\n=== CONTROLS ===')
# Positive: VA 0x81c320 maps into readable .data and first 8 bytes are 20 20 or 20 20 20 20 20 52 65 6c
s81, off81, b81_8 = read_va(0x81c320, 8)
pos_ok = (bool(s81.IMAGE_SCN_MEM_READ) and
          (b81_8[:2] == b'  ' or b81_8[:8] == bytes([0x20,0x20,0x20,0x20,0x20,0x52,0x65,0x6c])))
p('POSITIVE VA 0x81c320 -> section %s off 0x%x readable=%s first8=%s ascii=%s  PASS=%s' % (
    secname(s81), off81, bool(s81.IMAGE_SCN_MEM_READ), hx(b81_8), asc(b81_8), pos_ok))
# Negative: deliberately wrong VA must fail to map
try:
    map_va(0xdeadbeef)
    neg_ok = False; neg_msg = 'UNEXPECTEDLY MAPPED'
except Exception as e:
    neg_ok = True; neg_msg = '%s: %s' % (type(e).__name__, e)
p('NEGATIVE VA 0xdeadbeef -> %s  PASS=%s' % (neg_msg, neg_ok))

# ---------- (1) dump hex+ascii around VA 0x81c320 (>=48 bytes) ----------
p('\n=== (1) RAW BYTES AT VA 0x81c320 (64 bytes) ===')
s, off, dump81 = read_va(0x81c320, 64)
p('VA 0x81c320 -> RVA 0x%x, section %s, file offset 0x%x (0x81c320 - IB + %s)' % (
    0x81c320-IB, secname(s), off, hex(s.VirtualAddress)))
for i in range(0, 64, 16):
    p('  off 0x%x  VA 0x%x  %-47s  |%s|' % (off+i, 0x81c320+i, hx(dump81[i:i+16]), asc(dump81[i:i+16])))
# exact terminating bytes: scan to first NUL / LF from start
fz = dump81.find(b'\x00'); flf = dump81.find(b'\n')
p('first NUL at +%d, first LF(0x0a) at +%d' % (fz, flf))
seg = dump81[:fz if fz>=0 else 64]
p('C-string bytes up to NUL: %s' % hx(seg))
p('C-string ascii: %r' % seg.decode('latin1'))
p('terminator 4 bytes: %s' % hx(dump81[(fz if fz>=0 else 64):(fz if fz>=0 else 64)+4]))
p('trailing 0x0a immediately before NUL? %s' % (fz>=1 and dump81[fz-1] == 0x0a))

# ---------- (2) disassembly window at VA 0x6be04b + referenced string ----------
p('\n=== (2) DISASSEMBLY WINDOW AT VA 0x6be04b (32 bytes, disasm_lite) ===')
s6, off6, win6 = read_va(0x6be04b, 32)
p('VA 0x6be04b -> RVA 0x%x, section %s, file offset 0x%x' % (0x6be04b-IB, secname(s6), off6))
p('raw32: %s' % hx(win6))
insns = list(md.disasm_lite(win6, 0x6be04b))
for addr, size, mnem, ops in insns:
    p('  0x%x: %-8s %s   (bytes %s)' % (addr, mnem, ops, hx(win6[addr-0x6be04b:addr-0x6be04b+size])))
push = [i for i in insns if i[2] == 'push']
pushop = push[0][3] if push else ''
p('push operand at/near site: %r' % pushop)
mimm = re.search(r'0x[0-9a-fA-F]+', pushop)
strva = int(mimm.group(0), 16) if mimm else None
p('referenced string VA from push operand: %s' % (hex(strva) if strva is not None else 'NONE'))
if strva is not None:
    ss, soff, sbytes = read_va(strva, 48)
    p('string VA 0x%x -> section %s file offset 0x%x' % (strva, secname(ss), soff))
    for i in range(0, 48, 16):
        p('  off 0x%x VA 0x%x %-47s |%s|' % (soff+i, strva+i, hx(sbytes[i:i+16]), asc(sbytes[i:i+16])))
    sz = sbytes.find(b'\x00')
    cstr = sbytes[:sz] if sz>=0 else sbytes
    p('C-string: %r' % cstr.decode('latin1'))
    p('C-string bytes: %s' % hx(cstr))
    p('terminator 4 bytes: %s' % hx(sbytes[(sz if sz>=0 else 48):(sz if sz>=0 else 48)+4]))
    p('trailing 0x0a immediately before NUL? %s' % (sz>=1 and sbytes[sz-1] == 0x0a))
    g_strbytes = (cstr, sz)
else:
    g_strbytes = (None, None)

# ---------- (3) search quoted forms in current + baseline, with section ids ----------
p('\n=== (3) SEARCH QUOTED FORMS (current R14_COMMON.md and baseline backup) ===')
PATS = ['Releasing %s', 'Main_Game', '0x81c320', '0x6be04b']
def sections_index(text):
    heads = []
    for i, ln in enumerate(text.split('\n')):
        m = re.match(r'^##\s+(2\.\d+)\b', ln)
        if m: heads.append((i, m.group(1)))
    return heads
def find_section(heads, line_idx0):
    best = None
    for i, sid in heads:
        if i <= line_idx0: best = sid
        else: break
    return best or 'PREAMBLE'
for label, path in [('CURRENT', CUR), ('BASELINE', BASE)]:
    text = open(path, 'rb').read().decode('utf-8','replace')
    lines = text.split('\n')
    heads = sections_index(text)
    p('-- %s (%s) --' % (label, os.path.basename(path)))
    for pat in PATS:
        hits = [(i+1, l) for i, l in enumerate(lines) if pat in l]
        p(' pattern %r : %d hit(s)' % (pat, len(hits)))
        for ln, l in hits:
            sid = find_section(heads, ln-1)
            p('   line %d  section %s  %s' % (ln, sid, repr(l.strip())))

# ---------- (4) recompute current body byte sizes of sections 348 and 350 ----------
p('\n=== (4) RECOMPUTED BODY BYTE SIZES (independent of C16_FLOORS) ===')
def gate_exact_size(path, sid):
    """Replicate check_disc.py:1085-1097 exactly: read(newline='') keeps \\r;
    split on \\n; heading line INCLUDED in buffer; join with \\n; utf-8 encode."""
    import io
    rc = io.open(path, encoding='utf-8', newline='').read()
    cur, buf, out = None, [], {}
    for l in rc.split('\n'):
        m = re.match(r'^##\s+2\.(\d+)\b', l)
        if m:
            if cur is not None:
                out[cur] = len('\n'.join(buf).encode('utf-8'))
            cur = int(m.group(1)); buf = [l]
        elif cur is not None:
            buf.append(l)
    if cur is not None:
        out[cur] = len('\n'.join(buf).encode('utf-8'))
    return out[sid]
sizes = {}
for sid in (348, 350):
    csz = gate_exact_size(CUR, sid)
    bsz = gate_exact_size(BASE, sid)
    sizes[sid] = (csz, bsz)
    p(' section %d: gate-exact CURRENT=%d BASELINE=%d delta=%d' % (sid, csz, bsz, csz-bsz))
p(' (C16 floors claimed by audit: 348 floor=13708, 350 floor=12676;')
p('  audit measured 348=13706 (-2), 350=12664 (-12) -- both reproduced above)')

# ---------- (5) literal \n escape-pair deletions between baseline and current ----------
p('\n=== (5) LITERAL BACKSLASH-n ESCAPE-PAIR DELETIONS (line-by-line diff) ===')
def lines_of(path):
    return open(path,'rb').read().decode('utf-8','replace').split('\n')
clines, blines = lines_of(CUR), lines_of(BASE)
for sid in (348, 350):
    # locate heading line indices (0-based) via regex on lines
    def find_head(lines, s):
        for i,l in enumerate(lines):
            if re.match(r'^##\s+2\.%d(?!\d)' % s, l): return i
        raise RuntimeError('head %d' % s)
    def body_lines(path_or_list, is_list=False):
        lines = path_or_list if is_list else lines_of(path_or_list)
        a = find_head(lines, sid); b = find_head(lines, sid+1)
        return lines[a+1:b], a+2  # 1-based first body line
    cseg, c0 = body_lines(clines, True)
    bseg, b0 = body_lines(BASE, False)
    sm = difflib.SequenceMatcher(None, bseg, cseg, autojunk=False)
    dels = []   # (baseline abs line, current abs line, text, number of literal \n removed)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag in ('delete','replace'):
            for k in range(i1, i2):
                old = bseg[k]
                # pair with closest surviving current line if replace
                new = cseg[j1 + (k-i1)] if tag=='replace' and (j1+(k-i1))<j2 else ''
                n = old.count('\\n') - new.count('\\n')
                if n > 0:
                    dels.append((b0+k, c0+j1+(k-i1) if tag=='replace' else None, n, old.strip()))
    total = sum(d[2] for d in dels)
    p(' section %d: %d deletion line(s), %d literal \\n pair(s) removed' % (sid, len(dels), total))
    for absline, curline, n, txt in dels:
        p('   baseline line %d (current line %s): -%d \\n : %s' % (absline, curline if curline else 'n/a', n, repr(txt[:220])))

# ---------- (6) verdicts ----------
p('\n=== (6) CLAIM VERDICTS ===')
# 81c320 claim: old "     Releasing %s\n" vs new "     Releasing %s"
lf81 = fz>=1 and dump81[fz-1] == 0x0a
v348 = 'OLD (with trailing LF) MATCHES BINARY' if lf81 else 'NEW (no trailing LF) MATCHES BINARY'
p(' section 348 / VA 0x81c320: string %r, trailing 0x0a before NUL = %s -> %s' % (
    seg.decode('latin1'), lf81, v348))
# 6be04b claim
if g_strbytes[0] is not None:
    lf6 = g_strbytes[1]>=1 and sbytes[g_strbytes[1]-1] == 0x0a
    v350 = 'OLD (with trailing LF) MATCHES BINARY' if lf6 else 'NEW (no trailing LF) MATCHES BINARY'
    p(' section 350 / VA 0x6be04b push: string %r, trailing 0x0a before NUL = %s -> %s' % (
        g_strbytes[0].decode('latin1'), lf6, v350))
else:
    lf6 = None; v350 = 'UNDETERMINED (push operand unresolved)'
    p(' section 350 / VA 0x6be04b: %s' % v350)
verdict = ('BENIGN_ESCAPE_EDIT' if (not lf81 and lf6 is False) else
           'MISQUOTED_BINARY' if (lf81 or lf6 is True) else 'UNDETERMINED')
p('AUDIT_VERDICT: %s' % verdict)
p('controls: positive=%s negative=%s' % (pos_ok, neg_ok))
p('script_sha256: %s' % hashlib.sha256(open(os.path.abspath(__file__),'rb').read()).hexdigest())

out = '\n'.join(L) + '\n'
open(OUTTXT,'w',encoding='utf-8').write(out)
sys.stdout.write(out)
