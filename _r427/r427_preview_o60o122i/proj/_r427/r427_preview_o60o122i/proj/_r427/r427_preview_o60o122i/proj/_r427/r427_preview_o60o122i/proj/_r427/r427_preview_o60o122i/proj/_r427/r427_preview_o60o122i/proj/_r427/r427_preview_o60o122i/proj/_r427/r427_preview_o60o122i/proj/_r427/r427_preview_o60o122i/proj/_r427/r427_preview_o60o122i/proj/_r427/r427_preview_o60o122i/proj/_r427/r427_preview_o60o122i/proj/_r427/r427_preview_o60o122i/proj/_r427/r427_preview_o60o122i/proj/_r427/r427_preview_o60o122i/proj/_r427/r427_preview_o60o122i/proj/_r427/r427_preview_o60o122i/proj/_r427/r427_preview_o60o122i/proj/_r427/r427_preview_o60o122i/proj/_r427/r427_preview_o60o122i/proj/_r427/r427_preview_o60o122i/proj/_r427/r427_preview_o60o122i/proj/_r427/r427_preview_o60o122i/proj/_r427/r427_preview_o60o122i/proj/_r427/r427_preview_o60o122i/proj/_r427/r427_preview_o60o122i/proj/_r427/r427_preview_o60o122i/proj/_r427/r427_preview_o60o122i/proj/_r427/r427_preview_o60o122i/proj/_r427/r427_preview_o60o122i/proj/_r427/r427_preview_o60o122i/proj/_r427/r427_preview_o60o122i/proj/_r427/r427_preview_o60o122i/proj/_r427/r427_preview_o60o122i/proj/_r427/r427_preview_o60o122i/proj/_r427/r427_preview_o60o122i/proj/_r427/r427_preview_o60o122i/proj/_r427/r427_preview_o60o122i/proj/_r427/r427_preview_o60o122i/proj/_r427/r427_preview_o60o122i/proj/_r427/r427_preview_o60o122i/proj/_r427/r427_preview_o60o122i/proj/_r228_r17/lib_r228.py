"""R228 shared PE/capstone helpers. No detail=True on bulk scans."""
import re, pefile, capstone

PE_PATH = 'ra2bench/gamemd.exe'
_pe = pefile.PE(PE_PATH, fast_load=True)
DATA = _pe.__data__
IMAGEBASE = _pe.OPTIONAL_HEADER.ImageBase
SECS = [(s.Name.rstrip(b'\x00').decode(), s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in _pe.sections]
FSIZE = len(DATA)


def sec_of(va):
    rva = va - IMAGEBASE
    for n, sva, vs, raw, rs in SECS:
        if sva <= rva < sva + max(vs, rs):
            return n
    return None


def off_of(va):
    """file offset, or None when VA is outside raw image (BSS)."""
    rva = va - IMAGEBASE
    for n, sva, vs, raw, rs in SECS:
        if sva <= rva < sva + rs:
            return raw + (rva - sva)
    return None


def in_image(va, n=1):
    o = off_of(va)
    return o is not None and o + n <= FSIZE


def bytes_at(va, n):
    o = off_of(va)
    if o is None or o + n > FSIZE:
        return b''
    return DATA[o:o + n]


def dword(va):
    b = bytes_at(va, 4)
    return int.from_bytes(b, 'little') if len(b) == 4 else None


def u16(va):
    b = bytes_at(va, 2)
    return int.from_bytes(b, 'little') if len(b) == 2 else None


def u8(va):
    b = bytes_at(va, 1)
    return b[0] if b else None


def cstr(va, maxlen=96):
    o = off_of(va)
    if o is None:
        return None
    e = DATA.find(b'\x00', o, o + maxlen)
    if e < 0:
        return None
    return DATA[o:e]


TEXT = next(s for s in SECS if s[0] == '.text')
TEXT_VA0 = TEXT[1] + IMAGEBASE
TEXT_VA1 = TEXT[1] + TEXT[4] + IMAGEBASE   # raw end (SizeOfRawData, idx 4)
TEXT_VSZ_END = TEXT[1] + TEXT[2] + IMAGEBASE

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = False

CALLERS = {}


def dis(va, n, maxlen=4096):
    """disassemble n instructions from va using bytes slice (lite)."""
    b = bytes_at(va, min(maxlen, 15 * n + 32))
    out = []
    for i in md.disasm_lite(b, va):
        out.append(i)
        if len(out) >= n:
            break
    return out


def body(va, maxaddr, maxinsn=4000):
    """linear disasm from va up to maxaddr (exclusive) using lite."""
    b = bytes_at(va, maxaddr - va)
    out = []
    for i in md.disasm_lite(b, va):
        out.append(i)
        if len(out) >= maxinsn:
            break
    return out


def one(va):
    """single instruction with detail (safe: only for hit addresses)."""
    md2 = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md2.detail = True
    b = bytes_at(va, 16)
    for i in md2.disasm(b, va):
        return i
    return None


def fmt(i):
    a, sz, mn, op = i
    return '%08x  %-24s %s %s' % (a, bytes_at(a, sz).hex(), mn, op)


def e8_targets(blob, base):
    """yield (site, target) for E8 rel32 in blob located at base."""
    i = 0
    n = len(blob)
    while True:
        j = blob.find(b'\xe8', i)
        if j < 0 or j + 5 > n:
            return
        rel = int.from_bytes(blob[j + 1:j + 5], 'little', signed=True)
        yield (base + j, base + j + 5 + rel)
        i = j + 1


def build_endmap(lo, hi, chunk=0x10000):
    """streaming disasm_lite sweep -> endmap {end_va: start_va} and count.

    capstone stops at the first undecodable byte, so on a stall we advance one
    byte and resync (same convention as the R225/R226 sweeps).
    """
    ends = {}
    cnt = 0
    cur = lo
    while cur < hi:
        nxt = min(cur + chunk, hi)
        b = bytes_at(cur, nxt - cur)
        if not b:
            break
        pos = 0
        while pos < len(b):
            base = cur + pos
            moved = False
            for a, sz, mn, op in md.disasm_lite(b[pos:], base):
                ends[a + sz] = a
                cnt += 1
                last = a + sz
                pos = last - cur
                moved = True
            if not moved or pos >= len(b):
                if not moved:
                    pos += 1
                if moved and pos >= len(b):
                    break
        cur = nxt
    return ends, cnt


# ---- R228 additions: CFG reachability + function extent ----
import bisect

_md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
_md_lite.detail = False

JCC = set('''jo jno js jns je jz jne jnz jb jnae jc jnb jae jnc jbe jna ja jnbe
jl jnge jge jnl jle jng jg jnle jp jpe jnp jpo jcxz jecxz'''.split())


def insn_at(va):
    b = bytes_at(va, 16)
    for a, sz, mn, op in _md_lite.disasm_lite(b, va, 1):
        return (a, sz, mn, op)
    return None


def _tgt(op):
    """direct branch target from op_str like '0x7d73b2' or 'eax'."""
    s = op.strip()
    if s.startswith('0x'):
        return int(s, 16)
    return None


def cfg(entry, limit=4000, stop_at=frozenset()):
    """CFG-reachable instruction list (sorted) from entry. Follows jcc both
    ways, jmp target, call fallthrough, ret ends block. Never detail=True."""
    seen = {}
    work = [entry]
    guard = 0
    while work and len(seen) < limit and guard < limit * 20:
        guard += 1
        a = work.pop()
        while True:
            if a in seen or a in stop_at:
                break
            if not in_image(a, 1):
                break
            i = insn_at(a)
            if i is None:
                break
            seen[a] = i
            _, sz, mn, op = i
            nxt = a + sz
            if mn == 'ret' or mn.startswith('ret'):
                break
            if mn in JCC:
                t = _tgt(op)
                if t is not None:
                    work.append(t)
                a = nxt
                continue
            if mn == 'jmp':
                t = _tgt(op)
                if t is not None:
                    a = t
                    continue
                break
            if mn == 'call':
                pass
            a = nxt
    return [seen[k] for k in sorted(seen)]


def extent(entry, limit=4000):
    ins = cfg(entry, limit)
    if not ins:
        return None
    a, sz, mn, op = ins[-1]
    return ins[0][0], ins[-1][0] + ins[-1][1], ins


def rets(ins):
    return [a for a, sz, mn, op in ins if mn == 'ret']


def calls(ins):
    return [(a, mn, op) for a, sz, mn, op in ins if mn.startswith('call')]


def jccs(ins):
    return [(a, mn, op) for a, sz, mn, op in ins if mn in JCC]


def global_refs(ins, lo=0x800000, hi=0x1000000):
    """dword/word/byte memory operands that look like absolute globals."""
    out = []
    for a, sz, mn, op in ins:
        i = 0
        s = op
        while True:
            j = s.find('[0x', i)
            if j < 0:
                break
            k = s.find(']', j)
            inner = s[j + 1:k]
            # bare absolute address (possibly with +/- const)
            body = inner.strip()
            if body.startswith('0x') and (' ' not in body) and ('+' not in body) and ('-' not in body):
                v = int(body, 16)
                if lo <= v <= hi:
                    out.append((a, mn, op, v))
            i = k
    return out
