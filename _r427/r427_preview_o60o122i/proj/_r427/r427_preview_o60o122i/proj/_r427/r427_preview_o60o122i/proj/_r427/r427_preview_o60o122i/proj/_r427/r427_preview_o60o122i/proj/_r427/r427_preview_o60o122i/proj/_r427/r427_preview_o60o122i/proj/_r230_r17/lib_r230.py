"""R230 shared helpers (fork of lib_r229). Bulk disasm: disasm_lite only."""
import bisect, pickle, pefile, capstone

BASE = '/home/t628/projects/ra2-campaign-forge'
PE_PATH = BASE + '/ra2bench/gamemd.exe'
_pe = pefile.PE(PE_PATH, fast_load=True)
DATA = _pe.__data__
IMAGEBASE = _pe.OPTIONAL_HEADER.ImageBase
SECS = [(s.Name.rstrip(b'\x00').decode(), s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData, s.VirtualAddress + IMAGEBASE) for s in _pe.sections]
FSIZE = len(DATA)

def sec_of(va):
    for n, sva, vs, raw, rs, base in SECS:
        if base <= va < base + max(vs, rs):
            return n
    return None

def off_of(va):
    for n, sva, vs, raw, rs, base in SECS:
        if base <= va < base + rs:
            return raw + (va - base)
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

TEXT = [s for s in SECS if s[0] == '.text'][0]
TEXT_VA0 = TEXT[5]
TEXT_VA1 = TEXT[5] + TEXT[4]
TEXT_VSZ_END = TEXT[5] + TEXT[2]
DATA_VA0 = [s for s in SECS if s[0] == '.data'][0][5]
DATA_VSZ_END = [s for s in SECS if s[0] == '.data'][0][5] + [s for s in SECS if s[0] == '.data'][0][2]

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = False

JCC = set('''jo jno js jns je jz jne jnz jb jnae jc jnb jae jnc jbe jna ja jnbe
jl jnge jge jnl jle jng jg jnle jp jpe jnp jpo jcxz jecxz'''.split())

def insn_at(va):
    b = bytes_at(va, 16)
    for a, sz, mn, op in md.disasm_lite(b, va, 1):
        return (a, sz, mn, op)
    return None

def _tgt(op):
    s = op.strip()
    if s.startswith('0x'):
        try:
            return int(s, 16)
        except ValueError:
            return None
    return None

def cfg(entry, limit=4000, stop_at=frozenset()):
    seen, work, guard = {}, [entry], 0
    while work and len(seen) < limit and guard < limit * 20:
        guard += 1
        a = work.pop()
        while True:
            if a in seen or a in stop_at or not in_image(a, 1):
                break
            i = insn_at(a)
            if i is None:
                break
            seen[a] = i
            _, sz, mn, op = i
            nxt = a + sz
            if mn.startswith('ret'):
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
            a = nxt
    return [seen[k] for k in sorted(seen)]

def extent(entry, limit=4000):
    ins = cfg(entry, limit)
    if not ins:
        return None
    return ins[0][0], ins[-1][0] + ins[-1][1], len(ins), ins

def fmt(i):
    a, sz, mn, op = i
    return '%08x  %-22s %s %s' % (a, bytes_at(a, sz).hex(), mn, op)

def load_endmap():
    return pickle.load(open(BASE + '/_r228_r17/endmap.pkl', 'rb'))

def e8_sites(lo, hi):
    """yield (site, target) for all E8 rel32 in [lo,hi)."""
    blob = bytes_at(lo, hi - lo)
    i = 0
    while True:
        j = blob.find(b'\xe8', i)
        if j < 0 or j + 5 > len(blob):
            return
        rel = int.from_bytes(blob[j + 1:j + 5], 'little', signed=True)
        yield (lo + j, lo + j + 5 + rel)
        i = j + 1
