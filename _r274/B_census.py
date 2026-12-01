#!/usr/bin/env python3
# R274-B: detour ref census + XYR.dll host-memory analysis
# All output is plain text, no backticks.
import hashlib, struct, sys, re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = '/home/t628/projects/ra2-campaign-forge'
GAME = ROOT + '/ra2bench/gamemd.exe'
XYR  = ROOT + '/ra2bench/XYR.dll'
OUT  = ROOT + '/_r274/B_'

gd = open(GAME, 'rb').read()
xd = open(XYR, 'rb').read()
gpe = pefile.PE(data=gd, fast_load=False)
xpe = pefile.PE(data=xd, fast_load=False)
GIB = gpe.OPTIONAL_HEADER.ImageBase
XIB = xpe.OPTIONAL_HEADER.ImageBase

fh = open(OUT + ' evidence.txt', 'w')
def P(*a):
    s = ' '.join(str(x) for x in a)
    fh.write(s + '\n')
    print(s)

P('===== R274-B EVIDENCE =====')
P('gamemd.exe sha256', hashlib.sha256(gd).hexdigest(), 'size', len(gd))
P('XYR.dll    sha256', hashlib.sha256(xd).hexdigest(), 'size', len(xd))
P('gamemd ImageBase', hex(GIB), 'XYR ImageBase', hex(XIB))

# ---------- section tables ----------
P()
P('=== SECTION TABLES ===')
P('--- gamemd.exe ---')
gsecs = []
for s in gpe.sections:
    nm = s.Name.decode('latin1').rstrip('\0')
    va = GIB + s.VirtualAddress
    vs = s.Misc_VirtualSize
    rs = s.SizeOfRawData
    pr = s.PointerToRawData
    gsecs.append((nm, s.VirtualAddress, va, va + vs, pr, rs))
    P('  %-8s RVA %#08x..%#08x VA %#010x..%#010x vsz %#08x rsz %#08x rawoff %#08x ch %#08x' %
      (nm, s.VirtualAddress, s.VirtualAddress + vs, va, va + vs, vs, rs, pr, s.Characteristics))
P('--- XYR.dll ---')
xsecs = []
for s in xpe.sections:
    nm = s.Name.decode('latin1').rstrip('\0')
    va = XIB + s.VirtualAddress
    vs = s.Misc_VirtualSize
    rs = s.SizeOfRawData
    pr = s.PointerToRawData
    xsecs.append((nm, s.VirtualAddress, va, va + vs, pr, rs))
    P('  %-8s RVA %#08x..%#08x VA %#010x..%#010x vsz %#08x rsz %##x rsz %#08x rawoff %#08x ch %#08x' %
      (nm, s.VirtualAddress, s.VirtualAddress + vs, va, va + vs, vs, rs, pr, s.Characteristics)) if False else \
      P('  %-8s RVA %#08x..%#08x VA %#010x..%#010x vsz %#08x rsz %#08x rawoff %#08x ch %#08x' %
        (nm, s.VirtualAddress, s.VirtualAddress + vs, va, va + vs, vs, rs, pr, s.Characteristics))

def sec_of_rva(rva):
    for nm, rv, v0, v1, pr, rs in gsecs:
        if rv <= rva < rv + rs:
            return nm
    return 'OUTSIDE_RAW'

# ---------- EVIDENCE 1: full-image 4-byte-aligned dword census ----------
P()
P('=== EVIDENCE 1: gamemd.exe full-image 4-byte-aligned dword census ===')
P('scope: for each section, raw bytes [PointerToRawData, +SizeOfRawData) in 4-byte-aligned steps from section RVA.')
targets = [
    ('0xb93000 detour_manifest VA/RVA', 0x00b93000),
    ('0x793758 xyr FT slot RVA',        0x00793758),
    ('0x40b93758 xyr FT slot VA',       0x40b93758),
    ('0x793d68 xyr.dll name RVA',       0x00793d68),
    ('0x40b93d68 xyr.dll name VA',      0x40b93d68),
    ('0x793148 xyr OFT RVA',            0x00793148),
    ('0x40b93148 xyr OFT VA',           0x40b93148),
    ('0x7955c0 DD[1]',                  0x007955c0),
    ('0x80f0e0 orig import-table shadow', 0x0080f0e0),
    ('0x3e10d0 KERNEL32 IAT',           0x003e10d0),
]
res1 = {}
for name, val in targets:
    pat = struct.pack('<I', val)
    hits = []
    for nm, rv, v0, v1, pr, rs in gsecs:
        if rs < 4: continue
        base = gd[pr:pr + rs]
        # section-relative 4-byte alignment: RVA multiples of 4
        start = (4 - (rv % 4)) % 4
        for i in range(start, len(base) - 3, 4):
            if base[i] == pat[0] and base[i+1] == pat[1] and base[i+2] == pat[2] and base[i+3] == pat[3]:
                hits.append((rv + i, nm))
    res1[val] = hits
    P('  %-40s count=%d' % (name, len(hits)))
    for rva, sn in hits:
        P('      RVA %#08x  section %s' % (rva, sn))

# ---------- EVIDENCE 2: .text imm32 range scan ----------
P()
P('=== EVIDENCE 2: .text 4-byte-aligned imm32 range scan ===')
P('scope: .text RVA 0x1000..0x3e138d (VA 0x401000..0x7e038d), 4-byte-aligned steps, bytes form XX XX 00 00 (high 16 bits == 0).')
text_sec = next((s for s in gsecs if s[0] == '.text'), None)
t_rv = text_sec[1]; t_rs = text_sec[5]; t_pr = text_sec[4]
tb = gd[t_pr:t_pr + t_rs]
start = (4 - (t_rv % 4)) % 4
ranges = [
    ('detour VA/RVA range 0x00b93000..0x00b95718', 0x00b93000, 0x00b95718),
    ('negative control 0x00c00000..0x00c02718', 0x00c00000, 0x00c02718),
    ('negative control 0x00a00000..0x00a02718', 0x00a00000, 0x00a02718),
]
res2 = {}
for label, lo, hi in ranges:
    hits = []
    for i in range(start, len(tb) - 3, 4):
        if tb[i+2] == 0 and tb[i+3] == 0:
            v = tb[i] | (tb[i+1] << 8)
            if lo <= v <= hi:
                hits.append((t_rv + i, v))
    res2[label] = hits
    P('  %-50s count=%d' % (label, len(hits)))
    for rva, v in hits:
        P('      RVA %#08x VA %#010x imm32 %#010x' % (rva, GIB + rva, v))

# ---------- helpers for XYR disassembly ----------
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)

def xoff(va):
    rva = va - XIB
    for nm, rv, v0, v1, pr, rs in xsecs:
        if rv <= rva < rv + rs:
            return pr + (rva - rv)
    return None

def xdisasm(va, nbytes, maxins=200):
    off = xoff(va)
    if off is None:
        return []
    out = []
    for a, sz, m, o in md_lite.disasm_lite(xd[off:off + nbytes], va):
        out.append((a, sz, m, o))
        if len(out) >= maxins: break
    return out

# IAT slot -> symbol map
slot = {}
for m in xpe.DIRECTORY_ENTRY_IMPORT:
    dll = m.dll.decode('latin1')
    for imp in m.imports:
        if imp.name:
            slot[imp.address] = (dll, imp.name.decode('latin1'))
        else:
            slot[imp.address] = (dll, 'ord%d' % imp.ordinal)

# ---------- EVIDENCE 3: XYR VirtualProtect / VirtualAlloc sites ----------
P()
P('=== EVIDENCE 3: XYR.dll VirtualProtect/VirtualAlloc site analysis ===')
VP_SITES = [0x10024c57, 0x10024e0e, 0x100251dc, 0x100252a9, 0x100256ef,
            0x10026063, 0x10026085, 0x100260ea, 0x1002612a, 0x10026156, 0x10026172]
VA_SITES = [0x10024319, 0x100243e4]
ALL_SITES = [(a, 'VirtualProtect') for a in VP_SITES] + [(a, 'VirtualAlloc') for a in VA_SITES]

# identify the IAT slots for VirtualProtect / VirtualAlloc / VirtualFree etc.
for k, v in sorted(slot.items()):
    if v[1] in ('VirtualProtect', 'VirtualAlloc', 'VirtualFree', 'GetProcAddress', 'LoadLibraryA', 'LoadLibraryW', 'GetModuleHandleA', 'GetModuleHandleW'):
        P('  IAT slot %#010x -> %s!%s' % (k, v[0], v[1]))

# write detailed disassembly to separate file
dfh = open(OUT + ' B_sites_disasm.txt', 'w')
def D(*a):
    s = ' '.join(str(x) for x in a)
    dfh.write(s + '\n')

D('=== XYR.dll 13 memory-permission/allocation sites: 48 bytes before + 48 bytes after ===')
for site, kind in ALL_SITES:
    D()
    D('--- site %#010x (%s) ---' % (site, kind))
    ins = xdisasm(site, 96, 200)
    for a, sz, m, o in ins:
        # find index of site
        marker = ''
        if a <= site < a + sz:
            marker = '  <<<< CALL SITE (' + kind + ')'
        D('  %#010x %-6s %-8s %s%s' % (a, xd[xoff(a):xoff(a)+sz].hex(), m, o, marker))
    # IAT form check
    off = xoff(site)
    raw = xd[off:off + 6]
    D('  raw@site: %s' % raw.hex())
    form = 'UNKNOWN'
    if len(raw) >= 6 and raw[0] == 0xff and raw[1] in (0x15, 0x25):
        target = struct.unpack_from('<I', raw, 2)[0]
        form = 'ff %02x [%#010x] -> %s' % (raw[1], target, slot.get(target, ('UNKNOWN', 'UNKNOWN')))
    D('  call form: %s' % form)
dfh.close()

# Per-site argument provenance: look backwards up to 48 bytes for push reg / push imm / mov reg
P()
P('--- per-site argument provenance (scan 48 bytes backwards for push/mov reg,imm) ---')
for site, kind in ALL_SITES:
    D2 = []
    ins = xdisasm(site - 48, 48, 200)
    for a, sz, m, o in ins:
        if m in ('push', 'mov', 'lea', 'xor', 'add', 'sub', 'and'):
            D2.append('%#010x %s %s' % (a, m, o))
    P('  site %#010x %-14s' % (site, kind))
    for line in D2[-8:]:
        P('      ' + line)
    # Determine whether any immediate in pushed args is inside module image
    imms = []
    for a, sz, m, o in ins:
        if m == 'push':
            mm = re.fullmatch(r'(0x[0-9a-fA-F]+)', o)
            if mm:
                imms.append(int(mm.group(1), 16))
    inside = [hex(v) for v in imms if 0x10000000 <= v <= 0x10056000]
    P('      push-immediate values inside module image 0x10000000..0x10056000: %s' % (inside if inside else 'NONE'))

# ---------- EVIDENCE 4: GetProcAddress sites ----------
P()
P('=== EVIDENCE 4: XYR.dll GetProcAddress sites ===')
GPA_SITES = [0x1002a6bf, 0x1002a794, 0x1002baed, 0x10030060, 0x100365db,
             0x1003879e, 0x100387ba, 0x100387ce]

# collect candidate ASCII strings from .rdata with their VA
def ascii_strings(sec, minlen=4):
    nm, rv, v0, v1, pr, rs = sec
    data = xd[pr:pr + rs]
    for m in re.finditer(rb'[\x20-\x7e]{%d,}' % minlen, data):
        yield (v0 + (rv - rv) + m.start() + (XIB - XIB) + 0, m.group().decode('latin1'))
        # VA = XIB + rv + offset; v0 already = XIB+rv

rdata = next(s for s in xsecs if s[0] == '.rdata')
strs = []
nm, rv, v0, v1, pr, rs = rdata
data = xd[pr:pr + rs]
for m in re.finditer(rb'[\x20-\x7e]{4,}', data):
    va = v0 + m.start()
    strs.append((va, m.group().decode('latin1')))
strs.sort()

def read_cstr(va):
    off = xoff(va)
    if off is None: return None
    end = xd.find(b'\0', off, off + 256)
    if end < 0: return None
    return xd[off:end].decode('latin1')

CRT_NAMES = {
    'RoInitialize','RoUninitialize','CorExitProcess','FlsAlloc','FlsFree',
    'FlsGetValue','FlsSetValue','InitializeCriticalSectionEx','CreateEventExW',
    'CreateSemaphoreExW','SetThreadStackGuarantee','CreateFile2','MessageBoxW',
    'GetProcAddress','LoadLibraryA','LoadLibraryW',
}
gfh = open(OUT + ' B_gpa_disasm.txt', 'w')
def G(*a):
    s = ' '.join(str(x) for x in a)
    gfh.write(s + '\n')

for site in GPA_SITES:
    G()
    G('--- GetProcAddress site %#010x ---' % site)
    ins = xdisasm(site - 64, 128, 200)
    for a, sz, m, o in ins:
        mk = '  <<<< SITE' if a <= site < a + sz else ''
        G('  %#010x %-6s %-8s %s%s' % (a, xd[xoff(a):xoff(a)+sz].hex(), m, o, mk))

    # scan backwards 64 bytes for push <VA in .rdata> that resolves to a C string
    cands = []
    for a, sz, m, o in ins:
        if a >= site: break
        mm = re.fullmatch(r'(0x[0-9a-fA-F]+)', o)
        if m == 'push' and mm:
            v = int(mm.group(1), 16)
            s = read_cstr(v)
            if s and len(s) >= 3 and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', s):
                cands.append((a, v, s))
        if m == 'mov' and '[' in o and mm:
            pass
    # also scan forward through site for push with string VA
    for a, sz, m, o in xdisasm(site - 16, 48, 200):
        mm = re.fullmatch(r'(0x[0-9a-fA-F]+)', o)
        if m == 'push' and mm:
            v = int(mm.group(1), 16)
            s = read_cstr(v)
            if s and len(s) >= 3 and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', s):
                if (a, v, s) not in cands:
                    cands.append((a, v, s))

    P('  site %#010x' % site)
    if cands:
        for a, v, s in cands:
            P('      candidate function name pushed at %#010x: VA %#010x -> %s' % (a, v, s))
    else:
        # show backwards pushes for manual inspection
        pushes = [(hex(a), m, o) for a, sz, m, o in ins if a < site and m == 'push']
        P('      no literal C-string push found; nearby pushes: %s' % pushes[:8])
    # module handle source
    modsrc = []
    for a, sz, m, o in ins:
        if a >= site: break
        if m in ('push', 'mov', 'call') and any(k in o for k in ('GetModuleHandle', 'LoadLibrary', 'eax', 'ebx', 'esi', 'edi')):
            modsrc.append('%#010x %s %s' % (a, m, o))
    P('      module-handle-related instructions nearby: %s' % modsrc[-6:])
gfh.close()

# CRT-name census across XYR .rdata
P()
P('--- CRT API-set name occurrences in XYR.dll ---')
for name in sorted(CRT_NAMES):
    hits = []
    pat = name.encode() + b'\0'
    off = 0
    while True:
        i = xd.find(pat, off)
        if i < 0: break
        rva = xpe.get_rva_from_offset(i)
        if rva is not None:
            hits.append(hex(XIB + rva))
        off = i + 1
    if hits:
        P('  %-28s %d occurrence(s): %s' % (name, len(hits), ','.join(hits[:8])))

fh.close()
print()
print('OUTPUT FILES:')
for suffix in [' evidence.txt', ' B_sites_disasm.txt', ' B_gpa_disasm.txt']:
    import os
    p = OUT + suffix
    print('  ', p, os.path.getsize(p), 'bytes')
