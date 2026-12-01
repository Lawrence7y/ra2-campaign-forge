#!/usr/bin/env python3
# R274-B FINAL: consolidated, corrected evidence generation.
import hashlib, struct, sys, re, os
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = '/home/t628/projects/ra2-campaign-forge'
GAME = ROOT + '/ra2bench/gamemd.exe'
XYR  = ROOT + '/ra2bench/XYR.dll'
OUT  = ROOT + '/_r274/'

gd = open(GAME, 'rb').read()
xd = open(XYR, 'rb').read()
gpe = pefile.PE(data=gd, fast_load=False)
xpe = pefile.PE(data=xd, fast_load=False)
GIB = gpe.OPTIONAL_HEADER.ImageBase
XIB = xpe.OPTIONAL_HEADER.ImageBase

f = open(OUT + 'B_FINAL_EVIDENCE.txt', 'w')
def P(*a):
    s = ' '.join(str(x) for x in a)
    f.write(s + '\n')
    print(s)

P('===== R274-B FINAL EVIDENCE =====')
P('gamemd.exe sha256', hashlib.sha256(gd).hexdigest(), 'size', len(gd))
P('XYR.dll    sha256', hashlib.sha256(xd).hexdigest(), 'size', len(xd))

# sections
gsecs = []
for s in gpe.sections:
    nm = s.Name.decode('latin1').rstrip('\0')
    gsecs.append((nm, s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize,
                  s.PointerToRawData, s.SizeOfRawData, s.Characteristics))
xsecs = []
for s in xpe.sections:
    nm = s.Name.decode('latin1').rstrip('\0')
    xsecs.append((nm, s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize,
                  s.PointerToRawData, s.SizeOfRawData, s.Characteristics))

def sec_of_rva(rva):
    for nm, rv, vend, pr, rs, ch in gsecs:
        if rv <= rva < rv + rs:
            return nm
    return 'OUTSIDE_RAW'

# ---------- EVIDENCE 1 corrected: aligned + byte-exact dword census ----------
P()
P('=== EVIDENCE 1 (CORRECTED): full-image dword census ===')
P('Aligned = 4-byte-aligned relative to section RVA. ByteExact = every byte offset (no alignment filter).')
P('Hits shown as RVA (section). Newly discovered unaligned hits explicitly marked.')
targets = [
    (0x00b93000, '0xb93000 detour manifest VA/RVA'),
    (0x00793758, '0x793758 xyr FT slot RVA'),
    (0x40b93758, '0x40b93758 xyr FT slot VA'),
    (0x00793d68, '0x793d68 xyr.dll name RVA'),
    (0x40b93d68, '0x40b93d68 xyr.dll name VA'),
    (0x00793148, '0x793148 xyr OFT RVA'),
    (0x40b93148, '0x40b93148 xyr OFT VA'),
    (0x007955c0, '0x7955c0 DD[1] (points into import descriptor table)'),
    (0x0080f0e0, '0x80f0e0 orig import table shadow'),
    (0x003e10d0, '0x3e10d0 KERNEL32 IAT'),
]
for val, name in targets:
    pat = struct.pack('<I', val)
    aligned = []
    byteexact = []
    for nm, rv, vend, pr, rs, ch in gsecs:
        for i in range(0, rs - 3):
            if gd[pr+i:pr+i+4] == pat:
                h = (rv + i, nm)
                byteexact.append(h)
                if (rv + i) % 4 == 0:
                    aligned.append(h)
    P('  %-52s aligned=%d byteexact=%d' % (name, len(aligned), len(byteexact)))
    for rva, sn in byteexact:
        note = '' if rva % 4 == 0 else '  [UNALIGNED]'
        P('      RVA %#08x section %-7s%s' % (rva, sn, note))

# ---------- EVIDENCE 2: .text imm32 range scan ----------
P()
P('=== EVIDENCE 2: .text 4-byte-aligned imm32 range scan ===')
P('scope: .text RVA 0x1000..0x3e138d, 4-byte-aligned steps, bytes form XX XX 00 00')
tsec = next(s for s in gsecs if s[0] == '.text')
t_rv, t_pr, t_rs = tsec[1], tsec[3], tsec[4]
tb = gd[t_pr:t_pr + t_rs]
start = (4 - (t_rv % 4)) % 4
for label, lo, hi in [
    ('detour range 0x00b93000..0x00b95718', 0x00b93000, 0x00b95718),
    ('negative control 0x00c00000..0x00c02718', 0x00c00000, 0x00c02718),
    ('negative control 0x00a00000..0x00a02718', 0x00a00000, 0x00a02718),
]:
    hits = []
    for i in range(start, len(tb) - 3, 4):
        if tb[i+2] == 0 and tb[i+3] == 0:
            v = tb[i] | (tb[i+1] << 8)
            if lo <= v <= hi:
                hits.append((t_rv + i, v))
    P('  %-46s count=%d %s' % (label, len(hits), [hex(x[0]) for x in hits[:12]]))

# ---------- XYR helpers ----------
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = False
def xoff(va):
    rva = va - XIB
    for nm, rv, vend, pr, rs, ch in xsecs:
        if rv <= rva < rv + rs:
            return pr + (rva - rv)
    return None

def xdis(va, nb, maxins=300):
    o = xoff(va)
    if o is None: return []
    out = []
    for a, sz, m, ops in md.disasm_lite(xd[o:o+nb], va):
        out.append((a, sz, m, ops))
        if len(out) >= maxins: break
    return out

slot = {}
for m in xpe.DIRECTORY_ENTRY_IMPORT:
    for imp in m.imports:
        slot[imp.address] = (m.dll.decode('latin1'), imp.name.decode('latin1') if imp.name else 'ord%d' % imp.ordinal)

# ---------- EVIDENCE 3: 13 sites ----------
P()
P('=== EVIDENCE 3: XYR VirtualProtect / VirtualAlloc 13 sites ===')
VP = [0x10024c57, 0x10024e0e, 0x100251dc, 0x100252a9, 0x100256ef,
      0x10026063, 0x10026085, 0x100260ea, 0x1002612a, 0x10026156, 0x10026172]
VA = [0x10024319, 0x100243e4]
SITES = [(a, 'VirtualProtect') for a in VP] + [(a, 'VirtualAlloc') for a in VA]

dfh = open(OUT + 'B_sites_disasm.txt', 'w')
def D(*a): dfh.write(' '.join(str(x) for x in a) + '\n')
D('XYR.dll 13 sites: 48 bytes before/after; call form and arg provenance')

for site, kind in SITES:
    off = xoff(site)
    raw = xd[off:off+6]
    form = 'UNKNOWN'
    if raw[0] == 0xff and raw[1] == 0x15:
        tgt = struct.unpack_from('<I', raw, 2)[0]
        form = 'call dword ptr [%#010x] -> %s!%s' % (tgt, slot.get(tgt, ('?', '?'))[0], slot.get(tgt, ('?', '?'))[1])
    ins = xdis(site - 48, 96)
    pushes = []
    for a, sz, m, ops in ins:
        if m == 'push':
            pushes.append('%#010x: %s' % (a, ops))
    # last 4 pushes (cdecl push order: arg4,arg3,arg2,arg1)
    P('  %#010x %-14s form=%s' % (site, kind, form))
    P('      last 4 pushes: %s' % ' | '.join(pushes[-4:]))
    D()
    D('--- site %#010x (%s) ---' % (site, kind))
    D('  call form: %s' % form)
    D('  raw@site: %s' % raw.hex())
    for a, sz, m, ops in ins:
        mk = ' <<<< SITE' if a <= site < a+sz else ''
        D('  %#010x %-6s %-8s %s%s' % (a, xd[xoff(a):xoff(a)+sz].hex(), m, ops, mk))
dfh.close()

# ---------- EVIDENCE 4: GetProcAddress sites ----------
P()
P('=== EVIDENCE 4: XYR GetProcAddress sites (module handle + function name) ===')
GPA = [0x1002a6bf, 0x1002a794, 0x1002baed, 0x10030060, 0x100365db,
       0x1003879e, 0x100387ba, 0x100387ce]

def read_cstr(va):
    o = xoff(va)
    if o is None: return None
    e = xd.find(b'\0', o, o+256)
    if e < 0: return None
    return xd[o:e].decode('latin1')

gfh = open(OUT + 'B_gpa_disasm.txt', 'w')
def G(*a): gfh.write(' '.join(str(x) for x in a) + '\n')

CRT = {'RoInitialize','RoUninitialize','CorExitProcess','FlsAlloc','FlsFree',
       'FlsGetValue','FlsSetValue','InitializeCriticalSectionEx','CreateEventExW',
       'CreateSemaphoreExW','SetThreadStackGuarantee','CreateFile2','MessageBoxW'}

for site in GPA:
    ins = xdis(site - 64, 128)
    names = []
    for a, sz, m, ops in ins:
        if m == 'push' and re.fullmatch(r'0x[0-9a-fA-F]+', ops):
            v = int(ops, 16)
            s = read_cstr(v)
            if s and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{2,}', s):
                names.append((a, s))
    # dedupe by name, keep first push before site
    uniq = []
    for a, s in names:
        if s not in [x[1] for x in uniq]: uniq.append((a, s))
    # module handle: look backwards for GetModuleHandleW/LoadLibraryExW IAT loads or pushes of hModule
    mods = []
    for a, sz, m, ops in ins:
        if a >= site: break
        if m == 'call' and '0x1003f0c0' in ops: mods.append('%#010x GetModuleHandleW IAT call' % a)
        if m == 'call' and '0x1003f0c8' in ops: mods.append('%#010x LoadLibraryExW IAT call' % a)
        if m == 'push' and ('[esi]' in ops or ops in ('esi','edi','ebx')) and a > site-24:
            mods.append('%#010x push %s (possible hModule)' % (a, ops))
    is_crt = any(s in CRT for _, s in uniq)
    P('  site %#010x' % site)
    P('      names_pushed: %s' % ', '.join('%s@%#010x' % (s, a) for a, s in uniq))
    P('      CRT API-set candidate: %s' % ('YES' if is_crt else 'NO'))
    P('      module-handle evidence: %s' % ('; '.join(mods) if mods else 'none within -64 bytes'))
    G()
    G('--- site %#010x ---' % site)
    for a, sz, m, ops in ins:
        mk = ' <<<< SITE' if a <= site < a+sz else ''
        G('  %#010x %-6s %-8s %s%s' % (a, xd[xoff(a):xoff(a)+sz].hex(), m, ops, mk))
gfh.close()

f.close()
print()
print('FILES:')
for p in sorted(os.listdir(OUT)):
    if p.startswith('B_'):
        print('  ', OUT + p, os.path.getsize(OUT + p), 'bytes')
