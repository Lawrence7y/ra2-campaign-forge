#!/usr/bin/env python3
# R274-B FINAL v2: correct instruction boundaries + precise GetProcAddress provenance.
import hashlib, struct, re, os
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = '/home/t628/projects/ra2-campaign-forge'
gd = open(ROOT + '/ra2bench/gamemd.exe', 'rb').read()
xd = open(ROOT + '/ra2bench/XYR.dll', 'rb').read()
gpe = pefile.PE(data=gd, fast_load=False)
xpe = pefile.PE(data=xd, fast_load=False)
GIB, XIB = gpe.OPTIONAL_HEADER.ImageBase, xpe.OPTIONAL_HEADER.ImageBase
OUT = ROOT + '/_r274/'

f = open(OUT + 'B_FINAL_EVIDENCE.txt', 'w')
def P(*a):
    s = ' '.join(str(x) for x in a); f.write(s + '\n'); print(s)

P('===== R274-B FINAL EVIDENCE v2 =====')
P('gamemd.exe sha256', hashlib.sha256(gd).hexdigest(), 'size', len(gd))
P('XYR.dll    sha256', hashlib.sha256(xd).hexdigest(), 'size', len(xd))

gsecs = [(s.Name.decode('latin1').rstrip('\0'), s.VirtualAddress,
          s.VirtualAddress + s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData, s.Characteristics)
         for s in gpe.sections]
xsecs = [(s.Name.decode('latin1').rstrip('\0'), s.VirtualAddress,
          s.VirtualAddress + s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData, s.Characteristics)
         for s in xpe.sections]

def sec_of_rva(rva):
    for nm, rv, vend, pr, rs, ch in gsecs:
        if rv <= rva < rv + rs: return nm
    return 'OUTSIDE_RAW'

# ---------- EVIDENCE 1 ----------
P()
P('=== EVIDENCE 1: full-image dword census (aligned=4B-aligned; byteexact=every offset) ===')
targets = [
    (0x00b93000, '0xb93000 detour manifest VA/RVA'),
    (0x00793758, '0x793758 xyr FT slot RVA'),
    (0x40b93758, '0x40b93758 xyr FT slot VA'),
    (0x00793d68, '0x793d68 xyr.dll name RVA'),
    (0x40b93d68, '0x40b93d68 xyr.dll name VA'),
    (0x00793148, '0x793148 xyr OFT RVA'),
    (0x40b93148, '0x40b93148 xyr OFT VA'),
    (0x007955c0, '0x7955c0 DD[1]'),
    (0x0080f0e0, '0x80f0e0 orig import table shadow'),
    (0x003e10d0, '0x3e10d0 KERNEL32 IAT'),
]
for val, name in targets:
    pat = struct.pack('<I', val)
    aligned, byteexact = [], []
    for nm, rv, vend, pr, rs, ch in gsecs:
        for i in range(rs - 3):
            if gd[pr+i:pr+i+4] == pat:
                h = (rv + i, nm); byteexact.append(h)
                if (rv + i) % 4 == 0: aligned.append(h)
    P('  %-48s aligned=%d byteexact=%d' % (name, len(aligned), len(byteexact)))
    for rva, sn in byteexact:
        P('      RVA %#08x section %-7s%s' % (rva, sn, '' if rva % 4 == 0 else ' UNALIGNED'))

# ---------- EVIDENCE 2 ----------
P()
P('=== EVIDENCE 2: .text 4-byte-aligned imm32 range scan ===')
t = next(s for s in gsecs if s[0] == '.text')
t_rv, t_pr, t_rs = t[1], t[3], t[4]
tb = gd[t_pr:t_pr+t_rs]
start = (4 - (t_rv % 4)) % 4
for label, lo, hi in [
    ('detour 0x00b93000..0x00b95718', 0x00b93000, 0x00b95718),
    ('control 0x00c00000..0x00c02718', 0x00c00000, 0x00c02718),
    ('control 0x00a00000..0x00a02718', 0x00a00000, 0x00a02718),
]:
    hits = []
    for i in range(start, len(tb)-3, 4):
        if tb[i+2] == 0 and tb[i+3] == 0:
            v = tb[i] | (tb[i+1] << 8)
            if lo <= v <= hi: hits.append((hex(t_rv+i), hex(v)))
    P('  %-40s count=%d %s' % (label, len(hits), hits[:12]))

# ---------- XYR helpers ----------
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = False
def xoff(va):
    rva = va - XIB
    for nm, rv, vend, pr, rs, ch in xsecs:
        if rv <= rva < rv + rs: return pr + (rva - rv)
    return None

def dis(va, nb, maxins=400):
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

def read_cstr(va):
    o = xoff(va)
    if o is None: return None
    e = xd.find(b'\0', o, o+256)
    if e < 0: return None
    return xd[o:e].decode('latin1')

# ---------- EVIDENCE 3: aligned instruction boundaries ----------
P()
P('=== EVIDENCE 3: 13 VirtualProtect/VirtualAlloc sites (instruction-aligned) ===')
VP = [0x10024c57, 0x10024e0e, 0x100251dc, 0x100252a9, 0x100256ef,
      0x10026063, 0x10026085, 0x100260ea, 0x1002612a, 0x10026156, 0x10026172]
VA = [0x10024319, 0x100243e4]
SITES = [(a, 'VirtualProtect') for a in VP] + [(a, 'VirtualAlloc') for a in VA]

dfh = open(OUT + 'B_sites_disasm.txt', 'w')
def D(*a): dfh.write(' '.join(str(x) for x in a) + '\n')
D('XYR.dll 13 sites: 96-byte window 0x30 before site, instruction-aligned')
for site, kind in SITES:
    o = xoff(site); raw = xd[o:o+6]
    if raw[0] == 0xff and raw[1] == 0x15:
        tgt = struct.unpack_from('<I', raw, 2)[0]
        form = 'call dword ptr [%#010x] -> %s!%s' % (tgt, slot.get(tgt, ('?', '?'))[0], slot.get(tgt, ('?', '?'))[1])
    else:
        form = 'NOT ff15: %s' % raw.hex()
    # start disassembly 48 bytes before, ensure instruction boundary
    ins = dis(site - 48, 96)
    pushes = [(a, ops) for a, sz, m, ops in ins if m == 'push']
    # Visit pushes in address order; identify which fall in [site-24,site)
    near = [(hex(a), ops) for a, ops in pushes if site - 28 <= a < site]
    P('  %#010x %-14s %s' % (site, kind, form))
    P('      pushes near site: %s' % (near if near else 'NONE'))
    D(); D('--- site %#010x (%s) ---' % (site, kind)); D('  form: %s' % form)
    for a, sz, m, ops in ins:
        mk = ' <<<< SITE' if a <= site < a+sz else ''
        D('  %#010x %-6s %-8s %s%s' % (a, xd[xoff(a):xoff(a)+sz].hex(), m, ops, mk))
dfh.close()

# ---------- EVIDENCE 4 ----------
P()
P('=== EVIDENCE 4: GetProcAddress sites: exact pushed hModule + function name ===')
GPA = [0x1002a6bf, 0x1002a794, 0x1002baed, 0x10030060, 0x100365db,
       0x1003879e, 0x100387ba, 0x100387ce]
CRT = {'RoInitialize','RoUninitialize','CorExitProcess','FlsAlloc','FlsFree',
       'FlsGetValue','FlsSetValue','InitializeCriticalSectionEx','CreateEventExW',
       'CreateSemaphoreExW','SetThreadStackGuarantee','CreateFile2','MessageBoxW'}

gfh = open(OUT + 'B_gpa_disasm.txt', 'w')
def G(*a): gfh.write(' '.join(str(x) for x in a) + '\n')

for site in GPA:
    # disassemble a window that starts at a known boundary far enough back
    ins = dis(site - 80, 160)
    idx = next((i for i, (a, sz, m, ops) in enumerate(ins) if a <= site < a+sz), -1)
    if idx < 0:
        P('  site %#010x: NOT FOUND in window' % site); continue
    # look backward up to 12 instructions from site for two pushes
    back = ins[max(0, idx-12):idx+1]
    pushes = [(a, ops) for a, sz, m, ops in back if m == 'push']
    names, mods = [], []
    for a, ops in pushes:
        mm = re.fullmatch(r'(0x[0-9a-fA-F]+)', ops)
        if mm:
            v = int(mm.group(1), 16)
            s = read_cstr(v)
            if s and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{2,}', s):
                names.append((a, v, s))
    # module handle = the other push; find GetModuleHandleW/LoadLibraryExW call in back
    handles = []
    for a, sz, m, ops in back:
        if m == 'call' and any(k in ops for k in ('0x1003f0c0', '0x1003f0c8', '0x1003f138')):
            handles.append((a, ops))
    # candidate handle push: any push that is not a function-name string
    name_addrs = {v for _, v, _ in names}
    hpush = []
    for a, ops in pushes:
        mm = re.fullmatch(r'(0x[0-9a-fA-F]+)', ops)
        if mm and int(mm.group(1), 16) not in name_addrs:
            hpush.append((hex(a), ops))
        elif not mm:
            hpush.append((hex(a), ops))
    P('  site %#010x' % site)
    P('      function name(s): %s' % (', '.join('%s (VA %#010x, pushed @%#010x)' % (s, v, a) for a, v, s in names) or 'NONE'))
    P('      CRT API-set candidate: %s' % ('YES' if any(s in CRT for _, _, s in names) else 'NO'))
    P('      other pushes (hModule candidate): %s' % (hpush[-4:] if hpush else 'NONE'))
    P('      hModule source calls: %s' % (['%#010x %s' % (a, ops) for a, ops in handles] if handles else 'none in -12 ins'))
    G(); G('--- site %#010x ---' % site)
    for a, sz, m, ops in ins:
        mk = ' <<<< SITE' if a <= site < a+sz else ''
        G('  %#010x %-6s %-8s %s%s' % (a, xd[xoff(a):xoff(a)+sz].hex(), m, ops, mk))
gfh.close()

f.close()
print()
print('FILES:')
for p in sorted(os.listdir(OUT)):
    if p.startswith('B_') and os.path.isfile(OUT+p):
        print('  ', OUT + p, os.path.getsize(OUT+p), 'bytes')
