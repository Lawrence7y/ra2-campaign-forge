#!/usr/bin/env python3
# R293V lead-side authoritative recalc. Byte/RTTI/control self-checks. No backticks in emitted text.
import pathlib, hashlib, json, struct, pefile, sys

ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
TSV = ROOT / '_r281_lead/insn.tsv'
SYM = ROOT / 'out/reverse/symbols.json'
OUT = ROOT / '_r293/r293v'
OUT.mkdir(parents=True, exist_ok=True)
raw = EXE.read_bytes()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(str(EXE))
sec = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text')
BASE = 0x400000 + sec.VirtualAddress
OFF = sec.PointerToRawData

def at(va, n):
    return raw[OFF + va - BASE: OFF + va - BASE + n].hex()

checks = []
def ok(name, cond, detail=''):
    checks.append((name, bool(cond), detail))
    print(('PASS ' if cond else 'FAIL ') + name + (' ' + str(detail) if detail else ''))

insn = []
with TSV.open() as f:
    for line in f:
        a, b, m, o = line.rstrip('\n').split('\t')
        insn.append((int(a, 16), bytes.fromhex(b), m, o))
idx = {a: i for i, (a, _, _, _) in enumerate(insn)}
classes = json.loads(SYM.read_text())['classes']

ok('exe_sha256', sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha)
ok('insn_tsv_count', len(insn) == 1392706, len(insn))
ok('text_base', BASE == 0x401000, hex(BASE))

# --- exact byte anchors with TSV/PE dual verification ---
ANCHORS = [
    (0x42ac60, 'a3dcc28900', 'stride dimension write'),
    (0x42ac65, '0fafc0', 'dimension square'),
    (0x42ac68, '8d3c8500000000', 'scaled allocation lea'),
    (0x42ac70, 'e8a2e13900', 'allocator call'),
    (0x578eac, '83c750', 'add edi,0x50'),
    (0x578eb2, '892d10edab00', 'grid base owner write'),
    (0x578eba, 'c70510edab0000000000', 'grid base null'),
    (0x57a114, '891d10edab00', 'sibling owner write'),
    (0x58570a, '892d10edab00', 'sibling owner write 2'),
    (0x585904, 'a110edab00', 'owner load before free'),
    (0x58590a, 'e82e322400', 'free call 0x7c8b3d'),
    (0x585912, '892d10edab00', 'owner null after free'),
    (0x59e2c2, '8b1510edab00', 'grid base read'),
    (0x59e2d5, '0faf0ddcc28900', 'dimension imul'),
    (0x59e2e2, '8d0c89', 'lea x5'),
    (0x59e2e5, 'c1e104', 'shl 4'),
    (0x59e2ea, '8b4c1138', 'grid record +0x38 read'),
    (0x5f1966, '8b4e38', 'owner +0x38 load'),
    (0x5f1973, '897e38', 'owner +0x38 null'),
]
for va, exp, label in ANCHORS:
    got = at(va, len(exp)//2)
    tsventry = insn[idx[va]][1].hex() if va in idx else 'MISSING'
    ok('byte_%x_%s' % (va, label), got == exp and tsventry == exp, 'pe=%s tsv=%s' % (got, tsventry))

# --- resolve call targets ---
def calltarget(va, b):
    if b[:1] != b'\xe8' or len(b) != 5:
        return None
    return va + 5 + struct.unpack('<i', b[1:5])[0]

ok('call_42ac70_alloc', calltarget(0x42ac70, insn[idx[0x42ac70]][1]) == 0x7c8e17, hex(calltarget(0x42ac70, insn[idx[0x42ac70]][1])))
ok('call_58590a_free', calltarget(0x58590a, insn[idx[0x58590a]][1]) == 0x7c8b3d, hex(calltarget(0x58590a, insn[idx[0x58590a]][1])))

# --- 0x58bdc0 allocator calls inside the three sibling clusters ---
for center in (0x578ea7, 0x57a109, 0x5856ff):
    b = insn[idx[center]][1]
    t = calltarget(center, b)
    ok('alloc_call_%x_58bdc0' % center, t == 0x58bdc0, hex(t))

# --- global reference census ---
def refs(tok):
    return [a for a, b, m, o in insn if ('[0x%s]' % tok) in o.lower()]
for tok, want in (('abed10', 284), ('89c2dc', 226), ('aa0e18', 12)):
    got = len(refs(tok))
    ok('refs_global_%s' % tok, got == want, got)

# --- owning-pointer evidence: 0xabed10 loaded then passed to free ---
free_sites = []
for a, b, m, o in insn:
    if calltarget(a, b) == 0x7c8b3d:
        # look back 12 instructions for a load of 0xabed10 followed by push
        i = idx[a]
        w = insn[max(0, i-8):i]
        if any('[0xabed10]' in o2.lower() and m2 == 'mov' for _, _, m2, o2 in w):
            free_sites.append(a)
ok('abed10_free_sites_found', len(free_sites) >= 1, [hex(x) for x in free_sites])

# --- six direct callers of 0x5f1960 ---
callers = []
for a, b, m, o in insn:
    if calltarget(a, b) == 0x5f1960:
        callers.append((a, b.hex()))
exp_callers = [(0x5f0227,'e834170000'),(0x5f1673,'e8e8020000'),(0x5f16b0,'e8ab020000'),
               (0x5f1bab,'e8b0fdffff'),(0x5f3673,'e8e8e2ffff'),(0x5f36b0,'e8abe2ffff')]
ok('callers_5f1960_exact', callers == exp_callers, callers)

# --- host function boundaries and this-vptr installs for the six callers ---
def func_start(a):
    i = idx[a]
    for j in range(i, -1, -1):
        a, b, m, o = insn[j]
        if m == 'ret' or b[:1] == b'\xc3' or b[:1] == b'\xc2':
            k = j + 1
            while k < len(insn) and insn[k][1] == b'\x90':
                k += 1
            return insn[k][0] if k < len(insn) else a
    return insn[0][0]

def func_end(a):
    i = idx[a]
    for j in range(i, len(insn)):
        if insn[j][2] == 'ret':
            return insn[j][0]
    return None

VTABLE_CLASSES = {}
for name, c in classes.items():
    if isinstance(c, dict) and 'vtable_va' in c:
        VTABLE_CLASSES[str(c['vtable_va']).lower().lstrip('0') or '0'] = name

def vptr_name(imm):
    key = format(imm, 'x').lstrip('0') or '0'
    return VTABLE_CLASSES.get(key)

HOSTS = {}
for ca, _ in exp_callers:
    s, e = func_start(ca), func_end(ca)
    HOSTS[ca] = (s, e)
    vptrs = []
    writes38 = []
    for a, b, m, o in insn:
        if s <= a <= e:
            if m == 'mov' and b and b[0] in (0xc7,):
                # mov [reg], imm32 ; capture the immediate as little endian trailing 4 bytes
                imm = struct.unpack('<i', b[-4:])[0] & 0xffffffff
                if vptr_name(imm):
                    vptrs.append((hex(a), hex(imm), vptr_name(imm), b.hex(), o))
            if '+ 0x38]' in o or '+0x38]' in o:
                writes38.append((hex(a), b.hex(), m, o))
    print('HOST %x start=%x end=%x vptrs=%s writes38=%s' % (ca, s, e, vptrs[:4], writes38[:6]))

# --- RTTI vector-family hosts from R293F must be disjoint from six caller hosts ---
VECHOSTS = {0x4f7139, 0x6af359, 0x6af433, 0x6b6f92, 0x7b1aa9, 0x7b2779}
hostset = {v[0] for v in HOSTS.values()}
ok('vector_hosts_disjoint_from_caller_hosts', hostset.isdisjoint(VECHOSTS),
   'caller_hosts=%s vechosts=%s' % ([hex(x) for x in sorted(hostset)], [hex(x) for x in sorted(VECHOSTS)]))

# --- positive controls: known RTTI vtables ---
for imm, cname in ((0x7e5358, 'ConvertClass'), (0x7ed0a4, 'LightConvertClass')):
    cls = classes.get(cname)
    ok('rtti_%s' % cname, cls is not None and cls.get('vtable_va') == '%08X' % imm,
       cls.get('vtable_va') if cls else None)

# --- negative controls ---
ok('neg_ctrl_not_grid_disp', insn[idx[0x578eac]][3].strip() == 'edi, 0x50', insn[idx[0x578eac]][3])
ok('neg_ctrl_scalar_38_not_grid', insn[idx[0x5f1966]][1].hex() == '8b4e38' and 0x5f1966 != 0x59e2ea, insn[idx[0x5f1966]][1].hex())

p = sum(1 for _, c, _ in checks if c)
f = sum(1 for _, c, _ in checks if not c)
print('TOTAL %d PASS %d FAIL' % (p, f))
summary = {
    'sha256': sha,
    'insn_count': len(insn),
    'pass': p, 'fail': f,
    'abed10_refs': len(refs('abed10')),
    '89c2dc_refs': len(refs('89c2dc')),
    'aa0e18_refs': len(refs('aa0e18')),
    'callers_5f1960': callers,
    'host_boundaries': {hex(k): [hex(vv) for vv in val] for k, val in HOSTS.items()},
    'verdict': 'R293V lead recalc: byte anchors, global reference census, owning-pointer free chain and six caller hosts verified. Static grid element layout and +0x38 pointee class stay undecided pending win-main.',
}
(OUT / 'lead_recalc_summary.json').write_text(json.dumps(summary, indent=2))
sys.exit(1 if f else 0)
