#!/usr/bin/env python3
# R285-A-HOTKEYTABLE: gamemd.exe 46 command-class INI key strings from vtable slot 1.
# Static only; no gamemd.exe execution. Streams small per-function windows through Capstone.
import struct, hashlib, re
from collections import Counter, defaultdict
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

EXE = 'ra2bench/gamemd.exe'
IB = 0x400000
BIN = open(EXE, 'rb').read()
SHA = hashlib.sha256(BIN).hexdigest()

pe = struct.unpack_from('<I', BIN, 0x3c)[0]
nsec = struct.unpack_from('<H', BIN, pe + 6)[0]
optsz = struct.unpack_from('<H', BIN, pe + 20)[0]
opt = pe + 24
secs = []
for i in range(nsec):
    o = opt + optsz + i * 40
    nm = BIN[o:o + 8].rstrip(b'\0').decode()
    vsz, va, rsz, roff = struct.unpack_from('<IIII', BIN, o + 8)
    secs.append((nm, va, vsz, roff, rsz))

def sec(va):
    if va is None:
        return None
    r = va - IB
    for nm, s, vsz, roff, rsz in secs:
        if s <= r < s + max(vsz, rsz):
            return nm
    return None

def off(va):
    s = sec(va)
    if s is None:
        return None
    r = va - IB
    for nm, sv, vsz, roff, rsz in secs:
        if nm == s:
            return roff + (r - sv)

def dw(va):
    o = off(va)
    return struct.unpack_from('<I', BIN, o)[0] if o is not None else None

def cstr(va, n=64):
    o = off(va)
    if o is None:
        return None
    raw = BIN[o:o + n].split(b'\0')[0]
    try:
        return raw.decode('ascii')
    except UnicodeDecodeError:
        return None

def rtti(vt):
    """vtable-4 COL (.rdata), COL+12 TypeDescriptor (.data), name at TD+8."""
    col = dw(vt - 4)
    if col is None or sec(col) != '.rdata':
        return None
    td = dw(col + 12)
    if td is None or sec(td) != '.data':
        return None
    nm = cstr(td + 8, 80)
    return nm if nm and nm.startswith('.?AV') and nm.endswith('@@') else None

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def imms(x):
    return [o.imm for o in x.operands if o.type == X86_OP_IMM]

def is_ret(x):
    return x.mnemonic.startswith('ret')

def walk(entry, limit=0x400):
    """Branch-aware walk of a small function window. Follow forward jmp/jcc and
    backward jmp only when target < current (tail jump); deduplicate by address."""
    ins = {}
    todo = [entry]
    rets = []
    while todo:
        a = todo.pop(0)
        if a in ins or not (entry <= a < entry + limit):
            continue
        o = off(a)
        if o is None:
            continue
        g = list(md.disasm(BIN[o:o + 16], a))          # tiny window, detail on
        if not g:
            continue
        x = g[0]
        ins[a] = x
        if is_ret(x):
            rets.append(a)
            continue
        targets = imms(x)
        if x.mnemonic == 'jmp':
            for t in targets:
                if sec(t) == '.text' and (entry <= t < entry + limit):
                    todo.append(t)
            continue
        for t in targets:
            if sec(t) == '.text' and entry <= t < entry + limit:
                todo.append(t)
        todo.append(a + x.size)
    return [ins[k] for k in sorted(ins)], rets

CHK = []
def chk(label, cond, detail=''):
    ok = bool(cond)
    CHK.append((label, ok))
    print(('PASS ' if ok else 'FAIL ') + label + (' | ' + str(detail) if detail != '' else ''))

print('sha256', SHA)
print('size', len(BIN), 'ImageBase 0x%x' % IB)

# ---- Positive controls from the card ----
chk('P0 sha256 prefix 73201cc021497c95', SHA.startswith('73201cc021497c95'), SHA[:16])
chk('P1 ImageBase 0x400000', IB == 0x400000)
ct = dw(0x7eb84c + 4)
chk('P2 0x7eb84c slot1 = 0x535c20', ct == 0x535c20, hex(ct or 0))
ins, rets = walk(ct)
fmt = None
buf = None
calls = []
for x in ins:
    for t in imms(x):
        s = cstr(t, 64)
        if s and ('%d' in s or '%s' in s) and sec(t) == '.data':
            fmt = (t, s)
    if x.mnemonic == 'call':
        for t in imms(x):
            if sec(t) == '.text':
                calls.append(t)
# buffer = immediate that is a .data address but not the format string
for x in ins:
    for t in imms(x):
        if sec(t) == '.data' and t != (fmt[0] if fmt else None):
            buf = t
chk('P3 CreateTeam slot1 parses TeamCreate_%d', fmt == (0x826f84, 'TeamCreate_%d'),
    '%s %s' % (hex(fmt[0]) if fmt else '-', fmt[1] if fmt else '-'))
chk('P4 CreateTeam buffer 0xa8f5b4 / call 0x7c8ef4', buf == 0xa8f5b4 and 0x7c8ef4 in calls,
    'buf=%s calls=%s' % (hex(buf) if buf else '-', [hex(c) for c in calls]))
chk('P5 base 0x7ebe3c slot5 = 0x535bd0', dw(0x7ebe3c + 20) == 0x535bd0, hex(dw(0x7ebe3c + 20) or 0))
bi, br = walk(0x535bd0)
chk('P6 base slot5 body xor al,al; ret 4',
    len(bi) == 2 and bi[0].mnemonic == 'xor' and bi[1].mnemonic == 'ret' and br == [0x535bd2],
    ' / '.join('%s %s' % (x.mnemonic, x.op_str) for x in bi))
# Negative control: slots 5/6/7 have no push of string pointers, no call, no format string.
for si, slot in ((5, 0x535bd0), (6, 0x535be0), (7, 0x535bf0)):
    s_ins, _ = walk(slot)
    pushes = [x for x in s_ins if x.mnemonic == 'push']
    scall = [x for x in s_ins if x.mnemonic == 'call']
    has_fmt = any('%' in (cstr(t, 64) or '') for x in s_ins for t in imms(x))
    chk('N-slot%d no string push/call/format' % si,
        not pushes and not scall and not has_fmt,
        'pushes=%d calls=%d fmt=%s' % (len(pushes), len(scall), has_fmt))

# ---- Enumerate command-class vtables ----
# Strict RTTI rule from R284: vtable-4 COL in .rdata, COL+12 TD in .data, name .?AV...@@.
# Selection: name ends CommandClass, 9 consecutive .text slots, and slot 5 is one of
# the 9 known command-vtable slot-5 implementations. This excludes the abstract base
# (slot5=0x535bd0 but name .?AVCommandClass@@) and includes VeterancyNav (slot5=0x5369e0).
SLOT5_OK = {0x535bd0, 0x535be0, 0x535bf0, 0x536940, 0x536710, 0x5367e0, 0x536880, 0x5369e0}
VTS = []
for va in range(0x7eb000, 0x7ec000, 4):
    nm = rtti(va)
    if not nm or not nm.endswith('CommandClass@@') or nm == '.?AVCommandClass@@':
        continue
    slots = [dw(va + 4 * k) for k in range(9)]
    if any(sec(t) != '.text' for t in slots):
        continue
    if slots[5] not in SLOT5_OK:
        continue
    VTS.append((va, nm, slots[1]))
VTS.sort()
chk('N1 exactly 46 command classes', len(VTS) == 46, len(VTS))
# Cross-check names with R284 m14's 46 distinct classes.
r284_names = set(re.findall(r'\.\?AV[^\s]+?@@', open('_r284b/m14.txt', encoding='utf-8', errors='replace').read()))
chk('N2 class-name set == R284 m14 46 names',
    set(nm for _, nm, _ in VTS) == r284_names,
    'ours=%d r284=%d delta=%s' % (len(set(n for _, n, _ in VTS)), len(r284_names),
        sorted(set(n for _, n, _ in VTS) ^ r284_names)))

print()
print('=== 46 command classes: key = INI key (format string for sprintf classes) ===')
print('%-3s %-8s %-46s %-8s %-5s %-9s %-10s %-20s %-10s %-12s' %
      ('#', 'vtable', 'RTTI class', 'slot1', 'ins', 'rets', 'key@', 'INI key', 'fmt@', 'format'))
rows = []
for i, (vt, nm, s1) in enumerate(VTS, 1):
    ins, rets = walk(s1)
    fmt = None
    buf = None
    calls = []
    pushes = []
    for x in ins:
        if x.mnemonic == 'push':
            for t in imms(x):
                pushes.append((x.address, t, sec(t), cstr(t, 64)))
        if x.mnemonic == 'call':
            for t in imms(x):
                if sec(t) == '.text':
                    calls.append(t)
    for _, t, s, text in pushes:
        if text and ('%d' in text or '%s' in text) and s in ('.rdata', '.data'):
            fmt = (t, text)
    for _, t, s, text in pushes:
        if s in ('.data', '.bss') and t != (fmt[0] if fmt else None):
            buf = t
    key = fmt
    if key is None:
        for x in ins:
            for t in imms(x):
                text = cstr(t, 64)
                if text and all(32 <= ord(c) < 127 for c in text) and sec(t) in ('.rdata', '.data'):
                    key = (t, text)
    rows.append(dict(i=i, vt=vt, cls=nm, s1=s1, ins=ins, rets=rets,
                     fmt=fmt, buf=buf, key=key, calls=calls, pushes=pushes))
    print('%-3d %08x %-46s %08x %-5d %-9s %-10s %-20s %-10s %s' %
      (i, vt, nm, s1, len(ins),
       ','.join('%x' % r for r in rets),
       ('%08x' % key[0]) if key else '-',
       key[1] if key else '-',
       ('%08x' % fmt[0]) if fmt else '-',
       fmt[1] if fmt else '-'))

print()
print('=== slot-1 detail: push immediates, calls, bodies ===')
for r in rows:
    fmtaddr = r['fmt'][0] if r['fmt'] else None
    print('%2d %-46s s1=%08x calls=%s' %
          (r['i'], r['cls'], r['s1'], ','.join('%08x' % c for c in r['calls']) or '-'))
    print('   pushes: %s' % (', '.join('%08x[%s]=%s' % (t, s, repr(text)) for _, t, s, text in r['pushes']) or '-'))
    print('   body: %s' % ('; '.join('%08x %s %s' % (x.address, x.mnemonic, x.op_str) for x in r['ins'])))

# ---- Shared slot-1 groups ----
g = defaultdict(list)
for r in rows:
    g[r['s1']].append(r['cls'])
shared = {k: v for k, v in g.items() if len(v) > 1}
print()
print('=== shared slot-1 groups ===')
print('shared slot-1 addresses:', len(shared))
for s1 in sorted(shared):
    print('%08x n=%d %s' % (s1, len(shared[s1]), ' | '.join(shared[s1])))
chk('N3 no two distinct classes share a slot-1 body', not shared,
    '%d shared addresses' % len(shared))

# ---- Empty slot-1 bodies ----
empty = []
for r in rows:
    mn = [x.mnemonic for x in r['ins']]
    if all(m in ('xor', 'ret') for m in mn) or mn in (['ret'], ['xor', 'ret']):
        empty.append((r['cls'], r['s1'], mn))
print()
print('=== empty slot-1 bodies ===')
print('count', len(empty))
for cls, s1, mn in empty:
    print('%-46s %08x %s' % (cls, s1, mn))

# ---- Cross-check CreateTeam id 1..10 vs TeamCreate_%d ----
print()
print('=== CreateTeam id cross-check ===')
CT_CLS = '.?AVCreateTeamCommandClass@@'
cts = [r for r in rows if r['cls'] == CT_CLS]
chk('C1 CreateTeam exactly one class row', len(cts) == 1, len(cts))
ct_body = cts[0]['ins']
chk('C2 slot1 reads [ecx+4] then pushes it as sprintf argument',
    any(x.mnemonic == 'mov' and x.op_str == 'eax, dword ptr [ecx + 4]' for x in ct_body)
    and any(x.mnemonic == 'push' and x.op_str == 'eax' for x in ct_body),
    '; '.join('%s %s' % (x.mnemonic, x.op_str) for x in ct_body))
# Registration evidence: 5 inline writes to [eax+4] with ids 1..5 and 5 ctor pushes 6..10
ins_init = list(md.disasm(BIN[off(0x532150):off(0x533d1e)], 0x532150))
inline_ids = []
for j, x in enumerate(ins_init):
    if (x.mnemonic == 'mov' and re.search(r'dword ptr \[eax \+ 4\], (?:0x[0-9a-f]+|\d+)$', x.op_str)
            and j + 1 < len(ins_init)
            and ins_init[j + 1].op_str == 'dword ptr [eax], 0x7eb84c'):
        m = re.search(r'dword ptr \[eax \+ 4\], (0x[0-9a-f]+|\d+)$', x.op_str)
        tok = m.group(1) if m else '0'
        inline_ids.append(int(tok, 16) if tok.startswith('0x') else int(tok, 10))
ctor_ids = []
for j, x in enumerate(ins_init):
    if x.mnemonic == 'call' and imms(x) == [0x535c00]:
        for y in reversed(ins_init[max(0, j - 6):j]):
            if y.mnemonic == 'push' and imms(y) and imms(y)[0] < 0x100:
                ctor_ids.append(imms(y)[0])
                break
all_ids = sorted(inline_ids + ctor_ids)
chk('C3 CreateTeam ids 1..10 (5 inline + 5 ctor)', all_ids == list(range(1, 11)),
    'inline=%s ctor=%s' % ([hex(v) for v in inline_ids], ctor_ids))
# [ecx+4] is the id field: inline ctor 0x533140 bytes c7400401000000 writes 1;
# member ctor 0x535c00 bytes 894804 writes its [esp+4] argument into [eax+4].
ev_inline = BIN[off(0x533140):off(0x533140) + 7]
ev_ctor = BIN[off(0x535c00):off(0x535c00) + 16]
chk('C4 byte evidence: 0x533140 c7400401000000 writes id=1 to [eax+4]',
    ev_inline.hex() == 'c7400401000000', ev_inline.hex())
chk('C5 byte evidence: 0x535c00 894804 stores arg to [eax+4]',
    ev_ctor[:16].hex().startswith('8bc18b4c2404894804c7004cb87e00'), ev_ctor[:16].hex())

# ---- Final summary ----
print()
print('=== SUMMARY ===')
bad = [k for k, ok in CHK if not ok]
print('checks total', len(CHK), 'pass', len(CHK) - len(bad), 'fail', len(bad))
print('PASS P1' if not bad else 'FAIL P1 ' + ', '.join(bad))
