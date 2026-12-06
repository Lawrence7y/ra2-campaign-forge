"""R228 e1 exhaustive read-only forensic probe (single-shot evidence dump)."""
import sys, hashlib, pefile, capstone
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r228_r17')
import lib_r228 as L

PE = L.PE_PATH
IB = L.IMAGEBASE
raw = open(PE, 'rb').read()
print('=== META ===')
print('file=%s size=%d sha256=%s imagebase=%08x' % (PE, len(raw), hashlib.sha256(raw).hexdigest(), IB))
print('sections:')
for s in L.SECS:
    print('  %-8s VA=%08x VSZ=%08x RAW=%08x RSZ=%08x' % (s[0], IB+s[1], s[2], s[3], s[4]))
print('text_raw=[%08x,%08x) vsz_end=%08x' % (L.TEXT_VA0, L.TEXT_VA1, L.TEXT_VSZ_END))

# ---- import map ----
pe = pefile.PE(PE)  # full parse
imp = {}
for entry in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []):
    dll = entry.dll.decode('latin1', 'replace')
    for x in entry.imports:
        if x.address:
            imp[x.address] = (dll, x.name.decode('latin1','replace') if x.name else None, x.ordinal)

def resolve_manual(slot):
    d = L.dword(slot)
    if d is None:
        return ('UNMAPPED', None, None, None)
    if d & 0x80000000:
        return ('ORDINAL', d, None, d & 0xffff)
    hv = IB + d
    return ('RVA_HINTNAME', d, hv, (L.u16(hv), L.cstr(hv+2)))

def iat_report(slot):
    d = L.dword(slot)
    manual = resolve_manual(slot)
    pm = imp.get(slot)
    print('slot=%08x static_dword=%s pe_import=%s manual=%s section=%s' % (
        slot, ('%08x'%d) if d is not None else 'None',
        pm, manual, L.sec_of(slot)))

print('=== IAT SPOT CHECKS ===')
for s in [0x7e130c, 0x7e1184, 0x7e0000, 0x7efff0]:
    iat_report(s)

# ---- detail helpers ----
AC_READ = capstone.CS_AC_READ
AC_WRITE = capstone.CS_AC_WRITE
OP_MEM = capstone.x86.X86_OP_MEM

def mem_operands(a):
    i = L.one(a)
    if i is None:
        return []
    out = []
    for op in i.operands:
        if op.type == OP_MEM:
            access = []
            if op.access & AC_READ:
                access.append('R')
            if op.access & AC_WRITE:
                access.append('W')
            out.append((op.mem.base, op.mem.index, op.mem.scale, op.mem.disp,
                        op.size, ''.join(access) or '-'))
    return out

def global_table(ins):
    rows = []
    for a, sz, mn, op in ins:
        for base, index, scale, disp, width, acc in mem_operands(a):
            if 0x400000 <= disp <= 0x1000000:
                rows.append((a, mn, op, base, index, scale, disp, width, acc))
    return rows

def show_function(tag, t):
    r = L.extent(t)
    ins = r[2]
    print('=== FUNC %s entry=%08x ===' % (tag, t))
    print('entry_bytes=%s' % L.bytes_at(t, 16).hex())
    print('cfg_n=%d extent=[%08x,%08x) bytespan=%d rets=%s' % (
        len(ins), r[0], r[1], r[1]-t, [hex(x) for x in L.rets(ins)]))
    print('calls(lite)=%s' % [(hex(a), mn, op) for a, mn, op in L.calls(ins)])
    print('jccs(lite)=%s' % [(hex(a), mn, op) for a, mn, op in L.jccs(ins)])
    print('-- call targets resolved --')
    for a, mn, op in L.calls(ins):
        i = L.one(a)
        if i is None:
            continue
        for o in i.operands:
            if o.type == capstone.x86.X86_OP_IMM:
                print('  %08x direct -> %08x' % (a, o.imm))
            elif o.type == OP_MEM and o.mem.base == 0:
                s = o.mem.disp
                print('  %08x indirect slot=%08x static=%s import=%s manual=%s' % (
                    a, s, ('%08x'%L.dword(s)) if L.dword(s) is not None else 'None',
                    imp.get(s), resolve_manual(s)))
    print('-- global refs (detail, absolute or disp-based) --')
    for a, mn, op, base, index, scale, disp, width, acc in global_table(ins):
        print('  %08x %-28s base=%s index=%s disp=%08x width=%d access=%s' % (
            a, op, base, index, disp, width, acc))
    print('-- b78564 refs inside function --')
    hits = [row for row in global_table(ins) if row[6] == 0xb78564]
    print('  %s' % (hits if hits else 'NONE'))
    print('-- 87c59a / 87c590 refs inside function --')
    for v in (0x87c59a, 0x87c590, 0x87c79c):
        sub = [row for row in global_table(ins) if row[6] == v]
        print('  %08x: %s' % (v, 'NONE' if not sub else [(hex(x[0]), x[1], x[7], x[8]) for x in sub]))
    return r

r45 = show_function('7d745b', 0x7d745b)
r91 = show_function('7d7491', 0x7d7491)
r72 = show_function('7c9b72', 0x7c9b72)

print('=== CALLER 0x7d6d2a (fallback pointer write check) ===')
rc = L.extent(0x7d6d2a)
ci = rc[2]
print('extent=[%08x,%08x) n=%d rets=%s' % (rc[0], rc[1], len(ci), [hex(x) for x in L.rets(ci)]))
for a, sz, mn, op in ci:
    if ('0x7e130c' in op) or ('0x7d7491' in op) or ('0x7d745b' in op) or ('0xb78564' in op):
        print('  %08x %s %s' % (a, mn, op))

print('=== FULL TEXT SWEEP (resync count + b78564 refs) ===')
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = False
lo, hi, chunk = L.TEXT_VA0, L.TEXT_VA1, 0x10000
ends = {}
cnt = 0
resync = 0
b78564 = []
cur = lo
while cur < hi:
    nxt = min(cur + chunk, hi)
    b = L.bytes_at(cur, nxt-cur)
    if not b:
        break
    pos = 0
    while pos < len(b):
        base = cur + pos
        moved = False
        for a, sz, mn, op in md.disasm_lite(b[pos:], base):
            ends[a+sz] = a
            cnt += 1
            if '0xb78564' in op:
                b78564.append((a, mn, op))
            last = a + sz
            pos = last - cur
            moved = True
        if not moved or pos >= len(b):
            if not moved:
                resync += 1
                pos += 1
            if moved and pos >= len(b):
                break
    cur = nxt
print('total_insns=%d resyncs=%d covers=[%08x,%08x)' % (cnt, resync, lo, hi))
print('b78564_sites=%d' % len(b78564))
for a, mn, op in b78564[:80]:
    print('  %08x %s %s detail=%s' % (a, mn, op, mem_operands(a)))

print('=== DONE ===')
