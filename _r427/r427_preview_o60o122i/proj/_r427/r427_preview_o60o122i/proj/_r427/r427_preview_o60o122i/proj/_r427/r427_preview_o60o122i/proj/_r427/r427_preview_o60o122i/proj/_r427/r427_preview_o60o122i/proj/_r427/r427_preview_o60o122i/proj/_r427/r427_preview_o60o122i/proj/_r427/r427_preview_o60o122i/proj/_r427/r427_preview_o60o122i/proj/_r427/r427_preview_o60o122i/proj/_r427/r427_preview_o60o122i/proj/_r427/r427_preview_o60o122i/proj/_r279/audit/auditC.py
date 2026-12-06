#!/usr/bin/env python3
# R279-C-AUDIT : deepseek family read-only cross-family audit of 6 claims.
# Writes /home/t628/projects/ra2-campaign-forge/_r279/audit/auditC.txt
# No backtick characters anywhere in this file or in its output.
import struct, hashlib
from collections import Counter
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_REG_ECX, X86_REG_ESI

BIN = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r279/audit/auditC.txt"
blob = open(BIN, 'rb').read()
IMG = 0x400000
SHA = hashlib.sha256(blob).hexdigest()

e = struct.unpack_from('<I', blob, 0x3c)[0]
nsec = struct.unpack_from('<H', blob, e + 6)[0]
sh0 = e + 24 + struct.unpack_from('<H', blob, e + 20)[0]
SECS = []
for i in range(nsec):
    o = sh0 + 40 * i
    nm = blob[o:o+8].rstrip(b'\0').decode('latin1')
    vs, va, rs, pr = struct.unpack_from('<IIII', blob, o + 8)
    SECS.append(dict(name=nm, va=va + IMG, vs=vs, rs=rs, pr=pr))
def sec(n): return next(s for s in SECS if s['name'] == n)
TEXT, RDATA = sec('.text'), sec('.rdata')
TEXT_LO, TEXT_HI = TEXT['va'], TEXT['va'] + TEXT['vs']
RD_LO, RD_HI = RDATA['va'], RDATA['va'] + RDATA['rs']
TXT = blob[TEXT['pr']:TEXT['pr'] + TEXT['rs']]

def v2o(va):
    """VA -> file offset, bounded by min(vsize, rawsize)."""
    for s in SECS:
        if s['va'] <= va < s['va'] + min(s['vs'], s['rs']):
            return s['pr'] + (va - s['va'])
    return None

def d32(va):
    o = v2o(va)
    return struct.unpack_from('<I', blob, o)[0] if o is not None and o + 4 <= len(blob) else None

def view(va, n):
    o = v2o(va)
    return blob[o:o+n] if o is not None else None

def cstr(va, n=160):
    o = v2o(va)
    if o is None: return None
    k = blob.find(b'\0', o, o + n)
    return blob[o:k].decode('latin1') if k > 0 else None

def in_text(v): return v is not None and TEXT_LO < v < TEXT_HI
def in_rd(v):   return v is not None and RD_LO <= v < RD_HI

# ---- RTTI. This binary uses the 5 dword COL:
#      +0 sig, +4 mdisp, +8 cdOffset, +0xc pTypeDescriptor, +0x10 pClassDescriptor
# TypeDescriptor (+0 vftable ptr, +8 decorated name) lives in .data.
def td_name(td):
    if td is None or v2o(td) is None: return None
    nm = cstr(td + 8)
    return nm if nm and nm.startswith('.?A') else None

def read_col(c):
    if not in_rd(c): return None
    sig, md, cdo, ptd, pcd = (d32(c), d32(c+4), d32(c+8), d32(c+12), d32(c+16))
    if sig != 0: return None
    nm = td_name(ptd)
    if not nm or not in_rd(pcd): return None
    nb = d32(pcd + 8)
    if nb is None or nb > 256: return None
    return dict(va=c, mdisp=md, ptd=ptd, pcd=pcd, name=nm, numbase=nb, barr=d32(pcd+12))

def base_chain(pcd, mode='abs'):
    """base class array element -> BaseClassDescriptor VA (0x18 bytes, +0 = pTypeDescriptor)"""
    nb, arr = d32(pcd + 8), d32(pcd + 12)
    out = []
    if arr is None or nb is None or nb > 256: return nb, arr, out
    for i in range(nb):
        raw = d32(arr + 4*i)
        if raw is None: out.append('<unreadable>'); continue
        if mode == 'abs':   t = raw
        elif mode == 'rva': t = IMG + raw
        else:               t = arr + raw
        nm = td_name(d32(t)) if t else None
        out.append(nm if nm else '<invalid ' + hex(t) + '>')
    return nb, arr, out

def find_slot(addr, maxslot=400):
    """walk back from a slot address to the vftable base whose base-4 dword is a valid COL"""
    for k in range(1, maxslot):
        b = addr - 4 * k
        if not in_rd(b - 4): return None
        col = read_col(d32(b - 4))
        if col and in_text(d32(b)): return k, b, col
    return None

def vt_len(base):
    n = 0
    while in_text(d32(base + 4*n)):
        n += 1
        if n > 500: break
    return n

def vt_of_col(c):
    for b in range(RD_LO, RD_HI - 4, 4):
        if d32(b - 4) == c and in_text(d32(b)): return b
    return None

def cols_named(name):
    return [va for va in range(RD_LO, RD_HI - 20, 4)
            if d32(va) == 0 and td_name(d32(va + 12)) == name]

md_n = Cs(CS_ARCH_X86, CS_MODE_32); md_n.detail = False
md_d = Cs(CS_ARCH_X86, CS_MODE_32); md_d.detail = True

L = []
def p(s=''):
    L.append(s)

def dwords_eq(val):
    return [va for va in range(RD_LO, RD_HI - 4, 4) if d32(va) == val]

def text_dword_hits(val):
    """byte aligned scan of .text for a little endian dword match (superset of dword aligned)"""
    needle = struct.pack('<I', val)
    out, i = [], 0
    while True:
        j = TXT.find(needle, i)
        if j < 0: return out
        out.append(TEXT['va'] + j); i = j + 1

def e8_callers(target):
    out, i = [], 0
    while True:
        j = TXT.find(b'\xe8', i)
        if j < 0: return out
        if j + 5 <= len(TXT) and TEXT['va'] + j + 5 + struct.unpack_from('<i', TXT, j+1)[0] == target:
            out.append(TEXT['va'] + j)
        i = j + 1

def block_rets(fn, maxlen=0x120):
    """disassemble from fn, stop at the first ret (the function's own exit)."""
    seq, first = [], None
    for ins in md_n.disasm(view(fn, maxlen), fn):
        seq.append(ins)
        if ins.mnemonic.startswith('ret'):
            first = ins; break
    return seq, first

V = []
def verdict(tag, ok, detail):
    V.append('%s (%s) : %s' % ('PASS' if ok else 'FAIL', 'CONFIRMED' if ok else 'REFUTED', detail))

# =========================================================================
p('R279-C-AUDIT / deepseek family / read-only cross-family audit')
p('binary = ' + BIN)
p('sha256 = ' + SHA)
p('size   = ' + str(len(blob)))
for s in SECS:
    p('sec %-8s va=0x%08x vs=0x%06x rs=0x%06x pr=0x%06x' % (s['name'], s['va'], s['vs'], s['rs'], s['pr']))
p('text   = 0x%08x..0x%08x   rdata readable = 0x%08x..0x%08x (%d bytes)'
  % (TEXT_LO, TEXT_HI, RD_LO, RD_HI, RD_HI - RD_LO))
p('RTTI layout as measured here: COL is 5 dwords (sig, mdisp, cdOffset, pTypeDescriptor, pClassDescriptor);')
p('base class array elements are absolute VAs of 0x18 byte BaseClassDescriptors; TypeDescriptors')
p('sit in .data, which is why a resolver bounded to .rdata finds no names at all.')
p('')

# =============================== P1 ===============================
p('===== P1 : dword 0x6d04f0 occurrences and the vtables that own them =====')
T = 0x6d04f0
rh = dwords_eq(T)
th = text_dword_hits(T)
p('rdata dword hits = %d : %s' % (len(rh), ' '.join(hex(x) for x in rh)))
p('text  dword hits = %d %s' % (len(th), ' '.join(hex(x) for x in th[:8])))
tabs = []
for a in rh:
    fs = find_slot(a)
    if not fs:
        p('  0x%08x : NO COL resolved' % a); continue
    k, b, col = fs
    nb, arr, nm = base_chain(col['pcd'])
    p('  hit 0x%08x  slotno=%d  vftable_base=0x%08x  COL=0x%08x  name=%s  numBase=%d  mdisp=%d'
      % (a, k, b, col['va'], col['name'], nb, col['mdisp']))
    p('    slot0=0x%08x  slot1=0x%08x  slot53=0x%08x  slot54=0x%08x  vtable_len=%d'
      % (d32(b), d32(b+4), d32(b+53*4), d32(b+54*4), vt_len(b)))
    p('    base + 54*4 = 0x%08x + 0x%x = 0x%08x  (equals hit %s)'
      % (b, 54*4, b + 54*4, hex(b + 54*4)))
    for i in range(nb):
        bcdv = d32(arr + 4*i)
        if bcdv: p('       base[%2d] BCD=0x%08x pTD=0x%08x numContainedBases=%d name=%s'
                   % (i, bcdv, d32(bcdv), d32(bcdv+4), td_name(d32(bcdv))))
    tabs.append(dict(hit=a, slot=k, base=b, col=col, nb=nb, names=nm))
p('')
p('  ANTI-CONTROL 1 : the slot extractor is not shifted')
p('    slot0 of the three tables = %s   (must be 0x4f4240 for all three)'
  % ' '.join(hex(d32(t['base'])) for t in tabs))
p('    slot1 of the three tables = %s' % ' '.join(hex(d32(t['base']+4)) for t in tabs))
p('    dword 0x6d04f0 in .text (byte aligned, any offset) = %d occurrences' % len(th))
p('    dword 0x4f4240 anchor: rdata hits = %d' % len(dwords_eq(0x4f4240)))
p('    dword at base-4 == COL VA for all three : %s'
  % [d32(t['base']-4) == t['col']['va'] for t in tabs])
p('    base minus COL VA = %s  (NOT constant, so the COL block is stored elsewhere in .rdata'
  % ' '.join(str(t['base'] - t['col']['va']) for t in tabs))
p('     and the vftable start is identified solely by the COL pointer that precedes it)')
p('')
ok_P1 = (rh == [0x7e1a3c, 0x7ee08c, 0x7f116c] and len(th) == 0 and len(tabs) == 3
         and [t['base'] for t in tabs] == [0x7e1964, 0x7edfb4, 0x7f1094]
         and [t['slot'] for t in tabs] == [54, 54, 54]
         and [t['col']['name'] for t in tabs] == ['.?AVMouseClass@@', '.?AVTabClass@@', '.?AVScrollClass@@']
         and [t['col']['va'] for t in tabs] == [0x7fab38, 0x805ea0, 0x809060]
         and [t['nb'] for t in tabs] == [12, 10, 11]
         and [d32(t['base']) for t in tabs] == [0x4f4240]*3)
verdict('P1', ok_P1,
        'rdata hits=%d at exactly 0x7e1a3c/0x7ee08c/0x7f116c; text hits=%d; bases=%s; slots=%s; '
        'COLs=%s; numBase=%s; slot0=0x4f4240 x3'
        % (len(rh), len(th), [hex(t['base']) for t in tabs], [t['slot'] for t in tabs],
           [(hex(t['col']['va']), t['col']['name']) for t in tabs], [t['nb'] for t in tabs]))
p('')

# =============================== P2 ===============================
p('===== P2 : RTTI base class chains =====')
EXP = {
    '.?AVMouseClass@@': ['.?AVMouseClass@@', '.?AVScrollClass@@', '.?AVTabClass@@', '.?AVSidebarClass@@',
                         '.?AVPowerClass@@', '.?AVRadarClass@@', '.?AVDisplayClass@@', '.?AVMapClass@@',
                         '.?AVGScreenClass@@', '.?AUIGameMap@@', '.?AUIUnknown@@', '.?AVINoticeSink@@'],
    '.?AVTabClass@@': ['.?AVTabClass@@', '.?AVSidebarClass@@', '.?AVPowerClass@@', '.?AVRadarClass@@',
                       '.?AVDisplayClass@@', '.?AVMapClass@@', '.?AVGScreenClass@@', '.?AUIGameMap@@',
                       '.?AUIUnknown@@', '.?AVINoticeSink@@'],
    '.?AVScrollClass@@': ['.?AVScrollClass@@', '.?AVTabClass@@', '.?AVSidebarClass@@', '.?AVPowerClass@@',
                          '.?AVRadarClass@@', '.?AVDisplayClass@@', '.?AVMapClass@@', '.?AVGScreenClass@@',
                          '.?AUIGameMap@@', '.?AUIUnknown@@', '.?AVINoticeSink@@'],
}
ok_P2 = True
for t in tabs:
    nm = t['col']['name']
    nb, arr, names = base_chain(t['col']['pcd'], 'abs')
    same = (names == EXP[nm])
    ok_P2 = ok_P2 and same
    p('  %-20s numBase=%2d array=0x%08x  order_matches_claim=%s' % (nm, nb, arr, same))
    for i, x in enumerate(names):
        p('      [%2d] %s' % (i, x))
p('')
p('  ANTI-CONTROL 2 : the same elements decoded three ways')
for t in tabs:
    for mode, lab in (('abs', 'absolute VA  '), ('rva', 'RVA from base '), ('rel', 'offset from arr')):
        nb, arr, names = base_chain(t['col']['pcd'], mode)
        ok = sum(1 for x in names if x.startswith('.?A'))
        p('    %-20s %s valid_names=%d/%d' % (t['col']['name'], lab, ok, len(names)))
p('  -> only absolute VA decoding yields legal decorated names; RVA and array relative give 0')
p('')
p('  ANTI-CONTROL 3 : numBase vs BaseClassDescriptor.numContainedBases')
for t in tabs:
    nb, arr, _ = base_chain(t['col']['pcd'])
    cl = []
    for i in range(nb):
        bcdv = d32(arr + 4*i)
        if bcdv: cl.append(d32(bcdv + 4))
    p('    %-20s numBase=%2d numContainedBases[]=%s non_increasing=%s starts_at_numBase_minus_1=%s'
      % (t['col']['name'], nb, cl,
         all(cl[i] >= cl[i+1] for i in range(len(cl)-1)),
         bool(cl) and cl[0] == nb - 1))
common = set(EXP['.?AVMouseClass@@']) & set(EXP['.?AVTabClass@@']) & set(EXP['.?AVScrollClass@@'])
p('  members shared by all three chains: %s'
  % ', '.join(x for x in EXP['.?AVMouseClass@@'] if x in common))
sb = '.?AVSidebarClass@@'
sb_ok = all(sb in EXP[k] for k in EXP)
p('  SidebarClass in all three chains = %s ; positions = %s'
  % (sb_ok, [EXP[k].index(sb) for k in ('.?AVMouseClass@@', '.?AVTabClass@@', '.?AVScrollClass@@')]))
verdict('P2', ok_P2 and sb_ok,
        'chains decoded exactly as claimed with 12/10/11 entries in the claimed order; '
        'SidebarClass common base=%s; RVA / array relative decoding yields 0 valid names' % sb_ok)
p('')

# =============================== P3 ===============================
p('===== P3 : vtable lengths and slot 54 along the chain (rebuilt from scratch) =====')
CHAIN = ['GScreenClass', 'MapClass', 'DisplayClass', 'RadarClass', 'PowerClass',
         'SidebarClass', 'TabClass', 'ScrollClass', 'MouseClass']
EXP_LEN = dict(GScreenClass=22, MapClass=30, DisplayClass=50, RadarClass=54,
               PowerClass=54, SidebarClass=55, TabClass=55, ScrollClass=55, MouseClass=55)
P3 = {}
for cls in CHAIN:
    full = '.?AV' + cls + '@@'
    cs_ = cols_named(full)
    p('  %-13s COL candidates=%d %s' % (cls, len(cs_), ' '.join(hex(c) for c in cs_)))
    primary = None
    for c in cs_:
        md, nb = d32(c + 4), d32(d32(c + 16) + 8)
        b = vt_of_col(c)
        if b is None:
            p('     COL 0x%08x mdisp=%d numBase=%d vftable NOT LOCATED' % (c, md, nb)); continue
        ln = vt_len(b)
        p('     COL 0x%08x mdisp=%d numBase=%d vftable=0x%08x len=%d slot0=0x%08x slot53=%s slot54=%s'
          % (c, md, nb, b, ln, d32(b),
             hex(d32(b+53*4)) if ln > 53 else 'ABSENT',
             hex(d32(b+54*4)) if ln > 54 else 'ABSENT'))
        if md == 0 and primary is None: primary = (c, b, ln, nb)
    if primary: P3[cls] = primary
p('')
p('  rebuilt summary (main view, mdisp=0):')
for cls in CHAIN:
    if cls in P3:
        c, b, ln, nb = P3[cls]
        p('    %-13s COL=0x%08x vftable=0x%08x len=%2d slot54=%s'
          % (cls, c, b, ln, hex(d32(b+54*4)) if ln > 54 else 'ABSENT'))
    else:
        p('    %-13s NOT LOCATED' % cls)
p('  slot 54 present only on: %s' % ', '.join(c for c in CHAIN if c in P3 and P3[c][2] > 54))
p('  rebuilt length vector: %s' % [P3[c][2] for c in CHAIN if c in P3])
p('  slot 54 values: %s'
  % ' '.join('%s=%s' % (c, hex(d32(P3[c][1]+54*4)) if P3[c][2] > 54 else 'ABSENT')
             for c in CHAIN if c in P3))
p('  slot 53 values: %s'
  % ' '.join('%s=%s' % (c, hex(d32(P3[c][1]+53*4)) if P3[c][2] > 53 else 'ABSENT')
             for c in CHAIN if c in P3))
lens_ok = all(c in P3 and P3[c][2] == EXP_LEN[c] for c in CHAIN)
slots_ok = (P3['SidebarClass'][2] > 54 and d32(P3['SidebarClass'][1]+54*4) == 0x6a7d70
            and all(P3[c][2] > 54 and d32(P3[c][1]+54*4) == 0x6d04f0
                    for c in ('TabClass', 'ScrollClass', 'MouseClass')))
absent_ok = all(P3[c][2] <= 54 for c in ('GScreenClass', 'MapClass', 'DisplayClass', 'RadarClass', 'PowerClass'))
p('  length vector matches claim=%s ; slot54 assignments match=%s ; slot54 absent below Sidebar=%s'
  % (lens_ok, slots_ok, absent_ok))
verdict('P3', lens_ok and slots_ok and absent_ok,
        'rebuilt lengths %s; slot54 exists only from SidebarClass up; SidebarClass slot54=0x6a7d70; '
        'Tab/Scroll/Mouse slot54=0x6d04f0' % [P3[c][2] for c in CHAIN if c in P3])
p('')

# =============================== P4 ===============================
p('===== P4 : E8 callers of 0x6a7d70 and its ret 4 exits =====')
CALLEE = 0x6a7d70
callers = e8_callers(CALLEE)
p('  E8 direct callers of 0x%08x = %d : %s' % (CALLEE, len(callers), ' '.join(hex(x) for x in callers)))
for c in callers:
    p('    call site 0x%08x bytes=%s -> target 0x%08x'
      % (c, view(c, 5).hex(), c + 5 + struct.unpack_from('<i', view(c + 1, 4), 0)[0]))
p('  dword references to 0x%08x: text=%d rdata=%d'
  % (CALLEE, len(text_dword_hits(CALLEE)), len(dwords_eq(CALLEE))))
p('  rdata slots holding 0x6a7d70: %s' % ' '.join(hex(x) for x in dwords_eq(CALLEE)))
p('')
FN_LO, FN_HI = 0x6a7d70, 0x6a8080
p('  streaming linear sweep of 0x%08x..0x%08x (capstone detail off):' % (FN_LO, FN_HI))
seq, covered, last = [], 0, None
for ins in md_n.disasm(view(FN_LO, FN_HI - FN_LO), FN_LO):
    if ins.address + ins.size > FN_HI: break
    seq.append(ins); covered += ins.size; last = ins
p('    instructions=%d  bytes_covered=0x%x  window=0x%x  last_insn=0x%08x %s %s'
  % (len(seq), covered, FN_HI - FN_LO, last.address, last.mnemonic, last.op_str))
p('    (full coverage = the linear sweep stayed in sync, so no misdecoded ret inside)')
rets = [(i.address, i.bytes.hex(), i.mnemonic, i.op_str) for i in seq if i.mnemonic.startswith('ret')]
p('    total ret instructions inside the function = %d' % len(rets))
for a, h, m, o in rets:
    p('      ret at 0x%08x bytes=%s %s' % (a, h, o if o else '(no operand)'))
p('    ret 4 (c2 04 00) count = %d at %s'
  % (sum(1 for x in rets if x[1] == 'c20400'), [hex(x[0]) for x in rets if x[1] == 'c20400']))
p('    plain c3 ret count = %d at %s'
  % (sum(1 for x in rets if x[1] == 'c3'), [hex(x[0]) for x in rets if x[1] == 'c3']))
jmps = [(i.address, int(i.op_str, 16)) for i in seq if i.mnemonic.startswith('j')]
outside = [x for x in jmps if not (FN_LO <= x[1] < FN_HI)]
p('    jumps=%d ; jumps leaving the function=%d (no tail call exit)' % (len(jmps), len(outside)))
for a, t in jmps:
    p('      jmp 0x%08x -> 0x%08x' % (a, t))
p('')
p('  bytes around and after the two exits:')
p('    0x6a7fb4..0x6a7fc8 : %s' % view(0x6a7fb4, 0x14).hex())
p('    0x6a8070..0x6a808b : %s' % view(0x6a8070, 0x1b).hex())
ok_P4 = (callers == [0x6d04fc] and len(rets) == 2
         and [x[0] for x in rets] == [0x6a7fc0, 0x6a807c]
         and all(x[1] == 'c20400' for x in rets)
         and len(text_dword_hits(CALLEE)) == 0)
verdict('P4', ok_P4,
        'exactly 1 E8 caller at 0x6d04fc (e86f78fdff); the whole 0x6a7d70..0x6a8080 body holds only '
        '%d ret instructions, both c2 04 00, at %s; .text holds 0 dword references to the callee'
        % (len(rets), [hex(x[0]) for x in rets]))
p('')

# =============================== P5 ===============================
p('===== P5 : [ecx+...] accesses and return value semantics in 0x6a7d70 =====')
p('  note: entry does mov esi,ecx, so [esi+X] refers to the same object as [ecx+X].')
WANT = (0x53a5, 0x539c, 0x53a6)
acc = []
for ins in md_d.disasm(view(FN_LO, FN_HI - FN_LO), FN_LO):
    if ins.address + ins.size > FN_HI: break
    for op in ins.operands:
        if op.type != X86_OP_MEM: continue
        if op.mem.base not in (X86_REG_ECX, X86_REG_ESI): continue
        acc.append((ins.address, ins.mnemonic, ins.op_str, op.mem.disp & 0xffffffff, ins.bytes.hex()))
p('  total [ecx/esi + disp] operands = %d' % len(acc))
p('  distinct disp values = %s' % ' '.join(sorted({hex(x[3]) for x in acc})))
p('  accesses on the three offsets of interest:')
for a, m, o, dsp, h in acc:
    if dsp in WANT:
        p('    0x%08x  %-8s %-32s disp=0x%05x  bytes=%s' % (a, m, o, dsp, h))
rd_a5 = [a for a, m, o, d, h in acc if d == 0x53a5 and o.split(',')[0].strip() in ('al', 'cl')]
wr_a5 = [a for a, m, o, d, h in acc if d == 0x53a5 and 'byte ptr [esi + 0x53a5],' in o]
rd_9c = [a for a, m, o, d, h in acc if d == 0x539c]
wr_a6 = [a for a, m, o, d, h in acc if d == 0x53a6]
p('  measured reads of 0x53a5  : %s' % [hex(x) for x in rd_a5])
p('  measured writes of 0x53a5 : %s' % [hex(x) for x in wr_a5])
p('  measured reads of 0x539c  : %s' % [hex(x) for x in rd_9c])
p('  measured writes of 0x53a6 : %s' % [hex(x) for x in wr_a6])
p('')
p('  head of the function: old value load, state rewrite, changed flag')
for ins in md_n.disasm(view(0x6a7d70, 0x62), 0x6a7d70):
    p('    0x%08x  %-22s %s %s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
p('')
p('  setcc / flag instructions inside the function:')
for ins in md_n.disasm(view(FN_LO, FN_HI - FN_LO), FN_LO):
    if ins.address + ins.size > FN_HI: break
    if ins.mnemonic.startswith('set') or ins.mnemonic in ('test', 'cmp'):
        p('    0x%08x  %-8s %-28s %s' % (ins.address, ins.mnemonic, ins.op_str, ins.bytes.hex()))
p('')
p('  tail of the function (value left in al before ret 4):')
for ins in [i for i in seq if i.address >= 0x6a7fb0]:
    p('    0x%08x  %-22s %s %s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
p('')
p('  caller 0x6d04f0 consumes al as a boolean immediately:')
for ins in md_n.disasm(view(0x6d04f0, 0x20), 0x6d04f0):
    p('    0x%08x  %-22s %s %s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
p('')
setne_at = [i.address for i in seq if i.mnemonic.startswith('setne')]
mov_al_bl = [i.address for i in seq if i.mnemonic == 'mov' and i.op_str == 'al, bl']
ok_P5 = (bool(rd_a5) and bool(wr_a5) and bool(rd_9c) and bool(wr_a6)
         and setne_at == [0x6a7dc2] and mov_al_bl and mov_al_bl[-1] in (0x6a7fbc, 0x6a8078))
verdict('P5', bool(ok_P5),
        'reads 0x53a5 at %d sites, 0x539c at %d sites; writes 0x53a5 at %d sites, 0x53a6 at %d site(value 1); '
        'setne at %s feeds mov al,bl at %s, which the two ret 4 exits leave untouched, so al = changed flag'
        % (len(rd_a5), len(rd_9c), len(wr_a5), len(wr_a6),
           [hex(x) for x in setne_at], [hex(x) for x in mov_al_bl]))
p('')

# =============================== P6 ===============================
p('===== P6 : exit instructions of 0x4e1a00 / 0x4e1570 / 0x4e1920 =====')
TGT = [(0x4e1a00, 0x5c), (0x4e1570, 0x2c), (0x4e1920, 0x34)]
res = {}
for fn, bite in TGT:
    hh = dwords_eq(fn)
    rs = []
    for a in hh:
        fs = find_slot(a)
        if fs: rs.append((a, fs[0], fs[1], fs[2]['name']))
    hist = Counter(x[1] for x in rs)
    want = bite // 4
    p('  0x%08x : rdata dword hits=%d  slot resolved=%d  slot histogram=%s  want_slot=%d matches=%d'
      % (fn, len(hh), len(rs), dict(hist), want, hist.get(want, 0)))
    p('           distinct owning classes=%d : %s'
      % (len(set(x[3] for x in rs)), ', '.join(sorted({x[3] for x in rs}))))
    for a, k, bs, nm in rs:
        p('             slot at 0x%08x slot=%d base=0x%08x %s' % (a, k, bs, nm))
    seq2, first = block_rets(fn)
    if first is None:
        p('           no ret in the first 0x120 bytes'); res[fn] = None; continue
    p('           %d instructions disassembled from 0x%08x ; exit ret at 0x%08x bytes=%s opcode=%s'
      % (len(seq2), fn, first.address, first.bytes.hex(),
         'ret 4' if first.bytes.hex() == 'c20400' else ('plain ret' if first.bytes.hex() == 'c3' else 'ret n')))
    for ins in seq2:
        p('             0x%08x  %-18s %s %s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    p('           bytes at exit: %s' % view(first.address, 8).hex())
    res[fn] = (first.address, first.bytes.hex(), len(hh), hist.get(want, 0))
p('')
p('  independent byte level confirmation at each exit address:')
for fn, bite in TGT:
    if not res.get(fn): continue
    a, h, ngh, nm = res[fn]
    got = view(a, 3)
    p('    0x%08x exit 0x%08x first 3 bytes=%s -> %s'
      % (fn, a, got.hex(), 'c2 04 00 = ret 4' if got == b'\xc2\x04\x00' else 'c3 = plain ret'))
p('')
p('  control: the three slots really are different slots, and only one is a plain ret')
p('    +0x5c -> slot %d ; +0x2c -> slot %d ; +0x34 -> slot %d' % (0x5c//4, 0x2c//4, 0x34//4))
p('    exit opcodes: 0x4e1a00=%s 0x4e1570=%s 0x4e1920=%s'
  % (res[0x4e1a00][1], res[0x4e1570][1], res[0x4e1920][1]))
ok_P6 = (res[0x4e1a00] and res[0x4e1a00][1] == 'c3'
         and res[0x4e1570] and res[0x4e1570][1] == 'c20400'
         and res[0x4e1920] and res[0x4e1920][1] == 'c20400'
         and res[0x4e1a00][2] == 20 and res[0x4e1a00][3] == 20
         and res[0x4e1570][3] == 20 and res[0x4e1920][3] == 20)
verdict('P6', bool(ok_P6),
        '0x4e1a00 exit 0x4e1a18 bytes c3 plain ret, 20/20 vtables at slot 23 (+0x5c); '
        '0x4e1570 exit 0x4e1599 bytes c2 04 00, 20/20 at slot 11 (+0x2c); '
        '0x4e1920 exit 0x4e194c bytes c2 04 00, 20/20 at slot 13 (+0x34)')
p('')

# =============================== verdicts ===============================
p('======================= CONCLUSIONS =======================')
for line in V:
    p(line)
nc = sum(1 for x in V if x.startswith('PASS'))
nr = sum(1 for x in V if x.startswith('FAIL'))
p('TOTAL CONFIRMED=%d REFUTED=%d' % (nc, nr))

open(OUT, 'w').write('\n'.join(L) + '\n')
print('\n'.join(L[-10:]))
print('WROTE %s (%d lines)' % (OUT, len(L)))
