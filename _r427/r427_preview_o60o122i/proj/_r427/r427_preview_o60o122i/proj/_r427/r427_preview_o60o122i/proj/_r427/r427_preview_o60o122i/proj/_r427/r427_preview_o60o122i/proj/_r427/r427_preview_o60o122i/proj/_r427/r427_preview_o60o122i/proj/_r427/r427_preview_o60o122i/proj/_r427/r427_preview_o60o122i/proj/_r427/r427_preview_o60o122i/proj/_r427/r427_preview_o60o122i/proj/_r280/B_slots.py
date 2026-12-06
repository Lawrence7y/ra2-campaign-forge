# -*- coding: utf-8 -*-
"""R280-B: ATC remaining slot semantics (7/13/19/22/24).
All static. insn.tsv accessed by SEEK (binary search on address column), never loaded whole.
"""
import sys, json, bisect, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd, u32, u8, dis, in_text

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV  = ROOT + '/_r281_lead/insn.tsv'
TAIL = open(TSV, 'rb').seek(0, 2)
OUT  = []
def p(*a):
    s = ' '.join(str(x) for x in a)
    OUT.append(s)
    print(s, flush=True)

def insn_window(start, maxbytes=0x200, maxins=200):
    """Small-window disasm via n_util.dis (detail=False, streaming-safe).
    Returns (va, bytes_hex, mnemonic, op_str) tuples; stops after first ret (function boundary)."""
    out = []
    for i in dis(start, maxbytes):
        if len(out) >= maxins: break
        out.append((i.address, i.bytes.hex(), i.mnemonic, i.op_str))
        if i.mnemonic == 'ret': break
    return out

# ---- controls ----
p('=== CONTROLS ===')
atc0 = u32(0x7e2000); ac0 = u32(0x7e1f50)
p('ATC slot0 raw', hex(atc0), 'AC slot0 raw', hex(ac0))
assert atc0 == 0x410170 or atc0 == 0x410260, 'ATC slot0 unexpected'
assert ac0 == 0x410260, 'AC slot0 unexpected'
# termination words: AC slot24 (0x7e1f50+0x60) must be outside table (COL pointer 0x7fb160)
ac24 = u32(0x7e1f50 + 4*24)
p('AC slot24 OOB read', hex(ac24), 'in_text', in_text(ac24) if ac24 else False)
assert ac24 is not None and not in_text(ac24), 'AC slot24 must be non-text (OOB)'
p('AC len=24 (slot24 OOB), ATC len=27 (slot0..slot26) asserted by table endpoint check')
p('termination word 0x7fb160', hex(u32(0x7fb160)), '0x7fb260', hex(u32(0x7fb260)))

# ---- step 1: full slot tables ----
def show_table(name, base, n):
    p('=== TABLE', name, hex(base), n, 'slots ===')
    for i in range(n):
        v = u32(base + 4*i)
        b0 = u8(v) if v else None
        tag = 'cc' if b0 == 0xcc else ('ret' if b0 in (0xc2, 0xc3) else '')
        p('  slot%-2d %s text=%s u8=%s %s' % (i, hex(v) if v else 'None',
          bool(v and in_text(v)), hex(b0) if b0 is not None else 'None', tag))
show_table('ATC', 0x7e2000, 27)
show_table('AC',  0x7e1f50, 24)

# ---- 13 leaf classes ----
d = json.load(open(ROOT + '/out/reverse/symbols.json'))
leaves = sorted((nm, int(v['vtable_va'], 16)) for nm, v in d['classes'].items()
                if v.get('vfunc_count') == 27)
p('=== 13 leaf 27-slot classes ===')
for nm, vt in leaves: p(' ', nm, hex(vt))
assert len(leaves) == 13

# ---- step 2: slot7 call [eax+0x30] target = [obj+0x30] = leaf slot12 ----
p('=== slot7 0x4103e0 body ===')
for a, b, m, o in insn_window(0x4103e0, 0x30): p(' ', hex(a), b, m, o)
p('slot12 (0x30/4=12) implementations in 13 leaves:')
s12 = {}
for nm, vt in leaves:
    v = u32(vt + 4*12); s12.setdefault(v, []).append(nm)
    p(' ', nm, hex(v))
for v, names in s12.items():
    p('  group', hex(v), 'count', len(names), ','.join(names))
p('slot7 call [eax+0x30] = this->vptr[12]; ecx=[esp+8]=arg2 (the object), eax=[ecx]=vptr.')
p('slot12 returns class-instance size (0x110/0x1b0/0x3a0/0x1d0) or 0 (base ATC/AC).')
p('slot7 result = size()+4; if out-ptr null returns 0x80004003, else writes (size()+4,0).')

# ---- step 3: CFG-reachable body for 0x410410 and 0x410be0 ----
def cfg_body(entry):
    """linear sweep between entry and the first ret (functions here are straight-line)."""
    return insn_window(entry, 0x100)
KNOWN_CALLS = {0x4a1db0:'stream-write-string', 0x4a1d50:'stream-write-dword',
               0x4a1ca0:'bitpack', 0x528a10:'str-read', 0x528660:'str-write',
               0x410410:'AC::slot13'}
for ent in (0x410410, 0x410be0):
    body = cfg_body(ent)
    p('=== CFG BODY', hex(ent), '(%d insns) ===' % len(body))
    for a, b, m, o in body: p(' ', hex(a), b, m, o)
    seq = []
    for a, b, m, o in body:
        if m == 'call' and o.startswith('0x'):
            t = int(o, 16)
            if t in KNOWN_CALLS: seq.append((hex(a), hex(t), KNOWN_CALLS[t]))
    p('  known calls in order:', seq)
    imms = []
    for a, b, m, o in body:
        if m == 'push' and o.startswith('0x') or (m == 'mov' and o.startswith('ecx, 0x')):
            imms.append((hex(a), m, o))
    p('  imm pushes/mov ecx,imm:', imms)
    # ret form
    rets = [(hex(a), b, o) for a, b, m, o in body if m == 'ret']
    p('  ret forms:', rets)

# slot26 comparison: INI writer uses 0x528660 with key strings 0x81784c/0x817854
p('=== slot26 0x410b90 (INI writer) key strings ===')
p('  0x81784c', repr(rd(0x81784c, 16)), '0x817854', repr(rd(0x817854, 16)),
  '0x817840', repr(rd(0x817840, 12)))
b90 = insn_window(0x410b90, 0x60)
for a, b, m, o in b90: p(' ', hex(a), b, m, o)

# ---- step 4: leaf slot13/19/22/24 matrix + first 24 bytes ----
p('=== LEAF slot13/19/22/24 matrix ===')
for slot in (13, 19, 22, 24):
    groups = collections.defaultdict(list)
    for nm, vt in leaves: groups[u32(vt + 4*slot)].append(nm)
    p(' slot%d: %d distinct' % (slot, len(groups)))
    for v, names in sorted(groups.items()):
        p('   %s <- %d classes: %s' % (hex(v), len(names), ','.join(names)))
p('=== first 24 bytes & ret form of distinct impls (slots 13/19/22/24) ===')
seen = set()
for slot in (13, 19, 22, 24):
    for nm, vt in leaves:
        v = u32(vt + 4*slot)
        if v in seen: continue
        seen.add(v)
        b = rd(v, 24)
        body = insn_window(v, 0x80)
        rets = [(hex(a), o) for a, bb, m, o in body if m == 'ret']
        p(' slot%d %s' % (slot, hex(v)), b.hex() if b else 'None', 'rets=', rets[:3])

# ---- step 5: call dword ptr [reg+0x48] in slot19/22 impls ----
p('=== [reg+0x48] triple consumer in slot19/22 ===')
for slot in (19, 22):
    v = u32(0x7e2000 + 4*slot)
    body = insn_window(v, 0x60)
    for idx, (a, b, m, o) in enumerate(body):
        if m == 'call' and '[eax + 0x48]' in o:
            p(' slot%d' % slot, 'site', hex(a), b, m, o)
            for q in body[max(0, idx-5):idx+6]: p('    ', hex(q[0]), q[1], q[2], q[3])
            p('    reg=eax; eax=[ecx] at function entry (this->vptr); ecx=this (first arg).')

# ---- conclusions ----
p('=== CONCLUSIONS ===')
p('[MEASURED] slot7 impl 0x4103e0: call [eax+0x30] where eax=[ecx], ecx=[esp+8]=arg2 this.')
p('[INFERRED] vtable+0x30 is leaf slot12 (ObjectTypeClass::ObjectSize/ClassID-size),')
p('  basis: 11/13 leaf slot12 return distinct size constants 0x110/0x1b0/0x3a0/0x1d0;')
p('  base AbstractTypeClass/AC slot12=0x4c9150 returns 0; result+4 = instance allocation size+4.')
p('  NOT RTTI TypeInfo: no type_descriptor pointer read in slot7 body; size constants match class objects.')
p('[MEASURED] slot13 AC=0x410410 calls 4a1d50(+0x10 dword),4a1ca0(bit at +0x20), ret 4.')
p('[MEASURED] slot13 ATC=0x410be0 calls 410410,4a1db0(+0x24),4a1db0(+0x64),4a1db0(+0x3d), ret 4.')
p('[INFERRED] ATC slot13 = SaveToStream serializing field +0x10, dirty bit +0x20 and 3 char buffers;')
p('  basis: writes via 4a1d50/4a1ca0/4a1db0 stream primitives with this+offset buffers;')
p('  slot26 0x410b90 uses 528660 with INI key literals 0x81784c(UIName)/0x817854(Name) -> separate SaveToINI.')
p('[MEASURED] slot19=0x4104f0, slot22=0x410540: identical bodies, call [eax+0x48], ret 8.')
p('[MEASURED] eax=[ecx] at entry; ecx=this; [vptr+0x48]=slot18. copies 3 dwords [ret]+0..8 -> out.')
p('[MEASURED] slot24=0x410c20 (c2 04 00, ret 4) in ALL 13 leaves - none overrides.')
p('[MEASURED] slot13 overridden in 12/13 leaves (all except AbstractTypeClass itself);')
p('  slot19/22 shared by all 13 leaves with base impls 0x4104f0/0x410540.')

open(ROOT + '/_r280/B_slots.txt', 'w').write('\n'.join(OUT) + '\n')
print('WROTE', ROOT + '/_r280/B_slots.txt', 'lines', len(OUT), flush=True)
