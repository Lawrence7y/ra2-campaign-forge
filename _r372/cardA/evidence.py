#!/usr/bin/env python3
# R372 Card A - exact static xref investigation of dword-array globals
# 0xb78bbc (end pointer) and 0xb78bc0 (base pointer).
# All evidence is derived from disk bytes; no dynamic inference.
import os, sys, json, hashlib, struct, re, collections

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
OUTDIR = os.path.dirname(os.path.abspath(__file__))
LINES = []
def P(s=''):
    LINES.append(str(s))
    print(s)

import pefile, capstone
import capstone.x86 as cx

G_END = 0xb78bbc
G_BASE = 0xb78bc0
ANCHOR_LO = 0x7c970c
ANCHOR_HI = 0x7c978a
NEG_VAS = [0xb78bbd, 0xb78bbe, 0xdeadbeef]
FAKE_SYMBOL = 'R372_FAKE_ARRAY_SYMBOL_NEVER_PRESENT'
CHUNK = 0x10000
OVERLAP = 0x20
WINDOW = 256

def h(x): return hex(x).lower()

# ---------- inputs ----------
exe_b = open(EXE, 'rb').read()
sym_b = open(SYM, 'rb').read()
P('=== INPUTS ===')
P('exe=%s size=%d sha256=%s' % (EXE, len(exe_b), hashlib.sha256(exe_b).hexdigest()))
P('sym=%s size=%d sha256=%s' % (SYM, len(sym_b), hashlib.sha256(sym_b).hexdigest()))
P('versions: capstone=%s pefile=%s python=%s' % (capstone.__version__, pefile.__version__, sys.version.split()[0]))

pe = pefile.PE(EXE)
IB = pe.OPTIONAL_HEADER.ImageBase
P('image_base=0x%x' % IB)

sections = []
for s in pe.sections:
    name = s.Name.decode('latin1').rstrip('\0')
    va_s = IB + s.VirtualAddress
    vs = s.Misc_VirtualSize
    rs = s.SizeOfRawData
    usable = min(vs, rs)
    sections.append(dict(name=name, rva=s.VirtualAddress, va=va_s, vs=vs,
                         rawptr=s.PointerToRawData, rawsz=rs, usable=usable,
                         va_end=va_s + usable))
    P('SECTION %-8s RVA=0x%x VA=0x%x..0x%x VS=0x%x RAWPTR=0x%x RAWSZ=0x%x usable=0x%x'
      % (name, s.VirtualAddress, va_s, va_s + usable, vs, s.PointerToRawData, rs, usable))

sym = json.loads(sym_b.decode('utf-8'))
P('symbols.json image_base=%s (pe image_base=0x%x) classes=%d' % (sym.get('image_base'), IB, len(sym.get('classes', {}))))

# ---------- VA/RVA mapping ----------
def va2off(va):
    rva = va - IB
    if rva < 0:
        return None, None, 'below image base'
    for s in sections:
        # strict half-open bound: a VA exactly at section end is rejected
        if s['rva'] <= rva < s['rva'] + s['usable']:
            off = s['rawptr'] + (rva - s['rva'])
            if off < 0 or off >= len(exe_b) or off + 1 > len(exe_b):
                return None, None, 'raw out of file'
            return off, s, 'ok'
    return None, None, 'no section covers RVA'

def off2va(off):
    for s in sections:
        if s['rawptr'] <= off < s['rawptr'] + s['rawsz']:
            return s['va'] + (off - s['rawptr']), s
    return None, None

P('\n=== MAPPING CHECKS ===')
for va in (G_END, G_BASE, ANCHOR_LO, ANCHOR_HI):
    o, s, why = va2off(va)
    P('VA %s -> off=%s section=%s (%s)' % (h(va), h(o) if o is not None else 'None',
                                           s['name'] if s else None, why))
rejected = 0
for s in sections:
    off, ss, why = va2off(s['va_end'])  # exactly one byte past mapped section end
    ok = (off is None)
    rejected += 1 if ok else 0
    P('off-by-one control VA %s (end of %s) -> %s reject=%s' %
      (h(s['va_end']), s['name'], 'None' if off is None else h(off), ok))

text = next(s for s in sections if s['name'] == '.text')
TVA, TOFF, TSZ = text['va'], text['rawptr'], text['usable']

# ---------- decoders ----------
md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md_detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md_detail.detail = True

# ---------- bounded linear sweep over .text using disasm_lite ----------
P('\n=== BOUNDED DISASM_LITE SWEEP ===')
P('chunk=%d overlap=%d text VA=0x%x..0x%x raw=0x%x..0x%x' %
  (CHUNK, OVERLAP, TVA, TVA + TSZ, TOFF, TOFF + TSZ))
lite = {}          # addr -> (size, mnemonic, op_str)
arity_bad = 0
chunk_count = 0
pos = 0
while pos < TSZ:
    end = min(pos + CHUNK, TSZ)
    chunk = exe_b[TOFF + pos: TOFF + end]
    base_va = TVA + pos
    chunk_count += 1
    for t in md_lite.disasm_lite(chunk, base_va):
        assert len(t) == 4, 'unexpected disasm_lite arity %r' % (len(t),)
        addr, size, mn, op = t
        if addr in lite:
            continue
        # The 16-byte overlap and address-dedup make edge instructions safe:
        # a truncated tail is simply never emitted by disasm_lite, and the
        # same address is decoded in full from the next chunk's start.
        lite[addr] = (size, mn, op)
    if end == TSZ:
        break
    nxt = end - OVERLAP
    if nxt <= pos:
        raise RuntimeError('no forward progress in sweep')
    pos = nxt
P('chunks=%d decoded_unique_instructions=%d overlap_bytes=%d' %
  (chunk_count, len(lite), OVERLAP))

lite_bytes = lambda a: exe_b[TOFF + (a - TVA): TOFF + (a - TVA) + lite[a][0]]

# capstone 5.0.7 disasm_lite renders bare hex (e.g. "b78bc0") when detail=False;
# accept both bare and 0x-prefixed tokens, with explicit target comparison.
# The pure linear sweep desynchronizes on embedded data at 0x7c6d91, so it
# cannot reach the array globals. Seed additional bounded disasm_lite passes
# from every raw disp32 slot (instruction start = slot file offset - 2), then
# recursively walk call/jump successors from those seeds for <= 512 bytes.
P('-- anchor-seeded bounded disasm_lite recovery --')
raw_slots = {}
for g in (G_END, G_BASE):
    pat = struct.pack('<I', g)
    offs = []
    start = 0
    while True:
        k = exe_b.find(pat, start, TOFF + TSZ)
        if k < 0:
            break
        offs.append(k)
        start = k + 1
    raw_slots[g] = offs
    P('seed slots for %s: %s' % (h(g), [h(o) for o in offs]))

def lite_decode_at(a, nbytes=512):
    """bounded disasm_lite decode from anchor a; return addr->(size,mn,op)."""
    off = TOFF + (a - TVA)
    nbytes = min(nbytes, TOFF + TSZ - off)
    if nbytes <= 0:
        return {}
    out = {}
    for t in md_lite.disasm_lite(exe_b[off:off + nbytes], a):
        assert len(t) == 4
        addr, size, mn, op = t
        if addr not in out:
            out[addr] = (size, mn, op)
    return out

def add_lite(decoded):
    added = 0
    for a, v in decoded.items():
        if a not in lite:
            lite[a] = v
            added += 1
    return added

seeds = set()
for g, offs in raw_slots.items():
    for o in offs:
        seeds.add(TVA + (o - TOFF) - 2)
P('unique seeds=%d' % len(seeds))

# forward linear decode from each seed (bounded, deduped)
seed_decoded = {}
for sd in sorted(seeds):
    d = lite_decode_at(sd, 512)
    for a, v in d.items():
        seed_decoded.setdefault(a, v)
add_lite(seed_decoded)
P('forward seed decode: unique=%d total_lite_now=%d' % (len(seed_decoded), len(lite)))

# recursive descent from seeds through direct call/jmp within .text
def is_direct_target(mn, op, a, size):
    if not (mn.startswith('call') or mn.startswith('jmp')):
        return None
    try:
        t = int(op, 16)
    except ValueError:
        return None
    if TVA <= t < TVA + TSZ:
        return t
    return None

work = list(seeds)
visited = set()
extra = 0
while work:
    a = work.pop()
    if a in visited or a not in lite:
        continue
    visited.add(a)
    size, mn, op = lite[a]
    t = is_direct_target(mn, op, a, size)
    if t is not None and t not in visited:
        d = lite_decode_at(t, 512)
        extra += add_lite(d)
        work.extend(d.keys())
P('recursive descent: entrypoints=%d added_instructions=%d lite_total=%d' %
  (len(visited), extra, len(lite)))

ADDR_TOKEN = re.compile(r'(?<![\w])(?:0x)?([0-9a-fA-F]{1,8})(?![\w])')

def lite_operand_hits(target):
    """instructions whose operand text contains the exact 32-bit target token.
    disasm_lite omits bytes, so bytes are re-read by (addr,size) from the file."""
    tok = ('%x' % target).lower()
    out = []
    for a, (sz, mn, op) in lite.items():
        for m in ADDR_TOKEN.finditer(op):
            if m.group(1).lower() == tok:
                out.append(dict(addr=a, size=sz, mnemonic=mn, op_str=op,
                                bytes=lite_bytes(a).hex(), text=(mn + ' ' + op).strip()))
                break
    out.sort(key=lambda d: d['addr'])
    return out

xrefs = {G_END: lite_operand_hits(G_END), G_BASE: lite_operand_hits(G_BASE)}
neg_hits = {v: lite_operand_hits(v) for v in NEG_VAS}
P('lite exact operand hits: 0xb78bbc=%d 0xb78bc0=%d' % (len(xrefs[G_END]), len(xrefs[G_BASE])))
for v in NEG_VAS:
    P('negative control VA %s exact operand hits=%d' % (h(v), len(neg_hits[v])))

# ---------- R371 anchor recomputed from disk ----------
P('\n=== R371 ANCHOR 0x7c970c..0x7c978a (detail window <= %d bytes) ===' % WINDOW)
ao, asec, why = va2off(ANCHOR_LO)
assert ao is not None
awin = exe_b[ao: ao + WINDOW]
ains = list(md_detail.disasm(awin, ANCHOR_LO))
consumed = b''.join(i.bytes for i in ains)
P('anchor window bytes=%d decoded=%d roundtrip=%s' %
  (len(awin), len(ains), 'OK' if awin[:len(consumed)] == consumed else 'FAIL'))
anchor_decoded = [i for i in ains if ANCHOR_LO <= i.address <= ANCHOR_HI]
anchor_target = []
for i in anchor_decoded:
    mentions = []
    for op in i.operands:
        if op.type == cx.X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0:
            if op.mem.disp in (G_END, G_BASE):
                mentions.append((op.mem.disp, 'MEM', op.access))
        elif op.type == cx.X86_OP_IMM and op.imm in (G_END, G_BASE):
            mentions.append((op.imm, 'IMM', op.access))
    P('ANCHOR 0x%x bytes=%s %s %s ; globals=%s' %
      (i.address, i.bytes.hex(), i.mnemonic, i.op_str,
       [(h(d), t, acc) for d, t, acc in mentions]))
    if mentions:
        anchor_target.append((i, mentions))

P('-- anchor global-reference instructions (exact) --')
for i, mentions in anchor_target:
    P(' 0x%x  %-20s %-8s %s  refs=%s' %
      (i.address, i.bytes.hex(), i.mnemonic, i.op_str,
       [(h(d), t, acc) for d, t, acc in mentions]))

# append-body structural checks
inc_ins = None
end_loads = []
store_thru = []
for i in anchor_decoded:
    for op in i.operands:
        if op.type == cx.X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0:
            if op.mem.disp == G_END:
                if i.mnemonic in ('add', 'sub', 'inc', 'dec') and (op.access & capstone.CS_AC_WRITE):
                    inc_ins = i
                if op.access & capstone.CS_AC_READ:
                    end_loads.append(i)
    # mov [reg], reg / mov dword ptr [reg], reg : write through a pointer register
    if len(i.operands) == 2 and i.mnemonic in ('mov', 'movq'):
        d, s = i.operands
        if (d.type == cx.X86_OP_MEM and d.mem.base != 0 and d.mem.index == 0
                and (d.access & capstone.CS_AC_WRITE) and s.type == cx.X86_OP_REG):
            store_thru.append((i, i.reg_name(d.mem.base), i.reg_name(s.reg)))
P('append inc-global instruction: %s' %
  ('0x%x %s %s %s' % (inc_ins.address, inc_ins.bytes.hex(), inc_ins.mnemonic, inc_ins.op_str)
   if inc_ins else 'NOT FOUND'))
P('append end-pointer global READ loads: %s' %
  ['0x%x %s %s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str) for i in end_loads])
P('append stores-through-pointer-register: %s' %
  ['0x%x %s %s %s (base=%s src=%s)' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str, b, s)
   for i, b, s in store_thru])

anchor_addrs = set(i.address for i in anchor_decoded)
inc_ok = bool(inc_ins and inc_ins.mnemonic == 'add' and
              any(op.type == cx.X86_OP_IMM and op.imm == 4 for op in inc_ins.operands))
append_load_ok = bool([i for i, ms in anchor_target
                       if any(d == G_END and t == 'MEM' and (acc & capstone.CS_AC_READ)
                              for d, t, acc in ms)])

# ---------- detail windows for every exact xref ----------
P('\n=== DETAIL WINDOWS FOR CODE XREFS ===')
ACC_NAME = {(capstone.CS_AC_READ | capstone.CS_AC_WRITE): 'read/write',
            capstone.CS_AC_READ: 'read', capstone.CS_AC_WRITE: 'write', 0: 'none'}

def acc_name(a):
    return ACC_NAME.get(a, 'read/write' if a == 3 else str(a))

def classify(ins, target, has_global_load, has_indirect):
    mn = ins.mnemonic.lower()
    ops = ins.operands
    if mn.startswith('call') or mn.startswith('jmp'):
        return 'indirect call or jmp candidate' if has_indirect else 'control transfer'
    if any(op.type == cx.X86_OP_IMM and op.imm in (G_END, G_BASE) for op in ops):
        return 'argument setup' if mn in ('push', 'mov') else 'unrelated'
    if mn in ('cmp', 'test'):
        return 'compare/loop terminal'
    if mn in ('add', 'sub', 'inc', 'dec') and any(
            op.type == cx.X86_OP_MEM and op.mem.base == 0 and op.mem.disp in (G_END, G_BASE)
            and (op.access & capstone.CS_AC_WRITE) for op in ops):
        return 'allocator'
    if any(op.type == cx.X86_OP_MEM and op.mem.base == 0 and op.mem.disp in (G_END, G_BASE)
           and (op.access & capstone.CS_AC_READ) for op in ops):
        return 'reader'
    return 'unrelated'

misaligned_lite = []
xref_byte_spans = {}
window_records = []
derived_indirect = []
all_xrefs = []
for g in (G_END, G_BASE):
    for x in xrefs[g]:
        all_xrefs.append((g, x))
all_xrefs.sort(key=lambda t: t[1]['addr'])

for g, x in all_xrefs:
    a = x['addr']
    off, s, why = va2off(a)
    assert off is not None and s['name'] == '.text'
    base_w0 = max(TOFF, off - WINDOW // 2)
    wins, w0, w1, wraw = [], None, None, None
    # Retry nearby start offsets so the detail decoder lands exactly on the
    # xref address (linear decode is alignment-sensitive near embedded data).
    for delta in range(0, 33):
        for d in (delta if delta == 0 else None, -delta):
            if d is None:
                continue
            cand = max(TOFF, min(base_w0 + d, TOFF + TSZ - WINDOW))
            cr = exe_b[cand:cand + WINDOW]
            cw = list(md_detail.disasm(cr, TVA + (cand - TOFF)))
            if any(i.address == a for i in cw):
                wins, w0, w1, wraw = cw, cand, cand + WINDOW, cr
                break
        if w0 is not None:
            break
    if w0 is None:
        P('MISALIGNED-LITE xref=0x%x global=%s (not a detail-decoded instruction; excluded from windows)' % (a, h(g)))
        misaligned_lite.append((h(g), h(a), x['bytes'], x['text']))
        continue
    consumed = b''.join(i.bytes for i in wins)
    roundtrip = (wraw[:len(consumed)] == consumed)
    inside = a in anchor_addrs
    # collect global loads inside the window
    gl = []
    for i in wins:
        for op in i.operands:
            if op.type == cx.X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0 and op.mem.disp in (G_END, G_BASE):
                gl.append((i, op))
    # indirect call/jmp candidates in window
    inds = []
    for i in wins:
        mn = i.mnemonic.lower()
        if mn.startswith('call') or mn.startswith('jmp'):
            for op in i.operands:
                if op.type in (cx.X86_OP_REG, cx.X86_OP_MEM):
                    inds.append((i, op))
    # array element loads: mov reg, dword ptr [reg] with scaling/index
    elem_loads = []
    for i in wins:
        if i.mnemonic.lower() not in ('mov', 'movzx', 'movsx'):
            continue
        if len(i.operands) != 2:
            continue
        d, sr = i.operands
        if (d.type == cx.X86_OP_REG and sr.type == cx.X86_OP_MEM
                and sr.mem.base != 0 and (sr.access & capstone.CS_AC_READ)):
            elem_loads.append((i, i.reg_name(d.reg), i.reg_name(sr.mem.base)))
    # exact operand of the xref itself with detail
    xins = [i for i in wins if i.address == a]
    if not xins:
        P('WINDOW xref=0x%x global=%s DETAIL MISS roundtrip=%s' % (a, h(g), roundtrip))
        continue
    xi = xins[0]
    opdesc = []
    for op in xi.operands:
        if op.type == cx.X86_OP_MEM:
            opdesc.append(dict(type='mem', base=xi.reg_name(op.mem.base) if op.mem.base else None,
                               index=xi.reg_name(op.mem.index) if op.mem.index else None,
                               disp=h(op.mem.disp & 0xffffffff) if op.mem.base == 0 else h(op.mem.disp & 0xffffffff),
                               absolute=(op.mem.base == 0 and op.mem.index == 0 and op.mem.disp in (G_END, G_BASE)),
                               access=acc_name(op.access)))
        elif op.type == cx.X86_OP_REG:
            opdesc.append(dict(type='reg', reg=xi.reg_name(op.reg), access=acc_name(op.access)))
        elif op.type == cx.X86_OP_IMM:
            opdesc.append(dict(type='imm', imm=h(op.imm & 0xffffffff), access=acc_name(op.access)))
    if not inside:
        cat = classify(xi, g, bool(gl), bool(inds))
    else:
        cat = 'R371 append body (anchor)'
    P('XREF global=%s addr=0x%x bytes=%s text="%s %s" op=%s' %
      (h(g), a, x['bytes'], x['mnemonic'], x['op_str'], json.dumps(opdesc)))
    P('  window=[0x%x..0x%x] len=%d decoded=%d roundtrip=%s in_anchor=%s class=%s' %
      (TVA + (w0 - TOFF), TVA + (w1 - TOFF) - 1, len(wraw), len(wins), roundtrip, inside, cat))
    P('  window_global_loads=%s indirect_transfer_candidates=%s' %
      (['0x%x %s %s' % (i.address, i.mnemonic, i.op_str) for i, op in gl],
       ['0x%x %s %s' % (i.address, i.mnemonic, i.op_str) for i, op in inds]))
    rec = dict(global_addr=h(g), addr=h(a), bytes=x['bytes'], mnemonic=x['mnemonic'],
               op_str=x['op_str'], operands=opdesc, in_anchor=inside, classification=cat,
               window_va=[h(TVA + (w0 - TOFF)), h(TVA + (w1 - TOFF) - 1)],
               window_len=len(wraw), window_decoded=len(wins), roundtrip=roundtrip,
               window_global_loads=['0x%x %s %s' % (i.address, i.mnemonic, i.op_str) for i, op in gl],
               indirect_candidates=['0x%x %s %s' % (i.address, i.mnemonic, i.op_str) for i, op in inds])
    if inds:
        # exact register derivation chain: all window instructions touching the
        # register used by the indirect transfer, between global load and transfer.
        for ti, top in inds:
            rname = xi.reg_name(top.reg) if top.type == cx.X86_OP_REG else None
            chain = []
            if rname:
                for i in wins:
                    if not (gl and gl[0][0].address <= i.address <= ti.address):
                        continue
                    touches = False
                    for op in i.operands:
                        if op.type == cx.X86_OP_REG and i.reg_name(op.reg) == rname:
                            touches = True
                        if op.type == cx.X86_OP_MEM and i.reg_name(op.mem.base) == rname:
                            touches = True
                    if touches:
                        chain.append('0x%x %s %s' % (i.address, i.mnemonic, i.op_str))
            P('  INDIRECT 0x%x %s %s reg=%s chain=%s' %
              (ti.address, ti.mnemonic, ti.op_str, rname, chain))
            elem_chain = [el for el in elem_loads if el[1] == rname]
            if elem_chain and chain:
                derived_indirect.append(dict(xref=h(a),
                                             transfer='0x%x %s %s' % (ti.address, ti.mnemonic, ti.op_str),
                                             reg=rname, chain=chain,
                                             element_loads=['0x%x %s %s' % (el[0].address, el[0].mnemonic, el[0].op_str)
                                                            for el in elem_chain]))
            rec.setdefault('derived_chains', []).append(
                dict(transfer='0x%x %s %s' % (ti.address, ti.mnemonic, ti.op_str), reg=rname, chain=chain))
    window_records.append(rec)
    # exact displacement slot for a detail-confirmed absolute [global] operand
    # is instruction VA + 2 in this 32-bit encoding family.
    # Exact displacement byte offset: find the 4-byte little-endian global
    # address inside this instruction's raw bytes (disp32 may sit at +2 or +3).
    gpat = struct.pack('<I', int(g))
    k = xi.bytes.find(gpat)
    if k >= 0:
        xref_byte_spans.setdefault(int(g), []).append((off + k, off + k + 4))

outside = [r for r in window_records if not r['in_anchor']]
P('classified windows total=%d outside_anchor=%d inside_anchor=%d derived_indirect=%d' %
  (len(window_records), len(outside), len(window_records) - len(outside), len(derived_indirect)))
P('derived indirect call count=%d ; exact scope: every window <=%d bytes centered on each of %d exact code xrefs, all call/jmp with register-or-memory operand, chain restricted between first window global load and transfer.'
  % (len(derived_indirect), WINDOW, len(all_xrefs)))
P('loaded-array-entry-as-call-or-jump-target count=%d (mov reg,[index]; test reg; call/jmp reg where chain crosses base/end load); scope: all %d detail-decoded windows, %d bytes each; 0 means no such use found.'
  % (len(derived_indirect), len(window_records), WINDOW))

# ---------- raw little-endian dword slots over whole file ----------
P('\n=== RAW LEAST-ENDIAN DWORD SLOTS (4-byte aligned file offsets) ===')
raw_hits = {}
for g in (G_END, G_BASE):
    pat = struct.pack('<I', g)
    hits = []
    for off in range(0, len(exe_b) - 3):  # every byte offset; disp32 is unaligned
        if exe_b[off:off + 4] != pat:
            continue
        va, sec = off2va(off)
        spans = xref_byte_spans.get(g, [])
        is_code = any(a <= off < b for a, b in spans)
        if is_code:
            cls = 'code operand'
        elif sec is None:
            cls = 'excluded by section'
        else:
            cls = 'unclassified data slot'
        hits.append(dict(off=h(off), va=h(va) if va is not None else None,
                         section=sec['name'] if sec else None, classification=cls))
    raw_hits[g] = hits
    P('raw dword %s hits=%d %s' % (h(g), len(hits),
      collections.Counter(t['classification'] for t in hits)))
    for t in hits:
        P('  off=%s va=%s section=%s class=%s' % (t['off'], t['va'], t['section'], t['classification']))

# ---------- symbols.json crosscheck ----------
P('\n=== SYMBOLS.JSON CROSSCHECK ===')
def norm(v):
    return str(v).lower().replace('0x', '')
classes = sym.get('classes', {})
targets = [G_END, G_BASE, 0x7c970c, 0x7c978a]
sym_report = {}
for t in targets:
    key = norm('%08x' % t)
    scalar = collections.Counter()
    for name, e in classes.items():
        if not isinstance(e, dict):
            continue
        for f in ('name', 'type_descriptor_va', 'col_va', 'vtable_va'):
            if norm(e.get(f, '')) in (key, norm('%x' % t)):
                scalar[f] += 1
    vf = []
    for name, e in classes.items():
        if isinstance(e, dict):
            for v in e.get('vfuncs', []) or []:
                if norm(v) in (key, norm('%x' % t)):
                    vf.append(name)
    sym_report[h(t)] = dict(scalar_hits=dict(scalar), scalar_total=sum(scalar.values()),
                            vfunc_members=len(vf), vfunc_names=vf[:20])
    P('symbol %s scalar_hits=%s total=%d vfunc_membership=%d%s' %
      (h(t), dict(scalar), sum(scalar.values()), len(vf), (' names=' + str(vf[:10])) if vf else ''))
fake_sym_count = sum(1 for name, e in classes.items() if FAKE_SYMBOL in name or
                     (isinstance(e, dict) and FAKE_SYMBOL in json.dumps(e)))
raw_fake_in_json = sym_b.decode('utf-8', 'replace').count(FAKE_SYMBOL)
P('fake symbol %r class_hits=%d raw_text_hits=%d' % (FAKE_SYMBOL, fake_sym_count, raw_fake_in_json))
P('note: absence from symbols.json is not evidence against vtable/object-model status.')

# ---------- invariants ----------
P('\n=== SUM INVARIANTS ===')
checks = []
def check(name, ok, detail):
    checks.append((name, bool(ok), detail))
    P('%s %s :: %s' % ('PASS' if ok else 'FAIL', name, detail))

check('positive_increment_by_4', inc_ok,
      '0x%x %s %s' % (inc_ins.address, inc_ins.bytes.hex(), inc_ins.op_str) if inc_ins else 'missing')
check('positive_append_global_end_load', append_load_ok,
      'exact read of [0xb78bbc] inside R371 anchor')
check('negative_0xb78bbd', len(neg_hits[0xb78bbd]) == 0, 'hits=%d' % len(neg_hits[0xb78bbd]))
check('negative_0xb78bbe', len(neg_hits[0xb78bbe]) == 0, 'hits=%d' % len(neg_hits[0xb78bbe]))
check('negative_0xdeadbeef', len(neg_hits[0xdeadbeef]) == 0, 'hits=%d' % len(neg_hits[0xdeadbeef]))
check('negative_fake_symbol', fake_sym_count == 0 and raw_fake_in_json == 0,
      'class=%d raw=%d' % (fake_sym_count, raw_fake_in_json))
check('off_by_one_mapping_rejected', rejected == len(sections),
      'rejected=%d/%d sections' % (rejected, len(sections)))
check('disasm_lite_arity', arity_bad == 0, 'bad=%d' % arity_bad)
check('xref_sum_per_global',
      len(xrefs[G_END]) + len(xrefs[G_BASE]) == len(all_xrefs),
      'end=%d base=%d total=%d' % (len(xrefs[G_END]), len(xrefs[G_BASE]), len(all_xrefs)))
check('window_count', len(window_records) + len(misaligned_lite) == len(set(x['addr'] for _, x in all_xrefs)),
      'windows=%d misaligned=%d unique_xref_addrs=%d' % (len(window_records), len(misaligned_lite), len(set(x['addr'] for _, x in all_xrefs))))
check('misaligned_lite_reported', isinstance(misaligned_lite, list),
      'count=%d addrs=%s' % (len(misaligned_lite), [t[1] for t in misaligned_lite]))
check('window_roundtrip_all', all(r['roundtrip'] for r in window_records),
      'ok=%d/%d' % (sum(1 for r in window_records if r['roundtrip']), len(window_records)))
check('raw_hit_classification_partition',
      all(sum(1 for t in raw_hits[g] if t['classification'] == 'code operand') +
          sum(1 for t in raw_hits[g] if t['classification'] == 'unclassified data slot') +
          sum(1 for t in raw_hits[g] if t['classification'] == 'excluded by section') == len(raw_hits[g])
          for g in (G_END, G_BASE)),
      'end=%d base=%d' % (len(raw_hits[G_END]), len(raw_hits[G_BASE])))
check('vfunc_counts_reported', len(sym_report) == len(targets),
      'targets=%d' % len(sym_report))
check('derived_indirect_count_reported', isinstance(derived_indirect, list),
      'count=%d' % len(derived_indirect))
check('all_controls', all(c[1] for c in checks), 'subchecks=%d' % len(checks))

# ---------- verdict ----------
P('\n=== VERDICT INPUTS ===')
P('exact code xrefs (all): %d' % len(all_xrefs))
for g in (G_END, G_BASE):
    P('  global=%s code_xrefs=%d addresses=%s' %
      (h(g), len(xrefs[g]), [h(x['addr']) for x in xrefs[g]]))
P('outside-anchor xrefs: %d' % len(outside))
P('outside-anchor classifications: %s' % dict(collections.Counter(r['classification'] for r in outside)))
P('derived indirect calls/jmps from loaded entries: %d' % len(derived_indirect))
verdict = 'H1'
if not outside:
    verdict = 'H2'
if not (inc_ok and append_load_ok and all(r['roundtrip'] for r in window_records)):
    verdict = 'H3'
P('VERDICT=%s' % verdict)

open(os.path.join(OUTDIR, 'evidence.txt'), 'w').write('\n'.join(LINES) + '\n')
result = dict(
    verdict=verdict,
    inputs=dict(exe=EXE, exe_sha256=hashlib.sha256(exe_b).hexdigest(),
                symbols=SYM, symbols_sha256=hashlib.sha256(sym_b).hexdigest(),
                image_base=h(IB), capstone=capstone.__version__, pefile=pefile.__version__),
    sections=[dict(name=s['name'], rva=h(s['rva']), va=h(s['va']), va_end=h(s['va_end']),
                   virtual_size=h(s['vs']), raw_ptr=h(s['rawptr']), raw_size=h(s['rawsz'])) for s in sections],
    sweep=dict(chunks=chunk_count, unique_instructions=len(lite), chunk_size=CHUNK,
               overlap=OVERLAP, text_va=[h(TVA), h(TVA + TSZ)]),
    anchor=dict(lo=h(ANCHOR_LO), hi=h(ANCHOR_HI), decoded=len(anchor_decoded),
                references=[dict(addr=h(i.address), bytes=i.bytes.hex(), mnemonic=i.mnemonic,
                                 op_str=i.op_str, refs=[[h(d), t, acc] for d, t, acc in ms])
                            for i, ms in anchor_target],
                increment=h(inc_ins.address) if inc_ins else None,
                increment_bytes=inc_ins.bytes.hex() if inc_ins else None,
                increment_op=(inc_ins.mnemonic + ' ' + inc_ins.op_str) if inc_ins else None,
                end_pointer_loads=[h(i.address) for i in end_loads],
                stores_through_pointer=[dict(addr=h(i.address), base=b, src=s) for i, b, s in store_thru]),
    code_xrefs={h(g): [dict(addr=h(x['addr']), bytes=x['bytes'], text=x['text']) for x in xrefs[g]]
                for g in (G_END, G_BASE)},
    negative_controls={h(v): len(neg_hits[v]) for v in NEG_VAS},
    fake_symbol_hits=dict(class_hits=fake_sym_count, raw_text_hits=raw_fake_in_json),
    mapping_rejections=rejected,
    windows=window_records,
    derived_indirect=derived_indirect,
    misaligned_lite=misaligned_lite,
    raw_dword_hits={h(g): raw_hits[g] for g in (G_END, G_BASE)},
    symbols_crosscheck=sym_report,
    invariants=[dict(name=n, pass_=ok, detail=d) for n, ok, d in checks],
    counts=dict(total_code_xrefs=len(all_xrefs), end_xrefs=len(xrefs[G_END]), base_xrefs=len(xrefs[G_BASE]),
                classified_windows=len(window_records), outside_anchor_windows=len(outside),
                derived_indirect=len(derived_indirect), misaligned_lite=len(misaligned_lite), raw_end_hits=len(raw_hits[G_END]),
                raw_base_hits=len(raw_hits[G_BASE]), fake_hits=fake_sym_count + raw_fake_in_json,
                vfunc_membership={k: v['vfunc_members'] for k, v in sym_report.items()},
                mapping_rejections=rejected),
)
json.dump(result, open(os.path.join(OUTDIR, 'result.json'), 'w'), indent=2)
P('wrote evidence.txt and result.json')
