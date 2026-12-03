#!/usr/bin/env python3
# R293CB: static vtable 0x7eee74 slot census. Read-only on inputs.
import os, sys, json, hashlib, re, struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE  = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYMS = os.path.join(ROOT, "out/reverse/symbols.json")
VT   = 0x7eee74
NVT  = 0x7eee78
VFUNCS = {0x5d7fd0, 0x4c9150}
FSTART, FEND = 0x5d7589, 0x5d7cc8
TRACE_START = 0x5d7200
STORE_SITE = 0x5d7582

def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

try:
    import pefile
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM
except Exception as e:
    print("IMPORT_FAILURE", repr(e)); sys.exit(2)

exe_sha, sym_sha = sha(EXE), sha(SYMS)
print("=== INPUTS ===")
print("exe:", EXE, "sha256:", exe_sha, "size:", os.path.getsize(EXE))
print("sym:", SYMS, "sha256:", sym_sha, "size:", os.path.getsize(SYMS))

pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    name = s.Name.decode('latin1').rstrip('\x00')
    va = IB + s.VirtualAddress
    raw = s.get_data()
    secs.append({'name': name, 'va': va, 'vsize': s.Misc_VirtualSize,
                 'rawsize': s.SizeOfRawData, 'data': raw})
    print("SECTION %-8s VA=0x%08x VSIZE=0x%x RAWSIZE=0x%x" % (name, va, s.Misc_VirtualSize, s.SizeOfRawData))
print("ImageBase=0x%08x" % IB)

def locate(name):
    for s in secs:
        if s['name'] == name:
            return s
    raise RuntimeError("missing section " + name)

text = locate('.text'); rdata = locate('.rdata')
TVA, TDAT = text['va'], text['data']
RVA, RDAT = rdata['va'], rdata['data']

def sec_for(va):
    for s in secs:
        st = s['va']; en = st + max(s['vsize'], s['rawsize'])
        if st <= va < en:
            off = va - st
            if 0 <= off < len(s['data']):
                return s, off
    return None, None

# symbols.json context (small, targeted)
with open(SYMS, 'r', encoding='utf-8', errors='replace') as f:
    symtxt = f.read()
sym_hits = []
for m in re.finditer(r'.{0,180}(?:InitializerBase@MultiplayerGameMode|7eee74).{0,180}', symtxt, re.S | re.I):
    sym_hits.append(re.sub(r'\s+', ' ', m.group(0))[:380])
print("=== SYMBOLS.JSON CONTEXT (max 4) ===")
for h in sym_hits[:4]:
    print(h)

# ---------- whole .text linear sweep with disasm_lite (detail=False) ----------
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
md.skipdata = True
lite = []
for (a, sz, mn, ops) in md.disasm_lite(TDAT, TVA):
    lite.append((a, sz, mn, ops))
print("=== .TEXT SWEEP === instructions:", len(lite))

pat_good = struct.pack('<I', VT)
pat_bad  = struct.pack('<I', NVT)

def raw_hits(data, base, pat):
    out = []
    p = data.find(pat)
    while p != -1:
        out.append(base + p)
        p = data.find(pat, p + 1)
    return out

good_raw_va = raw_hits(TDAT, TVA, pat_good)
bad_raw_va  = raw_hits(TDAT, TVA, pat_bad)
print("raw imm32-pattern hits 0x%08x in .text: %d" % (VT, len(good_raw_va)))
print("raw imm32-pattern hits 0x%08x in .text: %d" % (NVT, len(bad_raw_va)))

# Map raw hits onto instructions from the linear sweep
by_addr = {a: (a, sz, mn, ops) for (a, sz, mn, ops) in lite}
hits = []
for va in good_raw_va:
    found = None
    for (a, sz, mn, ops) in lite:
        if a <= va < a + sz:
            raw = TDAT[a - TVA: a - TVA + sz]
            if pat_good in raw:
                found = (a, sz, mn, ops, raw.hex())
                break
    if found:
        hits.append({'kind': 'instruction', 'va': hex(found[0]),
                     'mnemonic': found[2], 'operands': found[3],
                     'bytes': found[4], 'pattern_va': hex(va)})
    else:
        # fall back: detail disasm of a small window ending at va+4
        cand = None
        for back in range(1, 16):
            st = va - back
            s, off = sec_for(st)
            if s is None or s['name'] != '.text':
                continue
            m2 = Cs(CS_ARCH_X86, CS_MODE_32); m2.detail = False; m2.skipdata = True
            for ins in m2.disasm(TDAT[off:off + back + 4 + 8], st):
                if ins.address <= va < ins.address + ins.size:
                    rb = TDAT[ins.address - TVA: ins.address - TVA + ins.size]
                    if pat_good in rb:
                        cand = (ins.address, ins.size, ins.mnemonic, ins.op_str, rb.hex())
                    break
            if cand:
                break
        if cand:
            hits.append({'kind': 'instruction_window', 'va': hex(cand[0]),
                         'mnemonic': cand[2], 'operands': cand[3],
                         'bytes': cand[4], 'pattern_va': hex(va)})
        else:
            hits.append({'kind': 'raw_only', 'va': hex(va), 'pattern_va': hex(va)})
print("=== (a) imm32 0x%08x instruction hits (%d) ===" % (VT, len(hits)))
for h in hits:
    print("  ", json.dumps(h))

# ---------- (b) .rdata dword hits ----------
rdata_hits = [hex(v) for v in raw_hits(RDAT, RVA, pat_good)]
print("=== (b) .rdata dword 0x%08x hits (%d) ===" % (VT, len(rdata_hits)))
for v in rdata_hits[:40]:
    print("  ", v)
# show neighbouring dwords at each hit (vtable slots)
print("--- dwords around each .rdata hit ---")
for v in rdata_hits:
    s, off = sec_for(int(v, 16))
    if s and s['name'] == '.rdata':
        blob = RDAT[max(0, off - 8): off + 24]
        dws = [hex(x) for x in struct.unpack('<%dI' % (len(blob) // 4), blob[:len(blob)//4*4])]
        print("  ", v, "=>", dws)

# ---------- (c) direct E8/E9 landing edges ----------
edges = []
for (a, sz, mn, ops) in lite:
    if mn not in ('call', 'jmp'):
        continue
    m = re.fullmatch(r'\s*0x([0-9a-fA-F]+)\s*', ops)
    if not m:
        continue
    tgt = int(m.group(1), 16)
    if tgt in VFUNCS:
        opc = TDAT[a - TVA] if 0 <= a - TVA < len(TDAT) else None
        opname = {0xE8: 'E8', 0xE9: 'E9'}.get(opc, 'other')
        edges.append({'caller': hex(a), 'mnemonic': mn, 'target': hex(tgt),
                      'opcode': opname, 'instr_bytes': TDAT[a-TVA:a-TVA+sz].hex()})
print("=== (c) direct E8/E9 edges to %s: count=%d ===" % ([hex(x) for x in sorted(VFUNCS)], len(edges)))
for e in edges[:10]:
    print("  ", json.dumps(e))
if len(edges) > 10:
    print("   ... %d more" % (len(edges) - 10))

# ---------- detail disasm: function window + trace window ----------
s_tr, off_tr = sec_for(TRACE_START)
nbytes = (FEND - TRACE_START)
md2 = Cs(CS_ARCH_X86, CS_MODE_32); md2.detail = True; md2.skipdata = True
func_ins = list(md2.disasm(TDAT[off_tr:off_tr + nbytes], TRACE_START))

objptr_regs, vptr_regs = set(), set()
objptr_mem, vptrslot_mem, vptr_mem = set(), set(), set()
store_evidence = []
indirect = []
direct_in_func = []

def memkey(ins, op):
    m = op.mem; parts = []
    if m.base:
        parts.append('b:' + ins.reg_name(m.base))
    if m.index:
        parts.append('i:' + ins.reg_name(m.index) + ('*' + str(m.scale) if m.scale > 1 else ''))
    parts.append('d:' + hex(m.disp & 0xffffffff))
    return '|'.join(parts)

for ins in func_ins:
    a = ins.address; mn = ins.mnemonic; ops = ins.operands
    # positive identification of the vptr store
    if a == STORE_SITE and mn == 'mov' and len(ops) == 2 and \
       ops[0].type == X86_OP_MEM and ops[1].type == X86_OP_IMM and ops[1].imm == VT:
        br = ins.reg_name(ops[0].mem.base) if ops[0].mem.base else None
        mk = memkey(ins, ops[0])
        if br: objptr_regs.add(br)
        vptrslot_mem.add(mk)
        store_evidence.append({'va': hex(a), 'bytes': ins.bytes.hex(),
                               'mnemonic': mn, 'op_str': ins.op_str,
                               'objptr_base': br, 'slot_key': mk})
    # (d) candidates inside function only
    if FSTART <= a < FEND and mn in ('call', 'jmp') and ops and ops[0].type == X86_OP_MEM:
        op = ops[0]; disp = op.mem.disp & 0xffffffff
        if disp in (0, 4) and op.mem.base:
            br = ins.reg_name(op.mem.base)
            indirect.append({'va': hex(a), 'bytes': ins.bytes.hex(),
                             'mnemonic': mn, 'op_str': ins.op_str,
                             'base_reg': br, 'disp': disp,
                             'base_is_objptr': br in objptr_regs,
                             'base_is_vptr': br in vptr_regs,
                             'vptr_derived_slot_call': br in vptr_regs})
    # (e) direct E8 calls in function to either vfunc
    if FSTART <= a < FEND and mn == 'call' and ops and ops[0].type == X86_OP_IMM:
        if ops[0].imm in VFUNCS:
            direct_in_func.append({'va': hex(a), 'bytes': ins.bytes.hex(),
                                   'target': hex(ops[0].imm)})
    # ---- forward taint propagation ----
    if mn == 'mov' and len(ops) == 2:
        d, s = ops
        if d.type == X86_OP_REG:
            dr = ins.reg_name(d.reg)
            if s.type == X86_OP_MEM:
                key = memkey(ins, s)
                sbr = ins.reg_name(s.mem.base) if s.mem.base else None
                if sbr and sbr in objptr_regs and (s.mem.disp & 0xffffffff) == 0:
                    vptr_regs.add(dr); objptr_regs.discard(dr)
                elif key in objptr_mem:
                    objptr_regs.add(dr); vptr_regs.discard(dr)
                elif key in vptrslot_mem or key in vptr_mem:
                    vptr_regs.add(dr); objptr_regs.discard(dr)
                else:
                    objptr_regs.discard(dr); vptr_regs.discard(dr)
            elif s.type == X86_OP_REG:
                sr = ins.reg_name(s.reg)
                if sr in objptr_regs:
                    objptr_regs.add(dr); vptr_regs.discard(dr)
                elif sr in vptr_regs:
                    vptr_regs.add(dr); objptr_regs.discard(dr)
                else:
                    objptr_regs.discard(dr); vptr_regs.discard(dr)
            else:
                objptr_regs.discard(dr); vptr_regs.discard(dr)
        elif d.type == X86_OP_MEM:
            key = memkey(ins, d)
            if s.type == X86_OP_REG:
                sr = ins.reg_name(s.reg)
                if sr in objptr_regs:
                    objptr_mem.add(key); vptr_mem.discard(key)
                elif sr in vptr_regs:
                    vptr_mem.add(key); objptr_mem.discard(key)
                else:
                    objptr_mem.discard(key); vptr_mem.discard(key)
            elif s.type == X86_OP_MEM:
                sk = memkey(ins, s)
                if sk in objptr_mem:
                    objptr_mem.add(key); vptr_mem.discard(key)
                elif sk in vptrslot_mem or sk in vptr_mem:
                    vptr_mem.add(key); objptr_mem.discard(key)
                else:
                    objptr_mem.discard(key); vptr_mem.discard(key)
    elif mn == 'lea':
        if ops and ops[0].type == X86_OP_REG:
            dr = ins.reg_name(ops[0].reg)
            objptr_regs.discard(dr); vptr_regs.discard(dr)
    else:
        if ops and ops[0].type == X86_OP_REG and mn not in ('push', 'cmp', 'test'):
            dr = ins.reg_name(ops[0].reg)
            objptr_regs.discard(dr); vptr_regs.discard(dr)
    if mn == 'call':
        for r in ('eax', 'ecx', 'edx'):
            objptr_regs.discard(r); vptr_regs.discard(r)

print("=== identified vptr stores in trace window ===")
for e in store_evidence:
    print("  ", json.dumps(e))
print("=== (d) indirect call/jmp [reg+disp], disp in {0,4}, inside function ===")
print("   candidates:", len(indirect))
for c in indirect:
    print("  ", json.dumps(c))
print("=== (e) direct E8 calls in function to either vfunc ===")
print("   count:", len(direct_in_func))
for c in direct_in_func:
    print("  ", json.dumps(c))
print("=== trace end taint state ===")
print("   objptr_regs:", sorted(objptr_regs), "vptr_regs:", sorted(vptr_regs))
print("   objptr_mem:", sorted(objptr_mem), "vptrslot_mem:", sorted(vptrslot_mem), "vptr_mem:", sorted(vptr_mem))

# small window around the store, for the reader
ss, soff = sec_for(STORE_SITE)
m3 = Cs(CS_ARCH_X86, CS_MODE_32); m3.detail = False; m3.skipdata = True
print("=== context around 0x%08x ===" % STORE_SITE)
for ins in m3.disasm(TDAT[soff - 16: soff + 40], STORE_SITE - 16):
    print("   %08x  %-20s %-8s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))

# ---------- controls ----------
pos = {'expected_va': hex(STORE_SITE),
       'hits': [h for h in hits if h.get('va') == hex(STORE_SITE) or h.get('pattern_va') == hex(STORE_SITE)],
       'detail_store': store_evidence}
pos['pass'] = bool(pos['hits']) and any(
    h.get('bytes', '').startswith('c705') and h.get('bytes', '').endswith('74ee7e00')
    for h in pos['hits']) or bool(store_evidence)
neg = {'expected_va': hex(NVT), 'imm32_lite_hits': 0, 'raw_pattern_hits': len(bad_raw_va),
       'raw_hit_vas': [hex(x) for x in bad_raw_va[:20]]}
for (a, sz, mn, ops) in lite:
    if re.fullmatch(r'\s*0x7eee78\s*', ops, re.I):
        neg['imm32_lite_hits'] += 1
neg['pass'] = (neg['imm32_lite_hits'] == 0)
controls_pass = bool(pos['pass'] and neg['pass'])

h1 = any(c['vptr_derived_slot_call'] for c in indirect)
verdict = 'H1' if h1 else 'H2'

out = {
    'question': 'Is there static evidence that either vtable slot 0x5d7fd0 / 0x4c9150 is read/called through the 0x7eee74 vptr stored at 0x5d7582, or only vptr stores + vtable data + direct edges?',
    'verdict': verdict,
    'inputs': {'exe_sha256': exe_sha, 'symbols_sha256': sym_sha},
    'vptr_writes': {'imm32_in_text': hits, 'detail_store_sites': store_evidence},
    'rdata_hits': rdata_hits,
    'direct_edges': {'count': len(edges), 'by_target': {
        hex(t): sum(1 for e in edges if e['target'] == hex(t)) for t in sorted(VFUNCS)},
        'first_10_callers': edges[:10]},
    'indirect_slot_candidates': indirect,
    'direct_calls_in_function': direct_in_func,
    'pos_control': pos,
    'neg_control': neg,
    'controls_pass': controls_pass,
}
print("=== FINAL JSON ===")
print(json.dumps(out, indent=2, ensure_ascii=False))

os.makedirs(os.path.join(ROOT, '_r293/r293cb/cardB'), exist_ok=True)
with open(os.path.join(ROOT, '_r293/r293cb/cardB/summary.json'), 'w', encoding='utf-8') as f:
    json.dump(out, f, indent=2, ensure_ascii=False)
    f.write('\n')
print("=== SUMMARY_JSON_WRITTEN ===")
