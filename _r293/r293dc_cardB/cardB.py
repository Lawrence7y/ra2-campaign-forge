import sys, os, re, json, hashlib, difflib

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV  = ROOT + '/_r281_lead/insn.tsv'
BIN  = ROOT + '/ra2bench/gamemd.exe'
SYMB = ROOT + '/out/reverse/symbols.json'
IMAGE_BASE = 0x400000

lines = []
def emit(s=''):
    lines.append(str(s))

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def a16(s):
    return int(s, 16)

def hexaddr(a):
    return '%08X' % a

# ---------- T1: symbols ----------
emit('== T1 SYMBOLS ==')
sym = json.load(open(SYMB))
classes = sym['classes']
sub_prefix = '?$Initializer@V'
suffix = '@@@MultiplayerGameMode'
base_name = 'InitializerBase@MultiplayerGameMode'
subs = []
for name, c in classes.items():
    if name.startswith(sub_prefix) and name.endswith(suffix) and name != base_name:
        vf = c.get('vfuncs', [])
        if len(vf) != 2:
            emit('WARN unexpected vfunc_count class=%s count=%d' % (name, len(vf)))
            continue
        mode = name[len(sub_prefix):-len(suffix)]
        subs.append((mode, [a16(vf[0]), a16(vf[1])], c))
subs.sort(key=lambda x: x[0])
base_vf = [a16(v) for v in classes[base_name]['vfuncs']]
slots = []  # (mode, idx, addr)
for mode, vf, c in subs:
    for i, addr in enumerate(vf):
        slots.append((mode, i, addr, c['vtable_va']))
emit('subclass_count=%d expected=6' % len(subs))
emit('base_class=%s vfuncs=%s' % (base_name, ' '.join(hexaddr(x) for x in base_vf)))
emit('slot_total=%d expected=12' % len(slots))
for mode, i, addr, vt in slots:
    emit('SLOT mode=%-22s idx=%d addr=%s vtable=%s' % (mode, i, hexaddr(addr), vt))
seen = {}
dupes = []
for mode, i, addr, vt in slots:
    if addr in seen:
        dupes.append((seen[addr], (mode, i), addr))
    seen[addr] = (mode, i)
emit('duplicate_entry_addresses=%d' % len(dupes))
for a, b, addr in dupes:
    emit('DUP %s %s == %s' % (a, b, hexaddr(addr)))

# ---------- TSV scan ----------
tsv_rows = 0
insn = {}
tsv_sha = hashlib.sha256()
with open(TSV, 'rb') as fb:
    for raw in fb:
        tsv_rows += 1
        tsv_sha.update(raw)
        line = raw.decode('ascii', 'replace').rstrip('\n')
        if not line:
            continue
        parts = line.split('\t')
        if len(parts) < 4:
            emit('WARN malformed TSV row: %r' % line[:80])
            continue
        a = a16(parts[0])
        if a not in insn:
            insn[a] = (parts[1], parts[2], parts[3])
emit('== TSV ==')
emit('row_count=%d unique_addresses=%d' % (tsv_rows, len(insn)))
emit('tsv_sha256=%s' % tsv_sha.hexdigest()[:16])

# ---------- body extraction ----------
def normalize(inst):
    b, m, o = inst
    # replace 0xNNNNNNNN immediates with IMM
    o = re.sub(r'0x[0-9A-Fa-f]{8}', 'IMM', o)
    return (m, o)

def extract(entry):
    body = []
    a = entry
    max_addr = max(insn) if insn else 0
    while a in insn:
        inst = insn[a]
        body.append((a, inst))
        if inst[1].lower().startswith('ret'):
            return body, a
        # next increasing address present
        nxt = None
        # addresses are dense in .text but not every byte; find next key > a within 16 bytes
        for d in range(1, 17):
            if a + d in insn:
                nxt = a + d
                break
        if nxt is None:
            return body, None
        a = nxt
    return body, None

def body_norm_sha(body):
    joined = '|'.join('%s %s' % normalize(inst) for a, inst in body)
    return hashlib.sha256(joined.encode()).hexdigest()

def raw_bytes(body):
    return b''.join(bytes.fromhex(inst[0]) for a, inst in body)

def desc_call(body):
    direct = any(inst[0][:2].lower() == 'e8' for a, inst in body)
    indirect = any(inst[0][:2].lower() == 'ff' and inst[1].lower() == 'call' for a, inst in body)
    return direct, indirect

# ---------- T2 ----------
emit('== T2 ENTRY PRESENCE ==')
missing = []
for mode, i, addr, vt in slots:
    inst = insn.get(addr)
    if inst is None:
        missing.append(addr)
        emit('MISSING %s mode=%s idx=%d' % (hexaddr(addr), mode, i))
    else:
        emit('PRESENT %s mode=%-22s idx=%d bytes=%s mnemonic=%s operand=%s' %
             (hexaddr(addr), mode, i, inst[0], inst[1], inst[2]))
emit('missing_count=%d' % len(missing))

# ---------- T3 ----------
emit('== T3 BODY TABLE ==')
bodies = {}
all_entries = [addr for _, _, addr, _ in slots] + base_vf + [0x5D8900, 0x5D88B0]
for addr in all_entries:
    if addr in insn:
        bodies[addr] = extract(addr)
emit('%-8s %-6s %-8s %-18s %-8s %-8s' % ('addr', 'count', 'ret', 'norm_sha16', 'E8call', 'FFcall'))
for mode, i, addr, vt in slots:
    body, ret = bodies.get(addr, ([], None))
    direct, indirect = desc_call(body)
    emit('%-8s %-6d %-8s %-18s %-8s %-8s' %
         (hexaddr(addr), len(body), hexaddr(ret) if ret else 'NONE',
          body_norm_sha(body)[:16], 'Y' if direct else 'N', 'Y' if indirect else 'N'))
for mode, i, addr, vt in slots:
    body, ret = bodies.get(addr, ([], None))
    emit('BODY %s mode=%s idx=%d count=%d ret=%s norm_sha=%s' %
         (hexaddr(addr), mode, i, len(body), hexaddr(ret) if ret else 'NONE', body_norm_sha(body)))
    if len(body) <= 30:
        for a, inst in body:
            emit('  %s  %s  %-8s %s' % (hexaddr(a), inst[0], inst[1], inst[2]))
    else:
        for a, inst in body[:12]:
            emit('  F %s  %s  %-8s %s' % (hexaddr(a), inst[0], inst[1], inst[2]))
        emit('  ...')
        for a, inst in body[-8:]:
            emit('  L %s  %s  %-8s %s' % (hexaddr(a), inst[0], inst[1], inst[2]))

# ---------- T4 ----------
emit('== T4 GROUPING ==')
groups = {}
for mode, i, addr, vt in slots:
    h = body_norm_sha(bodies.get(addr, ([], None))[0])
    groups.setdefault(h, []).append((mode, i, addr))
emit('distinct_normalized_bodies=%d of %d slots' % (len(groups), len(slots)))
for h, mem in sorted(groups.items(), key=lambda kv: kv[1][0][2]):
    emit('GROUP %s size=%d members=%s' % (h[:16], len(mem), ','.join(hexaddr(a) for m, i, a in mem)))
    if len(mem) > 1:
        first = mem[0][2]
        rb1 = raw_bytes(bodies[first][0]).hex()
        emit('  RAW %s %s' % (hexaddr(first), rb1))
        for m, i, a in mem[1:]:
            rb2 = raw_bytes(bodies[a][0]).hex()
            emit('  RAW %s %s' % (hexaddr(a), rb2))
            emit('  DIFF %s vs %s identical=%s' %
                 (hexaddr(first), hexaddr(a), rb1 == rb2))
            sm = difflib.SequenceMatcher(None, rb1, rb2)
            for tag, i1, i2, j1, j2 in sm.get_opcodes():
                if tag != 'equal':
                    emit('    %s a[%d:%d]=%s b[%d:%d]=%s' %
                         (tag, i1, i2, rb1[i1:i2], j1, j2, rb2[j1:j2]))

# positive control
emit('== POSITIVE CONTROL base vfuncs ==')
pos = base_vf
pos_sha = [body_norm_sha(bodies.get(a, ([], None))[0]) for a in pos]
for a, h in zip(pos, pos_sha):
    body, ret = bodies.get(a, ([], None))
    emit('BASE %s count=%d ret=%s norm_sha=%s' %
         (hexaddr(a), len(body), hexaddr(ret) if ret else 'NONE', h))
    if len(body) <= 30:
        for aa, inst in body:
            emit('  %s  %s  %-8s %s' % (hexaddr(aa), inst[0], inst[1], inst[2]))
    else:
        for aa, inst in body[:12]:
            emit('  F %s  %s  %-8s %s' % (hexaddr(aa), inst[0], inst[1], inst[2]))
        emit('  ...')
        for aa, inst in body[-8:]:
            emit('  L %s  %s  %-8s %s' % (hexaddr(aa), inst[0], inst[1], inst[2]))
emit('base_pos_same_group=%s' % (pos_sha[0] == pos_sha[1]))
emit('base_005D7FD0_sha=%s' % pos_sha[0])
emit('base_004C9150_sha=%s' % pos_sha[1])

# negative control
emit('== NEGATIVE CONTROL unrelated addresses ==')
neg = [0x5D8900, 0x5D88B0]
neg_sha = {}
for a in neg:
    body, ret = bodies.get(a, ([], None))
    h = body_norm_sha(body)
    neg_sha[a] = h
    emit('NEG %s count=%d ret=%s norm_sha=%s' %
         (hexaddr(a), len(body), hexaddr(ret) if ret else 'NONE', h))
    if len(body) <= 30:
        for aa, inst in body:
            emit('  %s  %s  %-8s %s' % (hexaddr(aa), inst[0], inst[1], inst[2]))
    else:
        for aa, inst in body[:12]:
            emit('  F %s  %s  %-8s %s' % (hexaddr(aa), inst[0], inst[1], inst[2]))
        emit('  ...')
        for aa, inst in body[-8:]:
            emit('  L %s  %s  %-8s %s' % (hexaddr(aa), inst[0], inst[1], inst[2]))
    collisions = [hexaddr(x) for m, i, x, vt2 in slots if body_norm_sha(bodies.get(x, ([], None))[0]) == h]
    emit('NEG %s grouped_with_slots=%s' % (hexaddr(a), ','.join(collisions) if collisions else 'NONE'))

# ---------- T5 PE verification ----------
emit('== T5 PE BYTE VERIFICATION ==')
bin_sha = sha256_file(BIN)[:16]
import pefile
pe = pefile.PE(BIN, fast_load=True)
rva_off = lambda rva: pe.get_offset_from_rva(rva)
def va_to_off(va):
    rva = va - IMAGE_BASE
    return rva_off(rva)
pe_matches = 0
for mode, i, addr, vt in slots:
    off = va_to_off(addr)
    win = pe.__data__[off:off+24]
    pe_hex = win.hex()
    tsv_hex = ''
    a = addr
    chunks = []
    for _ in range(24):
        inst = insn.get(a)
        if inst is None:
            break
        b = bytes.fromhex(inst[0])
        chunks.append(inst[0])
        a += len(b)
    tsv_hex = ''.join(chunks)
    match = tsv_hex.startswith(pe_hex) and len(pe_hex) == 48
    if match:
        pe_matches += 1
    emit('PE %s off=0x%X match=%s' % (hexaddr(addr), off, 'YES' if match else 'NO'))
    emit('  PE   %s' % pe_hex)
    emit('  TSV  %s' % tsv_hex)
pe.close()

# ---------- T6 verdict ----------
emit('== T6 VERDICT ==')
distinct = len(groups)
if distinct == 12 and len(dupes) == 0:
    verdict = 'H1'
elif distinct == 1:
    verdict = 'H2'
else:
    verdict = 'H3'
emit('verdict=%s distinct_bodies=%d duplicate_entries=%d' % (verdict, distinct, len(dupes)))
for h, mem in sorted(groups.items(), key=lambda kv: kv[1][0][2]):
    emit('  GROUP %s: %s' % (h[:16], ', '.join('%s[%s idx %d]' % (hexaddr(a), m, i) for m, i, a in mem)))
emit('semantic_role_named_from_static_bytes=NO (only disassembly, no runtime values)')
emit('subclass_differentiation=BY_DISTINCT_INITIALIZER_BODIES' if distinct == 12 else 'PARTIAL_OR_SHARED_INITIALIZER_BODIES')

# ---------- self-check ----------
emit('== SELF-CHECK ==')
out = '\n'.join(lines) + '\n'
emit('insn_tsv_sha256_prefix=%s' % tsv_sha.hexdigest()[:16])
emit('gamemd_exe_sha256_prefix=%s' % bin_sha)
emit('row_count=%d' % tsv_rows)
emit('output_line_count=%d' % (out.count('\n') + lines.count('') + 1))
emit('CHECK T2_presence=%s' % ('PASS' if not missing else 'FAIL'))
emit('CHECK T5_PE_matches=%d/12 %s' % (pe_matches, 'PASS' if pe_matches == 12 else 'FAIL'))
emit('CHECK T4_positive_base_not_same=%s' % ('PASS' if pos_sha[0] != pos_sha[1] else 'VERIFY_IDENTICAL'))
emit('CHECK T4_negative_no_collision=%s' % ('PASS' if all(not [x for m,i,x,vt3 in slots if body_norm_sha(bodies.get(x,([],None))[0])==neg_sha[a]] for a in neg) else 'FAIL'))
# finalize with true counts computed from final text
final = '\n'.join(lines) + '\n'
final += 'backtick_count=%d\n' % final.count('`')
final += 'cr_count=%d\n' % final.count('\r')
import re as _re
final = _re.sub(r'output_line_count=\d+', 'output_line_count=%d' % final.count('\n'), final)
sys.stdout.write(final)
