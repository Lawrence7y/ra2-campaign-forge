import os, re, hashlib, struct, bisect
from collections import deque
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
BIN = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
OUTDIR = '/home/t628/projects/ra2-campaign-forge/_r293/r293dd_cardA'
OUTTXT = os.path.join(OUTDIR, 'cardA.txt')

VT = [
    (0x7EEE74, 'BASE'),
    (0x7EEE80, 'MPCooperative'),
    (0x7EEE8C, 'FreeForAll'),
    (0x7EEE98, 'UnholyAlliance'),
    (0x7EEEA4, 'MultiplayerSiege'),
    (0x7EEEB0, 'MultiplayerManBattle'),
    (0x7EEEBC, 'MultiplayerBattle'),
]
DERIVED = VT[1:]
NEG = [(0x7EEE70, 'NEG_7EEE70'), (0x7EEEC0, 'NEG_7EEEC0')]
ALLV = VT + NEG
SLOT1 = [0x5C5CE0, 0x5C1470, 0x5C0DD0, 0x5C6150, 0x5CA630, 0x5CB3A0]

out = []
def emit(s=''):
    out.append(str(s))

# ---------- PE setup and vtable backing verification ----------
pe = pefile.PE(BIN)
IB = pe.OPTIONAL_HEADER.ImageBase
emit('SECTION 0 PE_AND_VTABLE_BACKING')
emit('image_base=0x%x expected=0x400000 match=%s' % (IB, 'YES' if IB == 0x400000 else 'NO'))
def va_to_off(va):
    rva = va - IB
    for sec in pe.sections:
        vs = sec.VirtualAddress
        span = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        if vs <= rva < vs + span:
            off = sec.PointerToRawData + (rva - vs)
            if off < sec.PointerToRawData + sec.SizeOfRawData:
                return off, sec.Name.rstrip(b'\0').decode('latin-1')
    return None, None
for va, name in ALLV:
    off, sec = va_to_off(va)
    if off is None:
        emit('vt 0x%x %s VA_TO_OFF_FAIL' % (va, name))
        continue
    with open(BIN, 'rb') as bf:
        bf.seek(off)
        raw = bf.read(4)
    ptr = struct.unpack('<I', raw)[0] if len(raw) == 4 else None
    emit('vt 0x%x %s sec=%s file_off=0x%x bytes=%s ptr=0x%s' % (
        va, name, sec, off, raw.hex(), format(ptr, 'x') if ptr is not None else 'NA'))

# ---------- patterns and classification ----------
pats = {}
for va, name in ALLV:
    hx = '%x' % va
    pats[va] = re.compile(r'(?<![0-9a-fA-F])(?:0[xX])?' + hx + r'(?![0-9a-fA-F])')

REGS = set('eax ebx ecx edx esi edi ebp esp ax bx cx dx si di bp sp al bl cl dl ah bh ch dh'.split())
IMMRE = re.compile(r'0[xX][0-9a-fA-F]+')

def classify(mnem, operand, bytes_s):
    m = mnem.lower()
    b = bytes_s.lower().replace(' ', '').replace('-', '')
    dest, sep, src = operand.partition(',')
    if m.startswith('mov'):
        if b.startswith('c7') and len(b) >= 4:
            try:
                modrm = int(b[2:4], 16)
            except ValueError:
                modrm = -1
            if (0x00 <= modrm <= 0x07) or (0x80 <= modrm <= 0xbe):
                return 'STORE'
        if sep and '[' in dest and ']' in dest and '[' not in src and IMMRE.search(src):
            return 'STORE'
        if sep and dest.strip().lower() in REGS and '[' not in src and IMMRE.search(src):
            return 'MOVREG'
    if m.startswith('push'):
        return 'PUSH'
    return 'OTHER'

# ---------- T1 single streaming pass ----------
hits = {va: [] for va, name in ALLV}
cls = {va: {} for va, name in ALLV}
shared = []
row_count = 0
h_ts = hashlib.sha256()
ctx = deque(maxlen=12)
prev_addr = None
with open(TSV, 'rb') as f:
    for raw in f:
        h_ts.update(raw)
        row_count += 1
        line = raw.decode('latin-1').rstrip('\r\n')
        cols = line.split('\t')
        if len(cols) < 4:
            continue
        a_s, b_s, m, o = cols[0], cols[1], cols[2], cols[3]
        matched = [va for va, name in ALLV if pats[va].search(o)]
        if matched:
            if len(matched) > 1:
                shared.append((a_s, b_s, m, o, [hex(v) for v in matched]))
            c = classify(m, o, b_s)
            rec = dict(addr=a_s, bytes=b_s, mnem=m, operand=o, cls=c,
                       prev=prev_addr, ctx=list(ctx))
            for va in matched:
                hits[va].append(rec)
                cls[va][c] = cls[va].get(c, 0) + 1
        ctx.append((a_s, m))
        prev_addr = a_s

h_bin = hashlib.sha256()
with open(BIN, 'rb') as f:
    for chunk in iter(lambda: f.read(1 << 20), b''):
        h_bin.update(chunk)

emit()
emit('SECTION T1_STREAM_HITS')
emit('tsv_rows=%d shared_hit_rows=%d' % (row_count, len(shared)))
for s in shared[:20]:
    emit('SHARED ' + repr(s))
for va, name in VT:
    hs = hits[va]
    emit('VT 0x%x %s total_hits=%d' % (va, name, len(hs)))
    for r in hs[:40]:
        emit('  %s | %s | %s | %s | cls=%s' % (
            r['addr'], r['mnem'], r['operand'], r['bytes'], r['cls']))

# ---------- T2 classification ----------
emit()
emit('SECTION T2_CLASSIFICATION')
for va, name in ALLV:
    c = cls[va]
    emit('0x%x %s total=%d STORE=%d PUSH=%d MOVREG=%d OTHER=%d sum=%d' % (
        va, name, len(hits[va]), c.get('STORE', 0), c.get('PUSH', 0),
        c.get('MOVREG', 0), c.get('OTHER', 0), sum(c.values())))

# ---------- T3 derived STORE byte verification and window disassembly ----------
emit()
emit('SECTION T3_DERIVED_STORE_VERIFICATION')
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
pe_total = 0
pe_matches = 0
store_recs = {}
for va, name in DERIVED:
    stores = [r for r in hits[va] if r['cls'] == 'STORE']
    store_recs[va] = stores
    emit('0x%x %s stores=%d' % (va, name, len(stores)))
    for r in stores:
        a = int(r['addr'], 16)
        exp = r['bytes'].lower().replace(' ', '')
        off, sec = va_to_off(a)
        if off is None:
            pe_total += 1
            emit('  addr=0x%x MAP_FAIL expected=%s actual=NA match=NO' % (a, exp))
            continue
        n = len(exp) // 2
        with open(BIN, 'rb') as f:
            f.seek(off)
            rawb = f.read(n)
            f.seek(off)
            win = f.read(32)
        act = rawb.hex()
        ok = (act == exp)
        pe_total += 1
        if ok:
            pe_matches += 1
        emit('  addr=0x%x expected=%s actual=%s match=%s sec=%s' % (
            a, exp, act, 'YES' if ok else 'NO', sec))
        shown = 0
        for ins in md.disasm(win, a):
            emit('    DIS %x: %s %s | %s' % (
                ins.address, ins.mnemonic, ins.op_str, ins.bytes.hex()))
            shown += 1
            if shown >= 3:
                break

# ---------- T4 controls ----------
emit()
emit('SECTION T4_CONTROLS')
base = VT[0][0]
bstores = [r['addr'] for r in hits[base] if r['cls'] == 'STORE']
emit('POSITIVE base 0x%x total=%d STORE=%d addrs=%s' % (
    base, len(hits[base]), len(bstores), ','.join('0x' + a for a in bstores)))
for va, name in NEG:
    hs = hits[va]
    emit('NEGATIVE 0x%x %s total=%d STORE=%d PUSH=%d MOVREG=%d OTHER=%d' % (
        va, name, len(hs), cls[va].get('STORE', 0), cls[va].get('PUSH', 0),
        cls[va].get('MOVREG', 0), cls[va].get('OTHER', 0)))
    for r in hs[:20]:
        emit('  %s | %s | %s | %s | cls=%s' % (
            r['addr'], r['mnem'], r['operand'], r['bytes'], r['cls']))

# ---------- T5 verdict ----------
# text-only second pass: ret addresses bracket the containing function
rets = []
with open(TSV, 'rb') as f:
    for raw in f:
        cols = raw.decode('latin-1').split('\t')
        if len(cols) >= 3 and cols[2].lower().startswith('ret'):
            try:
                rets.append(int(cols[0], 16))
            except ValueError:
                pass
rets.sort()
emit()
emit('RET_BOUNDARY_COUNT=%d' % len(rets))
emit()
emit('SECTION T5_VERDICT')
verdict_rows = []
for va, name in DERIVED:
    stores = store_recs[va]
    ok_stores = []
    for r in stores:
        a = int(r['addr'], 16)
        off, sec = va_to_off(a)
        if off is None:
            continue
        exp = r['bytes'].lower().replace(' ', '')
        with open(BIN, 'rb') as f:
            f.seek(off)
            rawb = f.read(len(exp) // 2)
        if rawb.hex() == exp:
            ok_stores.append(r)
    status = 'STORE_PRESENT' if ok_stores else 'NO_STORE'
    emit('DERIVED 0x%x %s status=%s byte_verified_stores=%d raw_store_hits=%d' % (
        va, name, status, len(ok_stores), len(stores)))
    for r in ok_stores:
        a = int(r['addr'], 16)
        cand = [c for c in SLOT1 if c <= a < c + 0x800]
        cal = max(cand) if cand else None
        lo = rets[bisect.bisect_left(rets, a) - 1] if bisect.bisect_left(rets, a) > 0 else None
        hi = rets[bisect.bisect_right(rets, a)]
        emit('  store_addr=0x%x nearest_prev_insn=%s ret_bracket=(%s,%s]' % (
            a, ('0x' + r['prev']) if r['prev'] else 'NA',
            ('0x%x' % lo) if lo is not None else 'NA',
            ('0x%x' % hi) if hi is not None else 'NA'))
        emit('  in_slot1_callee=%s callee_offset=%s operand=%s bytes=%s' % (
            ('0x%x' % cal) if cal is not None else 'NO',
            ('+0x%x' % (a - cal)) if cal is not None else 'NA',
            r['operand'], r['bytes']))
        emit('  context=' + ' ; '.join('%s:%s' % (x, m) for x, m in r['ctx'][-6:]))
    verdict_rows.append((va, name, status, len(ok_stores)))
n_present = sum(1 for _, _, s, _ in verdict_rows if s == 'STORE_PRESENT')
if n_present == len(verdict_rows):
    verdict = 'H1'
elif n_present == 0:
    verdict = 'H2'
else:
    verdict = 'MIXED'
emit('VERDICT=%s derived_with_verified_store=%d of %d' % (
    verdict, n_present, len(verdict_rows)))
emit('H1=at_least_one_derived_vt_has_static_store H2=no_derived_vt_has_static_store')
emit('NO_RUNTIME_INFERENCE static_only=true')

# ---------- T6 self checks ----------
rc2 = 0
with open(TSV, 'rb') as f:
    for _ in f:
        rc2 += 1
src_bt = 0
try:
    with open(__file__, 'rb') as f:
        src_bt = f.read().count(bytes([96]))
except Exception:
    pass

checks = []
checks.append(('T1_completeness_reread', row_count == rc2))
checks.append(('T2_sum_equals_T1',
               all(sum(cls[va].values()) == len(hits[va]) for va, name in ALLV)
               and sum(len(hits[va]) for va, name in VT)
               == sum(sum(cls[va].values()) for va, name in VT)))
checks.append(('T3_PE_byte_matches', pe_total > 0 and pe_matches == pe_total))
checks.append(('T4_positive_ge_7_base_stores', len(bstores) >= 7))
checks.append(('T4_negative_no_stores',
               all(cls[va].get('STORE', 0) == 0 for va, name in NEG)))

t6 = []
t6.append('SECTION T6_SELF_CHECKS')
t6.append('OUTPUT_LINES_TOKEN')
t6.append('sha256_insn_tsv_prefix=%s' % h_ts.hexdigest()[:24])
t6.append('sha256_gamemd_exe_prefix=%s' % h_bin.hexdigest()[:24])
t6.append('tsv_row_count=%d' % row_count)
t6.append('tsv_row_count_reread=%d' % rc2)
t6.append('BACKTICK_TOKEN')
t6.append('CR_TOKEN')
t6.append('SCRIPT_BT_TOKEN')
for k, v in checks:
    t6.append('CHECK %s %s' % (k, 'PASS' if v else 'FAIL'))

final_lines = len(out) + len(t6)
nb = sum(x.count(chr(96)) for x in out + t6)
nc = sum(x.count('\r') for x in out + t6)
def fin(l):
    return (l.replace('OUTPUT_LINES_TOKEN', 'output_line_count=%d' % final_lines)
             .replace('BACKTICK_TOKEN', 'backtick_count_output=%d' % nb)
             .replace('CR_TOKEN', 'cr_count_output=%d' % nc)
             .replace('SCRIPT_BT_TOKEN', 'backtick_count_script=%d' % src_bt))
t6_final = [fin(l) for l in t6]
all_final = out + t6_final
assert final_lines == len(all_final)
assert nb == sum(x.count(chr(96)) for x in all_final)
assert nc == sum(x.count('\r') for x in all_final)

with open(OUTTXT, 'w', newline='\n', encoding='utf-8') as f:
    f.write('\n'.join(all_final) + '\n')
for l in all_final:
    print(l)
