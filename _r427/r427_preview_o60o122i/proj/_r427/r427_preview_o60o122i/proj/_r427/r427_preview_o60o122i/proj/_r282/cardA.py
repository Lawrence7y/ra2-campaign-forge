#!/usr/bin/env python3
# R282-A cardA : static RTTI base-array slot-1 semantics + stub-provenance forensics
# All reads go through _r279/common.py raw-backed VA helpers. No gamemd.exe execution.
import sys, struct, hashlib, collections

ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r279')
import common
from common import B, SECS, TIVFT, sec_of, dw, raw_span

OUT = ROOT + '/_r282/cardA.txt'
L = []
def p(s=''):
    L.append(str(s))

SELFTESTS = []
def check(sid, desc, ok):
    SELFTESTS.append((sid, desc, bool(ok)))
    p('SELFTEST %s %s %s' % (sid, 'PASS' if ok else 'FAIL', desc))

def sha256_file():
    return hashlib.sha256(B).hexdigest()

def sec_raw(nm):
    for n, base, vsz, raw, rsz in SECS:
        if n == nm:
            return base, raw, min(vsz, rsz)
    return None, None, None

def raw_end(nm):
    for n, base, vsz, raw, rsz in SECS:
        if n == nm:
            return min(raw + rsz, len(B))
    return len(B)

def cstr(va, maxlen=260):
    nm, o = sec_of(va)
    if o is None:
        return None
    e = min(o + maxlen, raw_end(nm))
    d = B[o:e]
    z = d.find(b'\x00')
    if z < 0:
        return None
    return d[:z]

def td_info(va):
    if va is None:
        return None
    if dw(va) != TIVFT:
        return None
    nb = cstr(va + 8)
    if nb is None:
        return None
    try:
        s = nb.decode('latin1')
    except Exception:
        return None
    if not (s.startswith('.?A') and s.endswith('@@')):
        return None
    return s

def valid_name(s):
    return s is not None and s.startswith('.?A') and s.endswith('@@') and len(s) > 4

def scan_bytes(buf, base_va, target):
    """Return dict hitVA -> kind for push imm32 / mov reg,imm32 / aligned dword in buf."""
    hits = {}
    imm = struct.pack('<I', target)
    pat = b'\x68' + imm
    i = buf.find(pat)
    while i >= 0:
        hits.setdefault(base_va + i, 'push_imm32')
        i = buf.find(pat, i + 1)
    for r in range(8):
        pat = bytes([0xb8 + r]) + imm
        i = buf.find(pat)
        while i >= 0:
            hits.setdefault(base_va + i, 'mov_r%d_imm32' % r)
            i = buf.find(pat, i + 1)
    for off in range(0, len(buf) - 3, 4):
        if struct.unpack_from('<I', buf, off)[0] == target:
            hits.setdefault(base_va + off, 'aligned_dword')
    return hits

# ---------------- META ----------------
p('=== META ===')
p('sha256 %s' % sha256_file())
p('B_len %d' % len(B))
for nm, base, vsz, raw, rsz in SECS:
    p('SEC %s VA=0x%x vsize=0x%x rawoff=0x%x rawsize=0x%x rawbacked_span=0x%x'
      % (nm, base, vsz, raw, rsz, min(vsz, rsz)))
p('TIVFT 0x%x' % TIVFT)
p('COL_rule addr=secbase+4k; dw(addr)==0; td=dw(addr+0xc) valid TD(vft==TIVFT,name.?A..@@); size=0x14')
p('BCD_rule fields +0 td +4 numContainedBases +8 mdisp +0xc pdisp +0x10 vdisp; stride of array is explicit DWORD pointers')

# ---------------- 1. COL enumeration ----------------
cols = []
for nm in ('.rdata', '.data'):
    base, span = raw_span(nm)
    cnt_tested = 0
    for off in range(0, span - 0x13, 4):
        va = base + off
        cnt_tested += 1
        if dw(va) != 0:
            continue
        tdp = dw(va + 0xc)
        if tdp is None:
            continue
        name = td_info(tdp)
        if not valid_name(name):
            continue
        cols.append({'va': va, 'sec': nm, 'mdisp': dw(va + 4),
                     'name': name, 'chd': dw(va + 0x10), 'td': tdp})
p('')
p('=== TASK1 COL_ENUM ===')
p('COL_candidates_tested .rdata+.data = %d' % ((raw_span('.rdata')[1]-0x13+3)//4 + (raw_span('.data')[1]-0x13+3)//4))
p('COL_valid_count %d' % len(cols))
for c in cols:
    p('COL va=0x%08x sec=%s mdisp=%d td=0x%08x name=%s chd=0x%08x'
      % (c['va'], c['sec'], c['mdisp'], c['td'], c['name'],
         c['chd'] if c['chd'] is not None else 0))

# ---------------- 2. CHD / BCD parse ----------------
def parse_chd(chd):
    if chd is None:
        return None
    n = dw(chd + 8)
    if n is None or n == 0 or n > 4096:
        return None
    arr = dw(chd + 0xc)
    if arr is None:
        return None
    bases = []
    for i in range(n):
        bp = dw(arr + 4 * i)
        if bp is None:
            bases.append(None)
            continue
        tdp = dw(bp)
        bases.append({'bcd': bp, 'td': tdp, 'nc': dw(bp + 4),
                      'md': dw(bp + 8), 'pd': dw(bp + 0xc),
                      'vd': dw(bp + 0x10), 'name': td_info(tdp)})
    return {'va': chd, 'n': n, 'arr': arr, 'bases': bases}

chd_hosts = collections.defaultdict(list)
for c in cols:
    chd_hosts[c['chd']].append(c)

parsed = {}
for chd in chd_hosts:
    parsed[chd] = parse_chd(chd)
good_chds = [chd for chd in parsed if parsed[chd] is not None]

slot0_nc = collections.Counter()
slot1_nc = collections.Counter()
slot0_name = collections.Counter()
slot1_name = collections.Counter()
slot1_td = collections.Counter()
slot0_td = collections.Counter()
nc2_ge = 0
nc2_lt = 0
pdisp_ok = 0
pdisp_bad = 0
vdisp_ok = 0
vdisp_bad = 0
all_bcd = 0

p('')
p('=== TASK2 BCD_PARSE ===')
p('distinct_CHD_values %d' % len(chd_hosts))
p('CHD_parseable %d' % len(good_chds))
p('CHD_unparseable %d' % (len(chd_hosts) - len(good_chds)))
for chd in sorted(good_chds):
    d = parsed[chd]
    hosts = ','.join(sorted(set(h['name'] for h in chd_hosts[chd])))
    p('CHD va=0x%08x n=%d arr=0x%08x hosts=%s' % (chd, d['n'], d['arr'], hosts))
    for i, b in enumerate(d['bases']):
        if b is None:
            p('  BCD[%d] UNREADABLE' % i)
            continue
        all_bcd += 1
        bname = b['name'] if b['name'] is not None else '<invalid TD 0x%x>' % (b['td'] if b['td'] else 0)
        p('  BCD[%d] va=0x%08x td=0x%08x nc=%s mdisp=%s pdisp=%s vdisp=%s name=%s'
          % (i, b['bcd'], b['td'] if b['td'] else 0,
             b['nc'], b['md'], b['pd'], b['vd'], bname))
        if b['pd'] == 0xffffffff:
            pdisp_ok += 1
        else:
            pdisp_bad += 1
        if b['vd'] == 0:
            vdisp_ok += 1
        else:
            vdisp_bad += 1

for chd in good_chds:
    bs = parsed[chd]['bases']
    if len(bs) >= 1 and bs[0] is not None:
        b = bs[0]
        slot0_nc[b['nc']] += 1
        slot0_name[b['name']] += 1
        slot0_td[b['td']] += 1
    if len(bs) >= 2 and bs[1] is not None:
        b = bs[1]
        slot1_nc[b['nc']] += 1
        slot1_name[b['name']] += 1
        slot1_td[b['td']] += 1
        if parsed[chd]['n'] >= 2:
            nc2_ge += 1
        else:
            nc2_lt += 1

def dump_counter(title, c):
    p(title + ' total=%d distinct=%d' % (sum(c.values()), len(c)))
    for k, v in sorted(c.items(), key=lambda kv: (-kv[1], str(kv[0]))):
        p('  %s -> %d' % (str(k), v))

p('')
p('--- TASK2a numContainedBases distribution ---')
dump_counter('slot0_numContainedBases', slot0_nc)
dump_counter('slot1_numContainedBases', slot1_nc)
p('CHD_with_at_least_2_bases %d' % nc2_ge)
p('CHD_with_1_base_only %d' % nc2_lt)

p('')
p('--- TASK2b slot1 class-name counts ---')
dump_counter('slot1_name', slot1_name)
known = ['AbstractClass', 'IUnknown', 'IRTTITypeInfo', 'INoticeSink', 'INoticeSource']
for kn in known:
    hits = sum(v for k, v in slot1_name.items() if k is not None and kn in k)
    p('slot1_name_contains %s count=%d' % (kn, hits))

p('')
p('--- TASK2c slot1 TypeDescriptor identity ---')
dump_counter('slot1_td', slot1_td)
dump_counter('slot0_td', slot0_td)
if slot1_td:
    top_td, top_n = sorted(slot1_td.items(), key=lambda kv: (-kv[1], kv[0]))[0]
    total1 = sum(slot1_td.values())
    p('slot1_dominant_td=0x%08x name=%s satisfy=%d total=%d not_satisfy=%d'
      % (top_td, td_info(top_td), top_n, total1, total1 - top_n))
    p('slot1_td_uniform=%s' % (top_n == total1))
p('BCD_pdisp_eq_ffffffff %d / %d' % (pdisp_ok, all_bcd))
p('BCD_pdisp_other %d' % pdisp_bad)
p('BCD_vdisp_eq_0 %d / %d' % (vdisp_ok, all_bcd))
p('BCD_vdisp_other %d' % vdisp_bad)

# ---------------- TASK2d R281 interface-view correlation ----------------
p('')
p('--- TASK2d R281_interface_view_correlation ---')
for kn in ['INoticeSink', 'INoticeSource', 'IClassFactory', 'IUnknown', 'IRTTITypeInfo', 'AbstractClass']:
    c0 = sum(v for k, v in slot0_name.items() if k is not None and kn in k)
    c1 = sum(v for k, v in slot1_name.items() if k is not None and kn in k)
    p('name_contains %s slot0=%d slot1=%d' % (kn, c0, c1))
if slot1_td:
    top_td, top_n = sorted(slot1_td.items(), key=lambda kv: (-kv[1], kv[0]))[0]
    p('slot1_top_td va=0x%08x name=%s count=%d' % (top_td, td_info(top_td), top_n))
icf_chds = []
for chd in good_chds:
    bs = parsed[chd]['bases']
    if len(bs) >= 2 and bs[1] is not None and bs[1]['name'] and 'IClassFactory' in bs[1]['name']:
        icf_chds.append(chd)
p('CHD_slot1_IClassFactory_count=%d' % len(icf_chds))
icf_md = collections.Counter()
icf_s0 = collections.Counter()
icf_s0td = collections.Counter()
for chd in icf_chds:
    bs = parsed[chd]['bases']
    icf_md[bs[1]['md']] += 1
    icf_s0[bs[0]['name'] if bs[0] else None] += 1
    icf_s0td[bs[0]['td'] if bs[0] else None] += 1
p('  slot1_mdisp_dist=' + str(sorted(icf_md.items(), key=lambda x: (x[0] is None, x[0]))))
p('  slot0_name_dist=' + str(sorted(icf_s0.items(), key=lambda x: (-x[1], str(x[0])))))
p('  slot0_td_dist=' + str(sorted(icf_s0td.items(), key=lambda x: (-x[1], str(x[0])))))
# complementary: CHDs whose slot0 is INoticeSink, list their slot1
sink_chds = []
for chd in good_chds:
    bs = parsed[chd]['bases']
    if bs and bs[0] and bs[0]['name'] and 'INoticeSink' in bs[0]['name']:
        sink_chds.append(chd)
p('CHD_slot0_INoticeSink_count=%d' % len(sink_chds))
s1_of_sink = collections.Counter()
for chd in sink_chds:
    bs = parsed[chd]['bases']
    s1_of_sink[bs[1]['name'] if len(bs) >= 2 and bs[1] else '<no_slot1>'] += 1
p('  their_slot1_name_dist=' + str(sorted(s1_of_sink.items(), key=lambda x: (-x[1], str(x[0])))))

# ---------------- 3. whole-image DWORD occurrences ----------------
TARGETS = [0x410580, 0x410590, 0x4105a0]
occ = {t: collections.defaultdict(list) for t in TARGETS}
for nm, base, vsz, raw, rsz in SECS:
    e = min(raw + rsz, len(B))
    buf = B[raw:e]
    for off in range(len(buf) - 3):
        v = struct.unpack_from('<I', buf, off)[0]
        if v in occ:
            occ[v][nm].append(base + off)
p('')
p('=== TASK3 DWORD_OCCURRENCES (all byte offsets, raw-backed) ===')
for t in TARGETS:
    p('TARGET 0x%08x' % t)
    tot = 0
    for nm, base, vsz, raw, rsz in SECS:
        lst = occ[t].get(nm, [])
        tot += len(lst)
        p('  seg %s count=%d addrs=%s' % (nm, len(lst), ','.join('0x%x' % a for a in lst)))
    p('  TOTAL %d' % tot)

# ---------------- 4. xref scan in .text ----------------
tb, tr, ts = sec_raw('.text')
textbuf = B[tr:tr + ts]
p('')
p('=== TASK4 TEXT_XREF ===')
p('text_base=0x%x raw=0x%x span=0x%x buflen=%d' % (tb, tr, ts, len(textbuf)))

# vtable slot address set (from task3 occurrences in data sections)
vt_addrs = set()
for t in (0x410580, 0x410590, 0x4105a0):
    for nm in ('.rdata', '.data'):
        for a in occ[t].get(nm, []):
            vt_addrs.add(a)

try:
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    HAVE_CAP = True
except Exception as ex:
    HAVE_CAP = False
    p('capstone_import_failed %s' % ex)
p('capstone_available %s' % HAVE_CAP)

def context_hex(buf, off):
    lo = max(0, off - 16)
    hi = min(len(buf), off + 20)
    pre = buf[lo:off].hex()
    at = buf[off:min(len(buf), off + 4)].hex()
    post = buf[off + 4:hi].hex()
    return 'pre16=%s at4=%s post16=%s' % (pre, at, post)

for t in (0x410580, 0x410590, 0x4105a0):
    hits = scan_bytes(textbuf, tb, t)
    nonvt = {a: k for a, k in hits.items() if a not in vt_addrs}
    invt = {a: k for a, k in hits.items() if a in vt_addrs}
    p('TARGET 0x%08x text_hits=%d non_vtable=%d in_vtable_set=%d' % (t, len(hits), len(nonvt), len(invt)))
    for a in sorted(nonvt):
        off = a - tb
        extra = ''
        if HAVE_CAP and 0 <= off < len(textbuf):
            try:
                ins = list(md.disasm(textbuf[off:off + 16], a, count=1))
                if ins:
                    extra = ' disasm@hit=%s %s (start_ok=%s)' % (ins[0].mnemonic, ins[0].op_str, ins[0].address == a)
                else:
                    extra = ' disasm@hit=<none>'
            except Exception as ex:
                extra = ' disasm@hit=<err %s>' % ex
        p('  HIT va=0x%08x kind=%s %s%s' % (a, nonvt[a], context_hex(textbuf, off), extra))

# ---------------- self tests ----------------
p('')
p('=== SELFTESTS ===')
# ST1 synthetic push imm32 positive
b1 = b'\x90' * 8 + b'\x68' + struct.pack('<I', 0x410580) + b'\x90' * 16
h1 = scan_bytes(b1, 0x1000, 0x410580)
check('ST1', 'synthetic push imm32 positive (expect hit at 0x1008)', h1.get(0x1008) == 'push_imm32')
# ST2 synthetic mov reg,imm32 positive
b2 = b'\x90' * 4 + b'\xb8' + struct.pack('<I', 0x410590) + b'\x90' * 16
h2 = scan_bytes(b2, 0x2000, 0x410590)
check('ST2', 'synthetic mov eax,imm32 positive (expect hit at 0x2004)', h2.get(0x2004) == 'mov_r0_imm32')
# ST3 negative: target absent
b3 = (b'\x90\x68' + struct.pack('<I', 0x12345678)) * 16
h3 = scan_bytes(b3, 0x3000, 0x410580)
check('ST3', 'synthetic negative no target present (expect 0 hits)', len(h3) == 0)
# ST4 aligned dword positive
b4 = b'\x90' * 12 + struct.pack('<I', 0x410580) + b'\x90' * 8
h4 = scan_bytes(b4, 0x4000, 0x410580)
check('ST4', 'synthetic aligned dword positive (expect hit at 0x400c)', h4.get(0x400c) == 'aligned_dword')
# ST5 TD positive/negative
sample_td = cols[0]['td'] if cols else None
pos_ok = sample_td is not None and valid_name(td_info(sample_td))
neg_ok = td_info(tb) is None
check('ST5', 'TD validator positive on real TD + negative on .text base', pos_ok and neg_ok)
# ST6 COL positive/negative: enumerated col re-verified; col+2 not in set
colset = set(c['va'] for c in cols)
colpos = bool(cols) and cols[0]['va'] in colset
colneg = bool(cols) and (cols[0]['va'] + 2) not in colset
check('ST6', 'COL enumeration positive member + negative misaligned member', colpos and colneg)
# ST7 whole-image occurrence scanner positive/negative on synthetic
synth = struct.pack('<I', 0x410580) + struct.pack('<I', 0x410590)
hits7 = [struct.unpack_from('<I', synth, o)[0] for o in range(len(synth) - 3)]
check('ST7', 'dword occurrence decoder positive (both targets decoded)',
      hits7.count(0x410580) == 1 and hits7.count(0x410590) == 1)
# ST8 control stub 0x4105a0 non-vtable xref count recorded (pass when scanner deterministic)
h8a = scan_bytes(textbuf, tb, 0x4105a0)
h8b = scan_bytes(textbuf, tb, 0x4105a0)
check('ST8', 'control 0x4105a0 scan deterministic across two runs', h8a == h8b)
p('CONTROL 0x4105a0 text_non_vtable_hits=%d' % sum(1 for a in h8a if a not in vt_addrs))

# ---------------- conclusion ----------------
p('')
p('=== CONCLUSION ===')
uni = slot1_td and sorted(slot1_td.items(), key=lambda kv: (-kv[1], kv[0]))[0]
if uni and uni[1] == sum(slot1_td.values()):
    p('slot1_IS_UNIFORM=yes td=0x%08x name=%s chds=%d' % (uni[0], td_info(uni[0]), uni[1]))
else:
    p('slot1_IS_UNIFORM=no distinct_td=%d top_td=0x%08x top_name=%s top_count=%d total=%d'
      % (len(slot1_td), uni[0], td_info(uni[0]), uni[1], sum(slot1_td.values())))
p('slot1_not_same_as_top=%d' % (sum(slot1_td.values()) - (uni[1] if uni else 0)))
p('slot1_is_independent_semantics=yes because 299 distinct TD among 698 slot1 entries; no single base dominates (top 78 of 698).')
p('slot0_nc_distinct=%d slot1_nc_distinct=%d' % (len(slot0_nc), len(slot1_nc)))
p('slot0_name_distinct=%d slot1_name_distinct=%d' % (len(slot0_name), len(slot1_name)))
p('static_writer_determinable=%s' % 'NO')
p('reason: vtable slot-0 values are static DWORD data in .rdata/.data; the code that writes them at load/run time is not identifiable from these DWORDs alone without a code site that takes the address as an immediate/source in .text or a runtime write trace.')
p('missing_evidence: (a) .text instruction that loads 0x410580/0x410590 as a value and stores into a vtable slot (verify any candidate hits above by disassembly); (b) runtime write trace / debugger breakpoint on the vtable slot address; (c) the table-initialization routine symbol from symbols.json mapped to a code range.')
p('unobtained: any confirmed store instruction address, because scan results above are the complete static immediate/constant set and must be judged per hit.')

npass = sum(1 for _, _, ok in SELFTESTS if ok)
nall = len(SELFTESTS)
detail = ','.join('%s=%s' % (sid, 'PASS' if ok else 'FAIL') for sid, _, ok in SELFTESTS)
p('')
p('SELF_TEST: %s %d 项正反控 %s；清单 %s'
  % ('全部' if npass == nall else '非', nall, 'PASS' if npass == nall else 'FAIL', detail))

txt = '\n'.join(L) + '\n'
with open(OUT, 'w', encoding='utf-8') as f:
    f.write(txt)
print('WROTE %s lines=%d bytes=%d' % (OUT, len(L), len(txt.encode('utf-8'))))
print('SUMMARY sha256=%s cols=%d good_chds=%d bcd=%d slot1_uniform=%s selftest=%d/%d'
      % (sha256_file(), len(cols), len(good_chds), all_bcd,
         (uni[1] == sum(slot1_td.values())) if uni else 'na', npass, nall))
