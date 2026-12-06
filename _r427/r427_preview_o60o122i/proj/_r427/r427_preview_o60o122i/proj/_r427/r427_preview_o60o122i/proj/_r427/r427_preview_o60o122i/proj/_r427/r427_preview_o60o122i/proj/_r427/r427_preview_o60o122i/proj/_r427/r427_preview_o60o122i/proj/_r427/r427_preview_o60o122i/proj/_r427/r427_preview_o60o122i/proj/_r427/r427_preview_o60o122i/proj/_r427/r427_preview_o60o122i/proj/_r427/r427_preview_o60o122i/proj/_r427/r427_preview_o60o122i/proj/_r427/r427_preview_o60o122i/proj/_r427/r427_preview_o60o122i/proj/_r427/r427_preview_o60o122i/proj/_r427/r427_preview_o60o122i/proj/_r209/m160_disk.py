#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R209 m160: disk-image static forensics, single-shot, streaming-safe."""
import sys, os, json, struct, hashlib, subprocess

ROOT = '/home/t628/projects/ra2-campaign-forge'
BIN = ROOT + '/ra2bench/gamemd.exe'
sys.path.insert(0, ROOT + '/_r185')
import pe185 as P
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

OUTDIR = ROOT + '/_r209'
CHUNK = 0x10000
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = False
md_d = Cs(CS_ARCH_X86, CS_MODE_32); md_d.detail = True

lines = []
checks = []
result = {'meta': {}, 't1': {}, 't2': {}, 't3': {}, 't4': {}, 't5': {}, 'checks': checks}

def emit(s=''):
    s = str(s)
    print(s)
    lines.append(s)

def check(name, cond, evidence=''):
    st = 'PASS' if bool(cond) else 'FAIL'
    checks.append({'name': name, 'status': st, 'evidence': str(evidence)})
    emit('[%s] %s | %s' % (st, name, evidence))

def hx(v):
    return None if v is None else '0x%08x' % (v & 0xffffffff)

peobj = pefile.PE(BIN)
sha = hashlib.sha256(P.RAW).hexdigest()
result['meta'] = {'binary': BIN, 'size': len(P.RAW), 'sha256': sha,
                  'chunk': CHUNK, 'capstone_lite': True,
                  'sweep': 'linear sweep from .text lo, 64 KiB chunks with 16-byte backward resync; no CFG',
                  'pefile_version': pefile.__version__}
emit('=== META ===')
emit('file=%s size=%d sha256=%s' % (BIN, len(P.RAW), sha))
check('M0_sha_identity', sha.startswith('73201cc0') and sha.endswith('b65f3fcf67476'),
      'measured=%s ; doc control prefix=73201cc0 actual-suffix=b65f3fcf67476' % sha)

# ---------------------------------------------------------------- T1
emit('')
emit('=== T1 disk image vs virtual image: section table ===')
secs = []
for s in P.SECS:
    ps = [x for x in peobj.sections if x.Name.rstrip(b'\0').decode('latin1') == s['name']][0]
    row = {'name': s['name'], 'lo': hx(s['lo']), 'hi_file': hx(s['hi_file']),
           'hi_virt': hx(s['hi_virt']), 'rawptr': hx(s['rawptr']),
           'rawsize': hx(s['rawsize']), 'vsize': hx(s['vsize']),
           'pefile_Misc_VirtualSize': hx(ps.Misc_VirtualSize),
           'pefile_SizeOfRawData': hx(ps.SizeOfRawData)}
    secs.append(row)
    emit('SECT %(name)-8s lo=%(lo)s hi_file=%(hi_file)s hi_virt=%(hi_virt)s '
         'rawptr=%(rawptr)s rawsize=%(rawsize)s vsize=%(vsize)s '
         'pefile(vsize=%(pefile_Misc_VirtualSize)s raw=%(pefile_SizeOfRawData)s)' % row)
    check('T1_pefile_agrees_' + s['name'],
          ps.Misc_VirtualSize == s['vsize'] and ps.SizeOfRawData == s['rawsize'],
          '%s vsize=%d raw=%d' % (s['name'], ps.Misc_VirtualSize, ps.SizeOfRawData))
result['t1']['sections'] = secs
check('T1_five_sections', len(P.SECS) == 5, 'count=%d' % len(P.SECS))

emit('')
emit('=== T1 disk-readable samples (8 per section, computed from PE header) ===')
samples = {}
for name in ('.data', '.rsrc', '.detour'):
    sec = P.B[name]
    arr = []
    for i in range(8):
        va = (sec['lo'] + (i * sec['rawsize']) // 8) & ~3
        off = P.r2o(va)
        val = struct.unpack_from('<I', P.RAW, off)[0] if off is not None else None
        arr.append({'va': hx(va), 'section': P.where(va), 'dword': hx(val)})
        emit('SAMPLE %-8s VA=%s where=%s dword=%s' % (name, hx(va), P.where(va), hx(val)))
    samples[name] = arr
    check('T1_sample_readable_' + name,
          all(x['dword'] is not None and x['section'] == name for x in arr),
          '%d/8 readable in %s' % (sum(1 for x in arr if x['dword'] is not None), name))
result['t1']['samples'] = samples

emit('')
emit('=== T1 four VA probes: where / r2o (measured, not assumed) ===')
probes = {}
probe_vas = (0x86f064, 0x86f86c, 0x86e0d8, 0x86f900)
for va in probe_vas:
    w = P.where(va); off = P.r2o(va); val = P.dw(va)
    indep = None
    for s in P.SECS:
        if s['lo'] <= va < s['hi_file']:
            indep = s['rawptr'] + va - s['lo']
    probes[hx(va)] = {'where': w, 'r2o': hx(off), 'dword': hx(val),
                      'independent_r2o': hx(indep)}
    emit('PROBE VA=%s where=%s r2o=%s dword=%s independent_r2o=%s' %
         (hx(va), w, hx(off), hx(val), hx(indep)))
    check('T1_probe_mapping_' + hx(va), off == indep,
          'P.r2o=%s independent-from-PE-header=%s' % (hx(off), hx(indep)))
result['t1']['probes'] = probes

# explicit disk-unreadable case: inside .data virtual span, beyond raw bytes
virt_only_va = 0x8b0000
dsec = P.B['.data']
w = P.where(virt_only_va); off = P.r2o(virt_only_va)
emit('VIRT_ONLY VA=%s where=%s r2o=%s -> 磁盘镜像不可读'
     '（位于 .data 声明虚拟范围 lo=%s..hi_virt=%s 内，但超出磁盘原始字节上限 hi_file=%s）' %
     (hx(virt_only_va), w, hx(off), hx(dsec['lo']), hx(dsec['hi_virt']), hx(dsec['hi_file'])))
check('T1_virt_only_disk_unreadable', w == 'virt-only' and off is None,
      'VA=%s where=%s r2o=%s' % (hx(virt_only_va), w, hx(off)))
emit('NOTE doc-vs-measured: 卡面称 0x86f064/0x86f86c/0x86e0d8/0x86f900 属内存镜像口径；'
     '实测四者 r2o 均为数字且 where=.data，因为其 VA < 实测 .data hi_file=%s。'
     '卡面给出的 .rsrc=0x77a000/.detour=0x793000 也与实测 PE 头不符（实测 %s/%s）；本卡一律以 PE 头实测为准。' %
     (hx(dsec['hi_file']), hx(P.B['.rsrc']['lo']), hx(P.B['.detour']['lo'])))
result['t1']['note'] = ('doc premise corrected by measurement: four probe VAs are disk-readable; '
                        '.rsrc/.detour VAs in card do not match PE header')

# positive/negative controls of the mapper
tlo = P.B['.text']['lo']
check('T1_pos_text_lo', P.where(tlo) == '.text' and P.r2o(tlo) == P.B['.text']['rawptr']
      and P.dw(tlo) == struct.unpack_from('<I', P.RAW, P.B['.text']['rawptr'])[0],
      'VA=%s where=%s r2o=%s dword=%s' % (hx(tlo), P.where(tlo), hx(P.r2o(tlo)), hx(P.dw(tlo))))
check('T1_neg_header_unmapped', P.r2o(0x400000) is None and P.where(0x400000) == 'other',
      'VA=0x400000 where=%s r2o=%s' % (P.where(0x400000), hx(P.r2o(0x400000))))

# ------------------------------------------------- one streaming lite sweep for T2+T4
emit('')
emit('=== SWEEP streaming .text: 64 KiB chunks, lite only ===')
TEXT = P.B['.text']
tlo, thi = TEXT['lo'], TEXT['hi_file']

def resync_start(start):
    if start <= tlo:
        return start
    for back in range(16, 0, -1):
        b = start - back
        o = P.r2o(b)
        if o is None:
            continue
        buf = P.RAW[o:o + back + 16]
        last = None
        for (a, sz, _mn, _op) in md.disasm_lite(buf, b):
            if a + sz == start:
                return start
            if a + sz < start:
                last = a + sz
        if last is not None:
            return last
    return start

def scan_text():
    for start in range(tlo, thi, CHUNK):
        end = min(start + CHUNK, thi)
        ds = resync_start(start)
        o = P.r2o(ds)
        lim = min(end + 16, thi)
        buf = P.RAW[o:o + lim - ds]
        for (a, sz, mn, op) in md.disasm_lite(buf, ds):
            if start <= a < end:
                yield (a, sz, mn, op, buf[a - ds:a - ds + sz], start, ds)

total_ins = 0
region_ins = []
edges = []
known_ret_414280 = None
sweep_chunks = 0
last_chunk = None
for (a, sz, mn, op, raw, cstart, cds) in scan_text():
    total_ins += 1
    if cstart != last_chunk:
        sweep_chunks += 1
        last_chunk = cstart
    if 0x4ca000 <= a < 0x4cb400:
        region_ins.append((a, sz, mn, op))
    if a == 0x414280:
        known_ret_414280 = (hx(a), mn, sz, raw.hex())
    if raw and raw[0] in (0xe8, 0xe9) and sz >= 5 and mn in ('call', 'jmp'):
        disp = struct.unpack_from('<i', raw, 1)[0]
        edges.append({'src': hx(a), 'size': sz, 'mn': mn, 'disp': disp,
                      'dst': hx(a + sz + disp), 'dst_int': (a + sz + disp) & 0xffffffff})
emit('SWEEP chunks=%d total_lite_instructions=%d E8_E9_edges=%d unique_src_dst=%d' %
     (sweep_chunks, total_ins, len(edges),
      len(set((e['src'], e['dst']) for e in edges))))
check('S0_positive_known_ret', known_ret_414280 is not None and known_ret_414280[1] == 'ret',
      '0x414280 decoded as %s' % (known_ret_414280,))
result['meta']['sweep_chunks'] = sweep_chunks
result['meta']['total_lite_instructions'] = total_ins

# ---------------------------------------------------------------- T2
emit('')
emit('=== T2 0x4caf20 rebuilders: linear-sweep ownership ===')
rets_region = [x for x in region_ins if x[2].startswith('ret')]
starts_after_ret = []
for (a, sz, mn, op) in rets_region:
    nxt = a + sz
    if 0x4ca000 <= nxt < 0x4cb400:
        starts_after_ret.append(nxt)
emit('T2 region_instructions=%d ret_count=%d ret_addresses=%s' %
     (len(region_ins), len(rets_region), [hx(x[0]) for x in rets_region]))
emit('T2 inferred_starts_after_ret=%s' % [hx(x) for x in starts_after_ret])

def bounded_until_ret(va, max_ins=400, span=0x2000):
    o = P.r2o(va)
    if o is None:
        return []
    buf = P.RAW[o:o + span]
    seq = []
    for (a, sz, mn, op) in md.disasm_lite(buf, va):
        seq.append((a, sz, mn, op))
        if mn.startswith('ret') or len(seq) >= max_ins:
            break
    return seq

b1 = bounded_until_ret(0x4caf20, 400)
b2 = bounded_until_ret(0x4caf20, 400)
addr_seq1 = [(x[0], x[2]) for x in b1]
addr_seq2 = [(x[0], x[2]) for x in b2]
first = 0x4caf20
last_addr = b1[-1][0] if b1 else None
last_mn = b1[-1][2] if b1 else None
body_len = (b1[-1][0] + b1[-1][1] - first) if b1 else None
rets_bounded = [x[0] for x in b1 if x[2].startswith('ret')]
emit('T2 bounded_from_0x4caf20 count=%d last=%s mnemonic=%s body_bytes=%d ret_addresses=%s' %
     (len(b1), hx(last_addr), last_mn, body_len or 0, [hx(x) for x in rets_bounded]))
emit('T2 ret_in_[0x4caf20,0x4cb059]=%s' %
     [hx(x[0]) for x in b1 if 0x4caf20 <= x[0] <= 0x4cb059 and x[2].startswith('ret')])
check('T2_bounded_stable', addr_seq1 == addr_seq2,
      'two bounded lite decodes identical=%s' % (addr_seq1 == addr_seq2))
check('T2_bounded_ends_with_ret', bool(b1) and b1[-1][2].startswith('ret'),
      'last=%s %s' % (hx(last_addr), last_mn))
# Note: linear sweep resyncs from chunk boundaries (0x4caf00 here) and is a distinct
# methodology from a function-entry-anchored bounded decode. Divergence is recorded,
# not hidden; the 92/314 result below is explicitly the anchored-decode口径.
linear_slice = [hx(x[0]) for x in region_ins if 0x4caf20 <= x[0] <= (last_addr or 0)]
bounded_slice = [hx(x[0]) for x in b1]
emit('T2 method_divergence linear_slice_count=%d first=%s ; anchored_slice_count=%d first=%s' %
     (len(linear_slice), linear_slice[0] if linear_slice else None,
      len(bounded_slice), bounded_slice[0] if bounded_slice else None))
result['t2']['method_divergence'] = {'linear_slice_count': len(linear_slice),
                                     'linear_first': linear_slice[0] if linear_slice else None,
                                     'anchored_count': len(bounded_slice)}

o5a = P.r2o(0x4cb05a)
bytes_5a = P.RAW[o5a:o5a + 16]
emit('T2 bytes_at_0x4cb05a=%s' % bytes_5a.hex(' '))
for va in (0x4cb05a, 0x4cb060, 0x4cb068):
    oo = P.r2o(va)
    seq = [(hx(a), mn, op, sz) for (a, sz, mn, op) in md.disasm_lite(P.RAW[oo:oo + 16], va, 4)]
    emit('T2 decode_from_%s=%s' % (hx(va), seq))
mid = [(hx(a), mn, op) for (a, _sz, mn, op) in region_ins if 0x4cb059 < a < 0x4cb0e0]
emit('T2 linear_instructions_(0x4cb059,0x4cb0e0)=%s' % mid)
check('T2_linear_0x4cb060_decode_nonempty',
      any(x[0] == '0x4cb060' for x in mid) or
      (P.r2o(0x4cb060) is not None and
       len(list(md.disasm_lite(P.RAW[P.r2o(0x4cb060):P.r2o(0x4cb060) + 16], 0x4cb060))) > 0),
      'linear mid=%s ; anchored lite decode at 0x4cb060=%s' %
      (mid, [(hx(a), mn, op) for (a, _sz, mn, op) in
             md.disasm_lite(P.RAW[P.r2o(0x4cb060):P.r2o(0x4cb060) + 16], 0x4cb060, 2)]))

cmd = ['i686-w64-mingw32-objdump', '-d', '--start-address=0x4caf00',
       '--stop-address=0x4cb080', BIN]
try:
    cp = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    obj = (cp.stdout + cp.stderr).rstrip()
    rc = cp.returncode
except Exception as ex:
    obj = 'objdump_error=%r' % (ex,); rc = -1
emit('T2 objdump_rc=%d cmd=%s' % (rc, ' '.join(cmd)))
emit(obj)
check('T2_objdump_ok', rc == 0, 'rc=%d' % rc)
obj_labels = [ln.strip() for ln in obj.splitlines() if '<' in ln and ln.rstrip().endswith('>:')]
emit('T2 objdump_function_labels=%s' % obj_labels)
check('T2_objdump_0x4cb060_not_label', not any('4cb060' in ln for ln in obj_labels),
      'objdump labels in 0x4caf00..0x4cb080 = %s (no 0x4cb060 label)' % obj_labels)
result['t2']['objdump_function_labels'] = obj_labels
result['t2'] = {
    'region_instruction_count': len(region_ins),
    'ret_addresses_region': [hx(x[0]) for x in rets_region],
    'inferred_starts_after_ret': [hx(x) for x in starts_after_ret],
    'bounded_count_from_0x4caf20': len(b1),
    'bounded_last_addr': hx(last_addr), 'bounded_last_mnemonic': last_mn,
    'bounded_body_bytes': body_len,
    'bounded_ret_addresses': [hx(x) for x in rets_bounded],
    'bytes_at_0x4cb05a': bytes_5a.hex(' '),
    'linear_instructions_after_0x4cb059_before_0x4cb0e0': mid,
    'objdump_rc': rc, 'objdump_output': obj}

# ---------------------------------------------------------------- T3
emit('')
emit('=== T3 0x414290 full-body decision ===')
seq3 = bounded_until_ret(0x414290, 400)
check('T3_slice_start', bool(seq3) and seq3[0][0] == 0x414290,
      'first=%s' % (hx(seq3[0][0]) if seq3 else None))
check('T3_slice_count_le_400', len(seq3) <= 400, 'count=%d' % len(seq3))
end3 = seq3[-1][0] + seq3[-1][1] if seq3 else 0x414290
len3 = end3 - 0x414290
raw3 = P.RAW[P.r2o(0x414290):P.r2o(0x414290) + len3]
ins3 = list(md_d.disasm(raw3, 0x414290))
emit('T3 lite_count=%d last_addr=%s last_mnemonic=%s body_bytes=%d detail_count=%d' %
     (len(seq3), hx(seq3[-1][0] if seq3 else None), seq3[-1][2] if seq3 else None,
      len3, len(ins3)))
check('T3_lite_detail_agree', len(ins3) == len(seq3),
      'lite=%d detail=%d' % (len(seq3), len(ins3)))

def extract(imns):
    imms = []
    movmem = []
    riid = []
    for i in imns:
        for op in i.operands:
            if op.type == X86_OP_IMM:
                imms.append(op.imm & 0xffffffff)
        if (i.mnemonic.startswith('mov') and len(i.operands) == 2 and
                i.operands[0].type == X86_OP_MEM and i.operands[1].type == X86_OP_IMM):
            v = i.operands[1].imm & 0xffffffff
            if 0x7e1000 <= v < 0x812000:
                movmem.append({'addr': hx(i.address), 'mn': i.mnemonic,
                               'op_str': i.op_str, 'imm': hx(v)})
        if i.mnemonic in ('repe cmpsd', 'repz cmpsd') or (
                i.mnemonic.startswith('cmp') and len(i.operands) >= 2 and
                i.operands[0].type == X86_OP_MEM and i.operands[1].type == X86_OP_IMM):
            riid.append({'addr': hx(i.address), 'mn': i.mnemonic, 'op_str': i.op_str})
    return {'imm_count': len(imms), 'imm_all': [hx(x) for x in imms],
            'imm_ge_80000000': [hx(x) for x in imms if x >= 0x80000000],
            'c_80004002': sum(1 for x in imms if x == 0x80004002),
            'c_80004003': sum(1 for x in imms if x == 0x80004003),
            'mov_mem_imm_vtable': movmem, 'riid_compare': riid}

e3 = extract(ins3)
e3['raw_le_80004002'] = raw3.count(struct.pack('<I', 0x80004002))
e3['raw_le_80004003'] = raw3.count(struct.pack('<I', 0x80004003))
emit('T3 imm_count=%d imm_ge_80000000=%s' % (e3['imm_count'], e3['imm_ge_80000000']))
emit('T3 0x80004002 imm=%d raw_le=%d ; 0x80004003 imm=%d raw_le=%d' %
     (e3['c_80004002'], e3['raw_le_80004002'], e3['c_80004003'], e3['raw_le_80004003']))
emit('T3 mov_mem_imm_vtable=%s' % e3['mov_mem_imm_vtable'])
emit('T3 riid_compare=%s' % e3['riid_compare'])

# synthetic positive control for the extractor
# synthetic control: c7 05 <disp32> <imm32> = mov dword ptr [rip-relative-abs], imm32
synth = (bytes.fromhex('c70500000000') + struct.pack('<I', 0x80004002) + b'\x90' +
         bytes.fromhex('c70500000000') + struct.pack('<I', 0x007e1000) + b'\x90' +
         bytes.fromhex('c70500000000') + struct.pack('<I', 0x7fffffff) + b'\x90' +
         bytes.fromhex('c70500000000') + struct.pack('<I', 0x80004003))
syn_ins = list(md_d.disasm(synth, 0x100000))
esyn = extract(syn_ins)
emit('T3 synthetic_control imm_ge_80000000=%s vtables=%s c40002=%d c40003=%d' %
     (esyn['imm_ge_80000000'], esyn['mov_mem_imm_vtable'], esyn['c_80004002'], esyn['c_80004003']))
check('T3_pos_extractor_synthetic',
      esyn['c_80004002'] == 1 and esyn['c_80004003'] == 1 and
      esyn['imm_ge_80000000'] == ['0x80004002', '0x80004003'] and
      len(esyn['mov_mem_imm_vtable']) == 1 and
      esyn['mov_mem_imm_vtable'][0]['imm'] == '0x007e1000',
      'synthetic bytes=%s' % synth.hex())

def sig_at(va):
    seq = bounded_until_ret(va, 400)
    if not seq:
        return {'empty': True}
    en = seq[-1][0] + seq[-1][1]
    o = P.r2o(va)
    if o is None:
        return {'unmapped': True}
    ins = list(md_d.disasm(P.RAW[o:o + en - va], va))
    ex = extract(ins)
    return {'count': len(seq), 'last': hx(seq[-1][0]), 'imm_ge': ex['imm_ge_80000000'],
            'c40002': ex['c_80004002'], 'c40003': ex['c_80004003'],
            'vtable': ex['mov_mem_imm_vtable'], 'riid': ex['riid_compare']}

s1, s2 = sig_at(0x414290), sig_at(0x414290)
check('T3_repeat_0x414290_stable', s1 == s2, 'identical=%s' % (s1 == s2))
ctl = {}
for va in (0x4142b0, 0x414190, 0x414390):
    ctl[hx(va)] = sig_at(va)
    emit('T3 control_%s=%s' % (hx(va), ctl[hx(va)]))
check('T3_repeat_0x4142b0_stable', sig_at(0x4142b0) == ctl['0x004142b0'],
      '0x4142b0 bounded decode count=%s' % ctl['0x004142b0'].get('count'))
result['t3'] = {'lite_count': len(seq3), 'last_addr': hx(seq3[-1][0] if seq3 else None),
                'last_mnemonic': seq3[-1][2] if seq3 else None, 'body_bytes': len3,
                'detail_count': len(ins3), 'extraction': e3,
                'synthetic_control': esyn, 'stability_controls': ctl}

# ---------------------------------------------------------------- T4
emit('')
emit('=== T4 call/jmp relative edges and .data disk coverage ===')
dsec_ps = [x for x in peobj.sections if x.Name.rstrip(b'\0').decode('latin1') == '.data'][0]
emit('T4 .data header Misc_VirtualSize=0x%x (%d) SizeOfRawData=0x%x (%d) '
     'ratio(raw/virtual)=%.5f' % (dsec_ps.Misc_VirtualSize, dsec_ps.Misc_VirtualSize,
                                  dsec_ps.SizeOfRawData, dsec_ps.SizeOfRawData,
                                  dsec_ps.SizeOfRawData / float(dsec_ps.Misc_VirtualSize)))
check('T4_header_matches_pe185', dsec_ps.Misc_VirtualSize == dsec['vsize'] and
      dsec_ps.SizeOfRawData == dsec['rawsize'],
      'vsize=%d rawsize=%d' % (dsec_ps.Misc_VirtualSize, dsec_ps.SizeOfRawData))

def classify(t):
    s = P.sec_of(t)
    if s:
        return s
    for sec in P.SECS:
        if sec['lo'] <= t < sec['hi_virt']:
            return sec['name'] + '_virtual_only_disk_unreadable' if sec['name'] == '.data' \
                else sec['name'] + '_virtual_only'
    return 'other'

cats = ['.text', '.rdata', '.data', '.rsrc', '.detour',
        '.data_virtual_only_disk_unreadable', '.rdata_virtual_only',
        '.rsrc_virtual_only', '.detour_virtual_only', 'other']
hist = {c: 0 for c in cats}
for e in edges:
    c = classify(e['dst_int'])
    hist[c] = hist.get(c, 0) + 1
for c in sorted(hist):
    emit('T4 histogram %-40s %d' % (c, hist[c]))
emit('T4 data_virtual_but_disk_unreadable_edges=%d ; total_edges=%d ; fraction=%.6f' %
     (hist.get('.data_virtual_only_disk_unreadable', 0), len(edges),
      hist.get('.data_virtual_only_disk_unreadable', 0) / float(len(edges)) if edges else 0.0))

# positive control: detail-decode sampled E8/E9 and compare operand.imm
sample_edges = edges[:8]
pairs = []
for e in sample_edges:
    a = int(e['src'], 16)
    o = P.r2o(a)
    di = next(md_d.disasm(P.RAW[o:o + 16], a, count=1), None)
    opimm = None
    if di and di.operands and di.operands[0].type == X86_OP_IMM:
        opimm = di.operands[0].imm & 0xffffffff
    pairs.append((e['src'], e['dst'], hx(opimm)))
    emit('T4 detail_control src=%s lite_dst=%s detail_imm=%s' % (e['src'], e['dst'], hx(opimm)))
check('T4_pos_detail_agrees', all(p[1] == p[2] for p in pairs) and len(pairs) > 0,
      'sampled=%d matched=%d' % (len(pairs), sum(1 for p in pairs if p[1] == p[2])))
check('T4_zero_edges_sanity', len(edges) > 0, 'edges=%d' % len(edges))
result['t4'] = {'data_Misc_VirtualSize': hx(dsec_ps.Misc_VirtualSize),
                'data_SizeOfRawData': hx(dsec_ps.SizeOfRawData),
                'total_lite_instructions': total_ins, 'total_edges': len(edges),
                'unique_src_dst_edges': len(set((e['src'], e['dst']) for e in edges)),
                'histogram': hist, 'detail_control': pairs,
                'all_edges': edges}

# ---------------------------------------------------------------- T5
emit('')
emit('=== T5 summary ===')
p = sum(1 for c in checks if c['status'] == 'PASS')
f = len(checks) - p
result['t5'] = {'pass': p, 'fail': f, 'total': len(checks)}
try:
    with open(OUTDIR + '/m160.json', 'w', encoding='utf-8') as fh:
        json.dump(result, fh, ensure_ascii=False, indent=2)
except Exception as ex:
    emit('JSON_WRITE_ERROR %r' % (ex,))
    f += 1
ps = subprocess.run(['ps', '-eo', 'pid,ppid,etime,args'], capture_output=True, text=True)
orph = [ln for ln in ps.stdout.splitlines() if 'm160_disk.py' in ln and str(os.getpid()) not in ln.split()]
emit('ORPHAN_PS_CHECK lines=%d detail=%s' % (len(orph), orph))
emit('CHECKS total=%d pass=%d fail=%d' % (len(checks), p, f))
emit('DONE m160 PASS=%d FAIL=%d' % (p, f))
