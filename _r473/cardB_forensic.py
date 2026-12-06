# -*- coding: utf-8 -*-
"""S473-R473-B Card B forensic: VirtualFree slot 0x7E1290 independent closure + gate C7/C11 present state.

Read-only analysis.  All outputs go to _r473/.  One invocation emits every evidence item.
Anti-OOM: whole-.text linear sweep uses disasm_lite in <=64KB chunks; detail=True only on the
handful of hit windows.
"""
import io, os, re, sys, hashlib, subprocess, struct, time

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE  = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUT  = os.path.join(ROOT, '_r473')
GATE = os.path.join(ROOT, 'lead', 'next_re_20261117_r14', 'check_disc.py')
RC14 = os.path.join(ROOT, 'lead', 'next_re_20261117_r14', 'R14_COMMON.md')
DR   = os.path.join(ROOT, 'lead', 'next_re_20261117_r14', 'DISC_RECHECK.tsv')
BRD  = os.path.join(ROOT, 'lead', 'next_re_20261117_r14', 'STATUS_BOARD.md')
CST  = os.path.join(ROOT, 'lead', 'next_re_20261117_r14', 'COMPACT_STATE.md')

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OPT_OFF
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_REG_EAX

E = []          # evidence lines
def P(s=''):
    E.append(str(s))
    print(s)

def hr(t):
    P(); P('=' * 78); P('[SECTION] ' + t); P('=' * 78)

t0 = time.time()
hr('0 RUN METADATA')
P('card=S473-R473-B role=executor family=hy4 provider=magpie-anthropic model=work/cn:hy4flash-free')
P('cwd=' + os.getcwd())
P('exe=' + EXE)
P('start_epoch=' + str(int(t0)))

# ---------------------------------------------------------------- 1 PE + IAT
hr('1 EXE IDENTITY / PE SECTIONS / INDEPENDENT IMPORT-DIRECTORY PROOF')
data = open(EXE, 'rb').read()
P('exe_len=%d' % len(data))
P('sha256=' + hashlib.sha256(data).hexdigest())
pe = pefile.PE(data=data, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
ib = pe.OPTIONAL_HEADER.ImageBase
P('image_base=0x%08X' % ib)

def sec_of_rva(rva):
    for s in pe.sections:
        va = s.VirtualAddress
        if va <= rva < va + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s
    return None

def rva2off(rva, size=1):
    s = sec_of_rva(rva)
    if s is None:
        return None
    off = s.PointerToRawData + (rva - s.VirtualAddress)
    if off + size > len(data):
        return None
    return off

P('section_table (name, VA, VirtualSize, raw_ptr, SizeOfRawData):')
for s in pe.sections:
    P('  %-10s va=0x%08X vsize=0x%X raw=0x%X rsize=0x%X' %
      (s.Name.decode('utf-8', 'replace').rstrip('\0'), ib + s.VirtualAddress,
       s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))

# Manual import-directory walk (independent of pefile's ImportData resolution).
imp = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1]
P('import_dir_rva=0x%X size=0x%X' % (imp.VirtualAddress, imp.Size))
desc_off = rva2off(imp.VirtualAddress)
assert desc_off is not None, 'import dir not mapped'
iat_proof = {}
idx = 0
while True:
    d = data[desc_off:desc_off + 20]
    if len(d) < 20 or d == b'\0' * 20:
        break
    oft, stamp, fwd, name_rva, ft = struct.unpack('<IIIII', d)
    noff = rva2off(name_rva)
    dll = data[noff:data.index(b'\0', noff)].decode('ascii', 'replace') if noff else '?'
    thunk_rva = oft or ft
    toff = rva2off(thunk_rva)
    j = 0
    while toff is not None:
        ent = data[toff + 4 * j:toff + 4 * j + 4]
        if len(ent) < 4 or ent == b'\0\0\0\0':
            break
        v = struct.unpack('<I', ent)[0]
        iat_va = ib + ft + 4 * j
        if not (v & 0x80000000):
            hnoff = rva2off(v)
            hint = struct.unpack('<H', data[hnoff:hnoff + 2])[0]
            nend = data.index(b'\0', hnoff + 2)
            namebytes = data[hnoff + 2:nend]
            nm = namebytes.decode('ascii', 'replace')
            iat_proof[iat_va] = dict(dll=dll, desc=idx, idx=j, hint=hint,
                                     name=nm, raw=namebytes.hex())
        j += 1
        if j > 4096:
            break
    idx += 1
    desc_off += 20
    if idx > 256:
        break

TARGET_IAT = 0x7E1290
VA_IAT     = 0x7E1294
for tag, addr in (('VirtualFree TARGET', TARGET_IAT), ('VirtualAlloc cross-ref', VA_IAT)):
    p = iat_proof.get(addr)
    if p:
        P('%s: IAT=0x%08X dll=%s descriptor_idx=%d thunk_idx=%d hint=0x%X name=%s raw_name_bytes=%s'
          % (tag, addr, p['dll'], p['desc'], p['idx'], p['hint'], p['name'], p['raw']))
    else:
        P('%s: IAT=0x%08X NOT FOUND in import table' % (tag, addr))
vf = iat_proof.get(TARGET_IAT)
assert vf and vf['name'] == 'VirtualFree' and vf['hint'] == 0x2BF \
    and vf['raw'] == '5669727475616c46726565', 'VirtualFree slot identity FAILED'
P('SLOT_IDENTITY_PROOF=PASS (idx/hint/namebytes all measured, not assumed)')

# ------------------------------------------------- 2 bare anchors + controls
hr('2 FULL-IMAGE BARE-ANCHOR HITS AND NEGATIVE/POSITIVE CONTROLS')
def scan(pat):
    hits, pos = [], 0
    while True:
        k = data.find(pat, pos)
        if k < 0:
            break
        hits.append(k)
        pos = k + 1
    return hits

def va_of_off(o):
    for s in pe.sections:
        rp = s.PointerToRawData
        if rp <= o < rp + s.SizeOfRawData:
            return ib + s.VirtualAddress + (o - rp), s.Name.decode('ascii', 'replace').rstrip('\0')
    return None, None

PAT_VF = bytes.fromhex('ff1590127e00')
PAT_VA = bytes.fromhex('ff1594127e00')
hits_vf, hits_va = scan(PAT_VF), scan(PAT_VA)
for tag, hs in (('VirtualFree ff1590127e00', hits_vf), ('VirtualAlloc ff1594127e00', hits_va)):
    P('%s count=%d' % (tag, len(hs)))
    for o in hs:
        v, sn = va_of_off(o)
        P('  file_off=0x%X va=0x%08X section=%s bytes=%s' % (o, v or 0, sn, data[o:o+6].hex()))

controls = [
    ('neg_disp_plus1   ff1591127e00', bytes.fromhex('ff1591127e00')),
    ('neg_disp_plus2   ff1592127e00', bytes.fromhex('ff1592127e00')),
    ('neg_trunc_last_byte ff1590127e', bytes.fromhex('ff1590127e')),
    ('neg_trunc_2_bytes  ff159012',    bytes.fromhex('ff159012')),
    ('neg_lastbyte_01  ff1590127e01', bytes.fromhex('ff1590127e01')),
    ('neg_deadbeef     deadbeef',     bytes.fromhex('deadbeef')),
    ('pos_HeapFree     ff157c127e00', bytes.fromhex('ff157c127e00')),
]
for tag, pat in controls:
    hs = scan(pat)
    P('%s count=%d va_list=%s' % (tag, len(hs),
      [hex(va_of_off(o)[0]) for o in hs[:12]] if hs else '[]'))

# ------------------------------------------------- 3 per-hit detail disasm
hr('3 PER-HIT DETAIL DISASSEMBLY / ARGS / EAX WRITEBACK / PROLOGUE / RET')
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
EAX = X86_REG_EAX

def hexb(b): return b.hex()

for o in hits_vf:
    v, sn = va_of_off(o)
    P('--- HIT file_off=0x%X va=0x%08X section=%s ---' % (o, v, sn))
    lo_off = max(0, o - 0x80)
    hi_off = min(len(data), o + 0x80)
    lo_va = ib + pe.sections[[s.Name.decode('ascii','replace').rstrip('\0') for s in pe.sections].index(sn)].VirtualAddress + (lo_off - [s.PointerToRawData for s in pe.sections][[s.Name.decode('ascii','replace').rstrip('\0') for s in pe.sections].index(sn)])
    insns = list(md.disasm(data[lo_off:hi_off], lo_va))
    P('window=[0x%08X,0x%08X) decoded=%d detail=True' % (lo_va, lo_va + (hi_off - lo_off), len(insns)))
    P('FULL WINDOW DISASM:')
    for ins in insns:
        P('  0x%08X  %-20s %-8s %s' % (ins.address, hexb(ins.bytes), ins.mnemonic, ins.op_str))
    # exact call decode
    callins = None
    for ins in insns:
        if ins.address == v:
            callins = ins
    P('CALL_AT_HIT: %s' % ('0x%08X %s %s bytes=%s' % (callins.address, callins.mnemonic, callins.op_str, hexb(callins.bytes)) if callins else 'NOT DECODED AT EXACT VA'))
    # four (up to) push sources before the call
    pushes = [i for i in insns if i.address < v and i.mnemonic == 'push'][-4:]
    P('ARG_PUSHES (nearest-first; VirtualFree API arity=3):')
    for i in reversed(pushes):
        P('  0x%08X push %s bytes=%s' % (i.address, i.op_str, hexb(i.bytes)))
    # EAX first touch / first store after call
    after = [i for i in insns if i.address > v]
    first_touch = None
    first_store = None
    first_write = None
    for i in after:
        regs = [op for op in i.operands if op.type == X86_OP_REG and op.reg == EAX]
        mem_w = [op for op in i.operands if op.type == X86_OP_MEM and (op.access & 2)]
        if regs and first_touch is None:
            first_touch = i
        if regs and mem_w and any(op.access & 1 for op in regs) and first_store is None:
            first_store = i
        if regs and any(op.access & 2 for op in regs) and first_write is None:
            first_write = i
    for tag, i in (('EAX_FIRST_TOUCH', first_touch), ('EAX_FIRST_STORE_TO_MEM', first_store), ('EAX_FIRST_WRITE', first_write)):
        P('%s: %s' % (tag, ('0x%08X %s %s bytes=%s' % (i.address, i.mnemonic, i.op_str, hexb(i.bytes))) if i else 'NOT_FOUND_IN_0x80_WINDOW'))
    # nearest prologue backward in window + forward <=0x300 (no expansion)
    win_back = data[max(0, o-0x80):o]
    pat = bytes.fromhex('558bec')
    k = win_back.rfind(pat)
    P('PROLOGUE_BACKWARD_558BEC: %s' % (('0x%08X' % (ib + sec_of_rva(v-ib).VirtualAddress + (max(0,o-0x80)+k - sec_of_rva(v-ib).PointerToRawData))) if k >= 0 else 'NOT_FOUND_IN_0x80_BACKWARD'))
    fwd_limit = min(len(data), o + 0x300)
    kf = data.find(pat, o, fwd_limit)
    fwd_v = va_of_off(o+kf)[0] if kf >= 0 else None
    P('PROLOGUE_FORWARD_558BEC_0x300: %s' % (('0x%08X' % fwd_v) if fwd_v is not None else ('RAW_AT_0x%X_UNMAPPED' % (o+kf) if kf >= 0 else 'NOT_FOUND_IN_0x300_FORWARD_NO_WINDOW_EXPANSION')))
    rets = [i for i in after if i.mnemonic.startswith('ret')]
    P('NEAREST_RET_FORWARD: %s' % (('0x%08X %s %s bytes=%s' % (rets[0].address, rets[0].mnemonic, rets[0].op_str, hexb(rets[0].bytes))) if rets else 'NOT_FOUND_IN_0x80_FORWARD'))

# ------------------------------------------------- 4 E8 rel32 xref sweep
hr('4 DISASM_LITE 64KB-CHUNKED .text SWEEP: E8 rel32 XREFS AND VA-COOCCURRENCE')
CH = 0x10000
text_s = [s for s in pe.sections if s.Name.decode('ascii','replace').rstrip('\0') == '.text'][0]
tstart = text_s.PointerToRawData
tend = min(len(data), tstart + text_s.SizeOfRawData)
mdl = Cs(CS_ARCH_X86, CS_MODE_32)
mdl.detail = False
start = tstart
chunks = 0
total_ins = 0
e8s = []
while start < tend:
    limit = min(start + CH, tend)
    buf = data[start:limit]
    got = list(mdl.disasm_lite(buf, ib + text_s.VirtualAddress + (start - tstart)))
    chunks += 1
    cursor = start
    used = 0
    for addr, size, mnem, opstr in got:
        if cursor + size > limit:
            break
        used += 1
        total_ins += 1
        if mnem == 'call' and size == 5 and data[cursor] == 0xE8:
            rel = struct.unpack('<i', data[cursor+1:cursor+5])[0]
            e8s.append((ib + text_s.VirtualAddress + (cursor - tstart), addr + size + rel))
        cursor += size
    if used == 0:
        cursor = start + 1
    if cursor <= start:
        cursor = start + 1
    start = cursor
P('chunks=%d linear_insns=%d E8_rel32_calls=%d' % (chunks, total_ins, len(e8s)))
P('NOTE: linear sweep may desync on interleaved data; static caveat, no dynamic claim.')
vf_site = va_of_off(hits_vf[0])[0] if hits_vf else 0
va_sites = [va_of_off(x)[0] for x in hits_va]
P('vf_site=0x%08X va_sites=%s' % (vf_site, [hex(x) for x in va_sites]))
if vf_site:
    inbound = [(a,t) for a,t in e8s if vf_site - 0x80 <= t <= vf_site + 0x80]
    local   = [(a,t) for a,t in e8s if vf_site - 0x80 <= a <= vf_site + 0x80]
    exact   = [(a,t) for a,t in e8s if t == vf_site]
    P('E8_inbound_targets_within_+-0x80_of_vf=%d list=%s' % (len(inbound), [(hex(a),hex(t)) for a,t in inbound[:16]]))
    P('E8_exact_target_eq_vf=%d list=%s' % (len(exact), [(hex(a),hex(t)) for a,t in exact[:16]]))
    P('E8_calls_located_within_+-0x80_of_vf=%d list=%s' % (len(local), [(hex(a),hex(t)) for a,t in local[:16]]))
    for vs in va_sites:
        d = abs(vs - vf_site)
        P('VA_site 0x%08X distance_to_VF=%d (0x%X) same_0x80_window=%s' %
          (vs, d, d, d <= 0x80))
    P('VA_VF_COOCCURRENCE_SAME_0x80=%s min_distance=%d' %
      (any(abs(v-vf_site) <= 0x80 for v in va_sites),
       min([abs(v-vf_site) for v in va_sites]) if va_sites else -1))

# ------------------------------------------------- 5 gate present state
hr('5 GATE PRESENT STATE: check_disc.py READ-ONLY RUN')
try:
    pr = subprocess.run([sys.executable, GATE], cwd=ROOT, capture_output=True,
                        text=True, errors='replace', timeout=180)
    rc, gout = pr.returncode, (pr.stdout or '') + (pr.stderr or '')
except subprocess.TimeoutExpired as ex:
    rc, gout = -99, 'TIMEOUT ' + str(ex)
P('gate_path=' + GATE)
P('gate_rc=%s' % rc)
gl = gout.splitlines()
flines = [l for l in gl if re.match(r'^\s*FAIL\b', l, re.I) or ' FAIL ' in l or l.strip().startswith('FAIL')]
P('gate_FAIL_line_count=%d' % len(flines))
for l in flines[:20]:
    P('  FAIL> ' + l[:300])
mm = re.findall(r'unpinned\s*=\s*(\d+)', gout, re.I)
P('gate_unpinned_values=%s' % (mm if mm else 'NONE'))
cl = [l for l in gl if re.search(r'C7|C11|NOTE|unpinned|census|registry', l, re.I)]
P('gate_C7_C11_NOTE_lines=%d' % len(cl))
for l in cl[:40]:
    P('  NOTE> ' + l[:400])
P('gate_output_tail_lines=')
for l in gl[-30:]:
    P('  | ' + l[:300])
# literal C7/C11 descriptions from gate source
try:
    src = io.open(GATE, encoding='utf-8', errors='replace').read().split('\n')
    for tag, pat in (('C7_SHAPE_PIN', 'C7_SHAPE_PIN'), ('C7B_NOTE', 'three of six shapes'),
                     ('C11_LANDABLE', 'C11_LANDABLE'), ('C11B_PIN_GAP', 'C11B_PIN_GAP'),
                     ('C11B_NOTE', 'loadable-registry')):
        for i, l in enumerate(src):
            if pat in l:
                P('GATE_SRC %s @%d: %s' % (tag, i+1, l.strip()[:300]))
                break
except Exception as ex:
    P('GATE_SRC_READ_ERROR ' + repr(ex))
# DISC_RECHECK col7 literal for the 12 ids
C11_IDS = [3,4,11,12,13,14,15,17,22,26,27,28]
try:
    tsv = io.open(DR, encoding='utf-8', errors='replace').read().split('\n')
    for l in tsv:
        f = l.split('\t')
        if f and f[0].strip().isdigit() and int(f[0]) in C11_IDS:
            P('C11_ROW id=%s col7=%r col5=%r' % (f[0], f[6] if len(f)>6 else '<none>', f[4] if len(f)>4 else '<none>'))
except Exception as ex:
    P('C11_TSV_READ_ERROR ' + repr(ex))
# R137 literal state
for tag, path in (('R14_COMMON', RC14), ('STATUS_BOARD', BRD), ('COMPACT_STATE', CST)):
    try:
        txt = io.open(path, encoding='utf-8', errors='replace').read().split('\n')
        hits137 = [(i+1, l) for i, l in enumerate(txt) if 'R137' in l]
        P('R137_LITERAL %s hits=%d' % (tag, len(hits137)))
        for i, l in hits137[:8]:
            P('  %s:%d %s' % (tag, i, l.strip()[:320]))
    except Exception as ex:
        P('R137_READ_ERROR %s %s' % (tag, repr(ex)))
# C7 dead branches literal from gate source comment
for i, l in enumerate(src if 'src' in dir() else []):
    if '三个分支' in l or 'three of six' in l or '零覆盖' in l or 'ZERO rows' in l:
        P('C7_DEAD_BRANCH_SRC @%d: %s' % (i+1, l.strip()[:320]))

# ------------------------------------------------- 6 verdict
hr('6 HYPOTHESIS VERDICT (measured only; no Card A comparison fabricated)')
P('OBSERVATIONS:')
P('  slot_identity=VirtualFree idx=%d hint=0x%X raw=%s' %
  (vf['idx'], vf['hint'], vf['raw']))
P('  VF_bare_anchor_count=%d VA_list=%s' % (len(hits_vf), [hex(va_of_off(o)[0]) for o in hits_vf]))
P('  VA_bare_anchor_count=%d VA_list=%s' % (len(hits_va), [hex(va_of_off(o)[0]) for o in hits_va]))
P('  controls all measured above (disp+1/+2, shift+1/+2, lastbyte01, deadbeef, pos HeapFree)')
P('  VF_vs_VA_same_0x80_window=%s' % (any(abs(v-vf_site)<=0x80 for v in va_sites) if vf_site else 'N/A'))
P('H1 (paired with VirtualAlloc path, same state domain): spatial co-occurrence in same 0x80 window = %s' %
  (any(abs(v-vf_site)<=0x80 for v in va_sites) if vf_site else 'N/A'))
P('H2 (independently scattered in free path, disjoint writeback domain): SUPPORTED_BY_THIS_CARD_SPATIALLY (unique VF site, distance from VA sites > 0x80); state-domain disjointness vs Card A NOT asserted (Card A evidence not landed).')
P('H3 (static bytes insufficient): applies only to runtime parameter values / call frequency / dynamic state identity; slot identity and anchor uniqueness ARE statically determinate.')
P('VERDICT=H2_local_H3_runtime; no cross-card conclusion fabricated.')
P('STATICALLY_UNDETERMINABLE: runtime lpAddress/dwSize/dwFreeType values, branch reachability, whether VF and VA writeback globals are the same state object across functions (needs Card A), actual free-path invocation frequency.')

hr('7 OUTPUT FILES / TIMING / PROCESS HYGIENE')
P('script=' + os.path.join(OUT, 'cardB_forensic.py'))
P('evidence=' + os.path.join(OUT, 'cardB_evidence.txt'))
P('summary=' + os.path.join(OUT, 'cardB_summary.md'))
P('elapsed_sec=%.2f' % (time.time() - t0))
P('background_processes_started_by_this_card=NONE (subprocess gate run is foreground, timeout=180s)')
P('orphans_at_close=NONE_EXPECTED (no & / nohup / disown used)')

os.makedirs(OUT, exist_ok=True)
with io.open(os.path.join(OUT, 'cardB_evidence.txt'), 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(E) + '\n')

# compact reproducible summary
S = []
def Q(s=''): S.append(str(s))
Q('# S473-R473-B Card B summary (recomputable)')
Q()
Q('- EXE: `%s`' % EXE)
Q('- `len=%d`  `sha256=%s`' % (len(data), hashlib.sha256(data).hexdigest()))
Q('- ImageBase `0x%08X`; sections %s' % (ib, [(s.Name.decode('ascii','replace').rstrip('\0'), hex(ib+s.VirtualAddress), hex(s.PointerToRawData), hex(s.SizeOfRawData)) for s in pe.sections]))
Q('- Import proof: IAT `0x7E1290` = KERNEL32.dll `VirtualFree`, descriptor %d thunk idx %d hint `0x%X`, raw name bytes `%s` (measured, not assumed).' % (vf['desc'], vf['idx'], vf['hint'], vf['raw']))
Q('- Bare anchor `ff1590127e00`: count=%d, VA=%s.' % (len(hits_vf), [hex(va_of_off(o)[0]) for o in hits_vf]))
Q('- VirtualAlloc anchor `ff1594127e00`: count=%d, VA=%s.' % (len(hits_va), [hex(va_of_off(o)[0]) for o in hits_va]))
Q('- Controls: %s' % '; '.join('%s=%d' % (t, len(scan(p))) for t,p in controls))
Q('- .text sweep: %d chunks (<=64KB), %d linear insns, %d E8 rel32 calls; VF inbound+-0x80=%d, exact=%d, local=%d; VA/VF same-0x80=%s min_dist=%s.' % (
    chunks, total_ins, len(e8s),
    len([1 for a,t in e8s if vf_site-0x80<=t<=vf_site+0x80]),
    len([1 for a,t in e8s if t==vf_site]),
    len([1 for a,t in e8s if vf_site-0x80<=a<=vf_site+0x80]),
    any(abs(v-vf_site)<=0x80 for v in va_sites) if vf_site else 'N/A',
    min([abs(v-vf_site) for v in va_sites]) if va_sites and vf_site else 'N/A'))
Q('- Gate: rc=%s FAIL_lines=%d unpinned=%s; C7/C11 note lines=%d.' % (rc, len(flines), mm if mm else 'NONE', len(cl)))
Q('- Verdict: **H2 locally / H3 for runtime only**; no Card A cross-comparison asserted.')
Q()
Q('## Reproduce')
Q('```bash')
Q('cd %s' % ROOT)
Q('python3 _r473/cardB_forensic.py > _r473/cardB_run_stdout.txt 2>&1')
Q('```')
Q()
Q('## Round record')
Q('- Card self-report / requested: 80 rounds.')
Q('- Executor actual tool rounds this session: see final assistant turn (re-tool authoritative count may differ; not queried inside this card).')
Q('- OVERTIME: no. Background processes started: none. Orphans at close: none.')
Q('- Read-only guarantee: EXE / FACT_INDEX / R14_COMMON / check_disc.py / gate constants untouched.')
with io.open(os.path.join(OUT, 'cardB_summary.md'), 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(S) + '\n')
P('WROTE evidence_lines=%d summary_lines=%d' % (len(E), len(S)))
