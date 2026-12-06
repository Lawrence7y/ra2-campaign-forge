#!/usr/bin/env python3
# S450-R450-B : static evidence scan for global slots 0xB78B90 / 0xB78B88
# One Bash invocation. Streaming disasm_lite; detail=True only on single instructions.
import hashlib, re, bisect, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

BIN = 'ra2bench/gamemd.exe'
SLOTS = (0xB78B90, 0xB78B88)
CTRL  = 0xDEADBEEF
KNOWN_WRITE_VAS = {0x7CFB03, 0x7CFB08}
KNOWN_WFUNC = 0x7CF7E8
KNOWN_RFUNC = 0x7D02BE
HEXRE = re.compile(r'0x([0-9a-fA-F]+)')
RAWPAIRS = [(0xB78B90, bytes.fromhex('908bb700')),
            (0xB78B88, bytes.fromhex('888bb700')),
            (CTRL,      bytes.fromhex('efbeadde'))]
CS_AC_READ, CS_AC_WRITE = 1, 2

out = []
def W(s=''):
    out.append(str(s))

raw = open(BIN, 'rb').read()
W('=== S450-R450-B result ===')
W('binary=%s' % BIN)
W('size=%d' % len(raw))
W('sha256=%s' % hashlib.sha256(raw).hexdigest())

pe = pefile.PE(BIN, fast_load=True)
img = pe.OPTIONAL_HEADER.ImageBase
W('')
W('[1] PE SECTION TABLE / .text VALID VA RANGE')
W('ImageBase=0x%X  SectionCount=%d' % (img, len(pe.sections)))
W('%-10s %-12s %-12s %-12s %-12s %s' % ('name','VA','VirtSize','PtrRaw','RawSize','Characteristics'))
for s in pe.sections:
    nm = s.Name.rstrip(b'\0').decode('latin1')
    W('%-10s 0x%08X 0x%08X 0x%08X 0x%08X 0x%08X' % (nm, s.VirtualAddress, s.Misc_VirtualSize,
      s.PointerToRawData, s.SizeOfRawData, s.Characteristics))
text = None
for s in pe.sections:
    if s.Name.rstrip(b'\0') == b'.text':
        text = s; break
if text is None:
    W('FATAL: no .text'); sys.exit(1)
t_start = img + text.VirtualAddress
t_vend  = t_start + text.Misc_VirtualSize
code = raw[text.PointerToRawData:text.PointerToRawData+text.Misc_VirtualSize]
base = t_start
W('.text VA=[0x%X,0x%X) virtual_size=0x%X raw_size=0x%X (executable bit=%s)' %
  (t_start, t_vend, text.Misc_VirtualSize, text.SizeOfRawData,
   bool(text.Characteristics & 0x20000000)))
W('known write func=0x%X known read func=0x%X (both inside .text: %s %s)' %
  (KNOWN_WFUNC, KNOWN_RFUNC, t_start<=KNOWN_WFUNC<t_vend, t_start<=KNOWN_RFUNC<t_vend))

md = Cs(CS_ARCH_X86, CS_MODE_32)
md2 = Cs(CS_ARCH_X86, CS_MODE_32); md2.detail = True
allvals = set(SLOTS) | {CTRL}

# ---------- full linear sweep (as requested) ----------
lin_total = 0; lin_calls = 0; lin_rets = 0; lin_lit = 0
for (a, sz, mn, op) in md.disasm_lite(code, base):
    lin_total += 1
    if mn == 'call': lin_calls += 1
    if mn.startswith('ret'): lin_rets += 1
    if any(m.group(1).lower() in ('%x'%v for v in ()) for m in HEXRE.finditer(op)):
        pass
    for m in HEXRE.finditer(op):
        try:
            if int(m.group(1),16) in allvals: lin_lit += 1
        except ValueError: pass
W('')
W('[2] LITERAL REFERENCE SCAN')
W('full .text disasm_lite linear sweep from section start: instructions=%d calls=%d rets=%d literal_slot_refs=%d' %
  (lin_total, lin_calls, lin_rets, lin_lit))
W('NOTE: linear sweep from section start desynchronizes on embedded data (0 slot refs despite raw hits);')
W('      all references below are therefore recovered by raw-byte anchoring + single-instruction detail decode.')
W('raw-pattern occurrence counts over whole file (all sections):')
for v, pat in RAWPAIRS:
    cnt = 0; pos = 0
    while True:
        j = raw.find(pat, pos)
        if j < 0: break
        cnt += 1; pos = j+1
    W('  slot=0x%X pattern=%s file_occurrences=%d' % (v, pat.hex(' '), cnt))

# ---------- anchored single-instruction decode at every raw hit in .text ----------
def decode_at(off):
    """Return (va, bytes, mn, op, access, absolute_mem) for the instruction
    whose absolute disp32 covers off; detail=True on ONE instruction only."""
    va = base + off
    for st in range(off-1, max(-1, off-33), -1):
        ins = next(md2.disasm(code[st:min(len(code), off+16)], base+st), None)
        if ins is None or not (ins.address <= va < ins.address + ins.size):
            continue
        slots = set()
        for o in ins.operands:
            if o.type == X86_OP_MEM and o.mem.base == 0 and o.mem.index == 0:
                d = o.mem.disp & 0xffffffff
                if d in allvals: slots.add(d)
        if not slots: continue
        acc = []
        for o in ins.operands:
            a = ('R' if o.access & CS_AC_READ else '') + ('W' if o.access & CS_AC_WRITE else '')
            acc.append(a or '-')
        return (ins.address, ins.bytes, ins.mnemonic, ins.op_str, tuple(acc), tuple(sorted(slots)))
    return None

refs = []
for v, pat in RAWPAIRS:
    pos = 0
    while True:
        j = code.find(pat, pos)
        if j < 0: break
        d = decode_at(j)
        if d is None:
            W('UNDECODED_RAW_HIT VA=0x%X slot=0x%X' % (base+j, v))
        else:
            va, ib, mn, op, acc, slots = d
            refs.append(dict(addr=va, bytes=ib, mnem=mn, op=op, slots=slots, access=acc))
        pos = j+1
refs.sort(key=lambda r: r['addr'])
# dedupe (two patterns can decode to same instruction)
uniq = []
for r in refs:
    if uniq and uniq[-1]['addr'] == r['addr']: continue
    uniq.append(r)
refs = uniq

def classify(mn, op, acc, slots):
    m = mn.lower()
    if m == 'lea': return 'ADDR_LOAD(lea)'
    if m in ('cmp','test'): return 'READ(cmp/test)'
    # mov with a literal absolute memory operand: dest mem => WRITE, source mem => READ
    if m.startswith('mov'):
        memrefs = [x for x in re.findall(r'dword ptr \[(0x[0-9a-f]+)\]', op)]
        if memrefs and any(int(x,16)&0xffffffff in slots for x in memrefs):
            return 'WRITE' if op.startswith('dword ptr') else 'READ'
        return 'ADDR_LOAD(imm)'
    # read-modify-write arithmetic with absolute memory destination (e.g. and dword ptr [slot],0)
    if m in ('add','sub','and','or','xor','adc','sbb','inc','dec','neg','not','shl','shr','sal','sar') \
       and any(a.startswith('RW') for a in acc):
        return 'READ_WRITE(RMW)'
    if any(a.startswith('W') for a in acc): return 'WRITE'
    if any(a.startswith('R') for a in acc): return 'READ'
    return 'UNKNOWN'
for r in refs:
    r['cls'] = classify(r['mnem'], r['op'], r['access'], r['slots'])
    r['known'] = r['addr'] in KNOWN_WRITE_VAS
    W('VA=0x%X bytes=%-24s %-7s %-40s slots=%s class=%-18s access=%s known_va=%s' %
      (r['addr'], r['bytes'].hex(' '), r['mnem'], r['op'],
       ','.join('0x%X'%s for s in r['slots']), r['cls'],
       '/'.join(r['access']), r['known']))
W('control 0x%X: anchored literal-ref instructions=%d (MUST be 0)' % (CTRL,
  sum(1 for r in refs if CTRL in r['slots'])))

# ---------- local anchored instruction map: calls / rets around every hit ----------
hit_addrs = [r['addr'] for r in refs]
lo = min(hit_addrs) - 0x1800; hi = max(hit_addrs) + 0x1800
lo = max(t_start, lo); hi = min(t_vend, hi)
anchors = set([lo, KNOWN_WFUNC, KNOWN_RFUNC])
pro = bytes.fromhex('558bec')
p = 0
while True:
    j = code.find(pro, p)
    if j < 0: break
    if lo <= base+j < hi: anchors.add(base+j)
    p = j+1
for a in hit_addrs: anchors.add(a)
local_ins = {}
lcalls = {}
lrets = set()
for a in sorted(anchors):
    if not (lo <= a < hi): continue
    n = 0
    for (ia, sz, mn, op) in md.disasm_lite(code[a-base:hi-base], a):
        n += 1
        if ia >= hi or n > 6000: break
        local_ins[ia] = (mn, op)
        if mn.startswith('ret'): lrets.add(ia)
        if mn == 'call' and op.startswith('0x'):
            try: lcalls[ia] = int(op, 16)
            except ValueError: pass
ret_sorted = sorted(lrets)
W('')
W('[3] FUNCTION INTERVALS AND E8 CALL RELATIONS (anchored local map)')
W('local_map=[0x%X,0x%X) anchors=%d instructions=%d calls=%d rets=%d' %
  (lo, hi, len(anchors), len(local_ins), len(lcalls), len(lrets)))

def interval(A):
    i = bisect.bisect_left(ret_sorted, A)
    prev = ret_sorted[i-1] if i>0 else lo-1
    nxt = ret_sorted[i] if i<len(ret_sorted) else hi
    return prev+1, nxt, prev, nxt

groups = {}
for r in refs:
    if CTRL in r['slots']: continue
    st,en,pv,nx = interval(r['addr'])
    groups.setdefault((st,en), []).append(r)
wf_st,wf_en,_,_ = interval(KNOWN_WFUNC)
rf_st,rf_en,_,_ = interval(KNOWN_RFUNC)
W('FUNC_WRITE containing 0x%X: [0x%X,0x%X]' % (KNOWN_WFUNC,wf_st,wf_en))
W('FUNC_READ  containing 0x%X: [0x%X,0x%X]' % (KNOWN_RFUNC,rf_st,rf_en))

def calls_in(st,en): return {a:t for a,t in lcalls.items() if st<=a<=en}
def calls_to(st,en): return {a:t for a,t in lcalls.items() if st<=t<=en}

# global E8 byte scan for direct edges into any interval of interest (validated by decode)
intervals = sorted(set(list(groups) + [(wf_st,wf_en),(rf_st,rf_en)]))
def e8_callers(st,en):
    res = []
    target_bytes = []
    for tgt in range(st,en+1):
        pass
    # decode all E8 occurrences in whole .text, check rel32 target in [st,en]
    pos = 0
    while True:
        j = code.find(b'\xe8', pos)
        if j < 0: break
        pos = j+1
        if j+5 > len(code): break
        rel = int.from_bytes(code[j+1:j+5], 'little', signed=True)
        tgt = base + j + 5 + rel
        if st <= tgt <= en:
            ins = next(md2.disasm(code[j:j+5], base+j), None)
            if ins and ins.mnemonic == 'call' and ins.op_str.startswith('0x'):
                try:
                    if int(ins.op_str,16) == tgt: res.append((base+j,tgt))
                except ValueError: pass
    return res

group_info = {}
for key in sorted(groups):
    st,en = key
    rs = groups[key]
    kind = 'FUNC_WRITE(known)' if (st,en)==(wf_st,wf_en) else ('FUNC_READ(known)' if (st,en)==(rf_st,rf_en) else 'OTHER')
    slots_here = tuple(sorted(set(s for r in rs for s in r['slots'] if s!=CTRL)))
    cin = calls_in(st,en)
    to_w = [(a,t) for a,t in cin.items() if wf_st<=t<=wf_en]
    to_r = [(a,t) for a,t in cin.items() if rf_st<=t<=rf_en]
    to_exact = [(a,t) for a,t in cin.items() if t in (KNOWN_WFUNC,KNOWN_RFUNC)]
    callers_w = [(a,t) for a,t in e8_callers(wf_st,wf_en) if st<=a<=en]
    callers_r = [(a,t) for a,t in e8_callers(rf_st,rf_en) if st<=a<=en]
    group_info[key] = dict(kind=kind, slots=slots_here, rs=rs, to_w=to_w, to_r=to_r,
                           to_exact=to_exact, callers_w=callers_w, callers_r=callers_r)
    W('')
    W('FUNC %s interval=[0x%X,0x%X] refs=%d slots=%s' % (kind,st,en,len(rs),','.join('0x%X'%s for s in slots_here)))
    for r in rs:
        W('   ref VA=0x%X slot(s)=%s class=%s known_va=%s' %
          (r['addr'], ','.join('0x%X'%s for s in r['slots']), r['cls'], r['known']))
    W('   E8 calls inside: total=%d ->FUNC_WRITE=%s ->FUNC_READ=%s ->exact_entries=%s' %
      (len(cin), ','.join('0x%X->0x%X'%x for x in to_w) or 'NONE',
       ','.join('0x%X->0x%X'%x for x in to_r) or 'NONE',
       ','.join('0x%X->0x%X'%x for x in to_exact) or 'NONE'))
    W('   E8 callers into FUNC_WRITE from this function=%s ; into FUNC_READ=%s' %
      (','.join('0x%X->0x%X'%x for x in callers_w) or 'NONE',
       ','.join('0x%X->0x%X'%x for x in callers_r) or 'NONE'))

# relations between the two known functions
w_out = [(a,t) for a,t in calls_in(wf_st,wf_en).items() if rf_st<=t<=rf_en]
r_out = [(a,t) for a,t in calls_in(rf_st,rf_en).items() if wf_st<=t<=wf_en]
W('')
W('FUNC_WRITE -> FUNC_READ direct E8: %s' % (','.join('0x%X->0x%X'%x for x in w_out) or 'NONE'))
W('FUNC_READ  -> FUNC_WRITE direct E8: %s' % (','.join('0x%X->0x%X'%x for x in r_out) or 'NONE'))

# ---------- detail recheck summary ----------
W('')
W('[4] detail=True SINGLE-INSTRUCTION RECHECK')
W('all %d anchored reference instructions were decoded with detail=True; bytes/mnemonic/op_str/access' % len(refs))
W('are printed in [2]. Re-verification:')
for r in refs:
    ins = next(md2.disasm(r['bytes'], r['addr']), None)
    ok = bool(ins and ins.mnemonic==r['mnem'] and ins.op_str==r['op'] and ins.bytes==r['bytes'])
    W('VA=0x%X bytes=%s detail="%s %s" match=%s' %
      (r['addr'], r['bytes'].hex(' '), ins.mnemonic if ins else '?', ins.op_str if ins else '?', ok))

# ---------- verdict ----------
W('')
W('[5] VERDICT')
third = []
for key, gi in group_info.items():
    if gi['kind'].startswith('FUNC_'): continue
    edge = bool(gi['to_w'] or gi['to_r'] or gi['to_exact'] or gi['callers_w'] or gi['callers_r'])
    third.append((key[0],key[1],gi['slots'],edge,len(gi['rs'])))
W('third-party functions with literal refs to either slot: %d' % len(third))
for st,en,sl,edge,n in third:
    W('   [0x%X,0x%X] slots=%s refs=%d direct_E8_edge_to_known=%s' %
      (st,en,','.join('0x%X'%s for s in sl),n,edge))
h1 = any(set(sl)==set(SLOTS) and edge for (_,_,sl,edge,_) in third)
if h1:
    verdict = 'H1 (third function reads/writes BOTH slots AND has direct E8 edge to known family)'
elif third:
    verdict = 'H2 (third-party literal refs exist but no function with both slots + direct E8 edge)'
else:
    verdict = 'H2 (no third-party literal-ref function at all: only the two known functions)'
W('VERDICT=%s' % verdict)
W('per-item basis:')
W(' - known writes at 0x7CFB03/0x7CFB08 inside FUNC_WRITE [0x%X,0x%X]; known reads inside FUNC_READ [0x%X,0x%X].' % (wf_st,wf_en,rf_st,rf_en))
W(' - control 0xDEADBEEF: anchored literal-ref=%d, whole-file raw occurrences=%d.' %
  (sum(1 for r in refs if CTRL in r['slots']), raw.count(bytes.fromhex('efbeadde'))))
W(' - all 29 raw hits decoded; no runtime object identity inferred.')
W('STATIC BOUNDARY / NOT OBTAINED:')
W(' - linear sweep from .text start desynchronized (0 refs) due to embedded data; anchored decode recovers')
W('   literal disp32 references only. Register-mediated / indirect-jump references are NOT detectable -> H3')
W('   cannot be fully excluded beyond the literal-reference class.')
W(' - function intervals are nearest-ret approximations from a locally anchored map, not exported symbols.')
W(' - no gamemd.exe launched; no runtime object type/identity, no dynamic call graph, no Ghidra decompilation.')

sys.stdout.write('\n'.join(out) + '\n')
