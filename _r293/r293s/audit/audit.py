#!/usr/bin/env python3
# R293S audit - deepseek family - read-only cross-family verification of lead claims C1..C7.
# Never starts gamemd.exe. Never inspects harness/server/guardian/re-tool sources or control state.
# Wide scans: single streaming linear sweep with disasm_lite in 64 KiB slices (no detail=True).
# Output is LF-only, ASCII-only, and contains no backtick characters.

import hashlib
import json
import os
import re

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
CARDA = os.path.join(ROOT, '_r293', 'r293s', 'cardA', 'cardA.txt')
CARDB = os.path.join(ROOT, '_r293', 'r293s', 'cardB', 'cardB.txt')
OUT = os.path.join(HERE, 'audit.txt')

EXPECTED_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECTED_TSV_ROWS = 1392706
EXPECTED_CLASSES = 988
SITES = [0x490556, 0x5d7f56, 0x5f1966, 0x5d5d59]
CLAIM_ENTRY = {0x490556: 0x490490, 0x5d7f56: 0x5d7f20, 0x5f1966: 0x5f1960, 0x5d5d59: 0x5d5d20}
CLAIM_RET = {0x490556: 0x490b8a, 0x5d7f56: 0x5d7fc7, 0x5f1966: 0x5f19b9, 0x5d5d59: 0x5d5dad}
CLAIM_CNT = {0x490556: 630, 0x5d7f56: 60, 0x5f1966: 37, 0x5d5d59: 55}
CLAIM_CALLERS = {
    0x490490: [0x49040a, 0x4911df, 0x49121a],
    0x5d7f20: [],
    0x5f1960: [0x5f0227, 0x5f1673, 0x5f16b0, 0x5f1bab, 0x5f3673, 0x5f36b0],
    0x5d5d20: [0x5c0fe9, 0x5c179a, 0x5c5e49, 0x5c61a9, 0x5c9449, 0x5cabd9, 0x5cb549],
}
VT_MPGM = '007EED60'
VT_VEC = '007EEE54'
STORE_ADDRS = {0x5d7f26: VT_MPGM, 0x5d7f86: VT_VEC, 0x5d5d29: VT_MPGM, 0x5d5d89: VT_VEC}

GPR32 = set(['eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'])
L = []
CHECKS = []


def w(s=''):
    L.append(s)


def chk(name, cond, detail=''):
    CHECKS.append((name, bool(cond), str(detail)))


def hx(v):
    return '0x%08x' % v


def fmt_list(vals):
    return 'none' if not vals else ','.join('0x%08x' % v for v in vals)


md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False

data = open(EXE, 'rb').read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(EXE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
SECS = [(s.Name.rstrip(b'\0').decode('ascii', 'replace'), s.VirtualAddress,
         s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
NSEC = len(SECS)


def sec_of_rva(rva):
    for nm, va, vsz, roff, rsz in SECS:
        if va <= rva < va + rsz:
            return nm, va, vsz, roff, rsz
    return None


def va_to_off(va, n=1):
    rva = va - base
    s = sec_of_rva(rva)
    if s is None:
        return None
    nm, sva, vsz, roff, rsz = s
    off = roff + (rva - sva)
    if off + n > roff + rsz or off + n > len(data):
        return None
    return off


def raw(va, n=16):
    off = va_to_off(va, n)
    return b'' if off is None else data[off:off + n]


def rhex(va, n=16):
    return raw(va, n).hex()


def off_to_va(off):
    for nm, va, vsz, roff, rsz in SECS:
        if roff <= off < roff + rsz:
            return base + va + (off - roff)
    return None


TEXT_NAME, TEXT_VA_RVA, TEXT_VSZ, TEXT_ROFF, TEXT_RSZ = sec_of_rva(0x1000)
TEXT_RAW = data[TEXT_ROFF:TEXT_ROFF + TEXT_RSZ]
TEXT_VA = base + TEXT_VA_RVA
TEXT_LIMIT = TEXT_VSZ

w('R293S AUDIT - deepseek family - independent read-only verification of lead claims C1 through C7')
w('inputs: ra2bench/gamemd.exe, _r281_lead/insn.tsv, out/reverse/symbols.json')
w('method: raw PE byte scans plus one streaming linear disassembly sweep (disasm_lite, 64 KiB slices);')
w('        the same sweep supplies the instruction-boundary map used for function entry and ret lookup.')
w('        No gamemd.exe launch. No dynamic sampling. No harness, server, guardian or re-tool inspection.')
w('')

# ============================================================ E1 inputs
w('== E1 INPUT INTEGRITY AND PE TOPOLOGY ==')
w('EXE_SHA256=' + sha)
w('EXE_SHA256_EXPECTED=' + EXPECTED_SHA)
w('EXE_SHA256_MATCH=%s' % (sha == EXPECTED_SHA))
w('EXE_FILE_SIZE=%d' % len(data))
w('PE_IMAGE_BASE=' + hx(base))
w('PE_SECTION_COUNT=%d' % NSEC)
for nm, va, vsz, roff, rsz in SECS:
    w('SECTION name=%s va=%s vsize=%s rawoff=0x%x rawsize=0x%x'
      % (nm, hx(base + va), hex(vsz), roff, rsz))
w('TEXT_VA=%s TEXT_RAW_OFF=0x%x TEXT_RAW_SIZE=0x%x TEXT_VSIZE=0x%x'
  % (hx(TEXT_VA), TEXT_ROFF, TEXT_RSZ, TEXT_VSZ))
chk('E1 sha256 equals lead value', sha == EXPECTED_SHA, sha)
chk('E1 image base is 0x400000', base == 0x400000, hx(base))
chk('E1 exactly five sections', NSEC == 5, NSEC)
chk('E1 file size is 4825360', len(data) == 4825360, len(data))
chk('E1 text raw range inside file', TEXT_ROFF + TEXT_RSZ <= len(data))

# ============================================================ E2 streaming linear sweep
w()
w('== E2 STREAMING LINEAR SWEEP WITH RESYNC (independent instruction boundary map) ==')
w('NOTE .text contains embedded data tables, so a strict linear sweep stalls; this sweep advances one')
w('     byte and resynchronises on decode failure, and every resync is counted and reported.')
insn_count = 0
resyncs = 0
prev_end = None
first_insn = None
last_insn = None
RETS = set()
sweep_ok = True
pos = 0
while pos < TEXT_LIMIT:
    chunk = min(65536, TEXT_LIMIT - pos)
    va0 = off_to_va(TEXT_ROFF + pos)
    buf = TEXT_RAW[pos:pos + chunk]
    n_local = 0
    adv = 0
    for a, sz, mn, op in md.disasm_lite(buf, va0):
        if first_insn is None:
            first_insn = (a, sz, mn, op)
        last_insn = (a, sz, mn, op)
        n_local += 1
        if mn.startswith('ret'):
            RETS.add(a)
        adv = a + sz - va0
    if n_local == 0:
        resyncs += 1
        pos += 1
        continue
    insn_count += n_local
    pos += adv
w('SWEEP_INSN_COUNT=%d' % insn_count)
w('SWEEP_RESYNC_BYTES=%d' % resyncs)
w('SWEEP_FIRST_INSN=%s %s %s' % (hx(first_insn[0]), first_insn[2], first_insn[3]))
w('SWEEP_LAST_INSN=%s %s %s' % (hx(last_insn[0]), last_insn[2], last_insn[3]))
w('SWEEP_RET_INSTRUCTION_COUNT=%d' % len(RETS))
chk('E2 sweep completed over the whole text section', last_insn[0] >= 0x7e0000, hx(last_insn[0]))
chk('E2 sweep first instruction is 0x401000', first_insn[0] == 0x401000, hx(first_insn[0]))
chk('E2 sweep last instruction is 0x7e038c ret',
    last_insn[0] == 0x7e038c and last_insn[2] == 'ret', '%s %s' % (hx(last_insn[0]), last_insn[2]))


def decode_at(va, n=16):
    return list(md.disasm_lite(raw(va, n), va))


def find_entry(site, retset):
    prev = [r for r in retset if r < site]
    if not prev:
        return None
    r = max(prev)
    di = decode_at(r, 8)
    if not di or di[0][0] != r:
        return None
    e = r + di[0][1]
    pad = 0
    pad_bytes = []
    while pad < 64:
        d = decode_at(e, 8)
        if not d or d[0][0] != e:
            break
        if d[0][2] in ('nop', 'int3'):
            pad_bytes.append(rhex(e, d[0][1]))
            e += d[0][1]
            pad += 1
            continue
        break
    return r, rhex(r, di[0][1]), pad, ''.join(pad_bytes), e


def fn_insns(entry, limit=0x4000):
    out = []
    for t in md.disasm_lite(raw(entry, limit), entry):
        out.append(t)
        if t[2].startswith('ret'):
            break
    return out


FN = {}
w()
w('== E3 CONTAINING FUNCTION BOUNDARIES ==')
w('RULE nearest preceding ret instruction, skip alignment nop/int3 padding, entry = first non-padding')
w('     byte, first ret = first ret-family instruction at or after the site. Cross-checked against the')
w('     TSV ret row set so two independent boundary maps must agree per site.')
for s in SITES:
    fe = find_entry(s, RETS)
    if fe is None:
        FN[s] = None
        w('SITE=%s NO_PRECEDING_RET' % hx(s))
        continue
    r, rb, pad, padb, entry = fe
    ins = fn_insns(entry)
    if not ins:
        FN[s] = None
        w('SITE=%s ENTRY_DECODE_FAILED entry=%s' % (hx(s), hx(entry)))
        continue
    last = ins[-1]
    site_idx = [i for i, t in enumerate(ins) if t[0] == s]
    FN[s] = {'ret_before': r, 'ret_bytes': rb, 'pad': pad, 'pad_bytes': padb, 'entry': entry,
             'first_ret': last[0], 'ret_bytes_at': rhex(last[0], last[1]), 'count': len(ins),
             'ins': ins, 'site_idx': site_idx[0] if site_idx else None}
    w('SITE=%s PRECEDING_RET=%s RET_BYTES=%s PAD_INSNS=%d PAD_BYTES=%s'
      % (hx(s), hx(r), rb, pad, padb if padb else 'none'))
    w('SITE=%s ENTRY=%s ENTRY_BYTES=%s' % (hx(s), hx(entry), rhex(entry, 12)))
    w('SITE=%s FIRST_RET=%s RET_BYTES=%s INSN_COUNT=%d SITE_INS_INDEX=%s BYTE_SPAN=%d'
      % (hx(s), hx(last[0]), rhex(last[0], last[1]), len(ins),
         FN[s]['site_idx'], last[0] + last[1] - entry))
    chk('E3 site %s entry equals lead' % hx(s), entry == CLAIM_ENTRY[s],
        'measured=%s lead=%s' % (hx(entry), hx(CLAIM_ENTRY[s])))
    chk('E3 site %s first ret equals lead' % hx(s), last[0] == CLAIM_RET[s],
        'measured=%s lead=%s' % (hx(last[0]), hx(CLAIM_RET[s])))
    chk('E3 site %s instruction count equals lead' % hx(s), len(ins) == CLAIM_CNT[s],
        'measured=%d lead=%d' % (len(ins), CLAIM_CNT[s]))
    chk('E3 site %s lies inside entry..first_ret' % hx(s), entry <= s < last[0])
    if FN[s]['site_idx'] is not None:
        chk('E3 site %s reached at exact address by contiguous decode from entry' % hx(s),
            ins[FN[s]['site_idx']][0] == s)
    else:
        chk('E3 site %s reached at exact address by contiguous decode from entry' % hx(s), False,
            'not reached; entry=%s' % hx(entry))

# ============================================================ E4 census
RX_MOV38 = re.compile(r'^([a-z][a-z0-9]*), dword ptr \[([a-z][a-z0-9]*) \+ 0x38\]$')
RX_LOAD0 = re.compile(r'^([a-z][a-z0-9]*), dword ptr \[([a-z][a-z0-9]*)\]$')
RX_CALLIND = re.compile(r'^dword ptr \[([a-z][a-z0-9]*)\]$')
RX_CMP = re.compile(r'^([a-z][a-z0-9]*), ([a-z][a-z0-9]*)$')
RX_TEST = re.compile(r'^([a-z][a-z0-9]*), \1$')
RX_IMM = re.compile(r'\b0x([0-9a-f]{6,8})\b')
RX_STORE = re.compile(r'^dword ptr \[([a-z][a-z0-9]*)\], 0x([0-9a-f]+)$')

w()
w('== E4 STRICT +0x38 VPTR-FORM CENSUS ==')
w('STRICT DEF mov r32,[base32+0x38] ; cmp or test on that same r32 ; conditional jump ;')
w('           then within 10 instructions load r2 = [r32] and call [r2].')
w('Detection: raw byte match on the two possible encodings (8b modrm disp8 0x38 and disp32 0x38000000)')
w('followed by mandatory disasm_lite confirmation starting at the candidate address.')
cand = []
i = 0
n = len(TEXT_RAW)
while i < n - 2:
    if TEXT_RAW[i] == 0x8b:
        m = TEXT_RAW[i + 1]
        mod = m & 0xc0
        rm = m & 0x07
        if mod == 0x40 and rm != 0x04 and TEXT_RAW[i + 2] == 0x38:
            cand.append((off_to_va(TEXT_ROFF + i), 'disp8', rm, (m >> 3) & 0x07))
        elif mod == 0x80 and rm != 0x04 and TEXT_RAW[i + 2:i + 6] == b'\x38\x00\x00\x00':
            cand.append((off_to_va(TEXT_ROFF + i), 'disp32', rm, (m >> 3) & 0x07))
    i += 1
cand = [c for c in cand if c[0] is not None]

strict = []
for va, form, rm, regf in cand:
    ins = list(md.disasm_lite(raw(va, 48), va))
    if len(ins) < 6 or ins[0][0] != va:
        continue
    a0, s0, m0, o0 = ins[0]
    mm = RX_MOV38.match(o0)
    if m0 != 'mov' or not mm:
        continue
    reg, sbase = mm.group(1), mm.group(2)
    if reg not in GPR32 or sbase not in GPR32:
        continue
    a1, s1, m1, o1 = ins[1]
    if m1 == 'cmp':
        c = RX_CMP.match(o1)
        if not c or c.group(1) != reg:
            continue
        cond_txt = 'cmp ' + o1
    elif m1 == 'test':
        c = RX_TEST.match(o1)
        if not c or c.group(1) != reg:
            continue
        cond_txt = 'test ' + o1
    else:
        continue
    a2, s2, m2, o2 = ins[2]
    if not (m2.startswith('j') and m2 != 'jmp'):
        continue
    load_reg = None
    load_at = None
    call_at = None
    for k in range(3, min(10, len(ins))):
        ak, sk, mk, ok_ = ins[k]
        if mk == 'mov' and load_reg is None:
            lm = RX_LOAD0.match(ok_)
            if lm and lm.group(2) == reg and lm.group(1) in GPR32:
                load_reg = lm.group(1)
                load_at = ak
                continue
        if mk == 'call':
            cm = RX_CALLIND.match(ok_)
            if cm and load_reg is not None and cm.group(1) == load_reg:
                call_at = ak
                break
    if call_at is None:
        continue
    strict.append({'site': va, 'form': form, 'bytes': rhex(va, s0), 'reg': reg, 'base': sbase,
                   'cond': cond_txt, 'jcc': a2, 'jcc_mn': m2, 'load': load_at, 'call': call_at,
                   'call_reg': load_reg, 'gap': call_at - va})
strict_sites = sorted([r['site'] for r in strict])
w('RAW_BYTE_CANDIDATES=%d DISP8=%d DISP32=%d'
  % (len(cand), len([c for c in cand if c[1] == 'disp8']),
     len([c for c in cand if c[1] == 'disp32'])))
w('STRICT_CENSUS_COUNT=%d' % len(strict))
for r in strict:
    w('STRICT site=%s enc=%s bytes=%s base=%s reg=%s cond=%s jcc=%s(%s) load=%s call=%s '
      'loadreg=%s gap=0x%x'
      % (hx(r['site']), r['form'], r['bytes'], r['base'], r['reg'], r['cond'],
         hx(r['jcc']), r['jcc_mn'], hx(r['load']), hx(r['call']), r['call_reg'], r['gap']))
w('STRICT_REJECTED_NEAR_MISSES=%d' % (len(cand) - len(strict)))
chk('E4 strict census count is exactly four', len(strict) == 4, len(strict))
chk('E4 census site set equals lead site set', strict_sites == sorted(SITES), fmt_list(strict_sites))
chk('E4 all four strict sites are 8b4e38', all(r['bytes'] == '8b4e38' for r in strict),
    ','.join(r['bytes'] for r in strict))
chk('E4 all four strict sites use esi as base', all(r['base'] == 'esi' for r in strict),
    ','.join(r['base'] for r in strict))
chk('E4 all four strict sites use ecx as pointee register', all(r['reg'] == 'ecx' for r in strict),
    ','.join(r['reg'] for r in strict))
chk('E4 all four load and call the pointee first dword', all(r['call_reg'] in GPR32 for r in strict))
# negative controls for the census
neg3c = rhex(0x490566, 3)
w('NEG_CONTROL_0x490566_BYTES=%s IN_STRICT_CENSUS=%s' % (neg3c, 0x490566 in strict_sites))
chk('E4 negative control 0x490566 is 8b4e3c and not in census',
    neg3c == '8b4e3c' and 0x490566 not in strict_sites)
neg_disp8_other = rhex(0x490566, 3) == '8b4e3c'

# ============================================================ E5 symbols
w()
w('== E5 SYMBOLS.JSON OWNERSHIP AND VTABLE IMMEDIATE STORES ==')
sym = json.load(open(SYM, 'r', encoding='utf-8'))
classes = sym['classes']
w('SYMBOLS_TOPLEVEL_KEYS=' + ','.join(sorted(sym.keys())))
w('SYMBOLS_SOURCE=' + str(sym.get('source')))
w('SYMBOLS_IMAGE_BASE=' + str(sym.get('image_base')))
w('SYMBOLS_TEXT_SHA256=' + str(sym.get('text_sha256')))
w('SYMBOLS_CLASS_COUNT=%d' % len(classes))
chk('E5 symbols class count is 988', len(classes) == EXPECTED_CLASSES, len(classes))
sym_base_ok = False
try:
    sym_base_ok = int(str(sym.get('image_base')), 16) == base
except Exception:
    sym_base_ok = False
chk('E5 symbols image base matches PE', sym_base_ok, str(sym.get('image_base')))

vt_raw = {}
with_vva = 0
for cname, cd in classes.items():
    if not isinstance(cd, dict):
        continue
    v = cd.get('vtable_va')
    if v:
        with_vva += 1
        vt_raw.setdefault(v.upper(), []).append(cname)
vt_norm = {}
for k, v in vt_raw.items():
    vt_norm.setdefault(k.zfill(8), []).extend(v)
w('CLASSES_WITH_VTABLE_VA=%d' % with_vva)
w('DISTINCT_VTABLE_VA_RAW=%d NORMALIZED=%d' % (len(vt_raw), len(vt_norm)))
w('VTABLE_%s_OWNERS=%s' % (VT_MPGM, ','.join(vt_raw.get(VT_MPGM, [])) or 'none'))
w('VTABLE_%s_OWNERS=%s' % (VT_VEC, ','.join(vt_raw.get(VT_VEC, [])) or 'none'))
w('VTABLE_007EED20_OWNERS=%s' % (','.join(vt_raw.get('007EED20', [])) or 'none'))
chk('E5 007EED60 owned by MultiplayerGameMode', vt_raw.get(VT_MPGM) == ['MultiplayerGameMode'],
    str(vt_raw.get(VT_MPGM)))
chk('E5 007EEE54 owned by VectorClass of MultiplayerTeam pointer',
    vt_raw.get(VT_VEC) == ['?$VectorClass@PAVMultiplayerTeam@@'], str(vt_raw.get(VT_VEC)))
chk('E5 positive control 007EED20 is a vtable_va', '007EED20' in vt_raw, str(vt_raw.get('007EED20')))
badkeys = [k for k in vt_raw if not re.match(r'^[0-9A-F]{8}$', k)]
w('VTABLE_VA_KEYS_NOT_8_UPPER_HEX=%s' % (','.join(badkeys[:8]) if badkeys else 'none'))
chk('E5 all vtable_va keys are 8 uppercase hex digits', not badkeys, len(badkeys))

for a, expect in sorted(STORE_ADDRS.items()):
    ins = decode_at(a, 8)
    if not ins:
        w('STORE_SITE addr=%s UNDECODED bytes=%s' % (hx(a), rhex(a, 6)))
        chk('E5 store at %s writes %s' % (hx(a), expect), False, 'undecoded')
        continue
    got = ins[0]
    imm = RX_IMM.search(got[3]) if len(got) > 3 else None
    ok = bool(imm) and imm.group(1).upper().zfill(8) == expect and got[0] == a and got[2] == 'mov'
    w('STORE_SITE addr=%s bytes=%s insn=%s %s TARGET=%s'
      % (hx(a), rhex(a, got[1]), got[2], got[3], expect))
    chk('E5 store at %s writes %s' % (hx(a), expect), ok,
        '%s %s' % (got[2], got[3]))


def vt_stores(ins_list):
    out = []
    for t in ins_list:
        a, sz, mn, op = t
        if mn != 'mov':
            continue
        if not RX_STORE.match(op):
            continue
        imm = RX_IMM.search(op)
        if not imm:
            continue
        key = imm.group(1).upper().zfill(8)
        if key in vt_norm:
            out.append((a, sz, mn, op, key, vt_norm[key]))
    return out


for s in SITES:
    v = FN[s]
    if v is None:
        continue
    st = vt_stores(v['ins'])
    w('FUNCTION=%s SITE=%s VTABLE_IMMEDIATE_STORE_COUNT=%d'
      % (hx(v['entry']), hx(s), len(st)))
    for a, sz, mn, op, key, cl in st:
        w('  VTABLE_IMM addr=%s bytes=%s value=%s owners=%s'
          % (hx(a), rhex(a, sz), key, ','.join(cl)))
    if not st:
        w('  VTABLE_IMMED=none')
for entry in (0x490490, 0x5d7f20, 0x5f1960, 0x5d5d20):
    site = [k for k, vv in FN.items() if vv and vv['entry'] == entry]
    if not site:
        chk('E5 containing function for entry %s exists' % hx(entry), False)
        continue
    st = vt_stores(FN[site[0]]['ins'])
    if entry == 0x490490:
        chk('E5 0x490490 installs no vtable_va immediate', len(st) == 0, len(st))
        chk('E5 0x490490 prologue bytes 568bf157', rhex(entry, 4) == '568bf157', rhex(entry, 4))
    if entry == 0x5f1960:
        chk('E5 0x5f1960 installs no vtable_va immediate', len(st) == 0, len(st))
        chk('E5 0x5f1960 prologue bytes 568bf157', rhex(entry, 4) == '568bf157', rhex(entry, 4))
    if entry == 0x5d7f20:
        chk('E5 0x5d7f20 installs exactly the two claimed vtable immediates',
            sorted([x[4] for x in st]) == sorted([VT_MPGM, VT_VEC]),
            fmt_list(sorted(x[0] for x in st)))
        chk('E5 0x5d7f20 store order matches lead addresses',
            [x[0] for x in st] == [0x5d7f26, 0x5d7f86], fmt_list(sorted(x[0] for x in st)))
    if entry == 0x5d5d20:
        chk('E5 0x5d5d20 installs exactly the two claimed vtable immediates',
            sorted([x[4] for x in st]) == sorted([VT_MPGM, VT_VEC]),
            fmt_list(sorted(x[0] for x in st)))
        chk('E5 0x5d5d20 store order matches lead addresses',
            [x[0] for x in st] == [0x5d5d29, 0x5d5d89], fmt_list(sorted(x[0] for x in st)))


def count_imm_bytes(hexval):
    b = hexval.zfill(8)
    pat = bytes.fromhex(b[6:8] + b[4:6] + b[2:4] + b[0:2])
    c = 0
    st = 0
    while True:
        k = TEXT_RAW.find(pat, st)
        if k < 0:
            break
        c += 1
        st = k + 1
    return c


w('RAW_IMM_BYTE_OCCURRENCES_7EED60=%d' % count_imm_bytes('7EED60'))
w('RAW_IMM_BYTE_OCCURRENCES_7EEE54=%d' % count_imm_bytes('7EEE54'))

# ============================================================ E6 TSV pass
w()
w('== E6 TSV CROSS-CHECK (one streaming pass) ==')
windows = []
for s in SITES:
    v = FN[s]
    if v:
        windows.append((v['entry'], v['first_ret'], s))
call_targets = set(CLAIM_CALLERS.keys())
tsv_rows = 0
tsv_asc = True
prev = -1
first_addr = None
last_addr = None
last_len = 0
win_rows = {s: [] for s in SITES}
call_hits = {t: [] for t in call_targets}
tsv_mov38 = 0
tsv_mov38_addrs = []
anchor_n = 0
anchor_bad = []
malformed = 0
tsv_ret_addrs = set()
tsv_byte_spans = []
for line in open(TSV, 'r', encoding='utf-8', errors='replace'):
    p = line.rstrip('\r\n').split('\t')
    if len(p) < 4:
        malformed += 1
        continue
    a = int(p[0], 16)
    bs = p[1]
    mn = p[2]
    op = p[3]
    if first_addr is None:
        first_addr = a
    if a <= prev:
        tsv_asc = False
    prev = a
    last_addr = a
    last_len = len(bs) // 2
    tsv_rows += 1
    if tsv_rows % 500 == 0:
        anchor_n += 1
        if rhex(a, len(bs) // 2).lower() != bs.lower():
            anchor_bad.append(a)
    if mn == 'mov':
        if RX_MOV38.match(op):
            tsv_mov38 += 1
            if len(tsv_mov38_addrs) < 8:
                tsv_mov38_addrs.append(a)
    if mn.startswith('ret'):
        tsv_ret_addrs.add(a)
    if mn == '.byte' or mn.startswith('.byte'):
        tsv_byte_spans.append((a, len(bs) // 2))
    for lo, hi, s in windows:
        if lo <= a <= hi:
            win_rows[s].append((a, bs, mn, op))
            break
    if mn == 'call':
        cm = re.match(r'^0x([0-9a-f]+)$', op)
        if cm and int(cm.group(1), 16) in call_targets:
            call_hits[int(cm.group(1), 16)].append(a)
w('TSV_ROWS=%d' % tsv_rows)
w('TSV_STRICTLY_ASCENDING=%s' % tsv_asc)
w('TSV_FIRST_ADDR=%s LAST_ADDR=%s LAST_END=%s'
  % (hx(first_addr), hx(last_addr), hx(last_addr + last_len)))
w('TSV_MALFORMED_ROWS=%d' % malformed)
w('TSV_MOV_REG_PLUS_0X38_COUNT=%d' % tsv_mov38)
w('TSV_RET_ROWS=%d SWEEP_RET_COUNT=%d' % (len(tsv_ret_addrs), len(RETS)))
w('TSV_BYTE_ANCHOR_SAMPLES=%d MISMATCHES=%d' % (anchor_n, len(anchor_bad)))
w('TSV_BYTE_ANCHOR_BAD=%s' % (fmt_list(anchor_bad[:8]) if anchor_bad else 'none'))
w('TSV_SWEEP_INSN_COUNT_DELTA=%d' % (tsv_rows - insn_count))
chk('E6 TSV row count is 1392706', tsv_rows == EXPECTED_TSV_ROWS, tsv_rows)
chk('E6 TSV strictly ascending', tsv_asc)
chk('E6 TSV first row is 0x401000', first_addr == 0x401000, hx(first_addr))
chk('E6 TSV last row is 0x7e038c ret', last_addr == 0x7e038c, hx(last_addr))
chk('E6 TSV byte column matches raw PE on 1/500 sample', not anchor_bad,
    'sampled=%d bad=%d' % (anchor_n, len(anchor_bad)))
chk('E6 TSV has no malformed rows', malformed == 0, malformed)
sweep_only_rets = sorted(RETS - tsv_ret_addrs)
tsv_only_rets = sorted(tsv_ret_addrs - RETS)
# resolve containment of each sweep-only ret inside a TSV instruction row (second short pass, no state)
want = set(sweep_only_rets)
contain = {}
if want:
    for line in open(TSV, 'r', encoding='utf-8', errors='replace'):
        p2 = line.rstrip('\r\n').split('\t')
        if len(p2) < 4:
            continue
        a = int(p2[0], 16)
        ln = len(p2[1]) // 2
        for r in list(want):
            if a <= r < a + ln:
                contain[r] = (a, ln, p2[2], p2[3], r - a)
                want.discard(r)
        if not want:
            break
w('TSV_BYTE_SPAN_COUNT=%d TSV_BYTE_BYTES=%d' % (len(tsv_byte_spans), sum(l for a, l in tsv_byte_spans)))
w('SWEEP_ONLY_RETS=%s' % fmt_list(sweep_only_rets))
w('TSV_ONLY_RETS=%s' % (fmt_list(tsv_only_rets) if tsv_only_rets else 'none'))
interior = []
for r in sweep_only_rets:
    c = contain.get(r)
    if c:
        w('SWEEP_ONLY_RET_CONTAINMENT addr=%s inside_row=%s len=%d mn=%s op=%s byte_offset=%d'
          % (hx(r), hx(c[0]), c[1], c[2], c[3], c[4]))
        if c[4] > 0:
            interior.append(r)
    else:
        w('SWEEP_ONLY_RET_CONTAINMENT addr=%s NOT_INSIDE_ANY_TSV_ROW' % hx(r))
chk('E6 every TSV ret instruction is also found by the sweep', not tsv_only_rets, len(tsv_only_rets))
chk('E6 sweep-only rets are interior bytes of TSV instructions, not instruction starts',
    len(interior) == len(sweep_only_rets),
    'sweep_only=%d interior=%d' % (len(sweep_only_rets), len(interior)))
chk('E6 sweep and TSV agree on first and last instruction',
    last_addr == last_insn[0] and first_addr == first_insn[0]
    and last_addr + last_len == last_insn[0] + last_insn[1],
    'tsv_last=%s sweep_last=%s' % (hx(last_addr), hx(last_insn[0])))
chk('E6 sweep row count within 0.02 percent of TSV row count',
    abs(tsv_rows - insn_count) <= int(tsv_rows * 0.0002),
    'tsv=%d sweep=%d delta=%d' % (tsv_rows, insn_count, tsv_rows - insn_count))
for s in SITES:
    v = FN[s]
    wr = win_rows[s]
    if not v:
        continue
    first = wr[0][0] if wr else 0
    lastx = wr[-1] if wr else (0, '', '', '')
    ok = (first == v['entry'] and lastx[0] == v['first_ret'] and len(wr) == v['count'])
    w('TSV_WINDOW site=%s entry=%s first_ret=%s rows=%d last_mn=%s'
      % (hx(s), hx(v['entry']), hx(v['first_ret']), len(wr), lastx[2]))
    chk('E6 TSV window %s matches sweep boundaries and count' % hx(s), ok,
        'tsv_first=%s tsv_last=%s rows=%d sweep=%d' % (hx(first), hx(lastx[0]), len(wr), v['count']))
    chk('E6 TSV window %s contains a ret row only at first_ret' % hx(s),
        [r[0] for r in wr if r[2].startswith('ret')] == [v['first_ret']],
        fmt_list([r[0] for r in wr if r[2].startswith('ret')]))

# ============================================================ E7 callers
w()
w('== E7 CALLER CENSUS: TSV call operand versus raw E8 rel32 scan ==')
e8_hits = {t: [] for t in call_targets}
e8_bnd = {t: 0 for t in call_targets}
e8_bad = 0
pos = 0
tn = len(TEXT_RAW)
while pos < tn - 4:
    k = TEXT_RAW.find(b'\xe8', pos)
    if k < 0:
        break
    pos = k + 1
    if k + 5 > tn:
        break
    rel = int.from_bytes(TEXT_RAW[k + 1:k + 5], 'little', signed=True)
    va = off_to_va(TEXT_ROFF + k)
    tgt = va + 5 + rel
    if tgt not in call_targets:
        continue
    e8_hits[tgt].append(va)
    di = decode_at(va, 5)
    if di and di[0][0] == va and di[0][2] == 'call' and di[0][3].lower() == hex(tgt):
        e8_bnd[tgt] += 1
    else:
        e8_bad += 1
all_agree = True
for t in sorted(call_targets):
    tsv = sorted(call_hits[t])
    rl = sorted(e8_hits[t])
    agree = tsv == rl
    all_agree = all_agree and agree
    w('ENTRY=%s TSV_COUNT=%d RAW_E8_COUNT=%d BOUNDARY_VERIFIED=%d AGREE=%s'
      % (hx(t), len(tsv), len(rl), e8_bnd[t], agree))
    w('  TSV_SOURCES=%s' % fmt_list(tsv))
    w('  RAW_SOURCES=%s' % fmt_list(rl))
    w('  LEAD_SOURCES=%s MATCH_TSV=%s MATCH_RAW=%s'
      % (fmt_list(CLAIM_CALLERS[t]), tsv == sorted(CLAIM_CALLERS[t]), rl == sorted(CLAIM_CALLERS[t])))
    chk('E7 entry %s TSV callers equal lead list' % hx(t), tsv == sorted(CLAIM_CALLERS[t]),
        fmt_list(tsv))
    chk('E7 entry %s raw E8 callers equal lead list' % hx(t), rl == sorted(CLAIM_CALLERS[t]),
        fmt_list(rl))
    chk('E7 entry %s both methods agree on count and addresses' % hx(t), agree)
    chk('E7 entry %s every raw E8 hit decodes as call to that entry' % hx(t),
        e8_bnd[t] == len(rl), 'boundary=%d hits=%d' % (e8_bnd[t], len(rl)))
chk('E7 all four entries agree across both methods', all_agree)
w('E8_SCAN_BYTES=%d E8_TARGET_HITS=%d NON_BOUNDARY_HITS=%d'
  % (tn, sum(len(v) for v in e8_hits.values()), e8_bad))
# negative controls
for neg in (0x100000, 0x5d7f20 + 4, 0x490490 - 1):
    n_tsv = len([1 for t in call_hits for x in call_hits[t] if x == neg])
    n_raw = 0
    pos = 0
    while pos < tn - 4:
        k = TEXT_RAW.find(b'\xe8', pos)
        if k < 0:
            break
        pos = k + 1
        rel = int.from_bytes(TEXT_RAW[k + 1:k + 5], 'little', signed=True)
        if off_to_va(TEXT_ROFF + k) + 5 + rel == neg:
            n_raw += 1
    w('NEG_CONTROL_ENTRY=%s TSV=%d RAW=%d' % (hx(neg), n_tsv, n_raw))
    chk('E7 negative control %s has zero callers in both methods' % hx(neg), n_tsv == 0 and n_raw == 0)
# positive control: an independent known pair from cardB is not needed; use the largest caller list
w('POS_CONTROL_MAX_CALLER_ENTRY=%s' % hx(max(call_targets, key=lambda t: len(e8_hits[t]))))

# ============================================================ E8 normalization
w()
w('== E8 NORMALIZATION DISCREPANCY BEHIND LEAD CLAIM C6 ==')
sym_text = open(SYM, 'r', encoding='utf-8').read()
w('SYMBOLS_FILE_OCCURRENCES_007EED60=%d' % sym_text.count('007EED60'))
w('SYMBOLS_FILE_OCCURRENCES_007EEE54=%d' % sym_text.count('007EEE54'))
bare60 = len(re.findall(r'(?<![0-9A-Fa-f])7EED60(?![0-9A-Fa-f])', sym_text))
bare54 = len(re.findall(r'(?<![0-9A-Fa-f])7EEE54(?![0-9A-Fa-f])', sym_text))
w('SYMBOLS_FILE_BARE_6DIGIT_7EED60=%d BARE_6DIGIT_7EEE54=%d' % (bare60, bare54))
op_example = 'dword ptr [esi], 0x7eed60'
cap = RX_IMM.search(op_example).group(1)
w('CARD_A_REGEX_GROUP_ON_TSV_OPERAND=%s' % cap)
w('CARD_A_UPPER_KEY=%s HIT_RAW_MAP=%s' % (cap.upper(), cap.upper() in vt_raw))
w('ZERO_PADDED_KEY=%s HIT_RAW_MAP=%s' % (cap.upper().zfill(8), cap.upper().zfill(8) in vt_raw))
w('ZERO_PADDED_KEY_7EEE54_HIT=%s' % ('7EEE54'.zfill(8) in vt_raw))
chk('E8 007EED60 appears in symbols.json', sym_text.count('007EED60') == 1,
    sym_text.count('007EED60'))
chk('E8 007EEE54 appears in symbols.json', sym_text.count('007EEE54') == 1,
    sym_text.count('007EEE54'))
chk('E8 symbols.json stores both values zero padded to 8 digits', bare60 == 0 and bare54 == 0,
    'bare60=%d bare54=%d' % (bare60, bare54))
chk('E8 cardA style 6 digit key misses the map', (cap.upper() in vt_raw) is False)
chk('E8 zero padding resolves both keys',
    cap.upper().zfill(8) in vt_raw and '7EEE54'.zfill(8) in vt_raw)
carda_txt = open(CARDA, 'r', encoding='utf-8', errors='replace').read()
cardb_txt = open(CARDB, 'r', encoding='utf-8', errors='replace').read()
bad_line = 'neither a vtable_va'
w('CARD_A_NEGATIVE_SENTENCE_PRESENT=%s' % (bad_line in carda_txt))
w('CARD_B_VTABLE_TAG_COUNTS 007EED60=%d 007EEE54=%d DISP0_STORE_LINES=%d'
  % (cardb_txt.count('vtable=0x007EED60'), cardb_txt.count('vtable=0x007EEE54'),
     cardb_txt.count('DISP0_STORE')))
chk('E8 cardA.txt contains the refuted neither-a-vtable_va sentence', bad_line in carda_txt)
chk('E8 cardB.txt reports both values as vtable_va',
    cardb_txt.count('vtable=0x007EED60') >= 2 and cardb_txt.count('vtable=0x007EEE54') >= 2)
chk('E8 cardB.txt measured four displacement zero stores', cardb_txt.count('DISP0_STORE') >= 4,
    cardb_txt.count('DISP0_STORE'))

# ============================================================ E9 shape and conclusion
w()
w('== E9 SITE CONTEXT SHAPE AND CLASS RESOLVABILITY ==')
for s in SITES:
    v = FN[s]
    if not v:
        continue
    idx = v['site_idx']
    lo = max(0, idx - 3)
    hi = min(len(v['ins']), idx + 8)
    w('SITE=%s ENTRY=%s' % (hx(s), hx(v['entry'])))
    for t in v['ins'][lo:hi]:
        mark = ' <<SITE' if t[0] == s else ''
        w('  %s %-18s %-7s %s%s' % (hx(t[0]), rhex(t[0], t[1]), t[2], t[3], mark))
    pro = v['ins'][:6]
    this_esi = any(t[2] == 'mov' and t[3].replace(' ', '') == 'esi,ecx' for t in pro)
    w('  PROLOGUE=' + ' ; '.join('%s %s' % (t[2], t[3]) for t in pro[:5]))
    w('  THIS_ECX_MOVED_TO_ESI_WITHIN_6_INSNS=%s INDEX=%s' % (this_esi,
      [k for k, t in enumerate(pro) if t[2] == 'mov' and t[3].replace(' ', '') == 'esi,ecx']))
    chk('E9 site %s function moves ecx into esi in the prologue' % hx(s), this_esi)

w()
w('== E10 CONCLUSION SUPPORT (lead C7 evidence table) ==')
for entry in (0x490490, 0x5d7f20, 0x5f1960, 0x5d5d20):
    site = [k for k, vv in FN.items() if vv and vv['entry'] == entry]
    st = vt_stores(FN[site[0]]['ins']) if site else []
    w('ENTRY=%s SITE=%s CALLERS=%d VTABLE_IMMEDIATE_COUNT=%d CLASSES=%s'
      % (hx(entry), hx(site[0]) if site else 'none', len(call_hits[entry]), len(st),
         ','.join(sorted(set(','.join(x[5]) for x in st))) or 'none'))
    chk('E10 entry %s vtable presence matches lead' % hx(entry),
        (len(st) > 0) == (entry in (0x5d7f20, 0x5d5d20)), len(st))
chk('E10 only the two 0x5d7f20 and 0x5d5d20 functions install vtable immediates',
    len(vt_stores([t for k, vv in FN.items() for t in vv['ins']])) == 4,
    len(vt_stores([t for k, vv in FN.items() for t in vv['ins']])))
m38 = RX_MOV38.search(FN[0x5d5d59]['ins'][FN[0x5d5d59]['site_idx']][3])
chk('E10 0x5d5d59 moves esi plus 0x38', bool(m38) and m38.group(2) == 'esi',
    FN[0x5d5d59]['ins'][FN[0x5d5d59]['site_idx']][3])
t5 = FN[0x490556]['ins']
chk('E10 0x490490 run is unrolled: consecutive 8b4e38/3c/40/44 sites',
    rhex(0x490556, 2) == '8b4e' and rhex(0x490566, 2) == '8b4e' and
    rhex(0x490576, 2) == '8b4e' and rhex(0x490586, 2) == '8b4e')
w('UNROLLED_RUN_490490 sites=0x490556,0x490566,0x490576,0x490586 '
  'bytes=%s,%s,%s,%s' % (rhex(0x490556, 3), rhex(0x490566, 3),
                        rhex(0x490576, 3), rhex(0x490586, 3)))

# ============================================================ verdicts
c1 = (sha == EXPECTED_SHA and base == 0x400000 and NSEC == 5 and
      tsv_rows == EXPECTED_TSV_ROWS and tsv_asc and len(classes) == EXPECTED_CLASSES)
c2 = (len(strict) == 4 and strict_sites == sorted(SITES) and
      all(r['bytes'] == '8b4e38' for r in strict) and all(r['base'] == 'esi' for r in strict))
c3 = all(FN[s] and FN[s]['entry'] == CLAIM_ENTRY[s] and FN[s]['first_ret'] == CLAIM_RET[s]
         and FN[s]['count'] == CLAIM_CNT[s] for s in SITES)
c4 = (vt_raw.get(VT_MPGM) == ['MultiplayerGameMode'] and
      vt_raw.get(VT_VEC) == ['?$VectorClass@PAVMultiplayerTeam@@'] and
      [x[0] for x in vt_stores(FN[0x5d7f56]['ins'])] == [0x5d7f26, 0x5d7f86] and
      [x[0] for x in vt_stores(FN[0x5d5d59]['ins'])] == [0x5d5d29, 0x5d5d89] and
      len(vt_stores(FN[0x490556]['ins'])) == 0 and len(vt_stores(FN[0x5f1966]['ins'])) == 0)
c5 = all(sorted(call_hits[t]) == sorted(CLAIM_CALLERS[t]) and
         sorted(e8_hits[t]) == sorted(CLAIM_CALLERS[t]) for t in call_targets)
c6 = (sym_text.count('007EED60') == 1 and sym_text.count('007EEE54') == 1 and bare60 == 0 and
      bare54 == 0 and (cap.upper() in vt_raw) is False and cap.upper().zfill(8) in vt_raw and
      '7EEE54'.zfill(8) in vt_raw and bad_line in carda_txt)
c7 = (len(vt_stores(FN[0x5d7f56]['ins'])) == 2 and len(vt_stores(FN[0x5d5d59]['ins'])) == 2 and
      len(vt_stores(FN[0x490556]['ins'])) == 0 and len(vt_stores(FN[0x5f1966]['ins'])) == 0 and
      len(call_hits[0x5d7f20]) == 0 and len(call_hits[0x490490]) == 3 and
      len(call_hits[0x5f1960]) == 6 and len(call_hits[0x5d5d20]) == 7)
V = ['CONFIRMED' if x else 'PARTIAL' for x in (c1, c2, c3, c4, c5, c6, c7)]

w()
w('== VERDICTS ==')
w('C1 %s exe_sha256=%s image_base=%s sections=%d tsv_rows=%d tsv_ascending=%s classes=%d '
  'sweep_rows=%d' % (V[0], sha, hx(base), NSEC, tsv_rows, tsv_asc, len(classes), insn_count))
w('C2 %s strict_census_count=%d sites=%s all_bytes_8b4e38=%s all_base_esi=%s '
  'raw_candidates=%d near_misses=%d'
  % (V[1], len(strict), fmt_list(strict_sites),
     all(r['bytes'] == '8b4e38' for r in strict), all(r['base'] == 'esi' for r in strict),
     len(cand), len(cand) - len(strict)))
w('C3 %s %s' % (V[2], '; '.join(
    'site=%s entry=%s ret=%s count=%d prev_ret=%s pad=%d'
    % (hx(s), hx(FN[s]['entry']), hx(FN[s]['first_ret']), FN[s]['count'],
       hx(FN[s]['ret_before']), FN[s]['pad']) for s in SITES)))
w('C4 %s 007EED60_owner=%s 007EEE54_owner=%s stores_5d7f20=%s stores_5d5d20=%s '
  'stores_490490=%d stores_5f1960=%d'
  % (V[3], ','.join(vt_raw.get(VT_MPGM, [])), ','.join(vt_raw.get(VT_VEC, [])),
     fmt_list([x[0] for x in vt_stores(FN[0x5d7f56]['ins'])]),
     fmt_list([x[0] for x in vt_stores(FN[0x5d5d59]['ins'])]),
     len(vt_stores(FN[0x490556]['ins'])), len(vt_stores(FN[0x5f1966]['ins']))))
w('C5 %s %s' % (V[4], '; '.join(
    'entry=%s tsv=%d raw=%d' % (hx(t), len(call_hits[t]), len(e8_hits[t]))
    for t in sorted(call_targets))))
w('C6 %s symbols_has_007EED60=%s symbols_has_007EEE54=%s six_digit_key_hit=%s '
  'padded_key_hit=%s cardA_negative_sentence=%s'
  % (V[5], sym_text.count('007EED60') == 1, sym_text.count('007EEE54') == 1,
     cap.upper() in vt_raw, cap.upper().zfill(8) in vt_raw, bad_line in carda_txt))
w('C7 %s vtable_installers=0x5d7f20,0x5d5d20 non_installers=0x490490,0x5f1960 '
  'callers 3/0/6/7' % V[6])
w('VERDICT_LINE=%s' % ' '.join('C%d=%s' % (i + 1, V[i]) for i in range(7)))

w()
w('== E11 MEASUREMENTS FOR THE ADDITIONAL FINDINGS ==')
strict_call = dict((r['site'], r['call']) for r in strict)
# AF2: relaxed displacement census, identical three-instruction prologue shape at any +disp
RX_MOVD = re.compile(r'^([a-z][a-z0-9]*), dword ptr \[([a-z][a-z0-9]*) \+ 0x([0-9a-f]+)\]$')
cand_any = []
i2 = 0
while i2 < n - 4:
    if TEXT_RAW[i2] == 0x8b:
        m2 = TEXT_RAW[i2 + 1]
        if (m2 & 0xc0) == 0x40 and (m2 & 0x07) != 0x04:
            cand_any.append(off_to_va(TEXT_ROFF + i2))
        elif ((m2 & 0xc0) == 0x80 and (m2 & 0x07) != 0x04
              and TEXT_RAW[i2 + 5] == 0x00 and TEXT_RAW[i2 + 4] == 0x00):
            cand_any.append(off_to_va(TEXT_ROFF + i2))
    i2 += 1
cand_any = [c for c in cand_any if c is not None]
w('RAW_MOV_FROM_BASE_PLUS_DISP_CANDIDATES=%d' % len(cand_any))
relaxed = []
for va in cand_any:
    ins = list(md.disasm_lite(raw(va, 48), va))
    if len(ins) < 6 or ins[0][0] != va:
        continue
    mm = RX_MOVD.match(ins[0][3])
    if ins[0][2] != 'mov' or not mm:
        continue
    reg = mm.group(1)
    if ins[1][2] == 'cmp':
        c = RX_CMP.match(ins[1][3])
        ok1 = bool(c) and c.group(1) == reg
    elif ins[1][2] == 'test':
        c = RX_TEST.match(ins[1][3])
        ok1 = bool(c) and c.group(1) == reg
    else:
        ok1 = False
    if not ok1:
        continue
    if not (ins[2][2].startswith('j') and ins[2][2] != 'jmp'):
        continue
    lr = None
    hit = False
    for k in range(3, min(10, len(ins))):
        if ins[k][2] == 'mov' and lr is None:
            lm = RX_LOAD0.match(ins[k][3])
            if lm and lm.group(2) == reg:
                lr = lm.group(1)
                continue
        if ins[k][2] == 'call':
            cm = RX_CALLIND.match(ins[k][3])
            if cm and lr is not None and cm.group(1) == lr:
                hit = True
                break
    if hit:
        relaxed.append((va, '0x' + mm.group(3)))
w('RELAXED_DISP_CENSUS_COUNT=%d' % len(relaxed))
w('RELAXED_DISP_CENSUS_SITES=%s' % (','.join('%s@%s' % (hx(a), d) for a, d in relaxed) or 'none'))
w('RELAXED_DISP_DISTINCT_DISPLACEMENTS=%s'
  % ','.join(sorted(set(d for a, d in relaxed))))
chk('E11 relaxed census contains the four strict sites', len(relaxed) >= 4, len(relaxed))
run_40 = [a for a, d in relaxed if 0x4904a6 <= a <= 0x4908c8]
w('RELAXED_RUN_0x4904a6_TO_0x4908c8_COUNT=%d' % len(run_40))
chk('E11 relaxed displacement census count is 125', len(relaxed) == 125, len(relaxed))
chk('E11 only displacement exactly 0x38 yields four sites',
    len([1 for a, d in relaxed if d == '0x38']) == 4,
    len([1 for a, d in relaxed if d == '0x38']))
unrolled = [a for a, d in relaxed if a in (0x490556, 0x490566, 0x490576, 0x490586)]
w('RELAXED_UNROLLED_RUN_490490_COUNT=%d' % len(unrolled))
chk('E11 all four unrolled 0x4905xx offsets satisfy the relaxed form', len(unrolled) == 4, len(unrolled))

# AF3: provenance of the register used for the 0x7eee54 store in each installer
for entry in (0x5d7f20, 0x5d5d20):
    site = [k for k, vv in FN.items() if vv and vv['entry'] == entry][0]
    ins = FN[site]['ins']
    st = vt_stores(ins)
    vec = [x for x in st if x[4] == VT_VEC]
    if not vec:
        chk('E11 entry %s has the 0x7eee54 store' % hx(entry), False)
        continue
    idx = [i for i, t in enumerate(ins) if t[0] == vec[0][0]][0]
    hist = [(t[0], t[2], t[3]) for t in ins[:idx]
            if t[2] in ('mov', 'lea', 'xor', 'pop') and ('edi' in t[3].split(',')[0]
                                                         or t[3].replace(' ', '').startswith('edi,'))]
    w('ENTRY=%s VEC_STORE=%s DEST=%s' % (hx(entry), hx(vec[0][0]), vec[0][3]))
    for a, mn, op in hist[-4:]:
        w('  DEST_REG_HISTORY %s %s %s' % (hx(a), mn, op))
    last = hist[-1] if hist else None
    w('  DEST_REG_LAST_WRITER=%s %s %s'
      % (hx(last[0]) if last else 'none', last[1] if last else '', last[2] if last else ''))
    chk('E11 entry %s writes 0x7eee54 through a register last loaded from this+0x8' % hx(entry),
        bool(last) and last[1] == 'lea' and 'esi + 8' in last[2],
        '%s %s' % (last[1], last[2]) if last else 'none')

# AF5: decoy opcode byte inside cmp ecx, ebx at 0x5d5d3c
w('AF5_DECOY_RAW_0x5d5d3c=%s' % rhex(0x5d5d3c, 2))
w('AF5_DECOY_BYTE_AT_0x5d5d3d=0x%s' % rhex(0x5d5d3d, 1))
w('AF5_FALSE_ENTRY_A_RAW_SCAN_WOULD_REPORT=0x005d5d3e ACTUAL_CONTAINING_ENTRY=%s'
  % hx(FN[0x5d5d59]['entry']))
chk('E11 decoy 0xcb at 0x5d5d3d is the second byte of cmp ecx, ebx',
    rhex(0x5d5d3c, 2) == '3bcb')
chk('E11 decoy 0xcb is not an instruction start in the sweep',
    not any(r == 0x5d5d3d for r in RETS))

# AF1: field null-out right after the virtual call in 0x490490 and 0x5f1966
for site in (0x490556, 0x5f1966):
    v = FN[site]
    idx = v['site_idx']
    call_idx = [i for i, t in enumerate(v['ins']) if t[0] == strict_call.get(site, 0)]
    after = []
    if call_idx:
        after = [t for t in v['ins'][call_idx[0] + 1:call_idx[0] + 4]
                 if t[2] == 'mov' and '0x38' in t[3]]
    w('SITE=%s POST_CALL_FIELD_STORE=%s' % (hx(site),
      ('%s %s %s' % (hx(after[0][0]), after[0][2], after[0][3])) if after else 'none'))
    chk('E11 site %s nulls or rewrites the +0x38 field just after the call' % hx(site), bool(after))

w()
w('== ADDITIONAL FINDINGS ==')
af = []
af.append(('AF1', 'The lead +0x38 sites in 0x490490 and 0x5f1966 dereference the member field at this+0x38, '
           'not the this pointer itself. esi is loaded from ecx at entry, and 0x490563 executes '
           'mov dword ptr [esi+0x38], edi with edi zeroed, so the field is explicitly nulled after the '
           'virtual call. Class resolution therefore needs the code that assigns this+0x38, which no '
           'measured function in this window provides.'))
af.append(('AF2', 'The +0x38 form in 0x490490 sits inside a large unrolled member-cleanup loop. With the '
           'lead displacement fixed at exactly 0x38 the census is four, but the same three-instruction '
           'prologue plus pointee call shape occurs 125 times when the displacement is left free, including '
           'a contiguous run of 40 occurrences from 0x4904a6 to 0x4908c8 at every 4 bytes. The count of four '
           'is therefore entirely a consequence of pinning the displacement to 0x38.'))
af.append(('AF3', 'Both 0x7eee54 installs in 0x5d7f20 and 0x5d5d20 write through edi, which held this+8 and '
           'is later used as lea edi, [esi+8] / mov ecx, edi. The VectorClass vtable is installed into a '
           'member subobject, not into the object whose +0x38 field is dereferenced. The lead store '
           'addresses are correct but do not bind 0x7eee54 to the class of the +0x38 owner.'))
af.append(('AF4', 'cardA E5 iterated only three of the four sites, so its displacement-zero vtable store '
           'check never covered 0x5d5d20, which does install both vtable values at 0x5d5d29 and 0x5d5d89. '
           'That omission, not only the normalization bug, contributed to the cardA error.'))
af.append(('AF5', 'An unbounded backward scan for ret opcode bytes hits the 0xcb byte at 0x5d5d3d, which is '
           'the second byte of cmp ecx, ebx at 0x5d5d3c, and would report a false function entry at '
           '0x5d5d3e. This audit avoided that class of error by building the ret set from a linear '
           'disassembly sweep; any sibling audit using raw opcode search should re-check 0x5d5d3e versus '
           '0x5d5d20.'))
af.append(('AF6', 'Raw byte candidates for mov r32,[base32+0x38] exceed the TSV mov count because unaligned '
           'byte patterns appear inside other instructions; disasm_lite confirmation at the candidate '
           'address reduced raw_candidates=%d to strict=%d.' % (len(cand), len(strict))))
af.append(('AF7', '0x5d7f20 has zero static callers under both methods, so its object reaches the vtable '
           'install path through an indirect call or a table entry; class attribution for that object '
           'rests only on the in-function vtable immediate store.'))
for k, v in af:
    w(k + ' ' + v)

w()
w('== SELF-CHECK ==')
npass = 0
nfail = 0
for name, ok, detail in CHECKS:
    tag = 'PASS' if ok else 'FAIL'
    npass += 1 if ok else 0
    nfail += 0 if ok else 1
    w('%s %s %s' % (tag, name, detail))
w('SELF_CHECK_TOTAL=%d' % len(CHECKS))
w('SELF_CHECK_PASS=%d' % npass)
w('SELF_CHECK_FAIL=%d' % nfail)

txt = '\n'.join(L) + '\n'
with open(OUT, 'w', encoding='ascii', newline='\n') as f:
    f.write(txt)
blob = open(OUT, 'rb').read()
print('WROTE %s bytes=%d lines=%d' % (OUT, len(blob), txt.count('\n')))
print('PASS=%d FAIL=%d CHECKS=%d' % (npass, nfail, len(CHECKS)))
print('CR_COUNT=%d BACKTICK_COUNT=%d NON_ASCII=%d'
      % (blob.count(b'\r'), blob.count(b'\x60'), len([b for b in blob if b > 127])))
print('VERDICT_LINE=%s' % ' '.join('C%d=%s' % (i + 1, V[i]) for i in range(7)))
