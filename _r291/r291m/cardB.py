#!/usr/bin/env python3
# R291M Card B (hy4flash-free, exec, task 1161)
# Establishes which class families own vtables 0x7ee3b0, 0x7e4db8, 0x7ee390,
# verifies each slot against the PE, resolves RTTI chains, and decides H1/H0.
# One command: python3 _r291/r291m/cardB.py  -> writes _r291/r291m/cardB.txt
import hashlib
import json
import struct
import os
import sys
import pefile

EXE = 'ra2bench/gamemd.exe'
SYM = 'out/reverse/symbols.json'
OUT = '_r291/r291m/cardB.txt'
IMAGE_BASE = 0x400000
BASELINE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TARGET_VAS = [0x7EE3B0, 0x7E4DB8, 0x7EE390]
WRONG_OFFSETS = [0x7EE3B1, 0x7E4DB9, 0x7EE391]
SENS_VA = 0x7EE5F4
SPECIAL_ADDR = 0x5D5D20
DTOR_LO, DTOR_HI = 0x5C163F, 0x5C17A2
ROUNDS_USED = 8

L = []
def p(s=''):
    L.append(str(s))

def pa(s):
    if s is None:
        return None
    if isinstance(s, int):
        return s
    t = str(s).strip()
    if not t:
        return None
    try:
        return int(t, 16)
    except ValueError:
        return None

def hx(v):
    return '%08X' % (v & 0xFFFFFFFF) if isinstance(v, int) else '(none)'

sha = hashlib.sha256()
with open(EXE, 'rb') as f:
    for chunk in iter(lambda: f.read(1 << 20), b''):
        sha.update(chunk)
EXE_SHA = sha.hexdigest()

data = json.load(open(SYM, 'r'))
classes = data['classes']
pe = pefile.PE(EXE)

def rd(va, n):
    return pe.get_data(va - IMAGE_BASE, n)

def dws(va, n):
    return struct.unpack_from('<%dI' % n, rd(va, 4 * n))

def cstr(va, limit=160):
    b = rd(va, limit)
    z = b.find(b'\x00')
    if z >= 0:
        b = b[:z]
    return b.decode('ascii', 'replace')

# exact vtable_va index (no prefix / substring matching)
idx = {}
for nm, rec in classes.items():
    v = pa(rec.get('vtable_va'))
    if v is not None:
        idx.setdefault(v, []).append((nm, rec))

def exact(va):
    return idx.get(va, [])

p('=== R291M CARD B / TASK 1161 ===')
p('EXE_SHA256 %s' % EXE_SHA)
p('EXE_SHA_BASELINE %s' % BASELINE_SHA)
p('EXE_SHA_MATCH %s' % (EXE_SHA == BASELINE_SHA))
p('SYMBOLS source=%s image_base=%s classes=%d' %
  (data.get('source'), data.get('image_base'), len(classes)))
p('IMAGE_BASE %08X' % IMAGE_BASE)

tests = []
def T(desc, cond):
    tests.append((desc, bool(cond)))

T('EXE sha256 equals baseline', EXE_SHA == BASELINE_SHA)

# ---------------- main three vtables ----------------
main = {}
special_hits = {}
for va in TARGET_VAS:
    hits = exact(va)
    p('')
    p('=== VTABLE %08X ===' % va)
    p('EXACT_MATCH_COUNT %d' % len(hits))
    T('vtable %08X has exactly one exact match' % va, len(hits) == 1)
    if len(hits) != 1:
        continue
    nm, rec = hits[0]
    main[va] = (nm, rec)
    p('JSON_RECORD_START')
    p(json.dumps(rec, sort_keys=True, indent=1))
    p('JSON_RECORD_END')
    p('CLASS %s' % nm)
    p('BASES %s' % json.dumps(rec.get('bases')))
    vcount = int(rec.get('vfunc_count') or 0)
    p('VFUNC_COUNT %d' % vcount)
    T('vtable %08X vfunc_count == 7' % va, vcount == 7)
    T('vtable %08X class name contains VectorClass' % va, 'VectorClass' in nm)

    # slot-by-slot PE verification (bounded by JSON vfunc_count, cap 52)
    nslot = min(52, vcount)
    nmatch = nmis = 0
    hits_local = []
    p('SLOT_DUMP n=%d' % nslot)
    for i in range(nslot):
        sva = va + 4 * i
        raw = dws(sva, 1)[0]
        exp = pa(rec['vfuncs'][i]) if i < len(rec['vfuncs']) else None
        eq = (raw == exp)
        if eq:
            nmatch += 1
        else:
            nmis += 1
        special = ''
        if raw == SPECIAL_ADDR:
            special = ' SPECIAL_5D5D20'
            hits_local.append((i, raw, '5D5D20'))
        elif DTOR_LO <= raw <= DTOR_HI:
            special = ' SPECIAL_DTOR_REGION'
            hits_local.append((i, raw, 'DTOR_REGION'))
        p('SLOT %s+%02d VA=%08X RAW=%08X EXP=%08X %s%s' %
          (hx(va), i, sva, raw, exp if exp is not None else 0,
           'EQ' if eq else 'MISMATCH', special))
    p('SLOT_SUMMARY %s match=%d mismatch=%d' % (hx(va), nmatch, nmis))
    special_hits[va] = hits_local
    p('SPECIAL_HITS %s count=%d %s' %
      (hx(va), len(hits_local), json.dumps([[i, hx(a), k] for i, a, k in hits_local])))
    T('vtable %08X all slots match PE' % va, nmatch == nslot and nmis == 0)

    # RTTI chain: COL -> type descriptor -> class hierarchy descriptor -> bases
    colva = pa(rec.get('col_va'))
    tdva = pa(rec.get('type_descriptor_va'))
    p('RTTI_COL_VA %s TD_FIELD %s' % (hx(colva), hx(tdva)))
    if colva:
        c = dws(colva, 5)
        p('RTTI_COL_RAW sig=%08X off=%08X cdOff=%08X pTD=%08X pCHD=%08X' %
          (c[0], c[1], c[2], c[3], c[4]))
        T('vtable %08X COL pTD matches JSON type_descriptor_va' % va,
          c[3] == tdva)
        td_eff = c[3]
        if td_eff:
            t = dws(td_eff, 2)
            name = cstr(td_eff + 8)
            p('RTTI_TD %08X vftable=%08X spare=%08X name=%s' %
              (td_eff, t[0], t[1], repr(name)))
            T('vtable %08X TD name is VectorClass template' % va,
              name.startswith('.?AV?$VectorClass@'))
        chd = c[4]
        if chd:
            hd = dws(chd, 4)
            sig, attr, nb, pba = hd
            p('RTTI_CHD %08X sig=%08X attr=%08X numBases=%d pBaseArray=%08X' %
              (chd, sig, attr, nb, pba))
            T('vtable %08X CHD has one base class' % va, nb == 1)
            if pba and nb <= 16:
                bas = dws(pba, nb)
                for j, bdesc in enumerate(bas):
                    bd = dws(bdesc, 4)
                    btd = bd[0]
                    bn = cstr(btd + 8) if btd else '(none)'
                    p('RTTI_BASE %d BDesc=%08X pTD=%08X name=%s attr=%08X' %
                      (j, bdesc, btd, repr(bn), bd[3]))
                    T('vtable %08X base %d TD name equals own TD name' % (va, j),
                      btd == td_eff)

# vfunc signature pattern: slot0 isolated high, slots1-5 compact group, slot6 isolated low
def sig_key(rec):
    v = [pa(x) for x in rec.get('vfuncs', [])]
    if len(v) < 7:
        return ('SHORT', len(v))
    mid = v[1:6]
    span = max(mid) - min(mid)
    return (len(v), span <= 0x400, v[0] > max(mid), v[6] < min(mid), span)

p('')
p('=== VFUNC SIGNATURE PATTERN ===')
keys = {}
for va in TARGET_VAS:
    if va in main:
        k = sig_key(main[va][1])
        keys[va] = k[:4]
        p('SIG %08X key=%s' % (va, json.dumps(k)))
T('all three vtables share the same vfunc signature pattern',
  len(set(keys.values())) == 1 and len(keys) == 3)
T('no target slot points at 5D5D20 or destructor region',
  all(len(v) == 0 for v in special_hits.values()))

# ---------------- all VectorClass named classes ----------------
vc = []
for nm, rec in classes.items():
    if 'VectorClass' in nm:
        vc.append((nm, int(rec.get('vfunc_count') or 0), rec.get('vtable_va')))
vc.sort()
from collections import Counter
dist = Counter(n for _, n, _ in vc)
p('')
p('=== VECTORCLASS CLASSES total=%d ===' % len(vc))
p('VFUNC_COUNT_DISTRIBUTION %s' % json.dumps(dict(sorted(dist.items()))))
for nm, n, vt in vc:
    p('VC name=%s vfunc_count=%d vtable_va=%s' % (nm, n, vt))
exceptions = [(nm, n) for nm, n, _ in vc if n != 7]
p('VC_NON7_EXCEPTIONS count=%d %s' % (len(exceptions), json.dumps(exceptions)))
T('dominant VectorClass vfunc_count is 7 at >=90 pct and all three targets are 7',
  dist.get(7, 0) * 10 >= len(vc) * 9 and
  all(int(main[v][1].get('vfunc_count') or 0) == 7
      for v in TARGET_VAS if v in main))

# ---------------- controls ----------------
p('')
p('=== WRONG-OFFSET CONTROLS ===')
for va in WRONG_OFFSETS:
    h = exact(va)
    p('WRONG %08X exact_count=%d' % (va, len(h)))
    T('wrong offset %08X has no exact vtable_va match' % va, len(h) == 0)

p('=== SENSITIVITY CONTROL ===')
sh = exact(SENS_VA)
p('SENS %08X exact_count=%d' % (SENS_VA, len(sh)))
for nm, rec in sh:
    p('SENS_CLASS %s vfunc_count=%s' % (nm, rec.get('vfunc_count')))
T('0x7ee5f4 resolves exactly to Megawealth',
  len(sh) == 1 and sh[0][0] == 'Megawealth')

# ---------------- hypothesis ----------------
H1 = (len(main) == 3 and
      all('VectorClass' in nm for nm, _ in main.values()) and
      len(set(keys.values())) == 1 and len(keys) == 3)
p('')
p('=== HYPOTHESIS ===')
p('H1_shared_VectorClass_template_family=%s' % H1)
p('H0_unrelated_classes=%s' % (not H1))

# ---------------- self tests ----------------
p('')
p('=== SELF TESTS ===')
npass = 0
for i, (desc, ok) in enumerate(tests, 1):
    p('TEST %02d %s %s' % (i, 'PASS' if ok else 'FAIL', desc))
    if ok:
        npass += 1
p('TEST_TOTAL %d PASS %d FAIL %d' % (len(tests), npass, len(tests) - npass))
p('SUMMARY task=1161 targets=3 exact_matches=%d vectorclass_total=%d ' %
  (len(main), len(vc)) +
  'special_slot_hits=%d H1=%s all_tests_pass=%s' %
  (sum(len(x) for x in special_hits.values()), H1, npass == len(tests)))
p('ROUNDS_USED %d' % ROUNDS_USED)
p('END')

out = '\n'.join(L) + '\n'
assert chr(96) not in out
assert '\r' not in out
out.encode('ascii')
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, 'wb') as f:
    f.write(out.encode('ascii'))
sys.stdout.write(out)
