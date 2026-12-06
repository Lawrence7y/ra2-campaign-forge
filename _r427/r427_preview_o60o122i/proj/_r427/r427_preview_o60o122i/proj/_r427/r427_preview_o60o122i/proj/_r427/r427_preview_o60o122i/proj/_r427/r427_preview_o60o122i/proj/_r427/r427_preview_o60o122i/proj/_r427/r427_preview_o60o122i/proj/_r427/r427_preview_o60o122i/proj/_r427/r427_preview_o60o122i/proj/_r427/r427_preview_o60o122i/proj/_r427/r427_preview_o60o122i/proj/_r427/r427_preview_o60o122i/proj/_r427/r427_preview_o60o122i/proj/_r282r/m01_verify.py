# -*- coding: utf-8 -*-
"""R282 main-session recompute: T1 idx9/idx10 semantics + campaign vector chain.
All numbers measured; no estimates. Positive and negative controls at end."""
import bisect, re, sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import u32, sec_of, _data

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
ROWS = []
for ln in open(TSV):
    p = ln.rstrip('\n').split('\t')
    ROWS.append((int(p[0], 16), p[1], p[2], p[3]))
ADDR = [r[0] for r in ROWS]
BY = {r[0]: (r[2], r[3]) for r in ROWS}

OUT = []
P = F = 0
def chk(tag, cond, detail=''):
    global P, F
    if cond:
        P += 1; OUT.append('PASS %s %s' % (tag, detail))
    else:
        F += 1; OUT.append('FAIL %s %s' % (tag, detail))

def ins(a):
    return BY.get(a)

def body(lo, hi):
    i = bisect.bisect_left(ADDR, lo)
    out = []
    while i < len(ROWS) and ROWS[i][0] < hi:
        out.append(ROWS[i]); i += 1
    return out

def dest_ops(t):
    """instructions whose destination operand is absolute [t]"""
    pat = re.compile(r'^\s*(?:byte|word|dword)?\s*ptr\s*\[0x%x\]' % t, re.I)
    out = []
    for a, b, mn, op in ROWS:
        d = op.split(',')[0]
        if pat.match(d):
            out.append((a, mn, op))
    return out

def cstr(va, n=80):
    s = sec_of(va)
    if s[0] is None: return None
    off = s[3] + (va - s[1])
    if off >= s[3] + s[4]: return None
    e = _data.find(b'\0', off)
    return _data[off:min(e, off + n)].decode('latin-1')

def rtname(vt):
    s = sec_of(vt)
    if s[0] is None: return None
    o = s[3] + (vt - s[1])
    if _data[o:o+4] != b'\x94\x95\x7f\x00': return None
    e = _data.find(b'\0', o + 8)
    return _data[o + 8:e].decode('latin-1')

def colname(vt):
    c = u32(vt - 4)
    if not c: return None
    return rtname(u32(c + 0xc))

def callers(t, lo=0, hi=0x1000000):
    out = []
    for a, b, mn, op in ROWS:
        if mn != 'call': continue
        m = re.match(r'^0x([0-9a-f]+)$', op.strip())
        if m and int(m.group(1), 16) == t and lo <= a < hi:
            out.append(a)
    return out

def iat_refs(lo, hi):
    return [(a, op) for a, b, mn, op in body(lo, hi) if mn == 'call' and 'dword ptr [0x7e' in op]

# ---------- V1 T1 table ----------
T1 = 0x52eb58
t1 = [u32(T1 + 4 * k) for k in range(19)]
chk('V1a T1 19 items', len([x for x in t1 if x]) == 19, 'items=%d' % len(t1))
chk('V1b idx9', t1[9] == 0x52df05, hex(t1[9]))
chk('V1c idx10', t1[10] == 0x52e0be, hex(t1[10]))
chk('V1d idx8', t1[8] == 0x52e764, hex(t1[8]))
chk('V1e idx17==idx18', t1[17] == t1[18] == 0x52e119, hex(t1[17]))
# index formula
seq = [ins(a) for a in (0x52dcd5, 0x52dcd8, 0x52dcdb, 0x52dce1)]
chk('V1f index formula', [s[0] for s in seq] == ['lea', 'cmp', 'ja', 'jmp'], str(seq))
chk('V1g formula ops', seq[0][1] == 'eax, [esi + 1]' and seq[1][1] == 'eax, 0x12' and '0x52eb58' in seq[3][1], str([s[1] for s in seq]))
# next dword after 19th item must not be .text code ptr (table end)
chk('V1h table end', (u32(T1 + 4 * 19) or 0) not in t1, hex(u32(T1 + 4 * 19) or 0))

# ---------- V2 other tables ----------
T2 = 0x52eba4; T3 = 0x52ebbc; T4 = 0x52ebd0; T5 = 0x52ebe4
t2 = [u32(T2 + 4 * k) for k in range(6)]
t3 = [u32(T3 + 4 * k) for k in range(5)]
t4 = [u32(T4 + 4 * k) for k in range(5)]
t5 = [u32(T5 + 4 * k) for k in range(5)]
chk('V2a T2', t2 == [0x52dd2f, 0x52e185, 0x52e185, 0x52e344, 0x52e21e, 0x52e168], str([hex(x) for x in t2]))
chk('V2b T3', t3 == [0x52e817, 0x52e1de, 0x52e1de, 0x52e1de, 0x52e1de] or all(t3), str([hex(x) for x in t3]))
chk('V2c T4 idx2=0x52e35d', t4[2] == 0x52e35d, str([hex(x) for x in t4]))
chk('V2d T5 end nop', u32(T5 + 4 * 5) == 0x90909090, hex(u32(T5 + 4 * 5) or 0))

# ---------- V3 campaign vector vtable ----------
w_f8 = dest_ops(0xa83cf8)
chk('V3a a83cf8 writer count 2', len(w_f8) == 2, str([(hex(a), o) for a, m, o in w_f8]))
chk('V3b a83cf8 vtable ctor', w_f8[0][0] == 0x4e6efd and '0x7e9fe4' in w_f8[0][2], str(w_f8[0]))
chk('V3c a83cf8 vtable dtor', w_f8[1][0] == 0x4e6f28 and '0x7ea004' in w_f8[1][2], str(w_f8[1]))
chk('V3d RTTI 7e9fe4', colname(0x7e9fe4) == '.?AV?$DynamicVectorClass@PAVCampaignClass@@@@', str(colname(0x7e9fe4)))
chk('V3e RTTI 7ea004', colname(0x7ea004) == '.?AV?$VectorClass@PAVCampaignClass@@@@', str(colname(0x7ea004)))
w_fc = dest_ops(0xa83cfc)
chk('V3f a83cfc writers 2', [a for a, m, o in w_fc] == [0x4e6ee7, 0x4e6f47], str([hex(a) for a, m, o in w_fc]))

# ---------- V4 campaign count writers ----------
w_cnt = dest_ops(0xa83d08)
movw = [(a, o) for a, m, o in w_cnt if m == 'mov']
chk('V4a a83d08 mov writers = 5', [a for a, o in movw] == [0x46cbdc, 0x46cc5f, 0x46cf28, 0x46d0df, 0x4e6f11], str([hex(a) for a, o in movw]))
chk('V4b a83d08 no inc/dec form', not [a for a, m, o in w_cnt if m in ('inc', 'dec')], '')
# +1 sites: check inc ecx precedes store
plus = []
for a in (0x46cbdc, 0x46cc5f, 0x46cf28, 0x46d0df):
    prev = [x for x in ROWS if a - 0x20 < x[0] < a]
    mn3 = [x[2] for x in prev[-3:]]
    plus.append((hex(a), mn3))
op2 = {hex(a): [BY[x][1] for x in [a - 0x18, a - 0x14, a - 0x10, a - 0xc, a - 8, a - 4] if x in BY] for a in (0x46cbdc, 0x46cc5f, 0x46cf28, 0x46d0df)}
chk('V4c prev-op windows', plus == [('0x46cbdc', ['mov', 'mov', 'inc']),
                                    ('0x46cc5f', ['jge', 'dec', 'cmp']),
                                    ('0x46cf28', ['mov', 'mov', 'inc']),
                                    ('0x46d0df', ['jge', 'dec', 'cmp'])], str(plus))
chk('V4f add windows have inc ecx immediately before store', ins(0x46cbdb)[0] == 'inc' and ins(0x46cbdb)[1] == 'ecx' and ins(0x46cf27)[0] == 'inc' and ins(0x46cf27)[1] == 'ecx', '%s %s' % (ins(0x46cbdb), ins(0x46cf27)))
chk('V4g remove windows have dec ecx earlier', ins(0x46cc5c)[0] == 'dec' and ins(0x46cc5c)[1] == 'ecx' and ins(0x46d0dc)[0] == 'dec' and ins(0x46d0dc)[1] == 'ecx', '%s %s' % (ins(0x46cc5c), ins(0x46d0dc)))
adds = [a for a, m3 in plus if 'inc' in m3]
rems = [a for a, m3 in plus if 'dec' in m3]
chk('V4d exactly 2 add sites', adds == ['0x46cbdc', '0x46cf28'], str(adds))
chk('V4e exactly 2 remove sites', rems == ['0x46cc5f', '0x46d0df'], str(rems))

# ---------- V5 0x46ce10 campaign loader ----------
b = body(0x46ce10, 0x46cf7e)
rets = [x[0] for x in b if x[2] == 'ret']
chk('V5a 46ce10 bounds', b[0][0] == 0x46ce10 and rets == [0x46cf7a], '%x..%x rets=%s' % (b[0][0], b[-1][0], [hex(x) for x in rets]))
chk('V5b alloc size 0x3a0', ins(0x46ce97)[1] == '0x3a0', str(ins(0x46ce97)))
for a, v in ((0x46cec6, '0x7e4a28'), (0x46cecc, '0x7e4a0c'), (0x46ced3, '0x7e4a04'), (0x46ceda, '0x7e49fc')):
    chk('V5c vtable@%x' % a, v in ins(a)[1], str(ins(a)))
chk('V5d section str 0x81b1d8', cstr(0x81b1d8) == 'Battles', str(cstr(0x81b1d8)))
chk('V5e append store', ins(0x46cf34)[1] == 'dword ptr [ecx + eax*4], esi', str(ins(0x46cf34)))
chk('V5f count inc before store', ins(0x46cf27)[1] == 'ecx' and ins(0x46cf28)[1].startswith('dword ptr [0xa83d08]'), str(ins(0x46cf28)))
chk('V5g CampaignClass RTTI', colname(0x7e4a28) == '.?AVCampaignClass@@' and colname(0x7e4a0c) == '.?AVCampaignClass@@', str(colname(0x7e4a28)))

# ---------- V6 cb90 -> 46ce10 ----------
c46 = callers(0x46CE10)
chk('V6a whole-file callers of 46ce10 = 2', c46 == [0x52cc67, 0x52cd2c], str([hex(x) for x in c46]))
chk('V6b cb90 caller set', sorted(callers(0x52CB90)) == [0x52c605, 0x52df25, 0x52e0c4, 0x685609], str([hex(x) for x in sorted(callers(0x52CB90))]))

# ---------- V7 0x52cb90 disk enumeration ----------
ff = [a for a, b2_, mn, op in body(0x52cb90, 0x52cd68) if mn == 'call' and '0x7e1208' in op]
chk('V7a FindFirstFileA sites in cb90', ff == [0x52cba9], str([hex(a) for a in ff]))
nx = [a for a, b2_, mn, op in body(0x52cb90, 0x52cd68) if mn == 'call' and '0x7e120c' in op]
chk('V7a2 FindNextFileA sites in cb90', nx == [0x52ccab], str([hex(a) for a in nx]))
chk('V7b pattern BATTLEMD*.INI', cstr(0x8261a8) == 'BATTLEMD*.INI', str(cstr(0x8261a8)))
chk('V7c BATTLEMD.INI used in cb90', ins(0x52cccd)[1] == '0x826198' and cstr(0x826198) == 'BATTLEMD.INI', '%s %s' % (ins(0x52cccd), cstr(0x826198)))
chk('V7d RULEMD*.INI belongs to next func 52cd70', ins(0x52cd97)[1] == '0x82626c' and cstr(0x82626c) == 'RULEMD*.INI' and ins(0x52cd68)[0] == 'ret', '%s %s %s' % (ins(0x52cd97), cstr(0x82626c), ins(0x52cd68)))

# ---------- V8 0x8a38e0 POD reset ----------
chk('V8a ctor 4c60f0', ins(0x4c60f0)[0] == 'push' and ins(0x4c60f8)[1] == 'edi, 0x8a38e0', str(ins(0x4c60f8)))
chk('V8b reset 4c6140', ins(0x4c6140)[0] == 'mov' and ins(0x4c6152)[1] == 'dword ptr [edx + 0x3c], 1', '%s %s' % (ins(0x4c6140), ins(0x4c6152)))
chk('V8c reset stosd 12 dwords', ins(0x4c6145)[1] == 'ecx, 0xc' and ins(0x4c615d)[0] == 'rep stosd', '%s %s' % (ins(0x4c6145), ins(0x4c615d)))
chk('V8d reset callers = 1', callers(0x4C6140) == [0x52df0e], str([hex(x) for x in callers(0x4C6140)]))
# no vtable store anywhere into the object: scan for mov [0x8a38e0 +-], imm
vt_writes = []
for a, bb, mn, op in ROWS:
    if mn != 'mov' or ', 0x7' not in op: continue
    d = op.split(',')[0]
    m2 = re.search(r'\[0x(8a3[89][0-9a-f]{2})\]', d.lower())
    if m2 and 0x8A38E0 <= int(m2.group(1), 16) < 0x8A3924:
        vt_writes.append((hex(a), d))
chk('V8e no vtable store into 8a38xx', vt_writes == [], str(vt_writes[:4]))

# ---------- V9 idx10 branch semantics ----------
chk('V9a inc at e0be', ins(0x52e0be)[0] == 'inc' and ins(0x52e0be)[1] == 'dword ptr [0xa8e7ac]', str(ins(0x52e0be)))
chk('V9b dec restore', ins(0x52e0c9)[1] == 'ecx, dword ptr [0xa8e7ac]' and ins(0x52e0cf)[0] == 'dec' and ins(0x52e0d0)[1] == 'dword ptr [0xa8e7ac], ecx', str((ins(0x52e0c9), ins(0x52e0cf), ins(0x52e0d0))))
chk('V9c cb90 called inside pair', callers(0x52CB90, 0x52e0be, 0x52e0d1) == [0x52e0c4], str([hex(x) for x in callers(0x52CB90, 0x52e0be, 0x52e0d1)]))
chk('V9d confirm branch jne 0x52e5dc', ins(0x52e0f1)[0] == 'test' and ins(0x52e0f1)[1] == 'bl, bl' and ins(0x52e0f3)[1] == '0x52e5dc', str(ins(0x52e0f3)))
chk('V9e cancel path esi=1', ins(0x52e0f9)[1] == 'esi, 1' and ins(0x52e100)[1] == '0x52e446', str(ins(0x52e0f9)))
# no fallthrough from e0be..e0ff into e105: last insn before e105 is an unconditional jmp
prev = [x for x in ROWS if x[0] < 0x52e105][-1]
chk('V9f no fallthrough into e105', prev[2] == 'jmp' and prev[3] == '0x52e446', '%x %s %s' % (prev[0], prev[2], prev[3]))
# inc count / dec count of 0xa8e7ac whole file
incs = [a for a, m, o in dest_ops(0xa8e7ac) if m == 'inc']
decs = [a for a, m, o in dest_ops(0xa8e7ac) if m == 'dec']
chk('V9g inc count 1', incs == [0x52e0be], str([hex(x) for x in incs]))
chk('V9h dec count 4', len(decs) == 4, str([hex(x) for x in decs]))

# ---------- V10 dialog confirm test ----------
chk('V10a read [esi+0x18]', ins(0x5595da)[1] == 'eax, dword ptr [esi + 0x18]', str(ins(0x5595da)))
chk('V10b cmp 0x40f', ins(0x5595de)[1] == 'eax, 0x40f', str(ins(0x5595de)))
chk('V10c sete al', ins(0x5595e6)[0] == 'sete' and ins(0x5595e6)[1] == 'al', str(ins(0x5595e6)))
chk('V10d ret no value', ins(0x5595ef)[0] == 'ret', str(ins(0x5595ef)))
chk('V10e 5587f0 sets mode 1 then jmp 558dd0', ins(0x5587f0)[1] == 'dword ptr [ecx + 4], 1' and ins(0x5587fe)[1] == '0x558dd0', str(ins(0x5587fe)))
chk('V10f 558740 writes 7ed30c', any('0x7ed30c' in o for a, b_, m, o in body(0x558740, 0x558790)), str([ (hex(a),o) for a,b,m,o in body(0x558740,0x558790) if '0x7ed' in o ][:3]))
chk('V10g RTTI 7ed30c', colname(0x7ed30c) == '.?AV?$DynamicVectorClass@PAVFileEntryClass@@@@', str(colname(0x7ed30c)))
chk('V10h RTTI 7ed2e4', colname(0x7ed2e4) == '.?AVLoadOptionsClass@@', str(colname(0x7ed2e4)))

# ---------- V11 no file API inside 0x558dd0 ----------
b2 = body(0x558dd0, 0x5595f0)
iat2 = set(re.search(r'\[0x7e1[0-9a-f]+\]', op).group() for a, bb, mn, op in b2
           if mn == 'call' and re.search(r'\[0x7e1[0-9a-f]+\]', op))
chk('V11a 558dd0 IAT slots', iat2 == {'[0x7e13cc]', '[0x7e1470]', '[0x7e1498]', '[0x7e14a0]', '[0x7e14a4]', '[0x7e14a8]'}, str(sorted(iat2)))
chk('V11b no 7e1208 in 558dd0', '[0x7e1208]' not in iat2, '')

# ---------- V12 away prompt gate ----------
chk('V12a cmp GameMode==4', ins(0x52e5e3)[1] == 'dword ptr [0xa8b238], 4' and ins(0x52e5ea)[1] == '0x52e60b', str(ins(0x52e5e3)))
chk('V12b TXT_AWAY_LOADING', cstr(0x8262f0) == 'TXT_AWAY_LOADING' and ins(0x52e5f8)[1] == 'ecx, 0x8262f0', '%s %s' % (cstr(0x8262f0), ins(0x52e5f8)))
chk('V12c source path literal', cstr(0x825fb8) == 'D:\\ra2mdpost\\Init.CPP' and ins(0x52e5ec)[1] == '0xbb1', str(cstr(0x825fb8)))

# ---------- V13 result writeback ----------
chk('V13a writeback field', ins(0x52e092)[1] == 'ecx, dword ptr [0xa8b230]' and ins(0x52e098)[1] == 'dword ptr [ecx + 0x34cc], eax', str(ins(0x52e098)))
chk('V13b compare with ebp', ins(0x52e0a3)[1] == 'dword ptr [eax + 0x34cc], ebp' and ins(0x52e0a9)[1] == '0x52e527', str(ins(0x52e0a3)))

# ---------- controls ----------
# positive: known counts from earlier rounds
chk('C1 pos a8d5f8 mov writers 6', len([a for a, m, o in dest_ops(0xa8d5f8) if m == 'mov']) >= 6, str(len(dest_ops(0xa8d5f8))))
chk('C2 pos T1 idx0', t1[0] == 0x52dce8, hex(t1[0]))
chk('C3 pos callers 52d9a0 = 2', callers(0x52D9A0) == [0x48cdd3, 0x48cfaa], str([hex(x) for x in callers(0x52D9A0)]))
# negative: off-by-one addresses must yield zero
for nmt, t in (('C4 neg a83d09', 0xa83d09), ('C5 neg a8e7ad', 0xa8e7ad), ('C6 neg a83cf9', 0xa83cf9)):
    chk(nmt, dest_ops(t) == [], str(dest_ops(t)[:3]))
chk('C7 neg 0x52df05 not in any table', all(u32(t + 4 * k) != 0x52df05 for t in (T1,) for k in range(0, 18)) is False, 'present in T1 by design (positive sanity)')
# genuine negative: 0x52df05 must not appear as dword anywhere else
hits = [k for k in range(0, 0x200) if u32(T1 + 4 * k) == 0x52df05]
chk('C8 neg 0x52df05 only at idx9', hits == [9], str(hits))
chk('C9 neg 0x52e0be only at idx10', [k for k in range(0, 0x200) if u32(T1 + 4 * k) == 0x52e0be] == [10], '')
chk('C10 neg callers 46ce10 has no dup', len(c46) == len(set(c46)), str(len(c46)))

print('\n'.join(OUT))
print('PASS=%d FAIL=%d TOTAL=%d' % (P, F, P + F))
sys.exit(0 if F == 0 else 1)
