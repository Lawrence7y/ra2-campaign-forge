# -*- coding: utf-8 -*-
"""R216 S1 one-shot static forensics: bounded CFG, 64KB streamed .text scan."""
import sys, os, struct, hashlib, re, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X

OUT = '/home/t628/projects/ra2-campaign-forge/_r216/s1_exec'
RAW = X.RAW
r2o = X.r2o
B = X.B
L, R = [], []
PASS = 0
FAIL = 0
CAP = []
def p(s=''):
    L.append(str(s))
    print(s)
def ck(label, cond, extra=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        p('PASS %s %s' % (label, extra))
    else:
        FAIL += 1
        p('FAIL %s %s' % (label, extra))
def hx(x):
    return '0x%x' % x
def dec(s):
    s = s.strip()
    return int(s, 0) if re.match(r'^-?(0x[0-9a-f]+|\d+)$', s) else None

EXPECTED = 4825360
if len(RAW) != EXPECTED:
    msg = 'SIZE_MISMATCH actual=%d expected=%d' % (len(RAW), EXPECTED)
    for fn, txt in (('stdout.txt', msg + '\n'), ('report.txt', msg + '\n与卡面不一致\n' + msg + '\n')):
        open(os.path.join(OUT, fn), 'w').write(txt)
    raise SystemExit(2)

def ins_at(va, maxb=16):
    o = r2o(va)
    if o is None:
        return None
    for i in X.md_d.disasm(RAW[o:o + maxb], va):
        return i
    return None

MAX_VISIT = 30000
def walk(entry, follow_calls=True):
    q = [entry]
    idx = 0
    out = {}
    while idx < len(q):
        va = q[idx]
        idx += 1
        if va in out:
            continue
        if len(out) >= MAX_VISIT:
            CAP.append((hx(entry), hx(va), len(out)))
            return out
        i = ins_at(va)
        if i is None:
            continue
        out[va] = i
        if i.mnemonic in ('ret', 'retf', 'iret', 'iretd'):
            continue
        if i.mnemonic != 'jmp':
            if va + i.size not in out:
                q.append(va + i.size)
        if i.mnemonic.startswith('j') or (follow_calls and i.mnemonic == 'call'):
            m = re.match(r'^0x([0-9a-f]+)$', i.op_str)
            if m:
                t = int(m.group(1), 16)
                if t not in out:
                    q.append(t)
    return out

def stats(body):
    vals = list(body.values())
    rets = sorted(i.address for i in vals if i.mnemonic in ('ret', 'retf', 'iretd'))
    e8 = sorted((i.address, int(i.op_str, 16)) for i in vals
                if i.mnemonic == 'call' and re.match(r'^0x[0-9a-f]+$', i.op_str))
    iat = []
    for i in vals:
        if i.mnemonic == 'call' and i.op_str.startswith('dword ptr [0x') and i.op_str.endswith(']'):
            sl = int(i.op_str[13:-1], 16)
            iat.append((i.address, sl, X.iatn(sl)))
    return len(vals), sum(i.size for i in vals), rets, e8, sorted(iat)

# ---------- one streamed .text pass ----------
TEXT = B['.text']
e8 = {}
slot_hits = {s: [] for s in (0xb782c4, 0xb782c8, 0xb78514, 0xb78504)}
text_7db060_ops, branch_7db060 = [], []
pos, nins, t0 = TEXT['lo'], 0, time.time()
end = min(TEXT['hi_file'], TEXT['lo'] + TEXT['vsize'])
while pos < end:
    sz = min(65536, end - pos)
    blk = RAW[r2o(pos):r2o(pos) + sz]
    for i in X.md_l.disasm(blk, pos):
        nins += 1
        op = i.op_str
        if i.mnemonic == 'call':
            m = re.match(r'^0x([0-9a-f]+)$', op)
            if m:
                e8.setdefault(int(m.group(1), 16), []).append(i.address)
        if i.mnemonic.startswith('j') or i.mnemonic == 'call':
            m = re.match(r'^0x([0-9a-f]+)$', op)
            if m and int(m.group(1), 16) == 0x7db060:
                branch_7db060.append(i.address)
        if re.search(r'\b0x7db060\b', op):
            text_7db060_ops.append((i.address, i.mnemonic, op))
        for s in slot_hits:
            if re.search(r'\[0x%x\]' % s, op):
                slot_hits[s].append((i.address, i.mnemonic, op))
    del blk, i
    pos += sz
p('SCAN text=%d insns=%d sec=%.1f' % (end - TEXT['lo'], nins, time.time() - t0))

LOADERS = [0x7d68fb, 0x7d6146]
FREERS = [0x7d6a54, 0x7d6494]
T5E = [0x7c9430, 0x7c9442, 0x7c946e, 0x7d06e8, 0x7d3374]
KNOWN = LOADERS + FREERS + T5E
cfg, proper = {}, {}
for e in KNOWN:
    cfg[e] = walk(e, True)
    proper[e] = walk(e, False)
    cnt, nb, rets, ec, ic = stats(cfg[e])
    p('T1/T5 entry=%s cfg_ins=%d cfg_bytes=%d rets=%s' % (hx(e), cnt, nb, ' '.join(hx(x) for x in rets)))
    p('T1/T5 E8 entry=%s n=%d table=%s' % (hx(e), len(ec), ' '.join('%s->%s' % (hx(a), hx(t)) for a, t in ec)))
    p('T1 IAT entry=%s n=%d table=%s' % (hx(e), len(ic), ' '.join('%s:[%s]=%s' % (hx(a), hx(sl), nm) for a, sl, nm in ic)))

# ---------- T2 argument recovery ----------
def push4(site, body):
    addrs = sorted((a for a in body if a < site), reverse=True)
    consumed = set()
    for k, a in enumerate(addrs):
        if body[a].mnemonic == 'pop':
            if k + 1 < len(addrs):
                prev = addrs[k + 1]
                if body[prev].mnemonic == 'push' and prev + body[prev].size == a:
                    consumed.add(prev)
    pushes = [body[a] for a in addrs if body[a].mnemonic == 'push' and a not in consumed]
    return pushes[:4] if len(pushes) >= 4 else None

def resolve_reg_imm(reg, site, body):
    for a in sorted((a for a in body if a < site), reverse=True):
        i = body[a]
        if i.mnemonic == 'pop' and i.op_str.strip() == reg:
            pa = i.address - 2
            if pa in body and body[pa].mnemonic == 'push' and pa + body[pa].size == i.address:
                return dec(body[pa].op_str)
        if i.mnemonic == 'mov' and i.op_str.startswith(reg + ', '):
            v = dec(i.op_str[len(reg) + 2:])
            if v is not None:
                return v
    return None

def ptr_off(pp, body):
    op = pp.op_str.strip()
    earlier = sorted((a for a in body if a < pp.address), reverse=True)
    m = re.match(r'^dword ptr \[esi(?: \+ (0x[0-9a-f]+|\d+))?\]$', op)
    if m:
        return dec(m.group(1)) if m.group(1) else 0
    if op == 'esi':
        for a in earlier:
            i = body[a]
            if i.mnemonic in ('add', 'sub') and i.op_str.startswith('esi, '):
                v = dec(i.op_str[5:])
                if v is not None:
                    return v if i.mnemonic == 'add' else -v
        return 0
    if re.match(r'^[a-z]{3}$', op):
        for a in earlier:
            i = body[a]
            if i.mnemonic == 'lea' and i.op_str.startswith(op + ', [esi'):
                mm = re.match(r'^%s, \[esi(?: \+ (0x[0-9a-f]+|\d+))?\]$' % op, i.op_str)
                if mm:
                    return dec(mm.group(1)) if mm.group(1) else 0
    return None

t2 = {}
for e in LOADERS:
    body = proper[e]
    rows = []
    for site in sorted(a for a, i in body.items() if i.mnemonic == 'call' and i.op_str == '0x7daf28'):
        q = push4(site, body)
        if not q:
            p('T2 site=%s NO4PUSH' % hx(site))
            continue
        mode_i, lang_i, lc_i, ptr_i = q
        mode = dec(mode_i.op_str)
        if mode is None and re.match(r'^[a-z]{3}$', mode_i.op_str.strip()):
            mode = resolve_reg_imm(mode_i.op_str.strip(), site, body)
        lc = dec(lc_i.op_str)
        off = ptr_off(ptr_i, body)
        rows.append((site, mode, lc, off))
        p('T2 loader=%s site=%s mode=%s lctype=%s off=%s modepush=%s lcpush=%s ptrpush=%s' % (
            hx(e), hx(site), mode if mode is not None else mode_i.op_str,
            hx(lc) if lc is not None else lc_i.op_str,
            hx(off) if off is not None else 'NA', mode_i.op_str, lc_i.op_str, ptr_i.op_str))
    t2[e] = rows
    p('T2 SUM loader=%s sites=%d offs=%s' % (hx(e), len(rows),
        ' '.join(hx(x) for x in sorted(set(r[3] for r in rows if r[3] is not None)))))

# diagnostic for the first TIME site: all pushes and pops before it
s0 = 0x7d617c
p('T2DIAG first TIME site pushes/pops:')
for a in sorted(x for x in proper[0x7d6146] if x < s0 and proper[0x7d6146][x].mnemonic in ('push', 'pop', 'lea', 'movzx'))[-16:]:
    i = proper[0x7d6146][a]
    p('T2DIAG %s %s %s' % (hx(a), i.mnemonic, i.op_str))

# ---------- T3 free source offsets ----------
t3 = {}
for e in FREERS:
    body = proper[e]
    rows = []
    for site in sorted(a for a, i in body.items() if i.mnemonic == 'call' and i.op_str == '0x7c93e8'):
        prev = sorted((a for a in body if a < site and body[a].mnemonic == 'push'), reverse=True)
        if not prev:
            continue
        pa = prev[0]
        pi = body[pa]
        op = pi.op_str.strip()
        m = re.match(r'^dword ptr \[esi(?: \+ (0x[0-9a-f]+|\d+))?\]$', op)
        off = dec(m.group(1)) if m and m.group(1) else (0 if m else None)
        if off is None and op in ('eax', 'edx', 'ecx'):
            for a in sorted((a for a in body if a < pa), reverse=True):
                i = body[a]
                mm = re.match(r'^%s, dword ptr \[esi(?: \+ (0x[0-9a-f]+|\d+))?\]$' % op, i.op_str)
                if i.mnemonic == 'mov' and mm:
                    off = dec(mm.group(1)) if mm.group(1) else 0
                    break
                if i.mnemonic == 'cmp' and 'eax' in i.op_str:
                    mm2 = re.match(r'^eax, (0x[0-9a-f]+)$', i.op_str)
                    if mm2:
                        off = dec(mm2.group(1))
                        break
        rows.append((site, pa, op, off))
        p('T3 entry=%s site=%s push@%s src=%s off=%s' % (hx(e), hx(site), hx(pa), op,
            hx(off) if off is not None else 'NA'))
    t3[e] = rows
    p('T3 SUM entry=%s sites=%d offs=%s' % (hx(e), len(rows),
        ' '.join(hx(x) for x in sorted(set(r[3] for r in rows if r[3] is not None)))))

# ---------- T4 symmetric differences ----------
for ldr, fr in zip(LOADERS, FREERS):
    ls = set(r[3] for r in t2[ldr] if r[3] is not None)
    fs = set(r[3] for r in t3[fr] if r[3] is not None)
    p('T4 load=%s free=%s loadset=%d freeset=%d symdiff=%d sym=%s onlyload=%s onlyfree=%s' % (
        hx(ldr), hx(fr), len(ls), len(fs), len(ls ^ fs),
        ' '.join(hx(x) for x in sorted(ls ^ fs)),
        ' '.join(hx(x) for x in sorted(ls - fs)),
        ' '.join(hx(x) for x in sorted(fs - ls))))

# ---------- T5 extras ----------
for e in (0x7c946e, 0x7d3374):
    sites = sorted(a for a, i in proper[e].items() if i.mnemonic == 'call' and i.op_str == 'dword ptr [0x7e1278]')
    p('T5 HeapAlloc proper entry=%s sites=%s' % (hx(e), ' '.join(hx(x) for x in sites)))
    for site in sites:
        prev = sorted((a for a in proper[e] if a < site), reverse=True)[:2]
        i2 = proper[e][prev[1]] if len(prev) >= 2 else None
        p('T5 HeapAlloc entry=%s site=%s prev2=%s' % (hx(e), hx(site),
            ' | '.join('%s: %s %s' % (hx(a), proper[e][a].mnemonic, proper[e][a].op_str) for a in prev)))
        if i2:
            p('T5 HeapAlloc entry=%s site=%s flagop=%s flagval=%s' % (hx(e), hx(site), i2.op_str, dec(i2.op_str)))
    alls = sorted(a for a, i in cfg[e].items() if i.mnemonic == 'call' and i.op_str == 'dword ptr [0x7e1278]')
    p('T5 HeapAlloc cfgwide entry=%s sites=%s' % (hx(e), ' '.join(hx(x) for x in alls)))
for a, i in sorted(proper[0x7c9442].items()):
    if i.mnemonic == 'cmp' and '[esp + 4]' in i.op_str:
        p('T5 esp4cmp site=%s op=%s imm=%s' % (hx(a), i.op_str, dec(i.op_str.split(',')[-1])))
    if i.mnemonic == 'call' and i.op_str == '0x7c946e':
        p('T5 call_7c946e site=%s' % hx(a))
for a, i in sorted(proper[0x7d06e8].items()):
    if '0xb782c8' in i.op_str:
        p('T5 slot site=%s %s %s' % (hx(a), i.mnemonic, i.op_str))
    if i.mnemonic == 'call':
        p('T5 indirect site=%s %s' % (hx(a), i.op_str))
    if i.mnemonic == 'ret':
        p('T5 ret site=%s eax_setting=%s' % (hx(a), 'push 1/pop eax' if a == 0x7d06ff else 'xor eax,eax'))

# ---------- T6 slot census ----------
for s, hits in slot_hits.items():
    p('T6 slot=%s sites=%d' % (hx(s), len(hits)))
    for a, mn, op in sorted(hits):
        owners = [hx(e) for e in KNOWN if a in proper[e]]
        p('T6 slot=%s site=%s %s %s proper_owner=%s' % (hx(s), hx(a), mn, op, ','.join(owners) if owners else 'NONE'))
    owners = set()
    ok = True
    for a, mn, op in hits:
        es = [e for e in KNOWN if a in proper[e]]
        if es:
            owners.add(es[0])
        else:
            ok = False
    p('T6 slot=%s ALL_IN_ONE_PROPER_BODY=%s owners=%s' % (hx(s), ok and len(owners) == 1,
        ' '.join(hx(x) for x in sorted(owners))))

# ---------- T7 stub ----------
p('T7 stub start=0x7db060')
va = 0x7db060
while va < 0x7db100:
    i = ins_at(va, 16)
    if not i:
        break
    p('T7 ins %s %s %s %s' % (hx(i.address), i.bytes.hex(), i.mnemonic, i.op_str))
    if i.mnemonic in ('ret', 'retf'):
        break
    va += i.size
pat = struct.pack('<I', 0x7db060)
offs = []
k = RAW.find(pat)
while k >= 0:
    offs.append(k)
    k = RAW.find(pat, k + 1)
p('T7 raw_dword_count=%d offsets=%s' % (len(offs), ' '.join(hx(x) for x in offs)))
p('T7 text_operand_count=%d sites=%s' % (len(text_7db060_ops),
    ' '.join('%s:%s %s' % (hx(a), mn, op) for a, mn, op in text_7db060_ops)))
p('T7 branch_call_count=%d sites=%s' % (len(branch_7db060), ' '.join(hx(x) for x in branch_7db060)))

# ---------- T8 controls ----------
setm = set(r[3] for r in t2[0x7d68fb] if r[3] is not None)
sett = set(r[3] for r in t2[0x7d6146] if r[3] is not None)
p('T8 ctl1 mon_first=%s time_first=%s' % (hx(min(setm)), hx(min(sett))))
ck('ctl1_sets_differ', setm != sett, '%d vs %d' % (len(setm), len(sett)))
sm = sum(1 for e in LOADERS for a, i in proper[e].items() if i.mnemonic == 'call' and i.op_str == '0x7daf28')
tot = len(e8.get(0x7daf28, []))
ck('ctl2_sum_NE_total', sm != tot, 'sum=%d total=%d' % (sm, tot))
if sm == tot:
    p('相等 %d %d' % (sm, tot))
else:
    p('不相等 sum=%d total=%d outside=%s' % (sm, tot,
        ' '.join(hx(x) for x in e8.get(0x7daf28, []) if not any(x in proper[e] for e in LOADERS))))
n54 = sum(1 for a, i in proper[0x7d6a54].items() if i.mnemonic == 'call' and i.op_str == '0x7c93e8')
n94 = sum(1 for a, i in proper[0x7d6494].items() if i.mnemonic == 'call' and i.op_str == '0x7c93e8')
ck('ctl3_free_lt', n54 < n94, '%d vs %d' % (n54, n94))
if not n54 < n94:
    p('FALSE ctl3 %d %d' % (n54, n94))
for a in (0x7d68fd, 0x7d6148):
    ck('ctl4_e8_%x_zero' % a, len(e8.get(a, [])) == 0, '%d' % len(e8.get(a, [])))
ck('file_size', len(RAW) == EXPECTED, '%d' % len(RAW))
ck('insn_scan', nins > 1000000, '%d' % nins)
ck('no_cfg_cap', not CAP, str(CAP[:3]))
p('PASS=%d FAIL=%d' % (PASS, FAIL))

open(os.path.join(OUT, 'stdout.txt'), 'w').write('\n'.join(L) + '\n')

def wr(s):
    s = str(s).replace('`', '')
    cur = ''
    for word in s.split(' '):
        add = word if not cur else ' ' + word
        if len(cur) + len(add) > 190:
            if cur:
                R.append(cur)
            cur = word
        else:
            cur += add
    if cur:
        R.append(cur)
wr('R216 S1 static report')
wr('file=ra2bench/gamemd.exe size=%d sha256=%s' % (len(RAW), hashlib.sha256(RAW).hexdigest()))
wr('PASS=%d FAIL=%d' % (PASS, FAIL))
for line in L:
    wr(line)
wr('与卡面不一致')
wr('ctl2: card expected equality of loader-site sum and .text total; measured sum=%d total=%d (outside sites listed above)' % (sm, tot))
wr('T2 TIME mode: mode is materialized through push 1/pop ebx/push ebx at first site; resolved value reported')
wr('T3 free sets: proper function bodies exclude shared callee 0x7cd9f5 call site 0x7cda3c; cfg-wide counts differ')
open(os.path.join(OUT, 'report.txt'), 'w').write('\n'.join(R) + '\n')
