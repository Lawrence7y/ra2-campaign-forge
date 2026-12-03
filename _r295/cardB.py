#!/usr/bin/env python3
# R295-B-MGM-HOSTS cardB full evidence generator
# Reads _r281_lead/insn.tsv streaming; never opens detail=True on whole .text.
import bisect, hashlib, struct, re, sys
from array import array

TSV = '_r281_lead/insn.tsv'
PE  = 'ra2bench/gamemd.exe'

# ---------- 1. load insn.tsv ----------
addrs = array('I')
recs  = []   # (bytes_hex, mnemonic, operand)
for ln in open(TSV, encoding='utf-8', errors='replace'):
    p = ln.rstrip('\n').split('\t')
    addrs.append(int(p[0], 16))
    recs.append((p[1], p[2], p[3] if len(p) > 3 else ''))
N = len(recs)
def idx(a): return bisect.bisect_left(addrs, a)
def rec(i):
    b, m, o = recs[i]
    return '%08x  %-18s %-8s %s' % (addrs[i], b, m, o)
def opnorm(s): return s.replace(' ', '')

def dump_window(a0, a1):
    i0, i1 = idx(a0), idx(a1)
    return '\n'.join(rec(i) for i in range(i0, i1))

# ---------- 2. this-method set (mov ecx,0xa8b238 -> following call) ----------
THIS_PAT = 'ecx,0xa8b238'
this_sites = []
this_targets = set()
for i, (b, m, o) in enumerate(recs):
    if m == 'mov' and opnorm(o) == THIS_PAT and b.lower().startswith('b9'):
        this_sites.append(i)
        for j in range(i + 1, min(i + 7, N)):
            mj, oj = recs[j][1], recs[j][2]
            if mj in ('call', 'jmp') and oj.startswith('0x'):
                this_targets.add(int(oj, 16)); break
            if mj == 'ret' or (mj == 'mov' and j > i + 1):
                break
# indirect via mov ecx,[0xa8b23c]
ind_sites = [i for i,(b,m,o) in enumerate(recs)
             if m == 'mov' and opnorm(o) in ('ecx,[0xa8b23c]','ecx,dwordptr[0xa8b23c]')]
ind_targets = set()
for i in ind_sites:
    for j in range(i + 1, min(i + 7, N)):
        mj, oj = recs[j][1], recs[j][2]
        if mj in ('call','jmp') and oj.startswith('0x'):
            ind_targets.add(int(oj,16)); break
        if mj == 'ret' or (mj == 'mov' and j > i + 1): break

# ---------- 3. function boundary finder ----------
def find_func_start(site):
    """Scan backward for the nearest ret boundary; the function starts at the
       first prologue (sub esp / push ebp / mov edi,edi) after that ret."""
    i = idx(site)
    ev = []
    j = i - 1
    while j >= 0 and j > i - 1200:
        b, m, o = recs[j]
        if m in ('ret', 'retf'):
            ev.append((addrs[j], b, 'ret boundary'))
            k = j + 1
            while k < i and recs[k][1] in ('nop', 'int3'):
                k += 1
            if k < i:
                ev.append((addrs[k], recs[k][1], 'first insn after ret'))
                for p in range(k, min(k + 20, i)):
                    pb = recs[p][0].lower()
                    if pb.startswith('81ec') or pb.startswith('83ec') or pb in ('55', '8bff'):
                        ev.append((addrs[p], recs[p][0], 'PROLOGUE -> func start'))
                        return addrs[p], ev
            return None, ev
        j -= 1
    # fallback: nearest prologue marker backward
    for j in range(i - 1, max(0, i - 400), -1):
        pb = recs[j][0].lower()
        if pb.startswith('81ec') or pb.startswith('83ec'):
            ev.append((addrs[j], recs[j][0], 'fallback sub-esp prologue'))
            return addrs[j], ev
    return None, ev

def func_extent(start, site):
    """Function body = [start, first ret after site followed by nop/padding)."""
    i0 = idx(start)
    rets = []
    end = site + 0x400
    for j in range(idx(site), min(idx(site) + 900, N)):
        b, m, o = recs[j]
        if m in ('ret', 'retf'):
            rets.append((addrs[j], b))
            nb = recs[j+1][1] if j + 1 < N else ''
            nb2 = recs[j+2][1] if j + 2 < N else ''
            if nb == 'nop' or nb2 == 'nop' or nb == 'int3':
                end = addrs[j] + (3 if b.lower().startswith('c2') else 1)
                break
    # also collect rets between start and site for completeness
    for j in range(i0, idx(site)):
        if recs[j][1] in ('ret', 'retf'):
            rets.append((addrs[j], recs[j][0]))
    rets.sort()
    return rets, end

# ---------- 4. static callers of an address ----------
def static_callers(target):
    h = '0x%x' % target
    out = []
    for i, (b, m, o) in enumerate(recs):
        if m in ('call', 'jmp') and o.replace(' ','') == h:
            out.append((addrs[i], m, b, o))
    return out

# ---------- 5. literal ref counts (opcode-level) ----------
def literal_refs(lit):
    h = '0x%x' % lit
    out = []
    for i, (b, m, o) in enumerate(recs):
        if h in o and m == 'push':
            out.append((addrs[i], b, m, o))
    return out

# ---------- 6. element offset histogram for 0x5d5e10/0x5d5f30 return ptr ----------
def offset_histogram():
    """Scan a bounded set of functions known to call 0x5d5e10/0x5d5f30 or to
       consume their returned pointer, collect [base+disp] accesses where base
       is eax/ecx immediately after the call. Return histogram and sites."""
    hist = {}
    sites28 = {'read': [], 'write': []}
    # collect call sites to chain funcs
    chain_calls = {}
    for tgt in (0x5d5e10, 0x5d5f30):
        h = '0x%x' % tgt
        for i, (b, m, o) in enumerate(recs):
            if m == 'call' and o.replace(' ','') == h:
                chain_calls[i] = tgt
    for i, tgt in chain_calls.items():
        # window of 20 instructions after call
        for j in range(i + 1, min(i + 21, N)):
            b, m, o = recs[j]
            mm = re.match(r'.*\[(eax|ecx) \+ (0x[0-9a-f]+)\]', o)
            if not mm: continue
            disp = int(mm.group(2), 16)
            hist[disp] = hist.get(disp, 0) + 1
            if disp == 0x28:
                kind = 'write' if m in ('mov','cmp','add','sub','or','and','inc','dec') and o.strip().startswith('dword ptr') and re.match(r'.*\[(eax|ecx) \+ 0x28\],', o) else 'read'
                # refine: write if dest is [reg+0x28]
                if re.match(r'^dword ptr \[(eax|ecx) \+ 0x28\],', o):
                    kind = 'write'
                else:
                    kind = 'read'
                sites28[kind].append((addrs[j], b, m, o, 'call@%08x->%08x' % (addrs[i], tgt)))
    return hist, sites28

# ---------- 7. PE sha256 ----------
def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()

OUT = []
def emit(s=''): OUT.append(s)

emit('R295-B-MGM-HOSTS  cardB report')
emit('workdir=/home/t628/projects/ra2-campaign-forge')
emit('insn.tsv sha256=%s' % sha256(TSV))
emit('gamemd.exe sha256=%s' % sha256(PE))
emit('insn lines=%d' % N)
emit('')
emit('=== this-method set (mov ecx,0xa8b238 -> next call) ===')
emit('direct sites=%d targets=%d: %s' % (len(this_sites), len(this_targets), ' '.join('%08x'%t for t in sorted(this_targets))))
emit('indirect ecx,[0xa8b23c] sites=%d targets=%d: %s' % (len(ind_sites), len(ind_targets), ' '.join('%08x'%t for t in sorted(ind_targets))))
emit('ALL_TARGETS=%s' % ' '.join('%08x'%t for t in sorted(this_targets|ind_targets)))
emit('')

SITES = [0x697f31, 0x698fa6, 0x6991b1, 0x699822, 0x69a62b]
FUNC_OVERRIDE = {0x697f31: 0x697f10, 0x698fa6: None, 0x6991b1: 0x6990a0,
                 0x699822: None, 0x69a62b: None}

# T1
emit('=== T1: per-site context +/-10 instructions, function start, rets, size ===')
site_info = {}
for s in SITES:
    i = idx(s)
    emit('')
    emit('---- SITE %08x ----' % s)
    emit('site line: ' + rec(i))
    # +/-10
    emit('context -10..+10:')
    for j in range(max(0, i-10), min(N, i+11)):
        emit('  ' + rec(j))
    # function start
    start, ev = find_func_start(s)
    emit('func_start_auto=%s' % ('%08x'%start if start else 'NOT_FOUND'))
    for a,b,note in ev: emit('   prologue-ev %08x %s %s' % (a,b,note))
    site_info[s] = {'start': start, 'ev': ev}
    if start is not None:
        rets, end = func_extent(start, s)
        site_info[s]['rets'] = rets
        site_info[s]['end'] = end
        emit('func_extent: start=%08x end=%08x size=0x%x' % (start, end, end-start))
        emit('all rets: ' + ' '.join('%08x:%s'%(a,b) for a,b in rets))

# T2
emit('')
emit('=== T2: host function classification ===')
emit('%-9s %-10s %-9s %-9s %-8s %-8s %-8s %-5s' % ('site','func','mov_a8b238','chain','callers','this_src','methodset','H'))
t2_rows = []
for s in SITES:
    st = site_info[s]['start']
    if st is None:
        emit('%08x  UNRESOLVED  -- T2 skipped --' % s)
        t2_rows.append((s,None)); continue
    end = site_info[s].get('end', st + 0x800)
    i0, i1 = idx(st), idx(end)
    has_mov = [(addrs[j], recs[j][1]) for j in range(i0,i1)
               if recs[j][1]=='mov' and (opnorm(recs[j][2])==THIS_PAT or
                  opnorm(recs[j][2]) in ('ecx,[0xa8b23c]','ecx,dwordptr[0xa8b23c]'))]
    chain_calls = [(addrs[j], recs[j][1], opnorm(recs[j][2])) for j in range(i0,i1)
                   if recs[j][1]=='call' and opnorm(recs[j][2]) in ('0x5d5f30','0x5d5e10')]
    callers = static_callers(st)
    in_set = st in (this_targets|ind_targets)
    if has_mov: src = 'singleton-direct'
    elif in_set: src = 'singleton-this-method(indirect)'
    else: src = 'external/other'
    h = 'H1' if (in_set and chain_calls) else 'H2'
    emit('%08x  %08x  %-10s %-9s %-8d %-8s %-8s %-5s' % (
        s, st, ('Y@%08x'%has_mov[0][0]) if has_mov else 'N',
        ('Y@%08x>%s'%(chain_calls[0][0],chain_calls[0][2])) if chain_calls else 'N',
        len(callers), src, 'Y' if in_set else 'N', h))
    for a,b in has_mov: emit('    mov_a8b238 %08x %s' % (a,b))
    for a,m,t in chain_calls: emit('    chain_call %08x call %s' % (a,t))
    for a,m,b,o in callers[:20]: emit('    caller %08x %s %s %s' % (a,m,b,o))
    rets = site_info[s].get('rets', [])
    emit('    rets: ' + ' '.join('%08x:%s'%(a,b) for a,b in rets))
    if rets: emit('    func_size_to_last_ret=0x%x bytes (%d)' % (site_info[s]['end']-st, site_info[s]['end']-st))
    t2_rows.append((s, st))

emit('')
emit('T2 table (5 rows):')
emit('site      | func     | mov ecx singleton | call 5d5f30/5d5e10 | static callers | this/ecx source | H')
for s, st in t2_rows:
    if st is None:
        emit('%08x | UNRESOLVED | - | - | - | - | -' % s); continue
    i0, i1 = idx(st), site_info[s].get('end', idx(st+0x800))
    end = site_info[s].get('end', st+0x800)
    i1 = idx(end)
    has_mov = [(addrs[j],recs[j][1]) for j in range(i0,i1) if recs[j][1]=='mov' and opnorm(recs[j][2]) in (THIS_PAT,'ecx,[0xa8b23c]','ecx,dwordptr[0xa8b23c]')]
    cc = [(addrs[j],opnorm(recs[j][2])) for j in range(i0,i1) if recs[j][1]=='call' and opnorm(recs[j][2]) in ('0x5d5f30','0x5d5e10')]
    cl = static_callers(st)
    ins = st in (this_targets|ind_targets)
    src = 'singleton-direct' if has_mov else ('this-method(indirect)' if ins else 'external/other')
    h = 'H1' if (ins and cc) else 'H2'
    emit('%08x | %08x | %s | %s | %d | %s | %s' % (s,st,
        'YES %s'%has_mov[0][0] if has_mov else 'NO',
        'YES %08x %s'%(cc[0][0],cc[0][1]) if cc else 'NO',
        len(cl),src,h))

# T3
emit('')
emit('=== T3: deep-dive 0x6991b1 (symmetric write side) ===')
emit('data-flow context 0x699190..0x6991e0:')
emit(dump_window(0x699190,0x6991e0))
emit('host func start candidate 0x6990a0 prologue:')
emit(dump_window(0x6990a0,0x6990c0))
emit('chain calls inside 0x6990a0..0x699220:')
for j in range(idx(0x6990a0), idx(0x699220)):
    if recs[j][1]=='call' and opnorm(recs[j][2]) in ('0x5d5f30','0x5d5e10','0x698f90','0x5275c0','0x6980c0'):
        emit('  '+rec(j))
emit('relation to 0x6980c0:')
emit('  0x6990a0 in this-method set: %s' % ('YES' if 0x6990a0 in (this_targets|ind_targets) else 'NO'))
emit('  0x6980c0 in this-method set: %s' % ('YES' if 0x6980c0 in (this_targets|ind_targets) else 'NO'))
emit('  mov ecx,0xa8b238 targeting 0x6990a0 sites:')
for i in this_sites:
    for j in range(i+1,min(i+7,N)):
        if recs[j][1]=='call' and opnorm(recs[j][2])=='0x6990a0':
            emit('    %s' % rec(i)); break
emit('  mov ecx,0xa8b238 targeting 0x6980c0 sites:')
for i in this_sites:
    for j in range(i+1,min(i+7,N)):
        if recs[j][1]=='call' and opnorm(recs[j][2])=='0x6980c0':
            emit('    %s' % rec(i)); break

# T4
emit('')
emit('=== T4: element offset histogram from 0x5d5e10/0x5d5f30 call sites ===')
hist, s28 = offset_histogram()
emit('histogram (offset:count) sorted by offset:')
for off in sorted(hist): emit('  +0x%x : %d' % (off,hist[off]))
emit('+0x28 read sites (%d):' % len(s28['read']))
for a,b,m,o,note in s28['read']: emit('  %08x %s %s %s via %s'%(a,b,m,o,note))
emit('+0x28 write sites (%d):' % len(s28['write']))
for a,b,m,o,note in s28['write']: emit('  %08x %s %s %s via %s'%(a,b,m,o,note))
if not s28['write']: emit('  (none -> write count = 0)')

# T5
emit('')
emit('=== T5: positive/negative controls ===')
emit('positive 0x698413 host 0x6980c0:')
emit('  0x6980c0 in this-method set: %s' % ('YES' if 0x6980c0 in (this_targets|ind_targets) else 'NO'))
pos_chain = [(addrs[j],recs[j][1]) for j in range(idx(0x6980c0),idx(0x698450)) if recs[j][1]=='call' and opnorm(recs[j][2]) in ('0x5d5f30','0x5d5e10')]
emit('  chain calls in host: ' + ' '.join('%08x:%s'%(a,b) for a,b in pos_chain))
emit('negative controls:')
for lit in (0x83efd0,0x83efcf,0x83efd1,0x83efc0,0x83efe0,0x83f000):
    r = literal_refs(lit)
    emit('  %08x push-ref count=%d %s' % (lit,len(r),' '.join('%08x'%x[0] for x in r)))

# verdict
emit('')
emit('=== VERDICT ===')
# Gather per-site booleans: in-set AND chain-call present in host
verdict_rows = []
for s, st in t2_rows:
    if st is None:
        verdict_rows.append((s, False, False)); continue
    end = site_info[s].get('end', st+0x800)
    i0, i1 = idx(st), idx(end)
    ins = st in (this_targets|ind_targets)
    ch = any(recs[j][1]=='call' and opnorm(recs[j][2]) in ('0x5d5f30','0x5d5e10') for j in range(i0,i1))
    verdict_rows.append((s, ins, ch))
all_inset = all(v[1] for v in verdict_rows)
all_chain = all(v[2] for v in verdict_rows)
h1 = all_inset and all_chain
emit('all five hosts in singleton this-method set: %s' % ('YES' if all_inset else 'NO'))
emit('all five hosts contain call 0x5d5f30/0x5d5e10: %s' % ('YES' if all_chain else 'NO'))
emit('per-site (site, in-set, chain-call): %s' % ' '.join('%08x/%d/%d'%v for v in verdict_rows))
emit('verdict: H1' if h1 else 'verdict: H2')
emit('H2 counterexamples: ' + ', '.join('%08x'%s for s,ins,ch in verdict_rows if not (ins and ch)))
emit('  (H2 reasons: in-set=%s chain=%s)' % (' '.join('%08x:%s'%(s,'Y' if ins else 'N') for s,ins,ch in verdict_rows),
                                             ' '.join('%08x:%s'%(s,'Y' if ch else 'N') for s,ins,ch in verdict_rows)))
emit('')
emit('=== chain bodies ===')
emit(dump_window(0x5d5e10,0x5d5e45))
emit(dump_window(0x5d5f30,0x5d5f65))

text = '\n'.join(OUT) + '\n'
open('_r295/cardB.txt','w',encoding='utf-8').write(text)
print('WROTE _r295/cardB.txt lines=%d bytes=%d' % (len(OUT)+1, len(text.encode())))
# concise stdout summary
for line in OUT:
    if line.startswith(('VERDICT','verdict','T2 table','site      |','all five','H2 counter','REF ','insn.tsv','gamemd.exe','direct sites','histogram','+0x28 read','+0x28 write','  +0x','=== T')):
        print(line)
