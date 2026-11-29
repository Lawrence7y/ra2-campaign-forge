# -*- coding: utf-8 -*-
"""R214 跨家族只读审计 a1：locale helper / LC_CTYPE 回调 / locale 分类表 14 条断言复算。
只读：仅读取 ra2bench/gamemd.exe 与 _r211/s0/pe_x.py，不写任何托管文件。
设计：全 .text 只用 md_l.disasm_lite 64KB 分块流式扫描（不持有全量指令对象）；
      有界 CFG 逐条 16 字节切片解码（md_x, detail=False），访问集 + 指令预算双上限。
"""
import sys, struct, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

RAW = X.RAW; r2o = X.r2o; B = X.B; SECS = X.SECS; IAT = X.IAT
iatn = X.iatn; cstr_at = X.cstr_at; dw = X.dw

md_x = Cs(CS_ARCH_X86, CS_MODE_32); md_x.detail = False; md_x.skipdata = False
md_l = X.md_l  # detail=False, skipdata=True

TEXT = B['.text']; TLO = TEXT['lo']; THI = TEXT['hi_file']; TRAW = TEXT['rawptr']
MEMRE = re.compile(r'\[(0x[0-9a-f]+)')

def P(*a): print(*a)
def hdr(t): print('\n' + '=' * 78 + '\n' + t + '\n' + '=' * 78)

def dec(addr):
    o = r2o(addr)
    if o is None: return None
    for i in md_x.disasm(RAW[o:o+16], addr): return i
    return None

def immt(i):
    s = i.op_str.strip()
    if s.startswith('0x'):
        try: return int(s, 16)
        except Exception: return None
    return None

def walk(entry, cap=1500):
    """有界 CFG：访问集 + 指令预算；ret/int3 终止链；jmp 只跟目标；jcc 跟目标+落空；call 只落空。"""
    seen = {}; order = []; bad = []; extra = []; cnt = 0
    work = [entry]
    while work and cnt < cap:
        a = work.pop()
        while True:
            if cnt >= cap: extra.append(('cap', a)); break
            if a in seen: break
            if not (TLO <= a < THI): extra.append(('out', a)); break
            i = dec(a)
            if i is None: bad.append(a); break
            seen[a] = i; order.append(a); cnt += 1
            m = i.mnemonic
            if m.startswith('ret') or m in ('int3', 'hlt', 'ud2'): break
            if m == 'jmp':
                t = immt(i)
                if t is None or not (TLO <= t < THI): extra.append(('jmp-out', a, i.op_str)); break
                a = t; continue
            if m.startswith('j'):
                t = immt(i)
                if t is not None and TLO <= t < THI and t not in seen: work.append(t)
                a = a + i.size; continue
            a = a + i.size
    order.sort()
    return dict(seen=seen, order=order, bad=bad, extra=extra)

def stats(w):
    ins = [w['seen'][a] for a in w['order']]
    byt = sum(i.size for i in ins)
    rets = [(i.address, i.mnemonic) for i in ins if i.mnemonic.startswith('ret')]
    iatc = []
    for i in ins:
        if i.mnemonic == 'call':
            mm = MEMRE.search(i.op_str)
            if mm:
                va = int(mm.group(1), 16)
                iatc.append((i.address, va, iatn(va)))
    e8 = []
    for i in ins:
        o = r2o(i.address)
        if RAW[o] == 0xE8:
            e8.append((i.address, i.address + i.size + struct.unpack_from('<i', RAW, o + 1)[0]))
    return ins, byt, rets, iatc, e8

# ---------------- 一次全 .text 流式扫描：收集关注点 ----------------
CALLT = {0x7d9729: [], 0x7d10c2: [], 0x7ca650: [], 0x7d75e0: [], 0x7d12e6: []}
REFS = ['0xb78568', '0xb782cc', '0xb782b0', '0xb782a0', '0xb782b4']
REFH = {k: [] for k in REFS}
IMMT = {0x7d9729: [], 0x7d10c2: []}
NINS = 0

from capstone import Cs as _Cs
from capstone.x86 import X86_OP_MEM, X86_OP_REG
md_d2 = _Cs(CS_ARCH_X86, CS_MODE_32); md_d2.detail = True; md_d2.skipdata = False
CS_AC_WRITE = 2
def is_write(addr):
    """只有对命中指令开 detail；返回该指令是否写内存（含 lea 不写、cmp 不写、push 读不写）。"""
    o = r2o(addr)
    if o is None: return None
    for i in md_d2.disasm(RAW[o:o + 15], addr):
        w = False; hasmem = False
        for op in i.operands:
            if op.type == X86_OP_MEM:
                hasmem = True
                if op.access & CS_AC_WRITE: w = True
        if hasmem and not w and i.mnemonic in ('stosd', 'stosb', 'stosw'): w = True
        return w
    return None

hdr('SWEEP .text (streaming, 64KB chunks)')
a = TLO
while a < THI:
    o = r2o(a); chunk = RAW[o:o + 65536]; last = a
    for (addr, size, mn, ops) in md_l.disasm_lite(chunk, a):
        NINS += 1; last = addr + size
        if mn == 'call' and ops.startswith('0x'):
            try: t = int(ops, 16)
            except Exception: t = 0
            if t in CALLT: CALLT[t].append(addr)
        for k in REFS:
            if k in ops: REFH[k].append((addr, mn + ' ' + ops, None))
        for t in IMMT:
            if ('0x%x' % t) in ops and '[' not in ops: IMMT[t].append((addr, mn + ' ' + ops))
    a = last if last > a else a + 1
P('total linear-decoded insns in .text = %d' % NINS)
P('.text VA range 0x%x..0x%x  size=%.2f MB' % (TLO, THI, (THI - TLO) / 1048576.0))
for t in sorted(CALLT): P('E8 call target 0x%x -> callers %d %s' % (t, len(CALLT[t]), ['0x%x' % x for x in sorted(CALLT[t])]))
for k in REFS:
    REFH[k] = [(a0, txt, is_write(a0)) for (a0, txt, _) in REFH[k]]
    wr = [x for x in REFH[k] if x[2] is True]; rd = [x for x in REFH[k] if x[2] is not True]
    P('\nref [%s] total=%d write=%d read/other=%d' % (k, len(REFH[k]), len(wr), len(rd)))
    for x in sorted(REFH[k]): P('   0x%08x  W=%-5s  %s' % (x[0], x[2], x[1]))
for t in IMMT:
    P('\nplain-immediate 0x%x occurrences=%d %s' % (t, len(IMMT[t]), IMMT[t][:20]))

hdr('RAW 4-byte LE scan of whole file for 0x7d9729 / 0x7d10c2')
def raw_le_scan(t):
    pat = struct.pack('<I', t); res = []; i = RAW.find(pat)
    while i >= 0:
        res.append(i); i = RAW.find(pat, i + 1)
    return res
for t in (0x7d9729, 0x7d10c2):
    r = raw_le_scan(t)
    P('pattern %s count=%d file_offsets=%s' % (struct.pack('<I', t).hex(), len(r), [hex(x) for x in r[:20]]))
def va_of_off(off):
    for s in SECS:
        if s['rawptr'] <= off < s['rawptr'] + s['rawsize']: return s['va'] + (off - s['rawptr'])
    return None
for t in (0x7d9729, 0x7d10c2):
    hits = []
    for o in raw_le_scan(t):
        v = va_of_off(o)
        hits.append((hex(o), hex(v) if v else None, X.sec_of(v) if v else 'other'))
    P('  0x%x hits as VA: %s' % (t, hits[:20]))

hdr('RAW byte scan: every 0xE8 in .text whose rel32 target is 0x7d9729 / 0x7d10c2')
def raw_e8(t):
    res = []
    for off in range(TRAW, TRAW + TEXT['rawsize'] - 5):
        if RAW[off] == 0xE8:
            va = TLO + (off - TRAW)
            if va + 5 + struct.unpack_from('<i', RAW, off + 1)[0] == t: res.append(va)
    return res
for t in (0x7d9729, 0x7d10c2):
    rr = raw_e8(t)
    P('target 0x%x raw-E8 sites=%d %s' % (t, len(rr), ['0x%x' % x for x in rr]))

# ---------------- C1/C2/C3 ----------------
hdr('C1/C2/C3  CFG 0x7d9729')
w1 = walk(0x7d9729)
ins1, byt1, rets1, iat1, e81 = stats(w1)
P('C1 insns=%d bytes=%d rets=%s  bad=%s extra=%s' % (len(ins1), byt1, ['0x%x/%s' % r for r in rets1], w1['bad'][:5], w1['extra'][:5]))
P('C1 first=0x%x last=0x%x' % (ins1[0].address, ins1[-1].address))
P('C2 iat-call count=%d' % len(iat1))
for x in iat1: P('   0x%08x [0x%x] %s' % x)
P('C3 E8 in body: %s' % ['0x%x->0x%x' % e for e in e81])
P('C3 body disasm (%d insns):' % len(ins1))
for i in ins1: P('   0x%08x  %-24s %s' % (i.address, i.mnemonic, i.op_str))

hdr('C3a  0x7ca650 alloca probe')
w = walk(0x7ca650, cap=400)
ia, bya, ra, iata, e8a = stats(w)
P('0x7ca650 CFG insns=%d bytes=%d rets=%s' % (len(ia), bya, ['0x%x' % r[0] for r in ra]))
for i in ia: P('   0x%08x  %-24s %s' % (i.address, i.mnemonic, i.op_str))
hdr('C3b  0x7d75e0 memset3')
w = walk(0x7d75e0, cap=400)
ib, byb, rb, iatb, e8b = stats(w)
P('0x7d75e0 CFG insns=%d bytes=%d rets=%s' % (len(ib), byb, ['0x%x' % r[0] for r in rb]))
for i in ib: P('   0x%08x  %-24s %s' % (i.address, i.mnemonic, i.op_str))

# ---------------- C4 ----------------
hdr('C4  callers of 0x7d9729 / 0x7d972b probe / immediate scan')
P('sweep callers of 0x7d9729: %s' % ['0x%x' % x for x in sorted(CALLT[0x7d9729])])
P('raw-E8-GREEDY sites: %s' % ['0x%x' % x for x in raw_e8(0x7d9729)])
P('E8 in whole-file raw LE scan of 0x7d9729: %s' % [(hex(o)) for o in raw_le_scan(0x7d9729)])
P('E8 site landing on 0x7d972b (raw greedy): %s' % ['0x%x' % x for x in raw_e8(0x7d972b)])

# ---------------- C5/C6/C7 ----------------
hdr('C5/C6/C7  CFG 0x7d10c2')
w2 = walk(0x7d10c2)
ins2, byt2, rets2, iat2, e82 = stats(w2)
P('C5 insns=%d bytes=%d rets=%s bad=%s extra=%s' % (len(ins2), byt2, ['0x%x/%s' % r for r in rets2], w2['bad'][:5], w2['extra'][:5]))
P('C5 first=0x%x last=0x%x' % (ins2[0].address, ins2[-1].address))
P('C6 iat-call count=%d' % len(iat2))
for x in iat2: P('   0x%08x [0x%x] %s' % x)
P('C7 E8 in body: %s' % ['0x%x->0x%x' % e for e in e82])
P('C7 sweep callers of 0x7d10c2: %s' % ['0x%x' % x for x in sorted(CALLT[0x7d10c2])])
P('C7 raw-E8-GREEDY sites: %s' % ['0x%x' % x for x in raw_e8(0x7d10c2)])
P('C7 body disasm (%d insns):' % len(ins2))
for i in ins2: P('   0x%08x  %-24s %s' % (i.address, i.mnemonic, i.op_str))
hdr('C7a  0x7d12e6 (string copy/len helper)')
w = walk(0x7d12e6, cap=400)
ic, byc, rc, iatc_, e8c = stats(w)
P('0x7d12e6 CFG insns=%d bytes=%d rets=%s' % (len(ic), byc, ['0x%x' % r[0] for r in rc]))
for i in ic: P('   0x%08x  %-24s %s' % (i.address, i.mnemonic, i.op_str))

# ---------------- C10 ----------------
hdr('C10  locale category table 0x87c480 vs 0x87c484')
for base in (0x87c480, 0x87c484, 0x87c47c):
    P('-- base 0x%x (sec=%s)' % (base, X.sec_of(base)))
    for k in range(7):
        r = base + 12 * k
        nm, cur, cb = dw(r), dw(r + 4), dw(r + 8)
        s = cstr_at(nm) if nm else None
        P('   rec%d @0x%x  +0=0x%08x %-16r +4=0x%08x +8=0x%08x' % (k, r, nm or 0, s, cur or 0, cb or 0))

# ---------------- C11 ----------------
hdr('C11  six callbacks 空桩检查')
for cb in (0x7ce046, 0x7d6ce7, 0x7d6aa2, 0x7d6830, 0x7d6624, 0x7d60b5):
    seq = []; a = cb
    for _ in range(6):
        i = dec(a)
        if i is None: break
        seq.append((i.address, i.mnemonic, i.op_str)); a += i.size
    P('0x%x: %s' % (cb, ['%s %s' % (m, o) for (_, m, o) in seq]))

# ---------------- C12 ----------------
hdr('C12  0x7cdd5a body + 0x7cddac index arithmetic')
a = 0x7cdd5a; n = 0
P('-- linear disasm 0x7cdd5a (up to 130 insns / 0x7cdea0)')
while a < 0x7cdea0 and n < 130:
    i = dec(a)
    if i is None: break
    P('   0x%08x  %-24s %s' % (i.address, i.mnemonic, i.op_str)); a += i.size; n += 1
P('-- linear disasm 0x7cdda0..0x7cddd0')
a = 0x7cdda0; n = 0
while a < 0x7cddd0 and n < 40:
    i = dec(a)
    if i is None: break
    P('   0x%08x  %-24s %s' % (i.address, i.mnemonic, i.op_str)); a += i.size; n += 1

# ---------------- C13 ----------------
hdr('C13  CFG 0x7d6aa2 (LC_CTYPE)')
w3 = walk(0x7d6aa2)
ins3, byt3, rets3, iat3, e83 = stats(w3)
P('C13 insns=%d bytes=%d rets=%s bad=%s extra=%s' % (len(ins3), byt3, ['0x%x/%s' % r for r in rets3], w3['bad'][:5], w3['extra'][:5]))
P('C13 E8 in body (%d):' % len(e83))
for x in e83: P('   0x%08x -> 0x%x' % x)
P('C13 IAT calls:')
for x in iat3: P('   0x%08x [0x%x] %s' % x)
P('C13 body disasm:')
for i in ins3: P('   0x%08x  %-24s %s' % (i.address, i.mnemonic, i.op_str))

# ---------------- C14 ----------------
hdr('C14  mbcp_init 0x7d36d5 三处调用点实参')
for call in (0x7d376f, 0x7d3793, 0x7d37bb):
    start = call - 96; a = start; out = []
    while a < call:
        i = dec(a)
        if i is None: a += 1; out = []; continue
        out.append(i); a += i.size
    P('-- call at 0x%x, backward straight-line window:' % call)
    for i in out[-14:]: P('   0x%08x  %-24s %s' % (i.address, i.mnemonic, i.op_str))

hdr('C14a  mbcp_init entry 0x7d36d5 prologue/params')
a = 0x7d36d5; n = 0
while n < 40:
    i = dec(a)
    if i is None: break
    P('   0x%08x  %-24s %s' % (i.address, i.mnemonic, i.op_str)); a += i.size; n += 1
    if i.mnemonic.startswith('ret'): break

hdr('C9  writes to 0xb782b0 / 0xb782a0 (from sweep)')
for k in ('0xb782b0', '0xb782a0', '0xb782b4'):
    P('[%s] sites: %d' % (k, len(REFH[k])))
    for x in REFH[k]: P('   0x%08x W=%-5s %s' % (x[0], x[2], x[1]))
hdr('C14b  auto push-count per call site (boundary = last branch/call before site)')
BR = ('call', 'jmp', 'ret', 'je', 'jne', 'jl', 'jle', 'jg', 'jge', 'jb', 'jbe', 'ja', 'jae', 'js', 'jns', 'loop', 'leave')
for call in (0x7d376f, 0x7d3793, 0x7d37bb):
    a = call - 0x90; seq = []
    while a < call:
        i = dec(a)
        if i is None: a += 1; continue
        if a + i.size > call: break
        seq.append(i); a += i.size
    bi = -1
    for k, i in enumerate(seq):
        if i.mnemonic in BR: bi = k
    args = seq[bi + 1:]
    pushes = [i for i in args if i.mnemonic == 'push']
    cur = None
    P('-- site 0x%x : boundary=<%s %s @0x%x> args_insns=%d pushes=%d' %
      (call, seq[bi].mnemonic if bi >= 0 else 'NONE', seq[bi].op_str if bi >= 0 else '', seq[bi].address if bi >= 0 else 0, len(args), len(pushes)))
    for k, i in enumerate(pushes, 1):
        P('     item%d @0x%08x  push %s' % (k, i.address, i.op_str))
    P('     full arg window: %s' % ['%s %s' % (i.mnemonic, i.op_str) for i in args])

hdr('C10b  code refs to locale table base variants')
for pat in ('0x87c480', '0x87c484', '0x87c488', '0x87c48c', '0xb78298', '0xb78520'):
    hits = []
    a = TLO
    while a < THI:
        o = r2o(a); chunk = RAW[o:o + 65536]; last = a
        for (addr, size, mn, ops) in md_l.disasm_lite(chunk, a):
            last = addr + size
            if pat in ops: hits.append((addr, mn + ' ' + ops))
        a = last if last > a else a + 1
    P('[%s] refs=%d' % (pat, len(hits)))
    for x in hits[:40]: P('   0x%08x  %s' % x)

hdr('C8b  detail-verified access flags for slot refs')
for va in (0x7d974f, 0x7d9793, 0x7d10ea, 0x7d110e, 0x7d112e, 0x7d114d, 0x7cde1c, 0x7cde4f, 0x7d6aab, 0x7d6ace, 0x7d6b54):
    o = r2o(va)
    for i in md_d2.disasm(RAW[o:o + 15], va):
        P('   0x%08x  %-22s %-34s W_mem=%s' % (i.address, i.mnemonic, i.op_str, is_write(va)))
        break
hdr('C14c callers of mbcp_init 0x7d36d5 (raw E8 scan)')
P('callers of 0x7d36d5: %s (count=%d)' % (['0x%x' % x for x in raw_e8(0x7d36d5)], len(raw_e8(0x7d36d5))))

hdr('C11b stub bytes')
for cb in (0x7ce046, 0x7d6ce7):
    o = r2o(cb)
    P('0x%x first 8 bytes = %s' % (cb, RAW[o:o + 8].hex()))
for cb in (0x7d6aa2, 0x7d6830, 0x7d6624, 0x7d60b5):
    o = r2o(cb)
    P('0x%x first 8 bytes = %s (non-empty=%s)' % (cb, RAW[o:o + 8].hex(), RAW[o:o + 2] != b'\x33\xc0'))

hdr('C10c table raw dwords 0x87c480..0x87c4c8')
P(' '.join('%08x' % dw(0x87c480 + 4 * k) for k in range(20)))

hdr('C14d pairwise arg diff 0x7d3793 vs 0x7d37bb (push order 1..8)')
def pargs(call):
    a = call - 0x90; seq = []
    while a < call:
        i = dec(a)
        if i is None: a += 1; continue
        if a + i.size > call: break
        seq.append(i); a += i.size
    bi = 0
    for k, i in enumerate(seq):
        if i.mnemonic in BR: bi = k
    return [i for i in seq[bi + 1:] if i.mnemonic == 'push']
pa, pb = pargs(0x7d3793), pargs(0x7d37bb)
P('counts %d vs %d' % (len(pa), len(pb)))
diff = []
for k in range(max(len(pa), len(pb))):
    x = ('0x%x %s' % (pa[k].address, pa[k].op_str)) if k < len(pa) else None
    y = ('0x%x %s' % (pb[k].address, pb[k].op_str)) if k < len(pb) else None
    same = (x and y and pa[k].op_str == pb[k].op_str)
    P('   item%d A:%-28s B:%-28s %s' % (k + 1, x, y, 'SAME' if same else 'DIFF'))
    if not same: diff.append(k + 1)
P('differing push-order positions = %s' % diff)

hdr('C9b  indirect (pointer-mediated) writers of the locale slots')
IMMADDR = []
a = TLO
while a < THI:
    o = r2o(a); chunk = RAW[o:o + 65536]; last = a
    for (addr, size, mn, ops) in md_l.disasm_lite(chunk, a):
        last = addr + size
        if '[' not in ops and ('0xb782b0' in ops or '0xb782a0' in ops):
            IMMADDR.append((addr, mn + ' ' + ops))
    a = last if last > a else a + 1
P('immediate-address (non-bracketed) refs to 0xb782b0 / 0xb782a0: %d' % len(IMMADDR))
for x in IMMADDR: P('   0x%08x  %s' % x)
P('-> every such ref hands a POINTER to the slot to some callee; follow each callee for write-through.')
wcal = walk(0x7daf28, cap=600)
P('0x7daf28 bounded CFG insns=%d' % len(wcal['order']))
for t in (0x7dafee, 0x7db010, 0x7db013, 0x7db04f, 0x7dafbd):
    i = wcal['seen'].get(t)
    P('   reachable 0x%x = %s   %s' % (t, t in wcal['seen'], ('%s %s' % (i.mnemonic, i.op_str)) if i else ''))
P('   arg mapping at call 0x7d6ada (cdecl, last push = arg1):')
aa = 0x7d6ac5
while aa < 0x7d6ada:
    i = dec(aa)
    if i is None: break
    P('      0x%08x  %-14s %s' % (i.address, i.mnemonic, i.op_str)); aa += i.size

hdr('X1  linear-vs-CFG reconciliation (independent second measurement)')
def lin(entry, end):
    a = entry; out = []
    while a < end:
        i = dec(a)
        if i is None: break
        out.append(i); a += i.size
    return out
for (entry, w) in ((0x7d9729, w1), (0x7d10c2, w2), (0x7d6aa2, w3)):
    end = w['order'][-1] + w['seen'][w['order'][-1]].size
    li = lin(entry, end)
    gap = [i.address for i in li if i.address not in w['seen']]
    P('entry 0x%x: linear[0x%x..0x%x)=%d insns / %d B ; CFG=%d insns / %d B ; linear-insns-not-in-CFG=%d %s'
      % (entry, entry, end, len(li), sum(i.size for i in li), len(w['order']),
         sum(w['seen'][a].size for a in w['order']), len(gap), ['0x%x' % x for x in gap]))

hdr('VERDICT (measured vs card)')
def ck(tag, claim, meas, ok):
    P('%s %-6s claim=%s  measured=%s' % (tag, 'TRUE' if ok else 'FALSE', claim, meas))

ck('C1', '117 insns / 318 B / 1 ret@0x7d9871',
   '%d insns / %d B / %d ret %s' % (len(ins1), byt1, len(rets1), ['0x%x' % r[0] for r in rets1]),
   len(ins1) == 117 and byt1 == 318 and len(rets1) == 1 and rets1[0][0] == 0x7d9871)

exp2 = [(0x7d9768, 'GetStringTypeW'), (0x7d9782, 'GetStringTypeA'), (0x7d97b6, 'GetStringTypeA'),
        (0x7d97ee, 'MultiByteToWideChar'), (0x7d9844, 'MultiByteToWideChar'), (0x7d9856, 'GetStringTypeW')]
got2 = [(a, (n or '').split('.')[-1]) for (a, _, n) in iat1]
ck('C2', str([(hex(a), n) for a, n in exp2]), str([(hex(a), n) for a, n in got2]), got2 == exp2)

e8set1 = set(t for (_, t) in e81)
ck('C3', 'E8 targets {0x7ca650,0x7d75e0}; probe+memset3',
   'targets %s ; 0x7ca650 has cmp eax,0x1000 = %s ; 0x7d75e0 reads byte [esp+8] = %s'
   % (['0x%x' % t for t in sorted(e8set1)],
      any(i.mnemonic == 'cmp' and i.op_str == 'eax, 0x1000' for i in ia),
      any('[esp + 8]' in i.op_str and 'byte' in i.op_str for i in ib)),
   e8set1 == {0x7ca650, 0x7d75e0} and any(i.mnemonic == 'cmp' and i.op_str == 'eax, 0x1000' for i in ia)
   and any('[esp + 8]' in i.op_str and 'byte' in i.op_str for i in ib))

cl4 = sorted(CALLT[0x7d9729])
ck('C4', 'callers {0x7d136f,0x7d376f,0x7d6bb9}; no LE dword 0x7d9729; E8->0x7d972b = 0',
   'callers %s ; raw LE dword hits=%d ; E8->0x7d972b=%d'
   % (['0x%x' % x for x in cl4], len(raw_le_scan(0x7d9729)), len(raw_e8(0x7d972b))),
   cl4 == [0x7d136f, 0x7d376f, 0x7d6bb9] and len(raw_le_scan(0x7d9729)) == 0 and len(raw_e8(0x7d972b)) == 0)

ck('C5', '177 insns / 511 B / 1 ret@0x7d1263',
   '%d insns / %d B / %d ret %s' % (len(ins2), byt2, len(rets2), ['0x%x' % r[0] for r in rets2]),
   len(ins2) == 177 and byt2 == 511 and len(rets2) == 1 and rets2[0][0] == 0x7d1263)

exp6 = [(0x7d1104, 'LCMapStringW'), (0x7d1120, 'LCMapStringA'), (0x7d1169, 'LCMapStringA'),
        (0x7d11a1, 'MultiByteToWideChar'), (0x7d11f9, 'MultiByteToWideChar'),
        (0x7d120f, 'LCMapStringW'), (0x7d1242, 'LCMapStringW'), (0x7d12aa, 'LCMapStringW'),
        (0x7d12cf, 'WideCharToMultiByte')]
got6 = [(a, (n or '').split('.')[-1]) for (a, _, n) in iat2]
ck('C6', str([(hex(a), n) for a, n in exp6]), str([(hex(a), n) for a, n in got6]), got6 == exp6)

cl7 = sorted(CALLT[0x7d10c2]); e8set2 = set(t for (_, t) in e82)
ck('C7', 'callers 6 listed; E8 targets {0x7ca650,0x7d12e6}; 0x7d12e6 rets 0x7d130d,0x7d1310',
   'callers %s ; targets %s ; 0x7d12e6 rets %s'
   % (['0x%x' % x for x in cl7], ['0x%x' % t for t in sorted(e8set2)], ['0x%x' % r[0] for r in rc]),
   cl7 == [0x7c98e7, 0x7cb106, 0x7d3793, 0x7d37bb, 0x7dd089, 0x7dd0b7]
   and e8set2 == {0x7ca650, 0x7d12e6} and [r[0] for r in rc] == [0x7d130d, 0x7d1310])

def split(k):
    return ([x[0] for x in REFH[k] if x[2] is True], [x[0] for x in REFH[k] if x[2] is not True])
w568, r568 = split('0xb78568'); w2cc, r2cc = split('0xb782cc')
ck('C8', '[b78568] W=1@0x7d9793 R=1@0x7d974f; [b782cc] W=2@0x7d110e,0x7d112e R incl 0x7d10ea,0x7d114d',
   '[b78568] W=%s R=%s ; [b782cc] W=%s R=%s'
   % (['0x%x' % x for x in w568], ['0x%x' % x for x in r568], ['0x%x' % x for x in w2cc], ['0x%x' % x for x in r2cc]),
   w568 == [0x7d9793] and r568 == [0x7d974f] and w2cc == [0x7d110e, 0x7d112e]
   and 0x7d10ea in r2cc and 0x7d114d in r2cc)

wb0, rb0 = split('0xb782b0'); wa0, ra0 = split('0xb782a0')
ck('C9', '[b782b0] W=2(0x7cde1c,0x7cde4f); [b782a0] W=0',
   '[b782b0] W=%s (%d refs) ; [b782a0] W=%s (%d refs)'
   % (['0x%x' % x for x in wb0], len(REFH['0xb782b0']), ['0x%x' % x for x in wa0], len(REFH['0xb782a0'])),
   wb0 == [0x7cde1c, 0x7cde4f] and wa0 == [])

rows = []
for k in range(6):
    r = 0x87c480 + 12 * k
    rows.append((cstr_at(dw(r)), dw(r + 4), dw(r + 8)))
exp10 = [('LC_ALL', 0, 0x7ce046), ('LC_COLLATE', 0x87c370, 0x7d6ce7), ('LC_CTYPE', 0x87c370, 0x7d6aa2),
         ('LC_MONETARY', 0x87c370, 0x7d6830), ('LC_NUMERIC', 0x87c370, 0x7d6624), ('LC_TIME', 0x87c370, 0x7d60b5)]
ck('C10', 'base 0x87c480; 6 rec x 3 dword; names/cur/cb as listed', '%s' % [(n, hex(c), hex(b)) for (n, c, b) in rows],
   rows == exp10)

stub = {}
for cb in (0x7ce046, 0x7d6ce7, 0x7d6aa2, 0x7d6830, 0x7d6624, 0x7d60b5):
    o = r2o(cb); stub[cb] = RAW[o:o + 3] == b'\x33\xc0\xc3'
ck('C11', '0x7ce046 & 0x7d6ce7 stubs; other 4 non-empty', '%s' % {hex(k): v for k, v in stub.items()},
   stub[0x7ce046] and stub[0x7d6ce7] and not any(stub[c] for c in (0x7d6aa2, 0x7d6830, 0x7d6624, 0x7d60b5)))

i0 = {i.address: i for i in lin(0x7cddac, 0x7cddbc)}
ck('C12', '0x7cddac lea esi,[edi+edi*2] then shl esi,2 (=edi*12); 0x7cdd5a cmp edi,2->[b782b0], cmp edi,1->[b782b4]',
   '0x%x: %s %s ; 0x%x: %s %s ; [b782b0] W@%s [b782b4] W@%s'
   % (0x7cddac, i0[0x7cddac].mnemonic, i0[0x7cddac].op_str, 0x7cddb6, i0[0x7cddb6].mnemonic, i0[0x7cddb6].op_str,
      ['0x%x' % x for x in wb0], ['0x%x' % x for x in split('0xb782b4')[0]]),
   0x7cddac in i0 and 'edi + edi*2' in i0[0x7cddac].op_str and i0[0x7cddb6].op_str == 'esi, 2'
   and wb0 == [0x7cde1c, 0x7cde4f] and split('0xb782b4')[0] == [0x7cde26])

e83s = set(t for (_, t) in e83)
ck('C13', '197 insns / 581 B / 1 ret@0x7d6ce6; E8 has 0x7d6ada->0x7daf28, 0x7d6bb9->0x7d9729, 0x7d6bea->0x7da0f1; GetCPInfo@0x7d6b5a arg [b782b0]',
   '%d insns / %d B / ret %s ; triplet %s ; GetCPInfo %s'
   % (len(ins3), byt3, ['0x%x' % r[0] for r in rets3],
      [(0x7d6ada, 0x7daf28) in e83, (0x7d6bb9, 0x7d9729) in e83, (0x7d6bea, 0x7da0f1) in e83],
      [(hex(a), n) for (a, _, n) in iat3]),
   len(ins3) == 197 and byt3 == 581 and [r[0] for r in rets3] == [0x7d6ce6]
   and (0x7d6ada, 0x7daf28) in e83 and (0x7d6bb9, 0x7d9729) in e83 and (0x7d6bea, 0x7da0f1) in e83
   and [a for (a, _, _) in iat3] == [0x7d6b5a])

pa = pargs(0x7d376f); pb2 = pargs(0x7d3793); pc2 = pargs(0x7d37bb)
ck('C14', '0x7d376f 7 items ->0x7d9729; 0x7d3793/0x7d37bb 8 items ->0x7d10c2, differ only item7 (esi vs 0x200)',
   'counts %d/%d/%d ; calls %s/%s/%s ; A27=%s ; mbcp_init callers=%d'
   % (len(pa), len(pb2), len(pc2), hex(0x7d9729), hex(0x7d10c2), hex(0x7d10c2),
      [i.op_str for i in pa], len(raw_e8(0x7d36d5))),
   len(pa) == 7 and len(pb2) == 8 and len(pc2) == 8
   and [i.op_str for i in pa] == ['0', 'dword ptr [0xb78a64]', 'dword ptr [0xb78840]', 'eax', 'esi', 'eax', '1']
   and [i.op_str for i in pb2][6] == 'esi' and [i.op_str for i in pc2][6] == '0x200'
   and [i.op_str for i in pb2][:6] == [i.op_str for i in pc2][:6]
   and [i.op_str for i in pb2][7] == [i.op_str for i in pc2][7] == 'dword ptr [0xb78a64]')

print('\nDONE')
