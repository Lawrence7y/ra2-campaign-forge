#!/usr/bin/env python3
# R255-A1 只读复核脚本：重算 A1-A9 + 负控。只读，不写任何文件。
# 用法: cd <repo> && python3 lead/next_re_20261117_r14/R255_A1_AUDIT/recompute.py
import struct, json, random, hashlib
from collections import Counter
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

EXE = "ra2bench/gamemd.exe"
EXT = "_r253_r17/m/extent.json"

d = open(EXE, 'rb').read()
e = struct.unpack_from('<I', d, 0x3c)[0]
nsec = struct.unpack_from('<H', d, e + 6)[0]
szopt = struct.unpack_from('<H', d, e + 20)[0]
opt = e + 24
IMG = struct.unpack_from('<I', d, opt + 28)[0]
ndd = struct.unpack_from('<I', d, opt + 92)[0]
dd = [struct.unpack_from('<II', d, opt + 96 + 8 * i) for i in range(ndd)]
secs = []
for i in range(nsec):
    o = opt + szopt + 40 * i
    nm = d[o:o + 8].rstrip(b'\0').decode('latin1')
    vs, va, rs, ro = struct.unpack_from('<IIII', d, o + 8)
    secs.append(dict(n=nm, rva=va, vs=vs, rs=rs, ro=ro))

def sec_of(rva):
    for s in secs:
        if s['rva'] <= rva < s['rva'] + s['rs']:
            return s

def foff(rva):
    s = sec_of(rva)
    return None if not s else s['ro'] + (rva - s['rva'])

def rdw(rva):
    o = foff(rva)
    return None if o is None or o + 4 > len(d) else struct.unpack_from('<I', d, o)[0]

TVA, TSZ = 0x401000, 0x3df38d
istext = lambda v: v is not None and TVA <= v < TVA + TSZ
toR = lambda v: None if v is None else (v - IMG if v >= IMG else v)

def tdname(tdv):
    if tdv is None:
        return None
    o = foff(toR(tdv) + 8)
    if o is None:
        return None
    b = d[o:o + 96]
    z = b.find(b'\0')
    return b[:z].decode('latin1', 'replace')

def nslots(v):
    n = 0
    while n < 20000:
        if not istext(rdw(v - IMG + 4 * n)):
            return n
        n += 1
    return n

print("=" * 78)
print("INPUT  %s sha256=%s (%d B)" % (EXE, hashlib.sha256(d).hexdigest(), len(d)))
print("INPUT  %s sha256=%s" % (EXT, hashlib.sha256(open(EXT, 'rb').read()).hexdigest()))
print("IMG=%#x NSEC=%d NDIR=%d" % (IMG, nsec, ndd))
for s in secs:
    print("  %-8s VA=%#010x VS=%#09x RS=%#09x RO=%#09x" % (s['n'], IMG + s['rva'], s['vs'], s['rs'], s['ro']))
print("  DD[12] IAT rva=%#x size=%d" % dd[12])

V = [int(x, 16) if isinstance(x, str) else x for x in json.load(open(EXT))['lawA']]
SL = [nslots(v) for v in V]
print("TABLES=%d SLOTS=%d" % (len(V), sum(SL)))

tabs = []
for v, ns in zip(V, SL):
    t = dict(va=v, n=ns)
    t['col'] = rdw(v - IMG - 4)
    cr = toR(t['col'])
    t['crva'] = cr
    for k, off in (('sig', 0), ('voff', 4), ('cdoff', 8), ('td', 0xC), ('chd', 0x10)):
        t[k] = rdw(cr + off) if cr is not None else None
    ch = toR(t['chd'])
    t['chrva'] = ch
    t['chsig'] = rdw(ch) if ch is not None else None
    t['nbase'] = rdw(ch + 8) if ch is not None else None
    bca = toR(rdw(ch + 0xC)) if ch is not None else None
    t['bca'] = bca
    bcds = []
    for i in range(min(t['nbase'] or 0, 256)):
        if bca is None:
            break
        ent = rdw(bca + 4 * i)
        if ent is None:
            break
        er = toR(ent)
        bcds.append(dict(ent=ent, er=er, td=rdw(er), ncb=rdw(er + 4),
                         mdisp=rdw(er + 8), pdisp=rdw(er + 0xC), vdisp=rdw(er + 0x10)))
    t['bcds'] = bcds
    tabs.append(t)

MS = {t['va']: [b['mdisp'] for b in t['bcds']] for t in tabs}

print("=" * 78)
print("[A1] Layout")
print("  COL+0 dist=%s  COL+8 dist=%s" % (Counter(t['sig'] for t in tabs).most_common(2),
                                          Counter(t['cdoff'] for t in tabs).most_common(2)))
allb = [b for t in tabs for b in t['bcds']]

def name_at_va(v):
    """v 当作 TD：v+8 起应是 .?A.?U 名字串"""
    if v is None:
        return None
    o = foff(toR(v) + 8)
    if o is None or o + 3 > len(d):
        return None
    return d[o:o + 3]

# 三条解释路径各自的命中数
# A: 数组元素直接当 TypeDescriptor
pathA = sum(1 for b in allb if name_at_va(b['ent']) in (b'.?A', b'.?U'))
# B: 数组元素 = BCD 指针，BCD+0 = TD 指针（MSVC 真实布局）
pathB = sum(1 for b in allb if name_at_va(rdw(b['er'])) in (b'.?A', b'.?U'))
# C: 数组元素 = 指向指针的指针（在 B 之上再解一层）
def depth2(ent):
    w1 = rdw(toR(ent))
    if w1 is None:
        return None
    return rdw(toR(w1))
pathC = sum(1 for b in allb if name_at_va(depth2(b['ent'])) in (b'.?A', b'.?U'))
print("  bcd_entries=%d" % len(allb))
print("  pathA: element AS TypeDescriptor        -> ok=%d/%d" % (pathA, len(allb)))
print("  pathB: element=BCD ptr, BCD+0=TD ptr    -> ok=%d/%d  <== MSVC 真实布局" % (pathB, len(allb)))
print("  pathC: extra deref (ptr-to-ptr)         -> ok=%d/%d" % (pathC, len(allb)))
print("  ncb dist=%s" % Counter(b['ncb'] for b in allb).most_common(5))
print("  vdisp set=%s  pdisp set=%s" % (set(b['vdisp'] for b in allb), set(b['pdisp'] for b in allb)))
print("  td segment dist=%s" % Counter(sec_of(b['td'] - IMG)['n'] for b in allb))

print("[A2] COL+4 in own CHD's mdisp set")
hit = sum(1 for t in tabs if t['voff'] in MS[t['va']])
print("  hit=%d/%d violations=%d" % (hit, len(tabs), len(tabs) - hit))

print("[A3] BCD[0]")
print("  mdisp dist=%s  pdisp dist=%s" % (Counter(t['bcds'][0]['mdisp'] for t in tabs).most_common(3),
                                           Counter(t['bcds'][0]['pdisp'] for t in tabs).most_common(3)))

nz = [t for t in tabs if t['voff'] != 0]
print("[A4] voff!=0 n=%d" % len(nz))
print("  anyhit=%d  index0_hits=%d" % (sum(1 for t in nz if t['voff'] in MS[t['va']]),
                                       sum(1 for t in nz if t['voff'] in MS[t['va']] and MS[t['va']].index(t['voff']) == 0)))
print("  tables with BCD[0].mdisp!=0 = %d  <- A4 的恒真来源" % sum(1 for t in tabs if t['bcds'][0]['mdisp'] != 0))

print("[A5] voff value set")
vc = Counter(t['voff'] for t in tabs)
print("  distinct=%d  %s  sum=%d" % (len(vc), dict(sorted(vc.items())), sum(vc.values())))
print("  voff>4096: %s" % {hex(k): v for k, v in vc.items() if k > 4096})

print("[A6] voff=21784 tables")
for t in tabs:
    if t['voff'] == 21784:
        m = [b for b in t['bcds'] if b['mdisp'] == 21784]
        print("  %#x slots=%d slot0=%#x class=%s matched_TD=%s ncb=%#x pdisp=%#x chd=%#x nbase=%d" % (
            t['va'], t['n'], rdw(t['va'] - IMG), tdname(t['td']),
            tdname(m[0]['td']) if m else None, m[0]['ncb'] if m else 0,
            m[0]['pdisp'] if m else 0, t['chrva'], t['nbase']))
chimap = {t['chrva']: [x['va'] for x in tabs if x['chrva'] == t['chrva']] for t in tabs}
for v in (0x7e195c, 0x7edfac, 0x7f108c):
    t = [x for x in tabs if x['va'] == v][0]
    mates = [x for x in chimap[t['chrva']] if x != v]
    print("  %#x family CHD=%#x mates=%s" % (v, t['chrva'], [hex(x) + "(voff=%d,n=%d)" % (
        [y for y in tabs if y['va'] == x][0]['voff'], [y for y in tabs if y['va'] == x][0]['n']) for x in mates]))

print("[A7] store sites: c7 <modrm> 18 55 00 00 <imm32>")
i = -1
found = []
while True:
    i = d.find(b'\x18\x55\x00\x00', i + 1)
    if i < 0:
        break
    if i >= 2 and d[i - 2] == 0xc7:
        va = TVA + (i - 2) - secs[0]['ro']
        found.append((va, struct.unpack_from('<I', d, i + 4)[0]))
print("  count=%d" % len(found))
for va, imm in found:
    print("    %#x imm=%#x (in lawA=%s, voff=%s, class=%s)" % (
        va, imm, imm in MS,
        [t['voff'] for t in tabs if t['va'] == imm][0] if imm in MS else '-',
        tdname([t for t in tabs if t['va'] == imm][0]['td']) if imm in MS else '-'))

print("=" * 78)
print("[A8] IAT block vs copy at 0x80f220")
ia, isz = dd[12]
blk = d[foff(ia):foff(ia) + isz]
cp = 0x80f220
cpy = d[foff(cp - IMG):foff(cp - IMG) + isz]
print("  identical=%s sha=%s/%s" % (blk == cpy, hashlib.sha256(blk).hexdigest()[:24], hashlib.sha256(cpy).hexdigest()[:24]))
occ = []
i = -1
while True:
    i = d.find(blk, i + 1)
    if i < 0:
        break
    occ.append(hex(TVA + i - secs[0]['ro']))
print("  occurrences of block in file: %s" % occ)

txt = [s for s in secs if s['n'] == '.text'][0]
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def operand_refs(lo, hi, chunk=4 * 1024 * 1024):
    hits = []
    off, va, end, nin = txt['ro'], IMG + txt['rva'], txt['ro'] + txt['rs'], 0
    while off < end:
        for ins in md.disasm(d[off:off + chunk], va):
            nin += 1
            for op in ins.operands:
                if op.type == X86_OP_IMM and lo <= op.imm < hi:
                    hits.append((ins.address, ins.mnemonic, ins.op_str, hex(op.imm)))
                elif op.type == X86_OP_MEM and lo <= op.mem.disp < hi:
                    hits.append((ins.address, ins.mnemonic, ins.op_str, hex(op.mem.disp)))
        off += chunk
        va += chunk
    return hits, nin

h_cp, nin = operand_refs(cp, cp + isz)
h_ia, _ = operand_refs(IMG + ia, IMG + ia + isz)
print("  decoded instructions=%d" % nin)
print("  operand refs into COPY [%#x,%#x) = %d %s" % (cp, cp + isz, len(h_cp), h_cp[:5]))
print("  operand refs into IAT  [%#x,%#x) = %d (control) %s" % (IMG + ia, IMG + ia + isz, len(h_ia), h_ia[:3]))

print("[A9] runs of .text ptrs inside copy block")
def runs_in(lo, sz, minlen=1):
    res, i = [], lo
    while i < lo + sz:
        j, n = i, 0
        while j < lo + sz and istext(rdw(j)):
            n += 1
            j += 4
        if n >= minlen:
            res.append((IMG + i, n))
        i = j + 4 if n else i + 4
    return res
r = runs_in(cp - IMG, isz)
print("  n_runs=%d ptr_total=%d" % (len(r), sum(n for _, n in r)))
for v, n in r:
    print("    %#x len=%d bytes=%d text_refs=%s" % (v, n, n * 4,
          sum(1 for x in h_cp if x[3] == hex(v)) or 'NONE'))
print("  same judgement on real IAT -> n_runs=%d ptr_total=%d" % (
    len(runs_in(ia, isz)), sum(n for _, n in runs_in(ia, isz))))

print("[A5b] family structure")
fam = {}
for t in tabs:
    fam.setdefault(t['chrva'], []).append(t)
single = [g for g in fam.values() if len(g) == 1]
multi = [g for g in fam.values() if len(g) > 1]
print("  families=%d single=%d multi=%d" % (len(fam), len(single), len(multi)))
print("  voff==0 tables=%d (single-member %d + multi one-each %d)" % (
    sum(1 for t in tabs if t['voff'] == 0),
    sum(1 for g in single if g[0]['voff'] == 0),
    sum(1 for g in multi if sum(1 for t in g if t['voff'] == 0) == 1)))
print("  multi families with exactly one voff==0: %d/%d" % (
    sum(1 for g in multi if sum(1 for t in g if t['voff'] == 0) == 1), len(multi)))
print("  multi families with pairwise-distinct nonzero voff: %d/%d" % (
    sum(1 for g in multi if len(set(t['voff'] for t in g if t['voff'])) == sum(1 for t in g if t['voff'])), len(multi)))

print("=" * 78)
print("[NEG-A2] substitute COL+4 with other quantities")
def a2(vals):
    return sum(1 for t, v in zip(tabs, vals) if v in MS[t['va']])
base = [t['voff'] for t in tabs]
sib = []
for t in tabs:
    f = [x for x in fam[t['chrva']] if x['va'] != t['va']]
    sib.append(f[0]['voff'] if f else t['voff'])
rows = [("COL+4 baseline", base), ("COL+0", [rdw(t['crva']) for t in tabs]),
        ("COL+8", [rdw(t['crva'] + 8) for t in tabs]), ("COL+0xC", [rdw(t['crva'] + 0xC) for t in tabs]),
        ("COL+0x10", [rdw(t['crva'] + 0x10) for t in tabs]), ("voff+4", [v + 4 for v in base]),
        ("voff-4", [v - 4 for v in base]), ("voff*2", [v * 2 for v in base]),
        ("sibling-family voff", sib)]
random.seed(99)
for k in range(3):
    rows.append(("random-other-table #%d" % k, random.sample(base, len(base))))
for lbl, arr in rows:
    h = a2(arr)
    print("  %-24s = %4d/%d  %6.2f%%" % (lbl, h, len(tabs), 100.0 * h / len(tabs)))

print("[NEG-A4] voff!=0 subset")
def a4(pairs):
    return (sum(1 for va, v in pairs if v in MS[va]),
            sum(1 for va, v in pairs if v in MS[va] and MS[va].index(v) == 0))
p4 = [(t['va'], t['voff']) for t in nz]
random.seed(11)
pools = [v for v in base if v != 0]
for lbl, arr in [("baseline", p4), ("voff+4", [(va, v + 4) for va, v in p4]),
                 ("voff-4", [(va, v - 4) for va, v in p4]), ("-voff", [(va, -v) for va, v in p4])]:
    a, z = a4(arr)
    print("  %-12s anyhit=%d idx0=%d /%d" % (lbl, a, z, len(p4)))
for k in range(3):
    a, z = a4([(va, random.choice(pools)) for va, _ in p4])
    print("  random #%d    anyhit=%d idx0=%d /%d" % (k, a, z, len(p4)))
print("=" * 78)
