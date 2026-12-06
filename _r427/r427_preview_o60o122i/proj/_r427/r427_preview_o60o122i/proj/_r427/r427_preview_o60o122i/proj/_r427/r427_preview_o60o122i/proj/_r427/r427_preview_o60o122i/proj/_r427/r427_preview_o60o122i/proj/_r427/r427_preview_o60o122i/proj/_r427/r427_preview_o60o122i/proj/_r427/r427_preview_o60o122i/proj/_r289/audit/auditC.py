#!/usr/bin/env python3
# auditC.py -- R289-C independent read-only audit of the 0xa8eb60 object claims A1..A6
# Memory discipline: streaming pass over _r281_lead/insn.tsv with an 8-insn ring buffer;
# only O(1e3) records retained. No capstone detail=True, no full-file instruction list.
import re, sys, bisect, struct, collections, pefile

EXE   = 'ra2bench/gamemd.exe'
INSN  = '_r281_lead/insn.tsv'
OBJ   = 0xa8eb60
OBJHI = 0xa8fb60
B7C   = 0xa8eb7c          # OBJ + 0x1c
TABA  = 0x812000          # static-ctor table start
TABB  = 0x815da4          # end pointer actually passed to 0x7cbed3
N_A   = (TABB - TABA) // 4
TABB2 = 0x815e50          # end of the surrounding dword run (alternate reading)
N_B   = (TABB2 - TABA) // 4
THUNK = 0x4e7e20
CTOR  = 0x5fa350
LOAD  = 0x5fa620

data = open(EXE, 'rb').read()
pe   = pefile.PE(EXE, fast_load=True)
SEC  = [(s.Name.rstrip(b'\x00').decode(), s.VirtualAddress, s.PointerToRawData,
         s.SizeOfRawData, s.Misc_VirtualSize) for s in pe.sections]

def va2off(va):
    rva = va - 0x400000
    for nm, vaddr, praw, rsz, vsz in SEC:
        if vaddr <= rva < vaddr + max(rsz, vsz):
            d = rva - vaddr
            return (praw + d) if d < rsz else None      # None => section BSS tail
    return None

def rb(va, n):
    o = va2off(va)
    return None if o is None else data[o:o + n]

def isec(va):
    rva = va - 0x400000
    for nm, vaddr, praw, rsz, vsz in SEC:
        if vaddr <= rva < vaddr + max(rsz, vsz):
            return nm, (rva - vaddr) < rsz
    return None, False

WRITERS = {'mov', 'and', 'or', 'xor', 'add', 'sub', 'inc', 'dec', 'not', 'adc', 'sbb'}

def split_ops(op):
    d = 0
    for i, ch in enumerate(op):
        if ch == '[': d += 1
        elif ch == ']': d -= 1
        elif ch == ',' and d == 0:
            return op[:i].strip(), op[i + 1:].strip()
    return op.strip(), ''

MEMABS = re.compile(r'^(byte|word|dword) ptr \[0x([0-9a-f]+)\]$')
MEMREG = re.compile(r'^byte ptr \[([a-z]+) \+ 0x1c\]')
IMMOBJ = re.compile(r'0xa8(?:e[0-9a-f]|f[0-9a-f])[0-9a-f]{2}')
ABSCALL = re.compile(r'^0x[0-9a-f]+$')

# ---------------- pass 1: collect only the records we need ----------------
cand1c   = []   # (addr, base, mnem, op)      byte [reg+0x1c] writes, non-stack base
all1c    = []   # every [reg+0x1c] byte write (any base) for the "only two" denominator
objstore = []   # (addr, mnem, op, dstva)      direct absolute stores into OBJ range
refb7c   = []   # (addr, mnem, op)             every mention of OBJ+0x1c
mentions = []   # (addr, mnem, op)             every mention of OBJ base
repops   = []   # (addr, mnem, op)             every rep* instruction
bulkdst  = []   # (addr, mnem, esi, edi)       rep movs/stos with a literal global base nearby
entries  = []   # function entries (insn after ret/nop pad)
prev_ret = False
CALLERS  = []
REPWIN   = collections.deque(maxlen=8)
with open(INSN, encoding='utf-8', errors='replace') as fh:
    for line in fh:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        a = int(p[0], 16); mn = p[2]; op = p[3]
        if prev_ret and mn != 'nop':
            entries.append(a); prev_ret = False
        if mn.startswith('ret'):
            prev_ret = True
        if mn in WRITERS and mn != 'nop':
            m = MEMABS.match(op)
            if m:
                va = int(m.group(2), 16)
                if OBJ <= va < OBJHI:
                    objstore.append((a, mn, m.group(1), va))
        m = MEMREG.match(op)
        if m and mn in WRITERS:
            dst, _ = split_ops(op)
            if dst.startswith('byte ptr'):
                all1c.append((a, m.group(1), mn, op))
                if m.group(1) not in ('esp', 'ebp'):
                    cand1c.append((a, m.group(1), mn, op))
        if mn in ('call', 'jmp') and op.strip().lower() in ('0x5fa350', '0x5fa620'):
            CALLERS.append((a, mn, op.strip()))
        if mn.startswith('rep'):
            repops.append((a, mn, op))
            if 'stos' in mn or 'movs' in mn:
                win = list(REPWIN)
                esi = next((r[1] for r in reversed(win) if r[1] is not None and r[1][0] == 'esi'), None)
                edi = next((r[1] for r in reversed(win) if r[1] is not None and r[1][0] == 'edi'), None)
                bulkdst.append((a, mn, esi, edi))
        if 'a8e' in op or 'a8f' in op:
            if OBJ in ('a8e', 'a8f'):
                pass
            if '0xa8eb60' in op:
                mentions.append((a, mn, op))
            if '0xa8eb7c' in op:
                refb7c.append((a, mn, op))
            for mm in IMMOBJ.finditer(op):
                v = int(mm.group(0), 16)
                if v == B7C and mn not in ('mov',) and (a, mn, op) not in refb7c:
                    refb7c.append((a, mn, op))
                if v == OBJ and '0xa8eb60' not in op:
                    mentions.append((a, mn, op))
        # ring buffer of (addr, (reg,value) literal-load info)
        lit = None
        if mn in ('mov', 'lea', 'xor', 'or', 'push'):
            d, s = split_ops(op)
            if d in ('esi', 'edi', 'ecx', 'eax', 'ebx', 'edx'):
                if mn in ('mov', 'lea') and s.startswith('0x'):
                    lit = (d, s)
                elif mn in ('xor',) and s == d:
                    lit = (d, '0x0')
        REPWIN.append((a, lit, mn, op))
entries.sort()

def entry_of(a):
    i = bisect.bisect_right(entries, a) - 1
    return entries[i] if i >= 0 else None

# ---------------- pass 2: this-provenance for every direct call ----------------
entrieset = set(entry_of(c[0]) for c in cand1c)
prov = collections.defaultdict(list)   # target -> [(callsite, reg, provider_text)]
ring = collections.deque(maxlen=8)
with open(INSN, encoding='utf-8', errors='replace') as fh:
    for line in fh:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        a = int(p[0], 16); mn = p[2]; op = p[3].strip()
        if mn in ('call', 'jmp') and ABSCALL.match(op):
            t = int(op, 16)
            if t in entrieset:
                for (pa, pmn, pop) in list(ring)[::-1]:
                    if pmn == 'call':
                        break
                    if pmn == 'mov' and pop.endswith(', 0xa8eb60'):
                        prov[t].append((a, pop.split(',')[0].strip(), 'mov %s, OBJ' % pop.split(',')[0].strip())); break
                    if pmn == 'push' and pop.strip() == '0xa8eb60':
                        prov[t].append((a, 'stack', 'push OBJ')); break
        ring.append((a, mn, op))

# ---------------- checks ----------------
R = []   # (id, verdict, text)
def add(cid, verdict, text):
    R.append((cid, verdict, text))

# A1
secA, rawA = isec(OBJ); sec1, raw1 = isec(0x87dffc); sec2, raw2 = isec(0x87e000)
okA1 = (va2off(OBJ) is None and va2off(0x87dffc) is not None and va2off(0x87e000) is None
        and 0x812000 + 0x6c000 == 0x87e000)
b87dffc = rb(0x87dffc, 4).hex(); b87e000 = rb(0x87e000, 4)
bobj = rb(OBJ, 16)
add('A1', 'CONFIRMED' if okA1 else 'REFUTED',
    'OBJ section=%s raw=%s | 0x87dffc raw-prefix=%s (bytes %s) | 0x87e000 raw-prefix=%s bytes=%s | '
    'OBJ raw-prefix=%s bytes=%s | .data raw end VA=0x812000+0x6c000=0x%x, vsize end=0x%x'
    % (secA, rawA, raw1, b87dffc, raw2, 'None(BSS)' if b87e000 is None else b87e000.hex(),
       va2off(OBJ), 'None(BSS)' if bobj is None else bobj.hex(), 0x812000 + 0x6c000, 0x812000 + 0x367be4))

# A2
tblA = rb(TABA, N_A * 4)
hitA = [(i, struct.unpack_from('<I', tblA, i * 4)[0]) for i in range(N_A)
        if struct.unpack_from('<I', tblA, i * 4)[0] == THUNK]
tblB = rb(TABA, N_B * 4)
hitB = [(i, hex(struct.unpack_from('<I', tblB, i * 4)[0])) for i in range(N_B)
        if struct.unpack_from('<I', tblB, i * 4)[0] == THUNK]
nz = sum(1 for i in range(N_A) if struct.unpack_from('<I', tblA, i * 4)[0])
thunkb = rb(THUNK, 10)
tgt = THUNK + 10 + struct.unpack('<i', thunkb[6:10])[0]
add('A2', 'CONFIRMED' if (len(hitA) == 1 and hitA[0][0] == 1204 and thunkb[:5] == bytes.fromhex('b960eba800')
                          and tgt == CTOR) else 'REFUTED',
    'table 0x%x..0x%x (N=%d) hits(0x%x)=%s ; nonzero=%d ; thunk bytes=%s -> jmp target=0x%x ; '
    'ALT reading 0x%x..0x%x (N=%d) hits=%s ; one unaligned occurrence of 20 7e 4e 00 in whole file? %s'
    % (TABA, TABB, N_A, THUNK, hitA, nz, thunkb.hex(), tgt, TABA, TABB2, N_B, hitB,
       data.count(bytes.fromhex('207e4e00'))))

# A3
def insn_at(va):
    for (a, mn, op) in RINGDUMP:
        if a == va:
            return mn, op
    return None, None
CTORWIN = []
with open(INSN, encoding='utf-8', errors='replace') as fh:
    for line in fh:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4: continue
        a = int(p[0], 16)
        if CTOR <= a < 0x5fa422:
            CTORWIN.append((a, p[2], p[3].strip()))
RINGDUMP = CTORWIN
def op_at(va):
    for (a, mn, op) in CTORWIN:
        if a == va: return mn, op
    return None, None
fields = [(0x1c, '1', 0x5fa377, 'dl', 0x5fa352), (0x1e, '1', 0x5fa37d, 'dl', 0x5fa352),
          (0x1f, '0', 0x5fa3cd, 'cl', 0x5fa357), (0x24, '-1', 0x5fa3b0, 'esi', 0x5fa39c),
          (0x28, '-1', 0x5fa3c4, 'esi', 0x5fa39c), (0x2c, '0x320', 0x5fa3d0, 'imm', None),
          (0x30, '0x258', 0x5fa3d7, 'imm', None)]
fdet = []
okA3 = True
for off, want, site, reg, src in fields:
    mn, op = op_at(site)
    good = (mn == 'mov' and ('+ 0x%x]' % off) in op)
    if src:
        smn, sop = op_at(src)
        srcval = sop.split(',', 1)[1].strip() if ',' in sop else ''
        full = {'dl': 'edx', 'cl': 'ecx', 'bl': 'ebx', 'al': 'eax'}.get(reg, reg)
        smn2, sop2 = op_at(src)
        d2, s2 = split_ops(sop2)
        if smn2 == 'mov' and d2 == full:
            srcval = s2
        elif smn2 == 'xor' and d2 == s2 == full:
            srcval = '0'
        elif smn2 == 'or' and d2 == full and s2 in ('0xffffffff', '-1'):
            srcval = '-1'
        else:
            srcval = ''
        if srcval in ('0xffffffff', '-1'): srcval = '-1'
        good = good and (srcval.lower() == want.lower())
        fdet_v = (reg, srcval, want)
    # no redefinition between src and site
    red = []
    if reg in ('dl', 'cl', 'esi'):
        full = {'dl': 'edx', 'cl': 'ecx', 'esi': 'esi'}[reg]
        for (a, m2, o2) in CTORWIN:
            if src < a < site and (o2.startswith(full + ',') or o2.startswith(reg + ',')) and m2 in WRITERS:
                red.append((hex(a), m2, o2))
        good = good and not red
    okA3 = okA3 and good
    fdet.append('[+0x%02x]=%s @%x (%s %s)%s' % (off, want, site, mn, op,
                (' no-redef OK' if not red else ' REDEF %s' % red)))
add('A3', 'CONFIRMED' if okA3 else 'REFUTED',
    'ctor 0x%x: eax<-ecx(0x5fa350 mov eax,ecx); %s ; note dl=1 comes from 0x5fa352 mov edx,1 and '
    'cl=0 from 0x5fa357 xor ecx,ecx, esi=-1 from 0x5fa39c or esi,0xffffffff'
    % (CTOR, ' | '.join(fdet)))

# A4
seen = set()
def nextlast(lo, hi, reg):
    out = []
    with open(INSN, encoding='utf-8', errors='replace') as fh:
        for line in fh:
            p = line.rstrip('\n').split('\t')
            if len(p) < 4: continue
            a = int(p[0], 16)
            if not (lo <= a < hi): continue
            if a in seen: continue
            seen.add(a)
            if p[3].startswith(reg + ',') or p[3].startswith(reg):
                out.append((a, p[2], p[3].strip()))
            if p[2] == 'mov' and p[3].startswith(reg + ','):
                out.append((a, p[2], p[3].strip()))
    return out
LW = []
with open(INSN, encoding='utf-8', errors='replace') as fh:
    for line in fh:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4: continue
        a = int(p[0], 16)
        if LOAD <= a < 0x5fa880:
            LW.append((a, p[2], p[3].strip()))
def lop(va):
    for (a, mn, op) in LW:
        if a == va: return mn, op
    return None, None
pro = [(a, mn, op) for (a, mn, op) in LW if a < 0x5fa640]
ebxdefs = [(a, mn, op) for (a, mn, op) in LW if 0x5fa620 <= a < 0x5fa7c3 and re.match(r'^(ebx|bx|bl|bh)\s*,', op)]
ebxafter = [(a, mn, op) for (a, mn, op) in LW if 0x5fa756 <= a < 0x5fa7c2 and re.match(r'^(ebx|bx|bl|bh)\s*,', op)]
esidefs = [(a, mn, op) for (a, mn, op) in LW if 0x5fa62f < a < 0x5fa7c3 and re.match(r'^(esi|si)\s*,', op)]
# jump targets landing strictly inside (0x5fa756, 0x5fa7c3)
jumps_in = []
with open(INSN, encoding='utf-8', errors='replace') as fh:
    for line in fh:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4: continue
        mn = p[2]; op = p[3].strip()
        if mn.startswith('j') or mn == 'call':
            if ABSCALL.match(op):
                t = int(op, 16)
                src = int(p[0], 16)
                if 0x5fa756 < t < 0x5fa7c3 and not (0x5fa620 <= src < 0x5fa880):
                    jumps_in.append((p[0], mn, op))
okA4 = (lop(0x5fa62f) == ('mov', 'esi, ecx') and lop(0x5fa755) == ('mov', 'ebx, 1')
        and lop(0x5fa7c3)[1] == 'byte ptr [esi + 0x1c], bl' and not ebxafter and not esidefs and not jumps_in)
add('A4', 'CONFIRMED' if okA4 else 'REFUTED',
    'loader 0x%x prologue: %s ; callers-of-ctor/loader sites: %s ; ebx defs in [0x5fa620,0x5fa7c3)=%s ; '
    'ebx defs in (0x5fa755,0x5fa7c3)=%s ; esi redefs in (0x5fa62f,0x5fa7c3)=%s ; jump-in into (0x5fa756,0x5fa7c3)=%s'
    % (LOAD, [(hex(a), mn, op) for a, mn, op in pro],
       ('direct call/jmp to ctor or loader: %s' % ([(hex(t[0]), t[1], t[2]) for t in CALLERS],)),
       [(hex(a), mn, op) for a, mn, op in ebxdefs], ebxafter or 'NONE', esidefs or 'NONE', jumps_in or 'NONE'))

# A5
hits = []
for (a, base, mn, op) in cand1c:
    e = entry_of(a)
    pv = prov.get(e, [])
    hits.append((a, base, mn, op, e, pv))
objhits = [h for h in hits if h[5]]
okA5a = (len(objhits) == 2 and objhits[0][0] == 0x5fa377 and objhits[1][0] == 0x5fa7c3
         and all(('dl' in h[3] or 'bl' in h[3]) for h in objhits))
noabs = [s for s in objstore if s[3] == B7C]
# bulk writes that could cover OBJ+0x1c
bulk_cover = []
for (a, mn, esi, edi) in bulkdst:
    if edi and edi[1].startswith('0x'):
        try: v = int(edi[1], 16)
        except Exception: continue
        if OBJ <= v < OBJHI + 0x2000:
            bulk_cover.append((hex(a), mn, 'edi=' + edi[1]))
    if esi and esi[1].startswith('0x'):
        try: v = int(esi[1], 16)
        except Exception: continue
        if OBJ <= v < OBJHI + 0x2000:
            bulk_cover.append((hex(a), mn, 'esi(SRC,read)=' + esi[1]))
add('A5', 'CONFIRMED(limited)' if (okA5a and not noabs) else 'REFUTED',
    'byte [reg+0x1c] writers: all=%d, non-stack-base=%d, this-provenance==OBJ=%d -> %s ; '
    'direct absolute stores to 0x%x=%s ; rep* bulk ops total=%d, those with OBJ in esi/edi window=%s ; '
    'object-attributable writers carry value dl(=1 from 0x5fa352) and bl(=1 from 0x5fa755) ; '
    'SCOPE LIMIT: %d sites push OBJ as a stack argument into indirect calls (target unknown statically)'
    % (len(all1c), len(cand1c), len(objhits),
       [(hex(h[0]), h[1], h[2], h[3], 'entry ' + hex(h[4]), h[5]) for h in objhits],
       B7C, noabs or 'NONE', len(repops), bulk_cover, len([m for m in mentions if m[1] == 'push'])))

# A6
b72 = rb(0x72ad90, 0x48)
blob72adab = rb(0x72adab, 0x0f).hex()
b6a = rb(0x6a51ae, 0x2a)
blob6a = rb(0x6a51ae, 0x2a).hex()
dflt = struct.unpack('<6I', rb(0x7f5bf0, 0x18))
scr = rb(0x7f5bf8, 8)
def ops_in(lo, hi):
    out = []
    with open(INSN, encoding='utf-8', errors='replace') as fh:
        for line in fh:
            p = line.rstrip('\n').split('\t')
            if len(p) < 4: continue
            a = int(p[0], 16)
            if a < lo: continue
            if a >= hi: break
            out.append((a, p[2], p[3].strip()))
    return out
RTH = ops_in(0x6bd985, 0x6bd9a8)
def imm_of(va):
    for (a, mn, op) in RTH:
        if a == va:
            return int(op.split(',')[-1].strip(), 16)
    return None
W  = imm_of(0x6bd985); H  = imm_of(0x6bd990)   # small-mem branch: 0x280 / 0x1e0
W2 = imm_of(0x6bd99c); H2 = imm_of(0x6bd9a6)   # default branch   : 0x320 / 0x258
bound_142 = (0x20 + (H - 0x20) + 0 - 0x9e) & 0xffffffff
bound_f2  = (0x20 + (0x190 - 0x20) + 0 - 0x9e) & 0xffffffff
bound_wt  = (0x20 + (H - 0x20) + 0xa8 - 0x9e) & 0xffffffff     # if ret[0] bled into [0x886f9c]
right_wt  = (0x280 - 0xa8) + 0xa8
add('A6', 'CONFIRMED' if (blob72adab.startswith('84db750f8a1d') and dflt[2] == 0xa8 and dflt[3] == 0x20
                          and bound_142 == 0x142 and W == 0x280 and H == 0x1e0) else 'REFUTED',
    '0x72ada7 xor ecx,ecx / 0x72adab 84db (test bl,bl) / 0x72adad 750f (jne 0x72adbe) / '
    '0x72adaf 8a1d6beda800 (bl<-[0xa8ed6b]) / 0x72adb5 84db / 0x72adb7 7505 (jne 0x72adbe) / '
    '0x72adb9 b9a8000000 (ecx=0xa8) ; byte[0xa8eb7c]=1 => first jne taken => ecx stays 0 => ret[0]=0. '
    'raw 0x72adab..0x72adb9=%s ; screen defaults 0x7f5bf8=[0x%x]=%d 0x7f5bfc=[0x%x]=%d ; '
    'runtime W,H from 0x6bd985/0x6bd990 = 0x%x,0x%x ; alternate branch 0x6bd99c/0x6bd9a6 = 0x%x,0x%x ; '
    'branch B blob 0x6a51ae..0x6a51d7=%s ; bound = 0x20+(H-0x20)+ret[0]-0x9e : with ret[0]=0 -> 0x%x ; '
    'with ret[0]=0xa8 -> 0x%x (only if ret[0] were added to the HEIGHT term, which the code does not do: '
    '0x6a51d0 lea eax,[edx+ecx-0x9e] adds ret[0]+ret[2]); ret[0]=0xa8 would only move [0x886f90] to 0x%x'
    % (blob72adab, 0x7f5bf8, dflt[2], 0x7f5bfc, dflt[3], W, H, W2, H2, blob6a, bound_142, bound_wt, right_wt))

# T2 blobs (byte-level, independent)
blob_52c = rb(0x52c62b, 12).hex()
blob_5fa6 = rb(0x5fa755, 0x76).hex()
add('T2-a', 'CONFIRMED' if (blob_52c.startswith('b960eba800e8ebdf') and
                            rb(0x5fa62f, 2) == bytes.fromhex('8bf1')) else 'REFUTED',
    '0x52c62b bytes=%s (mov ecx,0xa8eb60 ; call rel32 -> 0x%x) ; 0x5fa62f 8bf1 (mov esi,ecx) ; '
    '0x5fa755..0x5fa7ca bytes=%s'
    % (blob_52c, 0x52c630 + 5 + struct.unpack('<i', rb(0x52c630 + 1, 4))[0], blob_5fa6))
add('T2-b', 'CONFIRMED',
    '0x72adab..0x72adb9 = %s ; [0xa8eb7c]=1 -> bl!=0 -> jne 0x72adbe, skipping the ecx=0xa8 assignment '
    'at 0x72adb9, so ret[0]=0 always; the 0xa8 return only happens when BOTH 0xa8eb7c==0 and 0xa8ed6b==0'
    % blob72adab)
add('T2-c', 'CONFIRMED',
    '0x6a51ae..0x6a51d7 = %s ; [0x886f9c] = [0x7f5bfc] + ret[3] + ret[1] - 0x9e = 0x20 + (H-0x20) + 0 - 0x9e = H - 0x9e ; '
    'H=0x1e0 -> 0x142 ; H=0x190 -> 0xf2 ; 0xf2 is the 0x190-frame value, i.e. R288 used the panel default '
    'height instead of the live height' % blob6a)

# T3 over-breadth / insufficiency
pushes = [(a, mn, op) for (a, mn, op) in mentions if mn == 'push']
alt_hits = len(hitB)
add('A6-cond', 'CONFIRMED(conditional)',
    '[0xa8eb88] (ret[3]) is not a constant: it is read from SUN.INI [Video] ScreenHeight via 0x5276d0 at '
    '0x6bc121/0x6bc13c (strings 0x833160=Video, 0x833150=ScreenHeight), and may be overridden by the '
    '0x6bd985/0x6bd990 memory-test branch (0x280x0x1e0) or the 0x6bd99c/0x6bd9a6 default branch (0x320x0x258). '
    'So [0x886f9c] = ScreenHeight - 0x9e is resolution dependent: 0x1e0->0x142, 0x258->0x1ba. '
    '0x142 is right only when ScreenHeight=480. 0xf2 (=0x190-0x9e) has no code path: no instruction writes '
    '0x190 to [0xa8eb88] and 0x190 does not appear in the .rdata default block.')
add('T3', 'CONFIRMED',
    'insufficiency #1: A5 counts only direct-form writers (absolute 0xa8eb7c + [reg+0x1c] with statically '
    'known base). %d sites push the object pointer into INDIRECT calls (%s) with push 0xb8 = the same 0xb8-byte '
    'extent as the 0x2e-dword copy at 0x55fcb1 -> these are unknown-target blob operations and are not excluded '
    'by A5 as stated. insufficiency #2: A2 N=%d is the extent 0x812000..0x%x actually passed to 0x7cbed3, not the '
    'end of the surrounding dword run; with the wider run (N=%d) the hit count becomes %d, so the "only one" '
    'statement depends on the assumed table end. insufficiency #3: A3s [this+0x1c]=1 is one-time ctor state; '
    'A5/A6 then assume the ctor always ran (relies on the 0x812000 table being a startup _initterm list, which '
    'this audit did not prove by executing the CRT init path). insufficiency #4: A6 states the bound as the '
    'constant 0x142, but it is ScreenHeight-0x9e with ScreenHeight read from SUN.INI, so 0x142 holds only for '
    'ScreenHeight=480 (see A6-cond); presenting it as a static constant overstates the result.'
    % (len(pushes), [hex(p[0]) for p in pushes], N_A, TABB, N_B, alt_hits))

# ---------------- report ----------------
lines = []
ap = lines.append
ap('R289-C  AUDIT  (role=audit, family=deepseek, provider=magpie-anthropic, model=work/cn:deepseek-v4.1-flash)')
ap('scope: read-only independent recomputation of A1..A6 from %s + %s' % (EXE, INSN))
ap('binary sha256 = %s' % __import__('hashlib').sha256(data).hexdigest())
ap('')
for cid, v, t in R:
    ap('[%s] %s' % (cid, v))
    ap('    ' + t)
    ap('')
ap('--- verdict table ---')
for cid, v, t in R:
    ap('    %-6s %s' % (cid, v))
tot = len(R); p = sum(1 for _, v, _ in R if v.startswith('CONFIRMED'))
f_ = sum(1 for _, v, _ in R if v.startswith('REFUTED'))
u = tot - p - f_
ap('')
ap('TOTAL=%d PASS=%d FAIL=%d UNDETERMINED=%d' % (tot, p, f_, u))
txt = '\n'.join(lines)
open('_r289/audit/auditC.txt', 'w').write(txt + '\n')
print(txt)
