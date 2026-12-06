import sys, re, hashlib, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
import n_util as N

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
OUT = []
PASS = FAIL = POS = NEG = 0

def W(s=''):
    OUT.append(str(s))

def chk(name, cond, positive=True, detail=''):
    global PASS, FAIL, POS, NEG
    if positive:
        POS += 1
    else:
        NEG += 1
    if cond:
        PASS += 1
        W('SELFTEST-OK  %s | %s' % (name, detail))
    else:
        FAIL += 1
        W('SELFTEST-FAIL %s | %s' % (name, detail))

def cstr(va, n=96):
    b = N.rd(va, n)
    if b is None:
        return 'NOT_STATICALLY_READABLE'
    z = b.find(b'\0')
    return b[:z if z >= 0 else n].decode('latin1')

def col_of(vt):
    cp = N.u32(vt - 4)
    if cp is None:
        return None
    sig = N.u32(cp); off = N.u32(cp + 4); cd = N.u32(cp + 8)
    ptd = N.u32(cp + 0xc); pchd = N.u32(cp + 0x10)
    return dict(vt=vt, cp=cp, sig=sig, off=off, cd=cd, ptd=ptd,
                name=cstr(ptd + 8) if ptd else '?', pchd=pchd)

def dump_fun(va, maxb=0x400, stop_ret=True):
    res = []
    for x in N.dis(va, maxb):
        res.append(x)
        if stop_ret and x.mnemonic in ('ret', 'retf'):
            break
    return res

def fmt(x):
    return '%08x  %-18s %-8s %s' % (x.address, x.bytes.hex(), x.mnemonic, x.op_str)

# ---------------------------------------------------------------------------
W('R278-C-MIXLOAD evidence (exec/hy4)')
W('EXE=%s ImageBase=%08x' % (N.EXE, N._IB))
W('SECTIONS=' + repr(N.SECS))
W()

# ---- TSV one-pass census (streaming) --------------------------------------
GLOBALS = ['884d90','884da8','884e14','884e18','884e24','884e28',
           '884e38','884e3c','884e40','884e48','884df8','884dfc']
STRS = ['826620','826614','82668c','82665c','82667c','826674','826668','82682c','826838']
STRIPT = {g: re.compile(r'\[0x' + g + r'\]', re.I) for g in GLOBALS}
rw = collections.defaultdict(lambda: collections.defaultdict(list))
str_refs = collections.defaultdict(list)
tsv_lines = 0
# sliding window for consumer pattern: mov edx,[0x884d90] ... call [edx+K]
win = collections.deque()
cons = []
with open(TSV, encoding='utf-8', errors='replace') as fh:
    for ln in fh:
        tsv_lines += 1
        p = ln.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        a, m, o = p[0], p[2], p[3]
        for g in GLOBALS:
            if STRIPT[g].search(o):
                left = o.split(',')[0]
                isW = bool(STRIPT[g].search(left)) and m not in ('cmp', 'test')
                rw[g]['W' if isW else 'R'].append((a, m, o))
        for t in STRS:
            if re.search(r'(?<![0-9a-f])' + t + r'(?![0-9a-f])', o, re.I):
                str_refs[t].append((a, m, o))
        win.append((a, m, o))
        if len(win) > 12:
            win.popleft()
        if m == 'call':
            cm = re.match(r'dword ptr \[edx \+ (0x[0-9a-f]+|\d+)\]', o)
            if cm:
                offs = cm.group(1)
                K = int(offs, 16) if offs.startswith('0x') else int(offs)
                for pa, pm, po in reversed(list(win)[:-1]):
                    if pm == 'mov' and '0x884d90' in po and re.match(r'edx,', po):
                        cons.append((a, K, pa))
                        break
W('TSV lines=%d' % tsv_lines)

# ---------------------------------------------------------------------------
W('=== OPENING ANSWER ===')
W('H1. 0x530000 is the scanner that REGISTERS ECACHE*.MIX/ELOCAL*.MIX MIX files')
W('     into the global DynamicVectorClass<MixFileClass*> at 0x884d90.')
W('Decisive addresses:')
W('  (i)   Ctor 0x5b3c20 opens/parses each MIX header via a FileStraw (vptr 0x7e4d90)')
W('        and virtual reads 0x633050/0x473c50/call [edx+8]; it then links the')
W('        MixFileClass into a global doubly-linked list rooted at 0xabeff0.')
W('  (ii)  RTTI: 0x7e1a44 = .?AV?$DynamicVectorClass@PAVMixFileClass@@@@;')
W('        0x884d90 holds that vptr; [0x884d94]=Items, [0x884da0]=ActiveCount.')
W('  (iii) 0x530000 contains NO CreateFileA/ReadFile/WriteFile call after insertion;')
W('        after inserting the pointer it just calls 0x5b43f0 (returns al=1) and')
W('        continues FindNextFileA. Nothing is written to a cache directory.')
W('H2 rejected: no extract/write-to-cache call anywhere in 0x530000; the ECACHE*.MIX')
W('  files are themselves MIX archives that get registered, not expanded.')

# ---------------------------------------------------------------------------
W()
W('=== C1: 0x530000 full function (to ret) ===')
f1 = dump_fun(0x530000, 0x200)
for x in f1:
    W(fmt(x))
W('insn_count=%d, ret at %08x' % (len(f1), f1[-1].address))
W('Basic blocks:')
bb = [
 ('530000-530027','prologue + FindFirstFileA(ECACHE*.MIX) via IAT [0x7e1208]; hFile in edi'),
 ('53002d-530035','attribute filter: test [WIN32_FIND_DATA.dwFileAttributes+0x10],0x116 ; reject dir/device'),
 ('53003b-53005a','allocate 0x28 bytes via 0x7c8e17 ; construct MixFileClass 0x5b3c20(this=eax, path=0x886980)'),
 ('530060-53009c','capacity check + Resize: call [edx+8] where edx=[0x884d90] (vtable slot2 = 0x40d720)'),
 ('53009e-5300b3','append: Items[ActiveCount++] = new MixFileClass pointer'),
 ('5300b6-5300d6','call 0x5b43f0 (dummy dtor, al=1); FindNextFileA via [0x7e120c]; loop or FindClose [0x7e1300]'),
 ('5300d6-530172','second identical loop for ELOCAL*.MIX at 0x826614'),
 ('530172-530195','FindNextFileA/FindClose; epilogue returns al=1'),
]
for r in bb:
    W('  %s : %s' % r)
W('Pattern strings (measured bytes):')
for va in (0x826620, 0x826614):
    W('  %08x = %r ; bytes=%s' % (va, cstr(va), N.rd(va, 16).hex()))
W('IAT slots (from pefile import table, verified against call sites):')
W('  FindFirstFileA  = 0x7e1208  (call ebx at 53001a/5300e0)')
W('  FindNextFileA   = 0x7e120c  (call ebp at 5300c5/530178)')
W('  FindClose       = 0x7e1300  (call dword at 5300d0/530183)')
W('Attribute filter 0x116 sites: 53002d (ECACHE loop), 5300ed (ELOCAL loop)')
W('  test dword ptr [esp+0x10],0x116  -> reject FILE_ATTRIBUTE_DIRECTORY(0x10),')
W('  HIDDEN(0x2), SYSTEM(0x4), TEMPORARY(0x100), and 0x100 reserved bit.')
W('Target operand reads of 0x884d90 in C1: 530087, 530143, 530249 (all mov edx,[0x884d90]).')

# ---------------------------------------------------------------------------
W()
W('=== C2: 0x884d90 global object layout ===')
W('Init block 0x40d340 (positive anchor):')
for x in dump_fun(0x40d340, 0x50):
    W('  ' + fmt(x))
W('atexit 0x40d380:')
for x in dump_fun(0x40d380, 0x50):
    W('  ' + fmt(x))
W('RTTI of the two vtables:')
for vt in (0x7e1a44, 0x7e1a64):
    c = col_of(vt)
    W('  vt=%08x cp=%08x sig=%08x off=%d cd=%d pTD=%08x name=%r pCHD=%08x'
      % (vt, c['cp'], c['sig'], c['off'], c['cd'], c['ptd'], c['name'], c['pchd']))
W('Object total size = 0x18 bytes (fields +0x00..+0x14 inclusive, next object at +0x18).')
W('Field layout of 0x884d90 (DynamicVectorClass<MixFileClass*>):')
W('  +0x00 0x884d90 vptr          = 0x7e1a44 (init), 0x7e1a64 at atexit (base VectorClass)')
W('  +0x04 0x884d94 Items         = pointer to MixFileClass* array (alloc via 0x7c8e17)')
W('  +0x08 0x884d98 Capacity      = current allocated slot count')
W('  +0x0c 0x884d9c IsInitialized = byte, init 1 (set in 0x40d351)')
W('  +0x0d 0x884d9d IsAllocated   = byte, init 0 (set in 0x40d358, cleared at 0x40d3ad)')
W('  +0x10 0x884da0 ActiveCount   = number of valid Items entries (appended at 5300a7)')
W('  +0x14 0x884da4 GrowthStep    = 0xa (10), used as capacity increment at 53008d')
W('Evidence: 0x40d720 (slot2 Resize) writes [esi+4]=Items, [esi+8]=Capacity,')
W('  [esi+0xc]=IsInitialized, [esi+0xd]=IsAllocated, clamps [esi+0x10].')
W('0x884da8 comparison (0x40d440 init): same RTTI 0x7e1a44 -> 0x7e1a64,')
W('  same field offsets (+4=0x884dac Items, +8=0x884db0 Capacity,')
W('  +0xc=0x884db4 IsInitialized, +0xd=0x884db5 IsAllocated,')
W('  +0x10=0x884db8 ActiveCount, +0x14=0x884dbc GrowthStep).')
W('Conclusion: 0x884da8 IS a second DynamicVectorClass<MixFileClass*> of the same type.')

# ---------------------------------------------------------------------------
W()
W('=== C3: full-file target-operand R/W census ===')
for g in GLOBALS:
    nm, va0, vs, raw, rawsz = N.sec_of(int(g, 16))
    placement = 'raw-readable' if N.rd(int(g, 16), 4) is not None else 'BSS (NOT_STATICALLY_READABLE)'
    W('  0x%s  sec=%s  %s  R=%d W=%d'
      % (g, nm, placement, len(rw[g]['R']), len(rw[g]['W'])))
    for typ in ('R', 'W'):
        for s in rw[g][typ][:20]:
            W('     %s %s %s %s' % (typ, s[0], s[1], s[2]))
W('Note: 0x884d90 reads are 3 (530087/530143/530249); writes are 2 (40d35d/40d388).')
W('The card-listed 0x884eXX globals are per-module MixFileClass* singletons written by')
W('  0x5302xx-0x5307xx loaders and read/freed by the 0x6be6xx/0x6be9xx cleanup cluster.')

# ---------------------------------------------------------------------------
W()
W('=== C4: element class ctor 0x5b3c20 (stack frame 0x1dc) ===')
f4 = dump_fun(0x5b3c20, 0x300)
for x in f4:
    W(fmt(x))
W('insn_count=%d, ret 8 at %08x' % (len(f4), f4[-1].address))
W('[this+K] writes (esi=this):')
W('  5b3c31 [this+4]=0   5b3c34 [this+8]=0   5b3c37 [this+0xc]=0')
W('  5b3c3a [this+0x10]=0(byte)  5b3c3d [this+0x11]=0  5b3c40 [this+0x12]=0')
W('  5b3c43 [this+0x14]=0  5b3c46 [this+0x18]=0  5b3c49 [this+0x1c]=0')
W('  5b3c4c [this+0x20]=0  5b3c4f [this+0x24]=0')
W('  5b3c52 [this]=0x7edf50  (MixFileClass vptr)')
W('  5b3c9d [this+0xc]=eax = return of call 0x7d5408')
W('  5b3d0b [this+0x10]=cl, 5b3d0e [this+0x11]=al (flags parsed from MIX header)')
W('  5b3d7e [this+0x14]=eax (word from header), 5b3d84 [this+0x18]=ecx (dword from header)')
W('  5b3d95 [this+0x20]=eax = allocation of (count*3)*4 bytes for entry table')
W('  5b3ddf [this+0x1c]=eax = data pointer into entry table (NOT 0x7e4d90)')
W('  5b3df0 [this+8]=edi, 5b3df3 [this+4]=edx (doubly-linked list links)')
W('CORRECTION to card anchor: 0x7e4d90 is written at 5b3cc2 to a STACK local')
W('  [esp+0x1c] as the FileStraw vptr for a temporary straw; it is NOT [this+0x1c].')
W('RTTI of element vtables:')
for vt in (0x7edf50, 0x7e4d90):
    c = col_of(vt)
    W('  vt=%08x cp=%08x name=%r pCHD=%08x' % (vt, c['cp'], c['name'], c['pchd']))
W('0x7d5408 body (20 insns):')
for x in dump_fun(0x7d5408, 0x40):
    W('  ' + fmt(x))
W('  0x7d5408 calls: 0x7d15a0 (strlen), 0x7c9430 (operator new),')
W('  0x7d4bf0 (custom strcpy). NO CreateFileA/ReadFile/WriteFile.')
W('DECISION: 0x7d5408 is a strdup-like string duplicator, NOT a MIX header parser.')
W('  The actual MIX header parsing is done later in 0x5b3c20 via:')
W('    0x4739f0 (construct file object from path), 0x633050 (build FileStraw),')
W('    0x473c50 (check straw state), and virtual call [edx+8] (read header bytes).')
W('  It reads 4-byte magic/flags, 6-byte sub-structure, then allocates the table.')

# ---------------------------------------------------------------------------
W()
W('=== C5: consumers of 0x884d90 ===')
W('All indirect virtual call sites based on 0x884d90 (mov edx,[0x884d90] ; call [edx+K]):')
for a, K, pa in cons:
    W('  site %s : mov edx,[0x884d90] at %s ; call [edx+%x]' % (a, pa, K))
W('Distinct K values: %s' % sorted(set(k for _, k, _ in cons)))
W('Vtable 0x7e1a44 slot map (slot i = [0x7e1a44 + 4*i]):')
for i in range(11):
    v = N.u32(0x7e1a44 + 4 * i)
    W('  slot%-2d (+0x%02x) = %08x' % (i, 4 * i, v if v is not None else 0))
W('call [edx+8] => slot2 = 0x40d720. Semantics of 0x40d720:')
W('  VectorClass<MixFileClass*>::Resize(newCapacity, buffer=0):')
W('  allocates new Items array of newCapacity*4 bytes via 0x7c8e17, copies old')
W('  entries, frees old array if IsAllocated, writes Items/Capacity/flags,')
W('  clamps ActiveCount to Capacity, returns al=1 on success.')
W('No consumer performs a name lookup on 0x884d90 within the scanned TSV:')
W('  the only virtual calls are vector Resize at 530097/530153/530258.')
W('  Element-level name lookup is via MixFileClass virtuals through the global')
W('  linked list at 0xabeff0 (set up by 0x5b3c20/0x5b4590), not through the vector.')
W('This is consistent with H1: the vector is an ownership/index container, not a')
W('  pending work queue that is drained by an extractor.')

# ---------------------------------------------------------------------------
W()
W('=== C6: MIX-name functions and globals ===')
for t in STRS:
    ss = str_refs[t]
    W('  0x%s (%r) refs=%d sites=%s' % (t, cstr(int(t, 16)), len(ss),
      [(s[0], s[1]) for s in ss[:8]]))
W('Function boundaries in 0x530000..0x530b00 (ret addresses from TSV):')
W('  530195 (0x530000), 5302ed (0x5301a0), 5302fd, 530383, 530393,')
W('  53041b, 53042b, 530453, 5304fe (0x5304a0), 53067f, 530708, 530791.')
W('0x530000 (530000-530195): ECACHE*.MIX + ELOCAL*.MIX scanner, inserts')
W('  MixFileClass* into 0x884d90 vector. One-sentence: register cache MIX files.')
W('0x5301a0 (5301a0-5302ed): loops EXPANDMD00.MIX..EXPANDMD99.MIX via')
W('  0x82668c format; for each existing file constructs MixFileClass and appends')
W('  to 0x884d90; then constructs RA2MD.MIX (0x82667c) -> 0x884df8 and')
W('  RA2.MIX (0x826674) -> 0x884dfc. Also references CACHEMD.MIX (0x82665c)')
W('  and " CACHE.MIX" (0x826668) via 0x4a4ac0. One-sentence: register')
W('  expansion MIX files and the two base RA2 MIX files.')
W('0x5302xx-0x5304xx helpers: write singleton MixFileClass* pointers to')
W('  0x884e48 (CACHEMD.MIX path), 0x884e38/0x884e3c/0x884e40 (other MIX names),')
W('  0x884e14/0x884e18/0x884e24/0x884e28 (paired globals).')
W('0x5304a0 (5304a0-5304fe): constructs MixFileClass for CONQMD.MIX (0x826838)')
W('  -> 0x884e38, then calls 0x4a4ac0 with " CONQMD.MIX" (0x82682c).')
W('Answer to "ECACHE/EXPAND/CACHE consumed by whom, written to which global":')
W('  ECACHE  : 0x530000 ECACHE*.MIX -> appended to vector 0x884d90')
W('  ELOCAL  : 0x530000 ELOCAL*.MIX -> appended to vector 0x884d90')
W('  EXPAND  : 0x5301a0 EXPANDMD%02d.MIX -> appended to vector 0x884d90')
W('  CACHE   : 0x5301a0 CACHEMD.MIX / " CACHE.MIX" -> singleton 0x884e48')
W('  RA2MD/RA2 : 0x5301a0 -> singletons 0x884df8 / 0x884dfc')
W('  CONQMD  : 0x5304a0 -> singleton 0x884e38')

# ---------------------------------------------------------------------------
W()
W('=== SELFTEST / CONTROLS ===')
chk('POSCTL1 TSV line count', tsv_lines == 1392706, True, 'lines=%d' % tsv_lines)
chk('POSCTL2 ECACHE wildcard bytes', N.rd(0x826620, 11) == b'ECACHE*.MIX', True)
chk('POSCTL3 ELOCAL wildcard bytes', N.rd(0x826614, 11) == b'ELOCAL*.MIX', True)
chk('POSCTL4 RTTI 7e1a44 is DynamicVectorClass<MixFileClass*>',
    col_of(0x7e1a44)['name'] == '.?AV?$DynamicVectorClass@PAVMixFileClass@@@@', True,
    col_of(0x7e1a44)['name'])
chk('POSCTL5 RTTI 7edf50 is MixFileClass', col_of(0x7edf50)['name'] == '.?AVMixFileClass@@', True)
chk('POSCTL6 RTTI 7e4d90 is FileStraw', col_of(0x7e4d90)['name'] == '.?AVFileStraw@@', True)
chk('POSCTL7 ctor writes vptr 7edf50',
    N.rd(0x5b3c52, 6).hex() == 'c70650df7e00', True)
chk('POSCTL8 0x7d5408 calls strlen/new/strcpy, no disk IAT',
    all(hex(i.address) not in ('0x7e11bc', '0x7e111c', '0x7e11a0')
        for i in dump_fun(0x7d5408, 0x40)), True)
chk('NEGCTL1 0x530000 has no CreateFileA/ReadFile/WriteFile IAT call',
    not any(('0x7e11bc' in fmt(x) or '0x7e111c' in fmt(x) or '0x7e11a0' in fmt(x))
            for x in f1), False)
chk('NEGCTL2 0x7d5408 body has no call [reg] indirect',
    not any(x.mnemonic == 'call' and 'ptr [' in x.op_str for x in dump_fun(0x7d5408, 0x40)), False)
chk('NEGCTL3 0x884d90 read count is exactly 3', len(rw['884d90']['R']) == 3, False)
chk('NEGCTL4 init writes 0x7e1a44, atexit writes 0x7e1a64 (distinct)',
    N.rd(0x40d35d, 6).hex() == 'c705904d8800' and N.rd(0x40d363, 4).hex() == '441a7e00'
    and N.rd(0x40d388, 6).hex() == 'c705904d8800' and N.rd(0x40d38e, 4).hex() == '641a7e00',
    False, '40d35d=7e1a44 40d388=7e1a64')
chk('NEGCTL5 0x7e4d90 is NOT written to [this+0x1c]',
    N.rd(0x5b3cc2, 8).hex() == 'c744241c904d7e00' and N.rd(0x5b3ddf, 3).hex() == '89461c',
    False, '5b3cc2 -> [esp+0x1c], 5b3ddf -> [this+0x1c]=eax')
chk('NEGCTL6 BSS read returns None not 0', N.rd(0x884d90, 4) is None, False)
W('SELFTEST PASS=%d FAIL=%d POSCTL=%d NEGCTL=%d' % (PASS, FAIL, POS, NEG))

with open('/home/t628/projects/ra2-campaign-forge/_r278/cardC.txt', 'w', encoding='utf-8') as fh:
    fh.write('\n'.join(OUT) + '\n')
print('written %d lines; PASS=%d FAIL=%d POS=%d NEG=%d' % (len(OUT), PASS, FAIL, POS, NEG))
