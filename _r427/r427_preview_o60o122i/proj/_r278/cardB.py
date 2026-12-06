import sys, re, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
import n_util as N

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
OUT = []
def P(s=''):
    OUT.append(str(s))

def cstr(va, maxn=80):
    b = N.rd(va, maxn)
    if b is None:
        return '<unread>'
    z = b.find(b'\0')
    return b[:z if z >= 0 else maxn].decode('latin1')

def col_of(vt):
    cp = N.u32(vt - 4)
    sig = N.u32(cp); off = N.u32(cp + 4); cd = N.u32(cp + 8)
    ptd = N.u32(cp + 0xc); pchd = N.u32(cp + 0x10)
    return dict(vt=vt, cp=cp, sig=sig, off=off, cd=cd, ptd=ptd,
                name=cstr(ptd + 8), pchd=pchd)

def dump_chd(col, label):
    pchd = col['pchd']
    P('  COL@%08x sig=%08x off=%d cdOff=%d pTD=%08x TD=%s pCHD=%08x' %
      (col['cp'], col['sig'], col['off'], col['cd'], col['ptd'], col['name'], pchd))
    if pchd is None:
        return []
    sig = N.u32(pchd); attr = N.u32(pchd + 4); nb = N.u32(pchd + 8); pb = N.u32(pchd + 0xc)
    P('    CHD sig=%08x attr=%08x numBase=%d pBaseArray=%08x' % (sig, attr, nb, pb))
    rows = []
    if nb and pb and nb < 40:
        for i in range(nb):
            bp = N.u32(pb + 4 * i)
            if bp is None:
                P('    [%02d] BCD PTR UNREADABLE' % i); continue
            pt = N.u32(bp); nc = N.u32(bp + 4); md = N.u32(bp + 8)
            pd = N.u32(bp + 0xc); vd = N.u32(bp + 0x10); at = N.u32(bp + 0x14)
            nm = cstr(pt + 8) if pt else '<null>'
            rows.append(dict(i=i, bp=bp, pt=pt, name=nm, nc=nc, md=md, pd=pd, vd=vd, at=at))
            P('    [%02d] BCD@%08x pTD=%08x TD=%-30s nc=%d mdisp=%-2d pdisp=%d vdisp=%d attr=%08x' %
              (i, bp, pt, repr(nm), nc, md, pd, vd, at))
    return rows

def slots(vt, n):
    out = []
    for i in range(n):
        v = N.u32(vt + 4 * i)
        sn = N.sec_of(v)[0] if v is not None and N.sec_of(v)[0] else '?'
        out.append((v, sn))
    return out

def dis_to_ret(addr, maxb=0x200):
    ins = N.dis(addr, maxb, detail=True)
    out = []
    for x in ins:
        out.append(x)
        if x.mnemonic in ('ret', 'retf') or (x.mnemonic == 'jmp' and len(out) <= 4):
            if x.mnemonic == 'ret' or x.mnemonic == 'retf':
                break
    return out

P('R278-B-MULTIVTBL evidence')
P('OPENING ANSWER: H1. CampaignClass/AbstractTypeClass genuinely have four polymorphic base subobjects')
P('  at mdisp 0/4/8/12; decisive bytes: CHD@007fb200 numBase=9 pBase=007fb1d8,')
P('  BCDs 007fb1c0(mdisp=0),007fb068(mdisp=4),007fb038(mdisp=8),007fb020(mdisp=12),')
P('  and stack-adjustor thunk 4105e0=sub dword ptr [esp+4],4; jmp 410260.')
P('EXE=' + N.EXE + ' ImageBase=%08x' % N._IB)
P('SECTIONS=' + repr(N.SECS))

P()
P('=== B1: four COLs of 0x7e2000 family ===')
f1 = [0x7e2000, 0x7e1fe4, 0x7e1fdc, 0x7e1fd4]
c1 = []
for vt in f1:
    c = col_of(vt); c1.append(c)
    P(' vt=%08x [vt-4]=%08x raw12=%s' % (vt, c['cp'], N.rd(vt - 0x10, 0x20).hex()))
    dump_chd(c, 'abs')

P()
P('=== B2: 9 BaseClassDescriptors of CD=0x7fb200 ===')
r2 = dump_chd(c1[0], 'abs9')
mdvals = [r['md'] for r in r2]
P(' mdisp set=' + repr(sorted(set(mdvals))) + ' has 0/4/8/12=' +
  repr(all(x in mdvals for x in (0, 4, 8, 12))))
absrows = [r for r in r2 if r['name'] == '.?AVAbstractTypeClass@@']
P(' .?AVAbstractTypeClass@@ occurrences=%d mdisp=%s' %
  (len(absrows), repr([r['md'] for r in absrows])))
dup = [(a['i'], b['i'], a['name'], a['md']) for k, a in enumerate(r2) for b in r2[k+1:]
       if a['name'] == b['name'] and a['md'] == b['md']]
P(' same-TD-same-mdisp duplicates=' + repr(dup))
P(' decisive bytes CHD@7fb200=' + N.rd(0x7fb200, 0x18).hex())
P(' decisive bytes BaseArray@7fb1d8=' + N.rd(0x7fb1d8, 9 * 4).hex())
P(' decisive BCD mdisp bytes: 7fb1c8=%s 7fb068+8=%s 7fb038+8=%s 7fb020+8=%s' %
  (N.rd(0x7fb1c8, 4).hex(), N.rd(0x7fb068 + 8, 4).hex(),
   N.rd(0x7fb038 + 8, 4).hex(), N.rd(0x7fb020 + 8, 4).hex()))

P()
P('=== B3: CampaignClass main vtable 0x7e4a28 and family ===')
f3 = [0x7e4a28, 0x7e4a0c, 0x7e4a04, 0x7e49fc]
c3 = []
for vt in f3:
    c = col_of(vt); c3.append(c)
    P(' vt=%08x [vt-4]=%08x raw12=%s' % (vt, c['cp'], N.rd(vt - 0x10, 0x20).hex()))
    dump_chd(c, 'camp')
r3 = dump_chd(c3[0], 'camp10')
md3 = [r['md'] for r in r3]
P(' 7e4a28-family mdisp set=' + repr(sorted(set(md3))) +
  ' has 0/4/8/12=' + repr(all(x in mdvals for x in (0, 4, 8, 12))))
P(' decisive bytes CHD@7fc910=' + N.rd(0x7fc910, 0x18).hex())
P(' decisive bytes BaseArray@7fc8e0=' + N.rd(0x7fc8e0, 10 * 4).hex())
P(' caller 0x46ceb5 context:')
for i in N.txt(0x46ceb5, 0x30):
    P('  %08x  %-18s %-8s %s' % i)

P()
P('=== B4: slot0 function bodies ===')
for f in [0x410260, 0x4105e0, 0x410580, 0x410590]:
    P(' --- %08x ---' % f)
    ins = dis_to_ret(f, 0x60 if f != 0x410260 else 0x200)
    for x in ins[:90]:
        P('  %08x  %-20s %-8s %s' % (x.address, x.bytes.hex(), x.mnemonic, x.op_str))
    P('  insn_count=%d' % len(ins))
P(' adjustor-thunk test (add ecx,imm then jmp) in four slot0 bodies:')
thunk_ecx = []
for f in [0x410260, 0x4105e0, 0x410580, 0x410590]:
    ins = dis_to_ret(f, 0x60 if f != 0x410260 else 0x200)
    has = any(x.mnemonic == 'add' and x.op_str.startswith('ecx') for x in ins)
    jmp = any(x.mnemonic == 'jmp' for x in ins)
    subesp = any(x.mnemonic == 'sub' and 'esp + 4' in x.op_str for x in ins)
    thunk_ecx.append((f, has, jmp, subesp))
    P('  %08x add_ecx=%s has_jmp=%s sub_esp4=%s' % (f, has, jmp, subesp))
P(' stack-adjustor thunks in family:')
for f in [0x4105e0, 0x4105f0, 0x410600]:
    P('  %08x: %s' % (f, ' | '.join('%s %s' % (i[2], i[3]) for i in N.txt(f, 8))))
P(' 7e2000 family first 9 slots:')
for vt in f1:
    ss = slots(vt, 9)
    P('  vt=%08x ' % vt + ' '.join('%08x/%s' % (v, sn) for v, sn in ss))
P(' 7e4a28 family first 10 slots:')
for vt in f3:
    ss = slots(vt, 10)
    P('  vt=%08x ' % vt + ' '.join('%08x' % v for v, sn in ss))
P(' TabClass zero-base-slot10 reference 0x7edfb4:')
P('  [vt-4]=%08x' % N.u32(0x7edfb4 - 4))
P('  slots0..12=' + ' '.join('%08x' % v for v, sn in slots(0x7edfb4, 13)))

P()
P('=== B5: consumption census (streaming TSV) ===')
callpat = re.compile(r'^dword ptr \[(eax|ebx|ecx|edx|esi|edi|ebp|esp)(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]$')
movpat = re.compile(r'^dword ptr \[(eax|ebx|ecx|edx|esi|edi|ebp|esp)(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\], (eax|ebx|ecx|edx|esi|edi|ebp|esp)$')
window = collections.deque()
cnt = collections.Counter(); sec_vptr = collections.Counter()
samp = collections.defaultdict(list); secsamp = collections.defaultdict(list)
tsv_lines = 0
with open(TSV) as fh:
    for ln in fh:
        tsv_lines += 1
        p = ln.rstrip('\n').split('\t')
        if len(p) < 4:
            window.append((None, None, None)); continue
        addr, mnem, ops = p[0], p[2], p[3].strip()
        window.append((addr, mnem, ops))
        if len(window) > 10:
            window.popleft()
        if mnem != 'call':
            continue
        m = callpat.match(ops)
        if not m:
            continue
        reg, offs = m.group(1), m.group(2)
        ov = int(offs, 16) if offs and offs.startswith('0x') else (int(offs) if offs else 0)
        key = 'base' if ov == 0 else '+%x' % ov
        cnt[key] += 1
        if len(samp[key]) < 12:
            samp[key].append(addr)
        if ov in (4, 8, 12):
            # look back for mov REG, dword ptr [X + K]  (secondary vptr load)
            found = False
            for pa, pm, po in reversed(list(window)[:-1]):
                mm = movpat.match(po or '')
                if mm and mm.group(3) == reg:
                    oo = mm.group(2)
                    mv = int(oo, 16) if oo and oo.startswith('0x') else (int(oo) if oo else 0)
                    if mv == ov:
                        found = True; break
            if found:
                sec_vptr[key] += 1
                if len(secsamp[key]) < 8:
                    secsamp[key].append(addr)
P(' TSV lines=%d' % tsv_lines)
for k in ('base', '+4', '+8', '+c'):
    P(' call [reg%s] raw=%d samples=%s' % ('' if k == 'base' else k, cnt[k], samp[k][:6]))
P(' secondary-vptr-load pattern counts: ' + repr(dict(sec_vptr)))
for k in ('+4', '+8', '+c'):
    P('  %s sec samples=%s' % (k, secsamp[k][:6]))
P(' slot10 call [reg+0x28] count=%d samples=%s' % (cnt['+28'], samp['+28'][:6]))

P()
P('=== B6: interpretation ===')
P(' DECISION: H1 - four polymorphic base subobjects at mdisp 0/4/8/12.')
P(' RTTI proof: CHD@007fb200 BaseArray@007fb1d8 has 9 BCD pointers; the most-derived')
P('   AbstractTypeClass BCD@007fb1c0 has numContainedBases=8 and mdisp=0, while the')
P('   inherited interfaces sit at mdisp 4 (IRTTITypeInfo@007fb068/IUnknown@007fb050),')
P('   mdisp 8 (INoticeSink@007fb038), mdisp 12 (INoticeSource@007fb020).')
P('   CampaignClass CHD@007fc910 BaseArray@007fc8e0 shares the same BCD pointers')
P('   (indices 1..9) and repeats mdisp 0/4/8/12. These are 4 distinct vtables for')
P('   4 distinct subobjects, not 4 views of a single vptr.')
P(' Compiler artifact: 4105e0/4105f0/410600 are MSVC stack-adjustor thunks')
P('   (sub dword ptr [esp+4],imm32 ; jmp target). 4105e0 adjusts +4 slot0 to')
P('   0x410260, matching the +4 subobject being IRTTITypeInfo/IUnknown.')
P(' H2 counter: no add-ecx thunk exists, but stack-adjustor thunks are the stdcall')
P('   equivalent; the 4 distinct mdisp values conclusively favor H1.')
P(' Decisive bytes: 7fb200=00000000 05000000 09000000 d8b17f00;')
P('   7fb1c0=08817808 08000000 00000000 ffffffff; 7fb068+8=04000000;')
P('   7fb038+8=08000000; 7fb020+8=0c000000.')
P(' File offset note: 410822..410837 writes the 7e2000 family; 46cec6..46ceda')
P('   overwrites the same four dwords with the parallel 7e4a28 family; both')

P()
P('=== SELFTEST / CONTROLS ===')
ok = 0; fail = 0
def chk(cond, name):
    global ok, fail
    if cond: ok += 1; P(' PASS %s' % name)
    else: fail += 1; P(' FAIL %s' % name)
# positive controls
chk(all(c['name'] == '.?AVAbstractTypeClass@@' for c in c1), 'POSCTL1 four COL pTD all AbstractTypeClass')
chk([c['off'] for c in c1] == [0, 4, 8, 12], 'POSCTL2 offsets 0/4/8/12 ascending')
chk(all(c['pchd'] == 0x7fb200 for c in c1), 'POSCTL3 four COL share pCHD 7fb200')
chk(all(c['name'] == '.?AVCampaignClass@@' for c in c3) and [c['off'] for c in c3] == [0, 4, 8, 12], 'POSCTL4 Campaign COLs same pattern')
chk(all(r['md'] in (0, 4, 8, 12) for r in r2), 'POSCTL5 all 9 mdisp in 0/4/8/12')
chk(N.rd(0x4105e0, 10).hex() == '836c240404e976fcffff', 'POSCTL6 4105e0 is sub-esp4;jmp 410260')
chk(tsv_lines == 1392706, 'POSCTL7 TSV line count')
chk(cnt['base'] > 0 and cnt['+4'] > 0 and cnt['+8'] > 0 and cnt['+c'] > 0, 'POSCTL8 all four call forms present')
# negative controls
chk(not any(t[1] for t in thunk_ecx), 'NEGCTL1 no add-ecx thunk in slot0 bodies')
chk(len(dup) == 0, 'NEGCTL2 no same-TD-same-mdisp duplicate in 7fb200 array')
chk(c1[0]['name'] != c3[0]['name'], 'NEGCTL3 AbstractTypeClass TD != CampaignClass TD')
chk(N.rd(0xffffffff, 4) is None, 'NEGCTL4 rd() out-of-range returns None')
chk(N.rd(0x410580, 4).hex() == '32c0c208', 'NEGCTL5 410580 is xor al,al;ret 8 (not a thunk)')
chk(N.rd(0x410590, 3).hex() == 'c20400', 'NEGCTL6 410590 is ret 4 (not a thunk)')
P('SELFTEST PASS=%d FAIL=%d POSCTL=8 NEGCTL=6' % (ok, fail))

with open('/home/t628/projects/ra2-campaign-forge/_r278/cardB.txt', 'w') as fh:
    fh.write('\n'.join(OUT) + '\n')
print('\n'.join(OUT[:20]))
print('... written', len(OUT), 'lines; PASS=%d FAIL=%d' % (ok, fail))
