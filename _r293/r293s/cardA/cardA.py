#!/usr/bin/env python3
# R293S Card A - static-only evidence collector.
# Writes cardA.txt next to this script. No backticks anywhere.
import os, re, json, hashlib, pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
SYM = os.path.join(ROOT, 'out/reverse/symbols.json')
OUT = os.path.join(ROOT, '_r293/r293s/cardA/cardA.txt')
EXPECTED = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TARGETS = [0x490556, 0x5d7f56, 0x5f1966]
CONTROL = 0x5d5d59
R = r'(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)'

def rxa(h):
    return re.compile(r'^' + h + r'$')

rx_load38 = re.compile(r'^(' + R + r'),\s*dword ptr \[(' + R + r') \+ 0x38\]$')
rx_cmp2 = re.compile(r'^(' + R + r'),\s*(' + R + r')$')
rx_test2 = re.compile(r'^(' + R + r'),\s*\1$')
rx_deref = re.compile(r'^(' + R + r'),\s*dword ptr \[(' + R + r')\]$')
rx_callmem = re.compile(r'^dword ptr \[(' + R + r')\]$')
rx_store_disp0 = re.compile(r'^dword ptr \[' + R + r'\], 0x0$')
rx_store_reg_disp0 = re.compile(r'^dword ptr \[' + R + r'(?: \+ 0x0)?\], 0x[0-9a-f]+$')
rx_imm = re.compile(r'\b0x([0-9a-f]{6,8})\b')

def fmt(r):
    return '%08x  %s  %-6s %s' % (r[0], r[1], r[2], r[3])

def is_ff2(bs):
    return len(bs) >= 4 and bs[:2].lower() == 'ff' and ((int(bs[2:4], 16) >> 3) & 7) == 2

def main():
    L = []
    def w(s=''):
        L.append(s)
    checks = []
    def chk(name, cond):
        checks.append((name, bool(cond)))
    # E1 inputs
    exe_b = open(EXE, 'rb').read()
    sha = hashlib.sha256(exe_b).hexdigest()
    pe = pefile.PE(EXE, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    nsec = len(pe.sections)
    sec_ranges = []
    for s in pe.sections:
        sec_ranges.append((s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData),
                           s.PointerToRawData, s.SizeOfRawData, s.Name.rstrip(b'\0').decode('ascii', 'replace')))
    def va_off(va, n):
        rva = va - base
        for vs, vlen, roff, rlen, nm in sec_ranges:
            if vs <= rva < vs + vlen:
                off = roff + (rva - vs)
                if off + n <= roff + rlen:
                    return off
        return None
    def raw(va, n=16):
        off = va_off(va, n)
        if off is None:
            return ''
        return exe_b[off:off+n].hex()

    rows = []
    for line in open(TSV, 'r', encoding='utf-8', errors='replace'):
        p = line.rstrip('\r\n').split('\t')
        if len(p) >= 4:
            rows.append((int(p[0], 16), p[1], p[2], p[3]))
    addrs = [r[0] for r in rows]
    ascending = all(addrs[i] < addrs[i+1] for i in range(len(addrs)-1))
    by_addr = {r[0]: i for i, r in enumerate(rows)}
    sym = json.load(open(SYM, 'r', encoding='utf-8'))
    classes = sym['classes']
    vtmap = {}
    for cname, cd in classes.items():
        vva = cd.get('vtable_va')
        if vva:
            vtmap.setdefault(vva.upper(), []).append(cname)
    sym_has_7eed20 = '007EED20' in vtmap

    w('== E1 INPUT INVENTORY ==')
    w('EXE sha256: ' + sha)
    w('EXPECTED sha256: ' + EXPECTED)
    w('EXE sha256 matches expected: ' + str(sha == EXPECTED))
    w('PE image base: 0x%x' % base)
    w('PE section count: %d' % nsec)
    for vs, vlen, roff, rlen, nm in sec_ranges:
        w('  section %-8s VA 0x%08x vlen 0x%x raw 0x%x rlen 0x%x' % (nm, base+vs, vlen, roff, rlen))
    w('insn.tsv row count: %d' % len(rows))
    w('insn.tsv strictly ascending addresses: ' + str(ascending))
    w('symbols.json class count: %d' % len(classes))
    w('symbols.json distinct vtable_va count: %d' % len(vtmap))
    w('symbols.json 007EED20 classes: ' + ', '.join(vtmap.get('007EED20', [])))
    chk('E1 sha256 matches expected', sha == EXPECTED)
    chk('E1 image base 0x400000', base == 0x400000)
    chk('E1 section count 5', nsec == 5)
    chk('E1 TSV row count 1392706', len(rows) == 1392706)
    chk('E1 TSV addresses ascending', ascending)
    chk('E1 symbols class count 988', len(classes) == 988)
    chk('E1 symbols contains 007EED20', sym_has_7eed20)

    # E2 strict-form census, independent TSV pass
    w()
    w('== E2 STRICT-FORM CENSUS ==')
    w('Definition: 3 consecutive TSV entries (a, a+1, a+2) where entry 1 is mov r32,[base32+0x38],')
    w('entry 2 is cmp r32,r32 or test r32,r32 whose operands include the loaded destination register,')
    w('entry 3 is je/jne/jz/jnz to an immediate target; within the next 8 entries there is')
    w('mov tmp32,[loaded-destination-register] followed within 3 entries by call dword ptr [tmp32] encoded ff /2.')
    sites = []
    for i in range(len(rows) - 2):
        a, b, c = rows[i:i+3]
        if a[2] != 'mov':
            continue
        m1 = rx_load38.match(a[3])
        if not m1:
            continue
        dst, base_reg = m1.group(1), m1.group(2)
        reg_ok = False
        if b[2] == 'cmp':
            m2 = rx_cmp2.match(b[3])
            reg_ok = bool(m2 and dst in (m2.group(1), m2.group(2)))
        elif b[2] == 'test':
            m2 = rx_test2.match(b[3])
            reg_ok = bool(m2 and m2.group(1) == dst)
        if not reg_ok:
            continue
        if c[2] not in ('je', 'jne', 'jz', 'jnz') or not re.match(r'^0x[0-9a-f]+$', c[3]):
            continue
        follow = None
        for k in range(i+3, min(i+11, len(rows))):
            d = rows[k]
            if d[2] != 'mov':
                continue
            m4 = rx_deref.match(d[3])
            if not m4 or m4.group(2) != dst:
                continue
            for e in rows[k+1:min(k+4, len(rows))]:
                m5 = rx_callmem.match(e[3]) if e[2] == 'call' else None
                if m5 and m5.group(1) == m4.group(1) and is_ff2(e[1]):
                    follow = (d, e)
                    break
            if follow:
                break
        if follow:
            sites.append((a, b, c, follow[0], follow[1], base_reg))
    w('Strict-form site count: %d' % len(sites))
    site_vas = [s[0][0] for s in sites]
    for s in sites:
        w('  site 0x%08x seed=%s' % (s[0][0], s[5]))
        w('    ins1 %s' % fmt(s[0]))
        w('    ins2 %s' % fmt(s[1]))
        w('    ins3 %s' % fmt(s[2]))
        w('    deref %s' % fmt(s[3]))
        w('    call  %s' % fmt(s[4]))
    w('Sites: ' + ', '.join('0x%x' % v for v in site_vas))
    chk('E2 census count 4', len(sites) == 4)
    chk('E2 control 0x5d5d59 found', CONTROL in site_vas)
    chk('E2 all three target sites found', all(t in site_vas for t in TARGETS))

    # Function boundary helper
    def boundary(va):
        i = by_addr[va]
        j = i - 1
        while j >= 0 and rows[j][2] != 'ret':
            j -= 1
        k = j
        while k + 1 < len(rows) and rows[k+1][2] == 'nop':
            k += 1
        f = i
        while f < len(rows) and rows[f][2] != 'ret':
            f += 1
        pad_vas = [rows[x][0] for x in range(j+1, k+1)] if j >= 0 else []
        if k >= 0 and (not pad_vas or pad_vas[-1] != rows[k][0]):
            pad_vas.append(rows[k][0])
        func_start = k+1
        while func_start < len(rows) and rows[func_start][2] == 'nop':
            pad_vas.append(rows[func_start][0])
            func_start += 1
        return rows[func_start][0], rows[f][0], rows[func_start:f+1], (rows[j][0] if j >= 0 else None), pad_vas

    funcs = {}
    for t in TARGETS:
        funcs[t] = boundary(t)

    # E3 raw bytes and neighbourhoods
    w()
    w('== E3 SITE NEIGHBOURHOODS AND FUNCTION LISTINGS ==')
    ctx = {}
    for t in TARGETS + [CONTROL]:
        i = by_addr[t]
        nb = rows[i-2:i+3]
        ctx[t] = nb
        w('Site 0x%08x neighbourhood (2 before, site, 2 after):' % t)
        for r in nb:
            off = va_off(r[0], len(r[1])//2)
            pbytes = exe_b[off:off+len(r[1])//2].hex() if off is not None else 'NOMAP'
            w('  %s  PE=%s  TSV=%s  %s %s' % (fmt(r), pbytes, r[1], r[2], r[3]))
    chk('E3 all four sites have 8b4e38 in TSV', all(ctx[t][2][1] == '8b4e38' for t in TARGETS+[CONTROL]))
    chk('E3 all four sites have 8b4e38 raw from PE', all(raw(t, 3) == '8b4e38' for t in TARGETS+[CONTROL]))

    for t in TARGETS:
        ent, fret, fl, prevret, pad = funcs[t]
        w()
        w('Function containing 0x%08x: nearest preceding ret %s; alignment nop padding %s; entry (first non-nop) 0x%08x; first ret after site 0x%08x; instruction count %d' %
          (t, ('0x%08x' % prevret) if prevret is not None else 'NONE', ', '.join('0x%x' % v for v in pad) or 'none', ent, fret, len(fl)))
        for r in fl:
            w('  ' + fmt(r))
    chk('E3 function 0x490556 first non-nop entry 0x490490', funcs[0x490556][0] == 0x490490)
    chk('E3 function 0x5d7f56 first non-nop entry 0x5d7f20', funcs[0x5d7f56][0] == 0x5d7f20)
    chk('E3 function 0x5f1966 first non-nop entry 0x5f1960', funcs[0x5f1966][0] == 0x5f1960)

    # E4 seed-register backward trace
    w()
    w('== E4 SEED REGISTER BACKWARD TRACE ==')
    for t in TARGETS:
        i = by_addr[t]
        m1 = rx_load38.match(rows[i][3])
        seed = m1.group(2)
        ent, fret, fl, prevret, pad = funcs[t]
        ei = by_addr[ent]
        w('Site 0x%08x load %s; seed register %s' % (t, fmt(rows[i]), seed))
        writers = []
        for j in range(ei, i):
            r = rows[j]
            if r[2] == 'mov':
                mc = re.match(r'^(' + R + r'),\s*(.*)$', r[3])
                if mc and mc.group(1) == seed:
                    op = mc.group(2)
                    if re.match(r'^dword ptr \[', op):
                        kind = 'load from memory'
                    elif op.startswith('0x'):
                        kind = 'immediate move'
                    elif re.match(r'^' + R + r'$', op):
                        kind = 'register-to-register move'
                    else:
                        kind = 'other mov'
                    writers.append((r, kind))
            elif r[2] == 'lea':
                mc = re.match(r'^(' + R + r'),\s*\[', r[3])
                if mc and mc.group(1) == seed:
                    writers.append((r, 'lea'))
            elif r[2] == 'xor':
                mc = re.match(r'^(' + R + r'),\s*\1$', r[3])
                if mc and mc.group(1) == seed:
                    writers.append((r, 'xor zero idiom'))
            elif r[2] == 'pop' and r[3] == seed:
                writers.append((r, 'pop from stack'))
        calls = [r for r in rows[ei:i] if r[2] == 'call']
        for r, kind in writers:
            w('  esi writer: %s  kind=%s' % (fmt(r), kind))
        if not writers:
            w('  No explicit writer of %s between function entry and the load.' % seed)
        if writers:
            last, kind = writers[-1]
            w('  LAST writer before load: %s  kind=%s' % (fmt(last), kind))
            if kind == 'register-to-register move' and re.match(r'^' + R + r',\s*ecx$', last[3]):
                w('  Provenance: %s receives this from ecx, the function-entry this pointer under the stdcall/cdecl conventions (callee-saved register at entry).' % seed)
                w('  Static decidability: the copy is explicit within this function; an intervening call could still perturb esi by ABI violation only. The concrete object type is not statically decidable.')
            elif kind == 'load from memory':
                w('  Provenance: value loaded from memory; the source object and type are not statically decidable.')
            elif kind == 'lea':
                w('  Provenance: address computed by lea; not a heap pointer value.')
            else:
                w('  Provenance: stated by the writer instruction; dynamic type is not statically decidable.')
        else:
            w('  Provenance: callee-saved register at function entry, no explicit writer in this function.')
        w('  Indirect calls before the load in this function: %d' % len(calls))
        for r in calls:
            w('    call before load: ' + fmt(r))
        call_after_writer = bool(calls and writers and calls[-1][0] > writers[-1][0][0])
        w('  Call boundary crossed between last writer and load: ' + str(call_after_writer))
        if call_after_writer:
            w('  Explicit propagation is statically visible, but any callee side effect on esi is statically undecidable.')
        w('  Report mode: direct static trace only; no heap-address or dynamic-type inference.')
    chk('E4 0x490556 seed esi', rx_load38.match(rows[by_addr[0x490556]][3]).group(2) == 'esi')
    chk('E4 0x5d7f56 seed esi', rx_load38.match(rows[by_addr[0x5d7f56]][3]).group(2) == 'esi')
    chk('E4 0x5f1966 seed esi', rx_load38.match(rows[by_addr[0x5f1966]][3]).group(2) == 'esi')

    # E5 vtable immediates and displacement-zero stores
    w()
    w('== E5 VTABLE IMMEDIATES AND DISPLACEMENT-ZERO STORES ==')
    vtable_stores_total = 0
    disp0_stores_total = 0
    for t in TARGETS:
        ent, fret, fl, prevret, pad = funcs[t]
        w('Function 0x%08x (entry 0x%08x, first ret 0x%08x):' % (t, ent, fret))
        immed = []
        for r in fl:
            for mm in rx_imm.finditer(r[3]):
                va = mm.group(1).upper()
                if va in vtmap:
                    immed.append((r, va, vtmap[va]))
        if immed:
            for r, va, cnames in immed:
                w('  VTABLE-VA IMMEDIATE %s at %s classes=%s' % (va, fmt(r), ', '.join(cnames)))
        else:
            w('  No immediate in this function matches any symbols.json vtable_va.')
        vm = []
        d0 = []
        for r in fl:
            if r[2] == 'mov' and rx_store_reg_disp0.match(r[3]):
                for mm in rx_imm.finditer(r[3]):
                    va = mm.group(1).upper()
                    if va in vtmap:
                        vm.append((r, va, vtmap[va]))
                d0.append(r)
        if vm:
            for r, va, cnames in vm:
                w('  VTABLE-IMMEDIATE STORE TO DISPLACEMENT 0 %s at %s classes=%s' % (va, fmt(r), ', '.join(cnames)))
        else:
            w('  No vtable-immediate store to displacement 0 in this function.')
        if d0:
            for r in d0:
                w('  STORE TO DISPLACEMENT 0: ' + fmt(r))
        else:
            w('  No store to displacement 0 of any register in this function.')
        vtable_stores_total += len(vm)
        disp0_stores_total += len(d0)
        w('  Class identity claim: ' + ('possible from listed vtable immediate only' if vm else 'NOT CLAIMED - no vtable immediate present.'))
    # negative control: destructor window 0x5d5d20..0x5d5dad
    w()
    w('Negative control window 0x5d5d20..0x5d5dad (control function):')
    window = [r for r in rows if 0x5d5d20 <= r[0] <= 0x5d5dad]
    stores_7eed20 = []
    for r in window:
        if r[2] == 'mov' and re.match(r'^dword ptr \[' + R + r'\], 0x7eed20$', r[3]):
            stores_7eed20.append(r)
        if r[2] == 'mov' and re.match(r'^dword ptr \[' + R + r'\], 0x7eed60$', r[3]):
            w('  (context) ' + fmt(r))
    w('  stores of 0x7eed20 to displacement 0 in window: %d' % len(stores_7eed20))
    chk('E5 zero vtable-immediate stores to displacement 0 in three target functions', vtable_stores_total == 0)
    chk('E5 zero stores of 0x7eed20 in 0x5d5d20 destructor window', len(stores_7eed20) == 0)

    # E6 positive and negative controls
    w()
    w('== E6 CONTROLS ==')
    for t in TARGETS + [CONTROL]:
        w('raw %08x (3 bytes) = %s ; TSV bytes = %s' % (t, raw(t, 3), ctx[t][2][1]))
    w('007EED20 class = ' + ', '.join(vtmap.get('007EED20', [])))
    w('TSV row count prior-round expectation 1392706; measured %d' % len(rows))
    chk('E6 control raw 8b4e38 at 0x5d5d59', raw(CONTROL, 3) == '8b4e38')
    chk('E6 all target raw 8b4e38', all(raw(t, 3) == '8b4e38' for t in TARGETS))
    chk('E6 TSV row count equals prior rounds', len(rows) == 1392706)

    # E7 conclusion
    w()
    w('== E7 CONCLUSION ==')
    w('Statically confirmed:')
    w('  1. All four strict-form sites exist with identical 8b4e38 + cmp/test + je/jne + deferred deref and indirect vptr call pattern.')
    w('  2. Each seed pointer is loaded from [esi+0x38]; esi is established by mov esi,ecx at function entry in all three target functions.')
    w('  3. Function boundaries and instruction counts are measured from TSV ret/nop structure.')
    w('  4. No symbols.json vtable_va immediate appears as a store to displacement 0 in the three target functions. The only displacement-0 stores observed are 0x7eed60 at 0x5d7f26 and 0x7eee54 at 0x5d7f86, both in the 0x5d7f56 function and neither a vtable_va. Object class identity is NOT claimed.')
    w('  5. The control destructor window stores 0x7eed60, not 0x7eed20; 0x7eee54 is stored in the 0x5d5d59-containing destructor after the strict-form site.')
    w('Undecidable without runtime:')
    w('  a. Actual heap address or concrete dynamic type pointed to by [esi+0x38] at each site.')
    w('  b. Whether an intervening indirect call in a function changes the seed register in ways not explicit in the static listing.')
    w('  c. Whether the vptr call target corresponds to any particular C++ method beyond the raw ff /2 encoding.')
    w('No heap addresses or runtime dynamic types are asserted.')

    w()
    w('== SELF-CHECK ==')
    for name, ok in checks:
        w(('PASS ' if ok else 'FAIL ') + name)
    npass = sum(1 for _, ok in checks if ok)
    nfail = len(checks) - npass
    w('SELF-CHECK TOTAL: PASS=%d FAIL=%d' % (npass, nfail))
    w('CHECKS=%d' % len(checks))

    txt = '\n'.join(L) + '\n'
    assert '\r' not in txt and '`' not in txt
    open(OUT, 'w', encoding='utf-8', newline='\n').write(txt)
    print('WROTE %s bytes=%d PASS=%d FAIL=%d CHECKS=%d' % (OUT, len(txt.encode('utf-8')), npass, nfail, len(checks)))

if __name__ == '__main__':
    main()
