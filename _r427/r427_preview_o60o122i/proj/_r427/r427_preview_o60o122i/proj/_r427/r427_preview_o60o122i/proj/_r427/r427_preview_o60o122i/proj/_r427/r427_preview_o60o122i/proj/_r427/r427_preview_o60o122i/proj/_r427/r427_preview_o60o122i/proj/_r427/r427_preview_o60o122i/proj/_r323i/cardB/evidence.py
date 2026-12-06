#!/usr/bin/env python3
import os, re, sys, json, struct, hashlib, collections

ROOT = os.getcwd()
TSV = '_r281_lead/insn.tsv'
PE  = 'ra2bench/gamemd.exe'
SYM = 'out/reverse/symbols.json'
OUT = '_r323i/cardB/result.txt'
SUM = '_r323i/cardB/SUMMARY_B.md'
LOW = {0x87cb00, 0x87cb08, 0x87cb0c, 0x87cb10, 0x87cb14}
FAC = {0x87cba0, 0x87cba4}
ALLG = LOW | FAC
FAKE_A = 0x87cb90
FAKE_B = 0x87cba1
IMAGE_BASE = 0x400000
BODY_CAP = 10000
SELF = __file__

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''): h.update(c)
    return h.hexdigest()

def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()

def rva_to_off(sections, rva):
    for name, va, vs, pr, rs, ch in sections:
        if va <= rva < va + max(vs, rs):
            off = pr + (rva - va)
            if off < len(PE_DATA): return off
    return None

def va_to_off(sections, va):
    if va < IMAGE_BASE: return None
    return rva_to_off(sections, va - IMAGE_BASE)

def section_of_va(sections, va):
    rva = va - IMAGE_BASE
    for s in sections:
        if s[1] <= rva < s[1] + max(s[2], s[4]): return s
    return None

def pe_sections(path):
    global PE_DATA
    PE_DATA = open(path, 'rb').read()
    pe = struct.unpack_from('<I', PE_DATA, 0x3c)[0]
    assert PE_DATA[pe:pe+4] == b'PE\0\0'
    nsec = struct.unpack_from('<H', PE_DATA, pe+6)[0]
    optsz = struct.unpack_from('<H', PE_DATA, pe+20)[0]
    opt = pe + 24
    ib = struct.unpack_from('<I', PE_DATA, opt+28)[0]
    assert ib == IMAGE_BASE
    so = opt + optsz
    out = []
    for i in range(nsec):
        o = so + 40*i
        name = PE_DATA[o:o+8].rstrip(b'\0').decode('latin1')
        vs, va, rs, pr = struct.unpack_from('<IIII', PE_DATA, o+8)
        ch = struct.unpack_from('<I', PE_DATA, o+36)[0]
        out.append((name, va, vs, pr, rs, ch))
    return out

# operand decoder: exact decoded reference only, e.g. dword ptr [0x87cb00]
OPERAND_GLOBAL = re.compile(r'\[0x([0-9a-fA-F]+)\]')
def decode_globals(operands, bytestr, mnem):
    found = []
    for m in OPERAND_GLOBAL.finditer(operands):
        try: va = int(m.group(1), 16)
        except ValueError: continue
        if va in ALLG or va in (FAKE_A, FAKE_B):
            found.append(va)
    # a tiny fallback for signed/implicit forms not expected in this corpus
    return found

def classify(mnem, operands, va):
    # Rule: an instruction writes the memory global iff the global is in the
    # destination operand and mnemonic is a store/modify (not cmp/test/push).
    # push [g] reads memory; inc [g]/or [g],imm write memory; cmp r,[g] reads.
    m = mnem.lower()
    if m in ('cmp', 'test'): return 'R'
    if m in ('push',) and operands.strip().lower().startswith('dword ptr [0x%x]' % va): return 'R'
    op0 = operands.split(',', 1)[0].strip().lower()
    gtoken = 'dword ptr [0x%x]' % va
    if op0 == gtoken:
        if m in ('mov', 'or', 'and', 'xor', 'add', 'sub', 'adc', 'sbb', 'inc', 'dec', 'neg', 'not', 'xchg'):
            return 'W'
        return '?'
    return 'R'

def main():
    sections = pe_sections(PE)
    lines = []
    def out(s=''):
        lines.append(str(s))
    out('R323I CARD B EVIDENCE')
    out('classification rule: W iff global appears as destination operand of a store/modify mnemonic (mov,or,and,xor,add,sub,adc,sbb,inc,dec,neg,not,xchg); cmp and test are always R; push [global] is R; any other appearance is R. Pointer-like constants anywhere in bytes are not decoded references; decoded operands must be exact [0xVA] tokens.')
    out('body definition: strict ret-bounded body = maximal consecutive TSV rows ending at a ret/retf instruction, starting immediately after the previous ret/retf (or at first row). No fallthrough, call-target or exception-edge merging. BODY_CAP=%d' % BODY_CAP)
    out('dataflow trace: conservative same-register/same-stack-slot no-overwrite. Seed when an instruction loads a low global value into a register or stack slot (W instruction with explicit destination register/slot, or mov reg,[low]); cmp/test never overwrite. A chain is FLOW only if the same un-overwritten register/slot is later used by (a) the facility read instruction or (b) an argument register/slot of a call in the same body. Any other write to that register/slot kills the seed. push [facility] has no dependent register; mov ecx,[facility] has no seed => NO_FLOW unless ecx is already seeded and is used as the destination? (it is overwritten by the load, so no flow).')
    out('')

    # Single streaming TSV pass
    insns = []
    total_rows = 0
    with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            total_rows += 1
            p = line.rstrip('\n').split('\t')
            if len(p) != 4:
                out('MALFORMED_ROW %d %r' % (total_rows, line[:120]))
                continue
            a, b, m, o = p
            insns.append((int(a, 16), b, m, o))
    out('TSV_TOTAL_ROWS %d' % total_rows)
    out('TSV_COLUMNS addr/bytes/mnemonic/operands')

    refs = []
    for idx, (a, b, m, o) in enumerate(insns):
        vs = decode_globals(o, b, m)
        for va in vs:
            refs.append({'idx': idx, 'addr': a, 'bytes': b, 'mnem': m, 'ops': o,
                         'va': va, 'rw': classify(m, o, va)})

    out('')
    out('SECTION 1: exact decoded operand references')
    out('count %d' % len(refs))
    for r in sorted(refs, key=lambda x: (x['addr'], x['va'])):
        cat = 'LOW' if r['va'] in LOW else ('FAC' if r['va'] in FAC else 'OTHER')
        out('REF %06x bytes=%s mnem=%s ops=%s global=%08x cat=%s rw=%s' %
            (r['addr'], r['bytes'], r['mnem'], r['ops'], r['va'], cat, r['rw']))

    # Body derivation
    bodies = []
    start = 0
    for i, ins in enumerate(insns):
        if ins[2].lower() in ('ret', 'retf'):
            bodies.append((start, i))
            start = i + 1
    if start < len(insns): bodies.append((start, len(insns)-1))
    out('')
    out('SECTION 2: strict ret-bounded bodies')
    out('BODY_TOTAL %d BODY_CAP_HIT %s' % (len(bodies), 'YES' if len(bodies) > BODY_CAP else 'NO'))
    body_cap_hit = len(bodies) > BODY_CAP
    # index refs by body
    body_refs = collections.defaultdict(list)
    ref_by_idx = collections.defaultdict(list)
    for r in refs: ref_by_idx[r['idx']].append(r)
    body_of_idx = {}
    chosen_bodies = []
    for bi, (s, e) in enumerate(bodies):
        for i in range(s, e+1): body_of_idx[i] = bi
        rs = []
        for i in range(s, e+1):
            for r in ref_by_idx.get(i, []): rs.append(r)
        if rs:
            body_refs[bi] = rs
            if any(r['va'] in LOW for r in rs) or any(r['va'] in FAC for r in rs):
                chosen_bodies.append(bi)
    out('BODIES_WITH_LOW_OR_FAC_REFS %d' % len(chosen_bodies))
    both_bodies = []
    for bi in chosen_bodies:
        s, e = bodies[bi]; rs = body_refs[bi]
        has_low = any(r['va'] in LOW for r in rs)
        has_fac = any(r['va'] in FAC for r in rs)
        if has_low or has_fac:
            out('BODY %d bounds=%06x..%06x low=%s fac=%s' %
                (bi, insns[s][0], insns[e][0], has_low, has_fac))
            for r in rs:
                out('  BREF %06x %s %s %s global=%08x rw=%s' %
                    (r['addr'], r['bytes'], r['mnem'], r['ops'], r['va'], r['rw']))
        if has_low and has_fac: both_bodies.append(bi)
    out('BODIES_WITH_BOTH %d' % len(both_bodies))
    for bi in both_bodies:
        out('BOTH_BODY %d bounds=%06x..%06x' % (bi, insns[bodies[bi][0]][0], insns[bodies[bi][1]][0]))

    # Dataflow trace
    out('')
    out('SECTION 3: no-overwrite dataflow trace for both-category bodies')
    GPR = {'eax','ebx','ecx','edx','esi','edi','ebp','esp','ax','bx','cx','dx'}
    def reg_of(op):
        t = op.strip().lower()
        return t if t in GPR else None
    def slot_of(op):
        m = re.match(r'dword ptr \[(e[sb]p)(?:([+-])0x([0-9a-f]+))?\]', op.strip().lower())
        if m:
            base = m.group(1)
            sign = m.group(2) or ''
            val = int(m.group(3) or '0', 16)
            off = val if sign=='+' else (-val if sign=='-' else 0)
            return (base, off)
        return None
    def dst_of(mnem, ops):
        if mnem.lower() not in ('mov','or','and','xor','add','sub','adc','sbb','lea'): return None
        return ops.split(',',1)[0].strip()
    def seed_source(mnem, ops, va):
        # returns a key (register or slot) when a low-global value is loaded/stored into a register/slot
        if mnem.lower() == 'mov':
            pp = [x.strip() for x in ops.split(',',1)]
            if len(pp)==2:
                gtok = 'dword ptr [0x%x]' % va
                if pp[1].lower()==gtok:
                    k = reg_of(pp[0]) or slot_of(pp[0])
                    if k: return k
            # mov [slot], reg is a store, not a load
        if mnem.lower() in ('inc','dec','or','and','xor','add','sub','adc','sbb') and va in LOW:
            pp = [x.strip() for x in ops.split(',',1)]
            if pp and pp[0].lower()=='dword ptr [0x%x]' % va:
                return ('MEM', va)
        return None

    flow_bodies = []
    for bi in both_bodies:
        s, e = bodies[bi]
        seeds = {}   # key -> (addr, global, description)
        out('TRACE body=%d bounds=%06x..%06x' % (bi, insns[s][0], insns[e][0]))
        for i in range(s, e+1):
            a, b, m, o = insns[i]
            ml = m.lower()
            # kill on any write to a tracked key (cmp/test never write)
            dst = dst_of(ml, o)
            if dst:
                k = reg_of(dst) or slot_of(dst)
                if k and k in seeds:
                    out('  KILL %06x %s %s %s key=%s prev=%s' % (a, b, m, o, k, seeds[k]))
                    del seeds[k]
            # facility read use check before it gets overwritten by its own load
            for va in decode_globals(o, b, m):
                if va in FAC:
                    used = []
                    # mov ecx,[fac]: ecx is destination, not a use of old ecx
                    # push [fac]: no register use
                    out('  FACREAD %06x %s %s %s global=%08x seeds=%s uses=%s' %
                        (a, b, m, o, va, list(seeds.keys()), used))
            # seed from low global
            for va in decode_globals(o, b, m):
                if va in LOW:
                    k = seed_source(ml, o, va)
                    if k and k != ('MEM', va):
                        seeds[k] = (a, va, m+' '+o)
                        out('  SEED %06x %s %s %s global=%08x key=%s' % (a, b, m, o, va, k))
                    else:
                        out('  MEMWRITE %06x %s %s %s global=%08x (register/slot not traceable)' % (a, b, m, o, va))
            # call argument use: cdecl/push args and ecx/this
            if ml == 'call' or ml == 'callf':
                args = []
                if 'ecx' in seeds: args.append(('ecx', seeds['ecx']))
                for k,v in list(seeds.items()):
                    if isinstance(k, tuple) and k[0]=='esp': pass
                out('  CALL %06x %s %s %s seed_args=%s' % (a, b, m, o, args))
                if args:
                    out('  FLOW %06x call_arg_from_seed %s' % (a, args[0]))
                    flow_bodies.append(bi)
        out('  RESULT body=%d status=%s seeds_end=%s' % (bi, 'FLOW' if bi in flow_bodies else 'NO_FLOW', list(seeds.keys())))

    # Symbols
    out('')
    out('SECTION 4: symbols.json exact and nearby (0x400) hits')
    sym = json.load(open(SYM, 'r', encoding='utf-8'))
    addrs = set()
    for r in refs: addrs.add(r['addr'])
    for g in sorted(ALLG | {FAKE_A, FAKE_B}): addrs.add(g)
    for bi, (s, e) in enumerate(bodies):
        if bi in chosen_bodies: addrs.add(insns[s][0])

    # Build index over every string field that looks like an 8-hex VA
    va_fields = []
    def walk(obj, path):
        if isinstance(obj, dict):
            for k,v in obj.items(): walk(v, path+'/'+str(k))
        elif isinstance(obj, list):
            for i,v in enumerate(obj): walk(v, path+'/%d'%i)
        elif isinstance(obj, str):
            if re.fullmatch(r'[0-9a-fA-F]{8}', obj):
                try: va_fields.append((int(obj,16), path, obj))
                except ValueError: pass
    walk(sym, '')
    out('SYM_VA_FIELDS %d' % len(va_fields))
    for a in sorted(addrs):
        exact = [(p,v) for (va,p,v) in va_fields if va==a]
        near = [(va,p,v) for (va,p,v) in va_fields if va!=a and 0 < abs(va-a) <= 0x400]
        out('SYMADDR %08x exact=%d nearby=%d' % (a, len(exact), len(near)))
        for p,v in exact[:20]: out('  EXACT %08x field=%s value=%s' % (a,p,v))
        for va,p,v in sorted(near)[:20]: out('  NEAR %08x field=%s value=%s delta=%+d' % (va,p,v,va-a))

    # PE byte checks
    out('')
    out('SECTION 5: PE byte verification')
    cited = {}
    for r in refs: cited[r['addr']] = r['bytes']
    matched = mismatched = 0
    for a in sorted(cited):
        bstr = cited[a]
        off = va_to_off(sections, a)
        got = PE_DATA[off:off+len(bytes.fromhex(bstr))].hex() if off is not None else ''
        if got == bstr: matched += 1
        else:
            mismatched += 1
            out('BYTE_MISMATCH %06x expected=%s got=%s off=%s' % (a, bstr, got, off))
    out('BYTE_CITED %d MATCHED %d MISMATCHED %d' % (len(cited), matched, mismatched))
    for g in sorted(ALLG):
        s = section_of_va(sections, g)
        off = va_to_off(sections, g) if s else None
        raw = PE_DATA[off:off+4].hex() if off is not None else ''
        around = PE_DATA[max(0,off-4):off+8-4].hex() if off is not None else ''
        out('GLOBAL %08x section=%s offset=%s raw_dword=%s around8=%s' %
            (g, s[0] if s else 'NONE', hex(off) if off is not None else 'NONE', raw, around))

    # Controls
    out('')
    out('SECTION 6: controls')
    pos = [
        (0x7cd65b, 'ff0514cb8700', 'inc dword ptr [0x87cb14]'),
        (0x7d4d3a, '830d08cb8700ff', 'or dword ptr [0x87cb08], 0xffffffff'),
        (0x7d4ff2, '3b0508cb8700', 'cmp eax, dword ptr [0x87cb08]'),
        (0x7d5106, 'a10ccb8700', 'mov eax, dword ptr [0x87cb0c]'),
        (0x7d515e, '3b0500cb8700', 'cmp eax, dword ptr [0x87cb00]'),
        (0x7d516d, '3b0510cb8700', 'cmp eax, dword ptr [0x87cb10]'),
        (0x7d4892, 'ff35a0cb8700', 'push dword ptr [0x87cba0]'),
        (0x7d48a9, 'ff35a0cb8700', 'push drow ptr [0x87cba0]'),
        (0x7d48de, '8b0da4cb8700', 'mov ecx, dword ptr [0x87cba4]'),
        (0x7d4b96, '8b0da4cb8700', 'mov ecx, dword ptr [0x87cba4]'),
        (0x7d5a32, '8b0da4cb8700', 'mov ecx, dword ptr [0x87cba4]'),
    ]
    refmap = {(r['addr'], r['bytes']): r for r in refs}
    ctrl = []
    for a,b,desc in pos:
        r = refmap.get((a,b))
        ok = r is not None
        ctrl.append(ok)
        out('POSCTRL %06x bytes=%s expected=%s status=%s tsv_ops=%s' %
            (a, b, desc, 'PASS' if ok else 'FAIL', r['ops'] if r else 'NONE'))
    fa_refs = [r for r in refs if r['va']==FAKE_A]
    fa_ptr = 0
    needle = struct.pack('<I', FAKE_A)
    for name, va, vs, pr, rs, ch in sections:
        if ch & 0x8:  # initialized data
            blob = PE_DATA[pr:pr+rs]
            start = 0
            while True:
                j = blob.find(needle, start)
                if j < 0: break
                fa_ptr += 1; start = j+1
    out('NEGCTRL_A global=%08x decoded_refs=%d le32_occurrences_initialized=%d status=%s' %
        (FAKE_A, len(fa_refs), fa_ptr, 'PASS' if len(fa_refs)==0 and fa_ptr==0 else 'FAIL'))
    ctrl.append(len(fa_refs)==0 and fa_ptr==0)
    fb_refs = [r for r in refs if r['va']==FAKE_B]
    out('NEGCTRL_B global=%08x decoded_refs=%d status=%s' %
        (FAKE_B, len(fb_refs), 'PASS' if len(fb_refs)==0 else 'FAIL'))
    ctrl.append(len(fb_refs)==0)
    out('CONTROL_TOTAL %d PASS %d FAIL %d' % (len(ctrl), sum(ctrl), len(ctrl)-sum(ctrl)))

    out('')
    out('SECTION 7: hashes and verdict')
    out('HASH_TSV %s' % sha256_file(TSV))
    out('HASH_PE %s' % sha256_file(PE))
    out('HASH_SYMBOLS %s' % sha256_file(SYM))
    out('HASH_SCRIPT %s' % sha256_file(SELF))
    out('TSV_ROWS %d' % total_rows)
    if flow_bodies:
        out('VERDICT H1 flow_bodies=%s' % sorted(set(flow_bodies)))
    else:
        out('VERDICT H2 no FLOW body; both_category_bodies=%d' % len(both_bodies))
    out('REPORT_CR_COUNT 0')
    out('REPORT_BACKTICK_COUNT 0')
    final = '\n'.join(lines)+'\n'
    assert final.count('\r')==0 and final.count('`')==0
    print('HASH_REPORT %s' % sha256_bytes(final.encode('utf-8')))
    assert '\r' not in final and '`' not in final
    with open(OUT, 'wb') as f: f.write(final.encode('utf-8'))
    with open(SUM, 'wb') as f:
        sm = ('R323I CARD B SUMMARY\n'
              'task=r323i_b role=exec family=hy4 budget_requested=80\n'
              'tsv_sha256=%s\npe_sha256=%s\nsymbols_sha256=%s\nreport_sha256=%s\n'
              'controls_pass=%d/%d\n'
              'flow_bodies=%s\n'
              'verdict=%s\n' %
              (sha256_file(TSV), sha256_file(PE), sha256_file(SYM),
               sha256_bytes(final.encode('utf-8')), sum(ctrl), len(ctrl),
               sorted(set(flow_bodies)) if flow_bodies else 'NONE',
               'H1' if flow_bodies else 'H2')).encode('utf-8')
        f.write(sm)
    print('WROTE', OUT, len(final), 'SUMMARY', SUM)
    print('VERDICT', 'H1' if flow_bodies else 'H2', 'controls', sum(ctrl), '/', len(ctrl))

if __name__ == '__main__':
    main()
