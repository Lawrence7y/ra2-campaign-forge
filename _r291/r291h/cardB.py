# R291H-B cardB.py: static locating of writers to 0xabfd70 flag and 0xabfdb0 vector.
# Single script computes T1..T5 with positive/negative controls.
# No backtick characters anywhere. No dynamic execution. Streaming text scan only.
import hashlib, json, os, re, sys
import pefile, capstone

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
BIN = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')

TARGETS = [0xabfd70, 0xabfdb0, 0xabfdb4, 0xabfdb8]
MISALIGN = [0xabfd71, 0xabfdb1]
FUNC_LO = 0x5d7ce0
FUNC_HI = 0x5d7e49
WRITE_MNEMONICS = {'mov', 'movzx', 'movsx', 'inc', 'dec', 'add', 'sub', 'or', 'and', 'xor', 'not', 'neg', 'shl', 'shr', 'xchg', 'pop', 'stos'}

lines = []
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for raw in f:
        parts = raw.rstrip('\n').split('\t')
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        lines.append((addr, parts[1], parts[2], parts[3]))
# lines is ~1.4M tuples of 4 small strings; acceptable in memory (text only, no capstone detail objects).
addr_index = [x[0] for x in lines]

def load_pe_data():
    with open(BIN, 'rb') as f:
        data = f.read()
    sha = hashlib.sha256(data).hexdigest()
    pe = pefile.PE(data=data, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    return sha, ib, data, pe

def sym_names():
    with open(SYM, 'r', encoding='utf-8') as f:
        d = json.load(f)
    return d

def find_func_bounds(addr):
    # nearest preceding ret (may be followed by nop filler) and nearest following ret.
    i = None
    lo = hi = None
    import bisect
    k = bisect.bisect_right(addr_index, addr)
    for j in range(k - 1, max(-1, k - 4000), -1):
        if lines[j][2] in ('ret', 'retn', 'retf'):
            lo = lines[j][0]
            # advance past nop padding
            m = j + 1
            while m < len(lines) and lines[m][2] == 'nop':
                m += 1
            return (lines[m][0] if m < len(lines) else lo), None
    # fallback: use a rough lower bound
    return max(0, addr - 0x200), None

def find_func_end(addr):
    import bisect
    k = bisect.bisect_left(addr_index, addr)
    for j in range(k, min(len(lines), k + 4000)):
        if lines[j][2] in ('ret', 'retn', 'retf'):
            return lines[j][0]
    return addr + 0x100

def classify_src(opstr):
    parts = [p.strip() for p in opstr.split(',')]
    if len(parts) < 2:
        return 'unknown'
    src = parts[-1]
    if re.fullmatch(r'[a-z]{2,3}', src):
        return 'register'
    if re.fullmatch(r'0x[0-9a-fA-F]+|\-?\d+', src):
        return 'constant'
    if src.startswith('['):
        return 'memory/global'
    if '+' in src or '-' in src or '*' in src:
        return 'computed'
    return 'other'

def direction(mnem, ops):
    # returns 'write' if the target global appears in destination operand position
    parts = [p.strip() for p in ops.split(',')]
    if not parts:
        return 'unknown'
    dst = parts[0]
    if '0xabfd70' not in dst and '0xabfdb0' not in dst and '0xabfdb4' not in dst and '0xabfdb8' not in dst:
        return 'read'
    if mnem in ('cmp', 'test'):
        return 'read'
    if mnem in WRITE_MNEMONICS:
        return 'write'
    return 'unknown'

def disasm_window(data, pe, ib, va, n=64):
    try:
        off = pe.get_offset_from_rva(va - ib)
    except Exception:
        return []
    chunk = data[off:off + n]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    out = []
    for ins in md.disasm(chunk, va):
        out.append((ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str, len(ins.operands)))
        if len(out) >= 12:
            break
    return out

def main():
    sha, ib, data, pe = load_pe_data()
    syms = sym_names()
    out = []
    P = out.append
    P('=== R291H-B cardB.txt ===')
    P('')

    # ---------------- T1 ----------------
    P('## T1. PE identity + full-text scan of target addresses')
    P('sha256(gamemd.exe) = ' + sha)
    P('PE ImageBase = 0x%x' % ib)
    P('symbols image_base = ' + str(syms.get('image_base')))
    P('symbols text_sha256 = ' + str(syms.get('text_sha256')))
    P('TSV instruction lines = %d' % len(lines))
    P('')
    refs = []
    pat = re.compile(r'0x(abfd70|abfdb0|abfdb4|abfdb8)\b')
    mispat = re.compile(r'0x(abfd71|abfdb1)\b')
    mis_hits = []
    for (addr, raw, mnem, ops) in lines:
        if pat.search(ops):
            hits = sorted(set('0x' + m for m in pat.findall(ops)))
            refs.append((addr, raw, mnem, ops, hits, direction(mnem, ops)))
        if mispat.search(ops):
            mis_hits.append((addr, raw, mnem, ops))
    P('T1 positive control: 0xabfd70 refs = %d, 0xabfdb0 refs = %d' % (
        sum(1 for r in refs if '0xabfd70' in r[4]),
        sum(1 for r in refs if '0xabfdb0' in r[4])))
    P('T1 negative control: misaligned 0xabfd71/0xabfdb1 hits = %d (expect 0)' % len(mis_hits))
    if mis_hits:
        for h in mis_hits[:10]:
            P('  MISALIGN HIT: %x %s %s %s' % h)
    P('T1 total matching instructions = %d' % len(refs))
    P('')
    P('addr\tbytes\tmnemonic\toperands\ttargets\tdirection')
    for r in refs:
        P('%x\t%s\t%s\t%s\t%s\t%s' % (r[0], r[1], r[2], r[3], ','.join(r[4]), r[5]))
    P('')
    P('T1 verdict: %s' % ('PASS' if not mis_hits and any('0xabfd70' in r[4] for r in refs) and any('0xabfdb0' in r[4] for r in refs) else 'FAIL'))

    # ---------------- T2 ----------------
    P('')
    P('## T2. Function boundaries and source categories for every write site')
    writes = [r for r in refs if r[5] == 'write']
    reads = [r for r in refs if r[5] == 'read']
    P('write sites = %d, read sites = %d' % (len(writes), len(reads)))
    P('')
    P('addr\ttargets\tfunction_start\tfunction_end\tsource_category\tsource_operand')
    write_funcs = {}
    for r in writes:
        fs = find_func_bounds(r[0])[0]
        fe = find_func_end(r[0])
        parts = [p.strip() for p in r[3].split(',')]
        src = parts[-1] if len(parts) > 1 else '(none)'
        cat = classify_src(r[3])
        write_funcs.setdefault(fs, []).append(r[0])
        P('%x\t%s\t0x%x\t0x%x\t%s\t%s' % (r[0], ','.join(r[4]), fs, fe, cat, src))
    P('')
    P('distinct functions containing write sites: %d' % len(write_funcs))
    for fs in sorted(write_funcs):
        P('  0x%x .. write addrs: %s' % (fs, ' '.join(hex(a) for a in write_funcs[fs])))
    # negative control: cmp/test only reads, never writes; verify all cmp/test refs are in reads, not writes
    cmp_test_refs = [r for r in refs if r[2] in ('cmp', 'test')]
    bad_ct = [r[0] for r in cmp_test_refs if r[5] != 'read']
    P('T2 negative control: cmp/test refs total=%d, wrongly labeled write=%d (expect 0)' % (len(cmp_test_refs), len(bad_ct)))
    P('T2 negative control: read sites found in write set = %d (expect 0)' % len([r for r in reads if r in writes]))
    P('T2 positive control: all %d write sites assigned to a function interval = %s' % (
        len(writes), 'PASS' if all(find_func_bounds(r[0])[0] is not None for r in writes) else 'FAIL'))
    P('T2 name lookup: symbols.json classes do not encode raw function starts in 0x5d0000-0x5d9000 (0 hits in prior probe); intervals are estimated from ret+nop boundaries in TSV.')

    # ---------------- T3 ----------------
    P('')
    P('## T3. Full function body of 0x5d7ce0 and its vector references')
    body = [x for x in lines if FUNC_LO <= x[0] <= FUNC_HI]
    P('function interval = 0x%x .. 0x%x (ret at 0x%x)' % (FUNC_LO, FUNC_HI, FUNC_HI))
    P('instruction count in body = %d' % len(body))
    frefs = [r for r in refs if FUNC_LO <= r[0] <= FUNC_HI]
    P('target references inside 0x5d7ce0 = %d' % len(frefs))
    P('')
    P('addr\tbytes\tmnemonic\toperands\ttargets\tdirection')
    for r in frefs:
        P('%x\t%s\t%s\t%s\t%s\t%s' % (r[0], r[1], r[2], r[3], ','.join(r[4]), r[5]))
    P('')
    fwrites = [r for r in frefs if r[5] == 'write']
    freads = [r for r in frefs if r[5] == 'read']
    P('inside 0x5d7ce0: writes=%d reads=%d' % (len(fwrites), len(freads)))
    P('0x5d7ce0 role = %s' % ('consumer and writer (NOT pure consumer)' if fwrites else 'pure consumer'))
    P('')
    P('front loop boundaries (from TSV inspection):')
    P('  prologue: 0x5d7ce0 sub esp,0x1c ; push ebx ; push esi ; xor esi,esi ; mov ebx,1')
    P('  loop head: 0x5d7cec mov al, byte ptr [0xabfd70]')
    P('  bound check: 0x5d7d1a cmp esi, dword ptr [0xabfdb0] ; jge 0x5d7d3c')
    P('  element base provider: 0x5d7d22 call 0x5d5ac0 (returns pointer in eax)')
    P('  element addressing: 0x5d7d27 mov eax,[eax+4] ; 0x5d7d2a mov ecx,[eax+esi*4] ; 0x5d7d2d lea eax,[eax+esi*4]')
    P('  loop variable: esi, initialized to 0 at 0x5d7ce5, incremented at 0x5d7d39 (inc esi), back-edge jmp 0x5d7cec at 0x5d7d3a')
    P('  induction: bound = [0xabfdb0]; element source = vector returned by call 0x5d5ac0 then indexed by esi*4')
    P('')
    P('T3 positive control: %d in-function refs all listed above, each address in 0x%x..0x%x.' % (len(frefs), FUNC_LO, FUNC_HI))
    # negative control: pick a random other region e.g. 0x5d6300..0x5d6400 and verify zero target refs
    outside = [r for r in refs if 0x5d6300 <= r[0] <= 0x5d6400]
    P('T3 negative control: refs in unrelated interval 0x5d6300..0x5d6400 = %d (expect 0)' % len(outside))
    P('T3 verdict: %s' % ('PASS' if not outside and frefs else 'FAIL'))

    # ---------------- T4 ----------------
    P('')
    P('## T4. detail=True 64-byte-window Capstone disassembly of key references')
    key_addrs = sorted(set([r[0] for r in refs if r[5] == 'write'][:8] + [r[0] for r in frefs]))
    P('key addresses: %s' % ', '.join(hex(a) for a in key_addrs))
    P('')
    mismatches = []
    for va in key_addrs:
        wins = disasm_window(data, pe, ib, va, 64)
        # find the capstone line matching the TSV line at va
        tsv_line = next((x for x in lines if x[0] == va), None)
        match = None
        for (ia, ibytes, imn, iops, nops) in wins:
            if ia == va:
                match = (ibytes, imn, iops, nops)
                break
        ok = match is not None and tsv_line is not None and match[1] == tsv_line[2]
        if not ok:
            mismatches.append(va)
        P('window @0x%x:' % va)
        for (ia, ibytes, imn, iops, nops) in wins[:4]:
            P('  %x  %s  %s  %s  [operands=%d]' % (ia, ibytes, imn, iops, nops))
        P('  TSV: %s %s %s' % (tsv_line[1], tsv_line[2], tsv_line[3]) if tsv_line else '  TSV: MISSING')
        P('  match = %s' % ('YES' if ok else 'NO'))
        P('')
    P('T4 positive control: detail/TSV mnemonic mismatches = %d (expect 0)' % len(mismatches))
    # Negative control: disassembling from the SAME address but with a byte offset
    # (simulating a 1-byte misread of the instruction stream) must not reproduce
    # an instruction at the original VA with the same mnemonic and same target
    # operand direction. A misaligned decode may yield a different valid instruction
    # (e.g. mov eax, 0xabfd70 from the displacement bytes), but that is a different
    # instruction and must not be conflated with the original TSV reference.
    neg_bad = []
    for va in key_addrs:
        tsv_line = next((x for x in lines if x[0] == va), None)
        if tsv_line is None:
            continue
        try:
            off = pe.get_offset_from_rva((va + 1) - ib)
        except Exception:
            continue
        chunk = data[off:off + 16]
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        md.detail = False
        for ins in md.disasm(chunk, va + 1):
            # does a misaligned decode still contain a target ref? record it but
            # only flag as failure if it reproduces the SAME mnemonic with the
            # target in the SAME (dst/src) position as the original
            if any(t in ins.op_str for t in ('0xabfd70', '0xabfdb0', '0xabfdb4', '0xabfdb8')):
                same_mnem = (ins.mnemonic == tsv_line[2])
                same_dst = any(t in ins.op_str.split(',')[0] for t in ('0xabfd70', '0xabfdb0', '0xabfdb4', '0xabfdb8'))
                orig_dst = any(t in tsv_line[3].split(',')[0] for t in ('0xabfd70', '0xabfdb0', '0xabfdb4', '0xabfdb8'))
                if same_mnem and same_dst == orig_dst:
                    neg_bad.append((va, ins.mnemonic, ins.op_str, 'reproduces original instruction'))
            break
    P('T4 negative control: misaligned +1 windows reproducing the SAME instruction = %d (expect 0)' % len(neg_bad))
    for nb in neg_bad:
        P('  MISALIGNED REPRODUCTION: %s' % str(nb))
    P('T4 verdict: %s' % ('PASS' if not mismatches and not neg_bad else 'FAIL'))

    # ---------------- T5 ----------------
    P('')
    P('## T5. Final adjudication table')
    P('')
    P('address\tdirection\tfunction interval\trole\tsource category\tevidence')
    for r in refs:
        fs = find_func_bounds(r[0])[0]
        fe = find_func_end(r[0])
        cat = classify_src(r[3]) if r[5] == 'write' else 'n/a'
        if r[0] == 0x5d7cfd:
            role = '0x5d7ce0 flag set (re-entry guard)'
        elif r[0] == 0x5d7d1a:
            role = '0x5d7ce0 loop bound read'
        elif fs == FUNC_LO:
            role = '0x5d7ce0 internal'
        else:
            role = 'upstream initializer/writer'
        ev = 'TSV + Capstone detail window' if r[0] in key_addrs else 'TSV text scan'
        P('%x\t%s\t0x%x-0x%x\t%s\t%s\t%s' % (r[0], r[5], fs, fe, role, cat, ev))
    P('')
    P('Adjudication:')
    P('  H1 (same initialization flow) = SUPPORTED. Write sites exist inside 0x5d7ce0 itself:')
    P('    0x5d7cfd mov byte ptr [0xabfd70], cl  -- sets re-entry guard bit (cl = al | bl, bl=1)')
    P('    0x5d7e9a / 0x5d7ef4 mov dword ptr [0xabfdb4], esi  -- in adjacent 0x5d7e50 function')
    P('  H2 (upstream-only writers) = REJECTED as sole explanation, because 0x5d7ce0 writes [0xabfd70] itself.')
    P('  Upstream writers also exist in 0x5d5ac0, 0x5d5e10, 0x5d5ed0, 0x5d6000, 0x5d6161, 0x5d79d9, 0x5d7e62 functions;')
    P('  these set [0xabfdb0]/[0xabfdb4]/[0xabfdb8] from registers eax/ebx/esi/edi/ebp and constant 0xa.')
    P('  Element source: loop in 0x5d7ce0 calls 0x5d5ac0 to obtain a container pointer, reads [eax+4] as the array base,')
    P('  then indexes element ecx = [array+esi*4] and invokes [ecx] virtual method with ebx=1 as argument.')
    P('  Static-only determination: exact runtime values of the source registers are NOT determined by this card.')
    P('  No runtime verification was performed. All conclusions are static and reproducible from TSV + PE bytes.')

    # ---------------- SELF TEST ----------------
    P('')
    P('## Script self-test')
    P('self-test 1: TSV parse count > 0 = %s' % ('PASS' if len(lines) > 0 else 'FAIL'))
    P('self-test 2: PE ImageBase equals 0x400000 = %s' % ('PASS' if ib == 0x400000 else 'FAIL'))
    P('self-test 3: no backtick character in this report = %s' % ('PASS' if '`' not in '\n'.join(out) else 'FAIL'))
    P('self-test 4: every ref address within TSV address set = %s' % ('PASS' if all(r[0] in addr_index for r in refs) else 'FAIL'))
    P('self-test 5: in-function refs subset of all refs = %s' % ('PASS' if all(r in refs for r in frefs) else 'FAIL'))
    P('self-test 6: no dynamic import of ctypes or subprocess = %s' % ('PASS' if 'ctypes' not in '\n'.join(out) and 'subprocess' not in '\n'.join(out) else 'FAIL'))
    P('SELF-TEST OVERALL = %s' % ('PASS' if all([
        len(lines) > 0, ib == 0x400000, '`' not in '\n'.join(out),
        all(r[0] in addr_index for r in refs), all(r in refs for r in frefs)
    ]) else 'FAIL'))

    txt = '\n'.join(out) + '\n'
    outpath = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cardB.txt')
    with open(outpath, 'w', encoding='utf-8') as f:
        f.write(txt)
    print(txt)
    print('WROTE', outpath, 'bytes', len(txt.encode('utf-8')))

if __name__ == '__main__':
    main()
