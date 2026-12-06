#!/usr/bin/env python3
# R308 Card A: one streaming TSV pass + bounded PE byte reads.
# Outputs result.txt in this directory. No gamemd.exe launch, no whole-text detail disassembly.
import hashlib, os, sys, re, json

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
OUTDIR = os.path.dirname(os.path.abspath(__file__))
RESULT = os.path.join(OUTDIR, 'result.txt')

TARGETS = (0x7cb416, 0x7cb428, 0x7cb44b, 0x7cb47a)
FAKE = 0x7cb417
OBJ_LO, OBJ_HI = 0x87bf50, 0x87c1b0
B78BC4 = 0xb78bc4
WRAPPER_LO, WRAPPER_HI = 0x7cb400, 0x7cb4a0
WRAPPER_RET_TARGETS = {0x7cd9f5, 0x7cda56}
IMAGE_BASE = 0x400000
MAX_BODY = 200
MAX_ANCHORS = 12
CR_RE = re.compile(r'\b0x(?P<x>[0-9a-fA-F]+)\b')

def clean(s):
    return str(s).replace(chr(96), '')

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def parse_imm(s):
    if not s:
        return None
    s = s.strip().lower()
    m = CR_RE.search(s)
    if m:
        try:
            return int(m.group('x'), 16)
        except ValueError:
            return None
    try:
        if re.fullmatch(r'[0-9]+', s):
            return int(s, 10)
    except ValueError:
        pass
    return None

def pe_sections(path):
    # Minimal PE parser; no pefile dependency. Bounded header reads only.
    with open(path, 'rb') as f:
        hdr = f.read(0x400)
    if hdr[:2] != b'MZ':
        raise ValueError('not MZ')
    pe_off = int.from_bytes(hdr[0x3c:0x40], 'little')
    with open(path, 'rb') as f:
        f.seek(pe_off)
        pe = f.read(0x200)
    if pe[:4] != b'PE\0\0':
        raise ValueError('not PE')
    nsec = int.from_bytes(pe[6:8], 'little')
    opt_size = int.from_bytes(pe[20:22], 'little')
    opt_off = pe_off + 24
    with open(path, 'rb') as f:
        f.seek(opt_off)
        opt = f.read(opt_size)
    base = int.from_bytes(opt[28:32], 'little')
    sec_off = opt_off + opt_size
    with open(path, 'rb') as f:
        f.seek(sec_off)
        secbytes = f.read(40 * nsec)
    secs = []
    for i in range(nsec):
        b = secbytes[i * 40:(i + 1) * 40]
        name = b[:8].split(b'\0', 1)[0].decode('ascii', 'replace')
        vsize = int.from_bytes(b[8:12], 'little')
        vaddr = int.from_bytes(b[12:16], 'little')
        rawsize = int.from_bytes(b[16:20], 'little')
        rawptr = int.from_bytes(b[20:24], 'little')
        secs.append((name, base + vaddr, vsize, vaddr, rawptr, rawsize))
    return base, secs

def va_to_off(va, secs):
    for name, vastart, vsize, relva, rawptr, rawsize in secs:
        if vastart <= va < vastart + max(vsize, rawsize):
            off = rawptr + (va - vastart)
            if off < rawptr + rawsize:
                return off, name
    return None, None

def source_of(body):
    # body: latest rows before the call, earliest first; argument is last push before call.
    has_table = any(('0x%x' % B78BC4) in r[3].lower() or ('0x%08x' % B78BC4) in r[3].lower() for r in body)
    has_obj = any(any(('0x%x' % x) in r[3].lower() for x in (OBJ_LO, OBJ_HI)) for r in body)
    pushes = [r for r in body if r[2] == 'push']
    argpush = pushes[-1] if pushes else None
    arg = argpush[3].lower() if argpush else ''
    argimm = parse_imm(arg)
    is_imm_push = bool(argpush and (arg.startswith('0x') or re.fullmatch(r'[0-9]+', arg)))
    if has_table:
        return 'b78bc4_deref'
    if has_obj and OBJ_LO <= (argimm or 0) <= OBJ_HI:
        return 'object_va_range'
    if has_obj:
        return 'object_va_range'
    if arg.startswith('dword ptr [esp') or arg.startswith('dword ptr [ebp'):
        return 'stack_parameter'
    if is_imm_push:
        return 'constant'
    return 'other_global_or_register'

def main():
    out = []
    w = out.append
    h_tsv = sha256(TSV)
    h_pe = sha256(PE)
    h_sym = sha256(SYM)
    w('=== 1. CORPUS HASHES AND ROW COUNT ===')
    w('tsv_path\t%s' % clean(TSV))
    w('tsv_sha256\t%s\t(expected 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e)' % h_tsv)
    w('pe_path\t%s' % clean(PE))
    w('pe_sha256\t%s\t(expected 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476)' % h_pe)
    w('sym_path\t%s' % clean(SYM))
    w('sym_sha256\t%s\t(expected 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688)' % h_sym)

    callsites = {t: {} for t in TARGETS}
    fake_callsites = {}
    body = []
    fallback = []
    wrapper_range = {}
    n = 0
    tset = set(TARGETS)
    # ONE streaming pass over the TSV.
    with open(TSV, 'rt', encoding='utf-8', errors='replace') as f:
        for line in f:
            n += 1
            line = line.rstrip('\n')
            p = line.split('\t')
            if len(p) < 4:
                continue
            try:
                addr = int(p[0], 16)
            except ValueError:
                continue
            row = (addr, p[1], p[2], p[3])
            # Strict caller body: nearest preceding ret through call, capped at MAX_BODY rows.
            if p[2] == 'ret':
                body = []
                fallback = []
            else:
                if len(body) >= MAX_BODY:
                    body.pop(0)
                body.append(row)
            if len(fallback) >= MAX_BODY:
                fallback.pop(0)
            fallback.append(row)
            if WRAPPER_LO <= addr <= WRAPPER_HI:
                wrapper_range[addr] = row
                if len(wrapper_range) > 4096:
                    wrapper_range.clear()  # bounded guard; never expected to trigger
            if p[2] in ('call', 'jmp') and p[3].lower().startswith('0x'):
                try:
                    tgt = int(p[3].lower()[2:], 16)
                except ValueError:
                    continue
                if tgt in tset:
                    callsites[tgt][addr] = (row, list(body), len(body))
                if tgt == FAKE:
                    fake_callsites[addr] = row
    w('tsv_rows\t%d' % n)
    w('tsv_rows_expected\t1392706')

    w('')
    w('=== 2. DIRECT CALL SITES TO THE FOUR ACCESSOR WRAPPERS ===')
    all_sites = []
    for t in TARGETS:
        addrs = sorted(callsites[t])
        w('target\t0x%x\tcaller_count\t%d' % (t, len(addrs)))
        for a in addrs:
            row, b, blen = callsites[t][a]
            all_sites.append((a, t, b, blen))
            w('  %06x\t%s\t%s\t%s\tbody_rows\t%d' % (row + (blen,)))
    w('distinct_callsite_count\t%d' % len(all_sites))

    w('')
    w('=== 3. STRICT CALLER BODIES AND ARGUMENT SOURCE ===')
    hist = {}
    percaller = []
    for a, t, b, blen in all_sites:
        src = source_of(b)
        hist[src] = hist.get(src, 0) + 1
        percaller.append((a, t, src, b, blen))
        w('--- caller 0x%x -> 0x%x | source %s | body_rows %d (cap %d) ---' % (a, t, src, blen, MAX_BODY))
        for r in b:
            w('  %06x\t%s\t%s\t%s' % r)
    w('--- argument source histogram ---')
    for k in sorted(hist):
        w('%s\t%d' % (k, hist[k]))
    w('h1_supported\t%s' % ('yes' if hist.get('b78bc4_deref', 0) + hist.get('object_va_range', 0) > 0 else 'no'))

    w('')
    w('=== 4. PE BYTE ANCHORS (BOUNDED READS) ===')
    base, secs = pe_sections(PE)
    w('pe_image_base\t0x%x' % base)
    for name, vastart, vsize, relva, rawptr, rawsize in secs:
        w('section\t%s\tva\t0x%x\tvirtual_size\t0x%x\traw_ptr\t0x%x\traw_size\t0x%x' % (clean(name), vastart, vsize, rawptr, rawsize))
    anchors = sorted(all_sites)[:MAX_ANCHORS]
    with open(PE, 'rb') as f:
        for a, t, b, blen in anchors:
            off, sec = va_to_off(a, secs)
            if off is None:
                w('anchor\t0x%x\tERROR no section mapping' % a)
                continue
            f.seek(off)
            data = f.read(24)
            hexb = data.hex()
            imm = int.from_bytes(data[1:5], 'little', signed=True)
            calc = a + 5 + imm
            # TSV bytes for the same site
            tsv_bytes = ''
            for x in b:
                if x[0] == a:
                    tsv_bytes = x[1]
                    break
            ok = bool(data[0] == 0xE8 and calc == t and tsv_bytes == hexb[:len(tsv_bytes)])
            w('anchor\t0x%x\tsection\t%s\tfile_off\t0x%x\tbytes24\t%s\te8\t0x%02x\trel\t0x%x\tcalc_target\t0x%x\ttsv_bytes\t%s\tmatch\t%s' % (a, clean(sec), off, hexb, data[0], imm & 0xffffffff, calc, tsv_bytes, ok))

    w('')
    w('=== 5. POSITIVE AND NEGATIVE CONTROLS ===')
    for t in (0x7cb416, 0x7cb428, 0x7cb44b, 0x7cb47a):
        rows = sorted(v[0] for v in callsites[t].values()) if t in callsites else []
        # wrapper body reconstruction from the same single pass: nearest preceding ret through first call in wrapper range
        wr = []
        for a in range(t, WRAPPER_HI):
            if a in wrapper_range:
                wr.append(wrapper_range[a])
                if wrapper_range[a][2] == 'call' and parse_imm(wrapper_range[a][3]) in WRAPPER_RET_TARGETS:
                    break
        hit = [r for r in wr if r[2] == 'call' and parse_imm(r[3]) in WRAPPER_RET_TARGETS]
        w('positive\t0x%x\twrapper_rows\t%d\tdirect_to_7cd9f5_or_7cda56\t%s' % (t, len(wr), 'yes' if hit else 'no'))
        for r in wr:
            w('  %06x\t%s\t%s\t%s' % r)
    w('negative\t0x%x\tdirect_call_rows\t%d' % (FAKE, len(fake_callsites)))
    for a, row in sorted(fake_callsites.items()):
        w('  %06x\t%s\t%s\t%s' % row)

    w('')
    w('=== 6. OUTPUT SANITY ===')
    txt = '\n'.join(str(x) for x in out)
    w('result_cr_count\t%d' % txt.count('\r'))
    w('result_backtick_count\t%d' % txt.count(chr(96)))
    w('verdict\t%s' % ('H1' if hist.get('b78bc4_deref', 0) + hist.get('object_va_range', 0) > 0 else 'H2'))

    payload = '\n'.join(str(x) for x in out) + '\n'
    payload = payload.replace('\r', '').replace(chr(96), '')
    with open(RESULT, 'w', encoding='utf-8', newline='\n') as f:
        f.write(payload)
    print('wrote %s (%d lines, %d bytes, %d CR, %d backticks)' % (RESULT, payload.count('\n'), len(payload.encode('utf-8')), payload.count('\r'), payload.count(chr(96))))

if __name__ == '__main__':
    main()
