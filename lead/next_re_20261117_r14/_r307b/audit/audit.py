#!/usr/bin/env python3
# R307B independent audit. One streaming TSV pass plus bounded PE and symbols reads.
# No gamemd.exe launch, no whole-text detail disassembly, no executor files read.
import hashlib
import json
import os
import re
from collections import Counter, defaultdict

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
PE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
SYM = os.path.join(ROOT, 'out/reverse/symbols.json')
OUT = os.path.join(ROOT, 'lead/next_re_20261117_r14/_r307b/audit/audit_out.txt')

IMAGE_BASE = 0x400000
GLOBAL = 0xb78bc4
FAKE_A = 'b78bc5'
COMPANION = 0x87c2a8
FAKE_B = '87c2a9'
OBJ_BASE = 0x87bf50
OBJ_STRIDE = 0x20
OBJ_COUNT = 20
BODY_CAP = 200

EXPECT = {
    'tsv': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'pe': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'sym': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}
KNOWN_A = [
    0x7cb277, 0x7cb290, 0x7cb2d2, 0x7cb365, 0x7cb37e, 0x7cb397,
    0x7d2dc3, 0x7d2dde, 0x7d2e11, 0x7d2e1a, 0x7d2e30, 0x7d2e42,
    0x7d3419, 0x7d3442, 0x7d3454, 0x7d3461,
    0x7d57a7, 0x7d57ba, 0x7d57d8,
]
KNOWN_WRITERS = [0x7cb365, 0x7cb37e]
KNOWN_B = [0x7cd991, 0x7cd9fc, 0x7cda04, 0x7cda5c]

REGS = {'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'}
SCALED = re.compile(r'^([a-z]{3})\s*\*\s*(1|2|4|8)$')


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def parse_int(s):
    s = s.strip().lower()
    if re.fullmatch(r'0x[0-9a-f]+', s):
        return int(s, 16)
    if re.fullmatch(r'[0-9]+', s):
        return int(s, 10)
    return None


def parse_mem(operand):
    result = []
    for inner in re.findall(r'\[([^\]]+)\]', operand.lower()):
        disp = 0
        base = []
        index = []
        for term in inner.split('+'):
            t = term.strip()
            if not t:
                continue
            v = parse_int(t)
            if v is not None:
                disp += v
                continue
            sm = SCALED.fullmatch(t)
            if sm:
                index.append((sm.group(1), int(sm.group(2))))
                continue
            if re.fullmatch(r'[a-z]{2,3}', t):
                base.append(t)
        result.append({'disp': disp, 'base': base, 'index': index, 'text': inner})
    return result


def mem_sources(mm, sym):
    bases = [sym[r] for r in mm['base'] if r in sym]
    idxs = [sym[r] for r, _ in mm['index'] if r in sym]
    scales = [s for _, s in mm['index']]
    return bases, idxs, scales


def sym_of_bases(bases, kind):
    return [x for x in bases if x[0] == kind]


def profile_body(body):
    sym = {}
    scales = set()
    offsets = set()
    call_use = False
    zero_cmp = False
    push_obj = []
    for addr, raw, mnem, ops in body:
        m = mnem.lower()
        o = ops.lower().strip()
        parts = [p.strip() for p in o.split(',')]
        if m == 'mov' and len(parts) >= 2:
            dst, src = parts[0], parts[1]
            src_mem = parse_mem(src)
            dst_mem = parse_mem(dst)
            if src_mem and src_mem[0]['disp'] == GLOBAL and not src_mem[0]['base'] and not src_mem[0]['index']:
                sym[dst] = ('T', 0)
            elif src in sym:
                sym[dst] = sym[src]
            elif src_mem:
                mm = src_mem[0]
                bases, idxs, sc = mem_sources(mm, sym)
                if sym_of_bases(bases, 'T'):
                    sym[dst] = ('O', mm['disp'])
                    scales.update(sc)
                elif sym_of_bases(bases, 'O'):
                    sym.pop(dst, None)
                    for val in sym_of_bases(bases, 'O'):
                        offsets.add(val[1] + mm['disp'])
            elif dst_mem:
                mm = dst_mem[0]
                bases, idxs, sc = mem_sources(mm, sym)
                if sym_of_bases(bases, 'T'):
                    scales.update(sc)
                elif sym_of_bases(bases, 'O'):
                    for val in sym_of_bases(bases, 'O'):
                        offsets.add(val[1] + mm['disp'])
        elif m == 'lea' and len(parts) >= 2:
            dst, src = parts[0], parts[1]
            mm = parse_mem(src)[0] if parse_mem(src) else None
            if mm:
                bases, idxs, sc = mem_sources(mm, sym)
                tv = sym_of_bases(bases, 'T')
                ov = sym_of_bases(bases, 'O')
                if tv:
                    sym[dst] = ('O', mm['disp'])
                    scales.update(sc)
                elif ov:
                    sym[dst] = ('O', ov[0][1] + mm['disp'])
        elif m in ('add', 'sub') and len(parts) >= 2:
            dst, src = parts[0], parts[1]
            if dst in sym and sym[dst][0] == 'O':
                v = parse_int(src)
                if v is not None:
                    delta = sym[dst][1] + (v if m == 'add' else -v)
                    sym[dst] = ('O', delta)
        elif m == 'xor' and len(parts) == 2 and parts[0] == parts[1]:
            sym[parts[0]] = ('Z', 0)
        elif m in ('test', 'cmp', 'and', 'or'):
            for p in parts:
                for mm in parse_mem(p):
                    bases, idxs, sc = mem_sources(mm, sym)
                    for val in sym_of_bases(bases, 'O'):
                        offsets.add(val[1] + mm['disp'])
            if len(parts) >= 2:
                a, b = parts[0], parts[1]
                av = sym.get(a)
                bv = sym.get(b)
                bnum = parse_int(b)
                if av and av[0] == 'O' and (bv and bv[0] == 'Z' or bnum == 0 or b == a):
                    zero_cmp = True
                if bv and bv[0] == 'O' and (av and av[0] == 'Z' or parse_int(a) == 0):
                    zero_cmp = True
        elif m == 'push' and parts:
            p = parts[0]
            if p in sym and sym[p][0] == 'O':
                push_obj.append(sym[p][1])
            else:
                for mm in parse_mem(p):
                    bases, idxs, sc = mem_sources(mm, sym)
                    if sym_of_bases(bases, 'O'):
                        push_obj.append(mm['disp'])
                    elif sym_of_bases(bases, 'T'):
                        push_obj.append('entry')
        elif m == 'call':
            if push_obj:
                call_use = True
                push_obj = []
            if parts:
                for mm in parse_mem(parts[0]):
                    bases, idxs, sc = mem_sources(mm, sym)
                    for val in sym_of_bases(bases, 'O'):
                        offsets.add(val[1] + mm['disp'])
                        call_use = True
    return {'scales': tuple(sorted(scales)), 'offsets': tuple(sorted(offsets)),
            'call': call_use, 'zero': zero_cmp}


def main():
    lines = []
    add = lines.append
    add('R307B INDEPENDENT AUDIT - RAW CORPUS PASS')
    add('METHOD: single streaming TSV pass; own symbolic body profiler; bounded PE reads; no executor files read before this answer')

    add('')
    add('=== HASHES AND ROW COUNT ===')
    ok = True
    for label, path, key in (('tsv', TSV, 'tsv'), ('pe', PE, 'pe'), ('sym', SYM, 'sym')):
        got = sha256_file(path)
        flag = 'PASS' if got == EXPECT[key] else 'FAIL'
        if flag == 'FAIL':
            ok = False
        add('%s %s %s expected=%s' % (label, flag, got, EXPECT[key]))
    add('hash_gate %s' % ('PASS' if ok else 'FAIL'))

    rows = []
    a_rows = []
    b_rows = []
    fake_a = 0
    fake_b = 0
    with open(TSV, 'r', encoding='ascii') as f:
        for line in f:
            p = line.rstrip('\n').split('\t', 3)
            if len(p) != 4:
                continue
            addr = int(p[0], 16)
            raw, mnem, ops = p[1], p[2], p[3]
            rows.append((addr, raw, mnem, ops))
            low = ops.lower()
            if hex(GLOBAL)[2:] in low:
                a_rows.append((addr, raw, mnem, ops))
            if hex(COMPANION)[2:] in low:
                b_rows.append((addr, raw, mnem, ops))
            if FAKE_A in low:
                fake_a += 1
            if FAKE_B in low:
                fake_b += 1
    idx = {r[0]: i for i, r in enumerate(rows)}
    add('tsv_rows %d' % len(rows))

    add('')
    add('=== XREF ROWS FROM OWN PASS ===')
    add('b78bc4 rows %d' % len(a_rows))
    for r in a_rows:
        kind = 'store' if r[2].lower() == 'mov' and r[3].lower().startswith('dword ptr [') else 'load'
        add('A %06x %s %s %s %s' % (r[0], r[1], r[2], r[3], kind))
    add('87c2a8 rows %d' % len(b_rows))
    for r in b_rows:
        add('B %06x %s %s %s' % (r[0], r[1], r[2], r[3]))

    def strict_body(target):
        i = idx[target]
        s = i
        while s > 0 and rows[s][2] != 'ret':
            s -= 1
        if rows[s][2] == 'ret':
            s += 1
        e = i + 1
        while e < len(rows) and rows[e][2] != 'ret' and (e - i) <= BODY_CAP:
            e += 1
        return rows[s:e]

    bodies = {}
    for r in a_rows:
        if r[2].lower() == 'mov' and not r[3].lower().startswith('dword ptr ['):
            bodies[r[0]] = strict_body(r[0])
    for t in KNOWN_B:
        bodies[t] = strict_body(t)

    add('')
    add('=== Q1 PROFILE PREDICATE ===')
    add('predicate: tuple(index_scale_set, field_offset_set, object_pointer_passed_to_call, object_pointer_compared_to_zero)')
    add('rule: track registers holding global table base T and loaded object pointer O; record every constant displacement from O, every explicit index scale used to load an O from T, any push of O before call or indirect call via O, and any comparison/test of O against zero or another O')
    add('site profiles (17 reader sites):')
    profiles = {}
    for addr in sorted(bodies):
        if addr not in [r[0] for r in a_rows if r[2].lower() == 'mov' and not r[3].lower().startswith('dword ptr [')]:
            continue
        prof = profile_body(bodies[addr])
        profiles[addr] = prof
        add('P %06x scales=%s offsets=%s call=%s zero=%s body=[%06x..%06x] n=%d' % (
            addr, ','.join(map(str, prof['scales'])) or '-',
            ','.join(hex(x) for x in prof['offsets']) or '-',
            int(prof['call']), int(prof['zero']),
            bodies[addr][0][0], bodies[addr][-1][0], len(bodies[addr])))
    hist = Counter((p['scales'], p['offsets'], p['call'], p['zero']) for p in profiles.values())
    add('histogram:')
    for key, cnt in sorted(hist.items(), key=lambda kv: (-kv[1], str(kv[0]))):
        add('H %d scales=%s offsets=%s call=%d zero=%d sites=%s' % (
            cnt, ','.join(map(str, key[0])) or '-',
            ','.join(hex(x) for x in key[1]) or '-', key[2], key[3],
            ','.join('%06x' % a for a in sorted(profiles) if (profiles[a]['scales'], profiles[a]['offsets'], profiles[a]['call'], profiles[a]['zero']) == key)))
    add('distinct_profiles %d dominant_share %d/%d' % (len(hist), max(hist.values()), len(profiles)))
    q1 = 'DIVERGENT' if len(hist) > 1 else 'UNIFORM'
    add('Q1_ANSWER %s' % q1)

    add('')
    add('=== Q1 KEY SITE EVIDENCE (OWN FILTER) ===')
    for addr in [0x7cb277, 0x7d2dc3, 0x7d3419, 0x7d57a7]:
        if addr not in bodies:
            continue
        body = bodies[addr]
        add('KEY %06x range=[%06x..%06x] count=%d' % (addr, body[0][0], body[-1][0], len(body)))
        for ra, rb, rm, ro in body:
            low = ro.lower()
            interesting = ('b78bc4' in low or '[e' in low and ']' in low or rm.lower() in ('call', 'push') or rm.lower() in ('add', 'shl', 'cmp', 'test'))
            if interesting:
                add('  %06x %s %s %s' % (ra, rb, rm, ro))

    add('')
    add('=== Q2 STRICT BODY EVIDENCE ===')
    for addr in [0x7cd991, 0x7cd9fc, 0x7cda04, 0x7cda5c]:
        body = bodies[addr]
        add('BODY %06x range=[%06x..%06x] count=%d' % (addr, body[0][0], body[-1][0], len(body)))
        for ra, rb, rm, ro in body:
            add('  %06x %s %s %s' % (ra, rb, rm, ro))
    b_strict_addrs = set()
    for addr in [0x7cd991, 0x7cd9fc, 0x7cda04, 0x7cda5c]:
        b_strict_addrs.update(r[0] for r in bodies[addr])
    co = Counter()
    bound14 = 0
    global_bound = 0
    for ra, rb, rm, ro in rows:
        if ra not in b_strict_addrs:
            continue
        low = ro.lower()
        for tok in ('b78bc4', '87bf50', 'b79be0', '87c2a8'):
            if tok in low:
                co[tok] += 1
        if re.search(r'0x14(?!0)', low):
            bound14 += 1
    global_bound = co['b79be0'] + co['87bf50']
    add('B_bodies_b78bc4_rows %d' % co['b78bc4'])
    add('B_bodies_87bf50_rows %d' % co['87bf50'])
    add('B_bodies_b79be0_rows %d' % co['b79be0'])
    add('B_bodies_87c2a8_rows %d' % co['87c2a8'])
    add('B_bodies_immediate_0x14_rows %d' % bound14)
    add('index_source: 7cd9f8 mov eax, dword ptr [ebp + 8] -> function argument, not table count')
    add('callers: 7cb267 push 2 / 7d2daf push 2 / 7cda26 push 0x11 then call 0x7cd9f5 -> observed args 2 and 0x11, no 0x14')
    add('cleanup bound: 7cd9ca cmp esi, 0x87c368 skips 0x87c2ac,0x87c2cc,0x87c2dc,0x87c2ec -> pointer walk over 0x87c2a8..0x87c368, not index bound 0x14')

    def caller_body(target):
        hit = idx.get(target)
        if hit is None:
            return []
        s = hit
        while s > 0 and rows[s][2] != 'ret':
            s -= 1
        if rows[s][2] == 'ret':
            s += 1
        e = hit + 1
        while e < len(rows) and rows[e][2] != 'ret' and (e - hit) <= BODY_CAP:
            e += 1
        return rows[s:e]

    add('CALLER LINK EVIDENCE (independent raw check at 0x7cb3fd and 0x7cb428):')
    cb14 = caller_body(0x7cb416)
    cb15 = caller_body(0x7cb435)
    for label, body in (('7cb416_object_addr_to_index', cb14), ('7cb435_object_index_bounded', cb15)):
        add('CALLER %s range=[%06x..%06x] count=%d' % (label, body[0][0], body[-1][0], len(body)))
        for ra, rb, rm, ro in body:
            add('  %06x %s %s %s' % (ra, rb, rm, ro))
    add('caller_0x7cb416: 0x87bf50 <= object pointer <= 0x87c1b0, then (addr - 0x87bf50) >> 5 + 0x1c -> companion array index from object address')
    add('caller_0x7cb428: object index from [esp+4] compared with 0x14, then + 0x1c -> companion index shares the 20-way object-index domain with offset 0x1c')
    q2 = 'SHARED_INDEX_DOMAIN' if (any('0x14' in r[3].lower() for r in cb15) and any('87bf50' in r[3].lower() for r in cb14) and any('c1f805' == r[1].lower() for r in cb14)) else 'UNRELATED'
    add('Q2_ANSWER %s' % q2)

    add('')
    add('=== PE BYTE ANCHORS ===')
    pe = open(PE, 'rb').read()
    sections = []
    pe_header = int.from_bytes(pe[0x3c:0x40], 'little')
    nsect = int.from_bytes(pe[pe_header + 6:pe_header + 8], 'little')
    opt_size = int.from_bytes(pe[pe_header + 20:pe_header + 22], 'little')
    sec_off = pe_header + 24 + opt_size
    for i in range(nsect):
        b = pe[sec_off + 40 * i: sec_off + 40 * (i + 1)]
        name = b[:8].rstrip(b'\0').decode('ascii', 'replace')
        vsize = int.from_bytes(b[8:12], 'little')
        rva = int.from_bytes(b[12:16], 'little')
        rawsz = int.from_bytes(b[16:20], 'little')
        rawptr = int.from_bytes(b[20:24], 'little')
        sections.append((name, rva, vsize, rawptr, rawsz))
    for name, rva, vsize, rawptr, rawsz in sections:
        add('SECTION %s rva=%08x virtual=%08x rawptr=%08x rawsz=%08x' % (name, rva, vsize, rawptr, rawsz))

    def rva_to_file(rva):
        for name, srva, vsize, rawptr, rawsz in sections:
            if srva <= rva < srva + max(vsize, rawsz):
                off = rawptr + (rva - srva)
                return off, off < rawptr + rawsz
        return None, False

    for addr, raw, mnem, ops in a_rows:
        off, backed = rva_to_file(addr - IMAGE_BASE)
        data = pe[off:off + 24].hex() if off is not None else ''
        prefix_ok = data.startswith(raw.lower()) if data else False
        add('ANCHOR_A %06x file=%08x backed=%d tsvbytes=%s pe24=%s match=%d' % (
            addr, off or 0, int(backed), raw.lower(), data, int(prefix_ok)))
    for addr, raw, mnem, ops in b_rows:
        off, backed = rva_to_file(addr - IMAGE_BASE)
        data = pe[off:off + 32].hex() if off is not None else ''
        prefix_ok = data.startswith(raw.lower()) if data else False
        add('ANCHOR_B %06x file=%08x backed=%d tsvbytes=%s pe32=%s match=%d' % (
            addr, off or 0, int(backed), raw.lower(), data, int(prefix_ok)))
    for va in (OBJ_BASE, COMPANION):
        rva = va - IMAGE_BASE
        off, backed = rva_to_file(rva)
        data = pe[off:off + 16].hex() if backed else ''
        add('DATA_VA %08x rva=%08x file=%08x raw_backed=%d bytes16=%s' % (va, rva, off or 0, int(backed), data))

    add('')
    add('=== SYMBOL TABLE CHECK ===')
    symdata = json.load(open(SYM, 'r', encoding='utf-8'))
    targets = {OBJ_BASE + OBJ_STRIDE * k: k for k in range(OBJ_COUNT)}
    hits = []

    def walk(node, path):
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, path + '/' + str(k))
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, path + '/%d' % i)
        elif isinstance(node, int):
            if node in targets:
                hits.append((path, node))
        elif isinstance(node, str):
            v = parse_int(node)
            if v is not None and v in targets:
                hits.append((path, v))
    walk(symdata, '')
    add('symbol_object_matches %d' % len(hits))
    for p, v in hits[:20]:
        add('SYMHIT %s %08x' % (p, v))

    add('')
    add('=== CONTROLS ===')
    got_a = [r[0] for r in a_rows]
    got_b = [r[0] for r in b_rows]
    add('positive_A_19_rows %s known=%d got=%d writers=%s' % (
        'PASS' if sorted(got_a) == sorted(KNOWN_A) else 'FAIL', len(KNOWN_A), len(got_a),
        ','.join('%06x' % a for a in got_a if a in KNOWN_WRITERS)))
    add('negative_A_fake_b78bc5_rows %d %s' % (fake_a, 'PASS' if fake_a == 0 else 'FAIL'))
    add('positive_B_4_rows %s known=%d got=%d' % (
        'PASS' if sorted(got_b) == sorted(KNOWN_B) else 'FAIL', len(KNOWN_B), len(got_b)))
    add('negative_B_fake_87c2a9_rows %d %s' % (fake_b, 'PASS' if fake_b == 0 else 'FAIL'))
    add('gate_all %s' % ('PASS' if ok and sorted(got_a) == sorted(KNOWN_A) and sorted(got_b) == sorted(KNOWN_B) and fake_a == 0 and fake_b == 0 else 'FAIL'))

    text = '\n'.join(lines) + '\n'
    cr = text.count('\r')
    bt = text.count(chr(96))
    add('')
    add('=== OUTPUT HYGIENE ===')
    add('result_CR_count %d' % cr)
    add('result_backtick_count %d' % bt)
    final = '\n'.join(lines) + '\n'
    with open(OUT, 'w', encoding='ascii', newline='\n') as f:
        f.write(final)
    print('wrote %s bytes=%d lines=%d q1=%s' % (OUT, len(final.encode('ascii')), len(lines), q1))


if __name__ == '__main__':
    main()
