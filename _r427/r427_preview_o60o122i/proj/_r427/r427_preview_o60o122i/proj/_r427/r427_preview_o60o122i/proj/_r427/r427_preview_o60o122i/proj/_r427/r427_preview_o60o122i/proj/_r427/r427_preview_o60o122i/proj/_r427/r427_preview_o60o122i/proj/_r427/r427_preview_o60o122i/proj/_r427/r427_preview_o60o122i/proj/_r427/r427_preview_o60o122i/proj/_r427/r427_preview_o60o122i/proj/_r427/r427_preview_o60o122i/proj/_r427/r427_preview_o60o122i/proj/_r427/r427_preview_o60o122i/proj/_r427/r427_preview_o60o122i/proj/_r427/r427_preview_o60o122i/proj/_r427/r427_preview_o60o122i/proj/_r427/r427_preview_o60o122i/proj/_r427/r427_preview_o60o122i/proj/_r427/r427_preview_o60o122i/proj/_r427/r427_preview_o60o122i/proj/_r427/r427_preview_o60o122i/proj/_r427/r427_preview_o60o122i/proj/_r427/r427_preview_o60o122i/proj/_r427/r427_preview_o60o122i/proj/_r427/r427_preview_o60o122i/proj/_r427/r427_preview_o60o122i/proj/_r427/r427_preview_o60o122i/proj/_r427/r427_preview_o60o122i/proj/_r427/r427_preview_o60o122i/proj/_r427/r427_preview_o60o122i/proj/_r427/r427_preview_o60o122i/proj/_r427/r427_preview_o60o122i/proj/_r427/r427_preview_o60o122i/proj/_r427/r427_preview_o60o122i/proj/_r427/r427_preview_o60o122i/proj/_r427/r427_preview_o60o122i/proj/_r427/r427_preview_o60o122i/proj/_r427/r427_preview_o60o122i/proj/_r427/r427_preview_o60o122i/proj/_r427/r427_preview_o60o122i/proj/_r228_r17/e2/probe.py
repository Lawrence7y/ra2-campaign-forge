# R228 e2 probe: decimal conversion chain + list separator + charset scanner
# Read-only static forensics. No detail=True on bulk scans. No backticks in output.
import sys, hashlib, re
sys.path.insert(0, '_r228_r17')
import lib_r228 as L

BIN = 'ra2bench/gamemd.exe'
data = open(BIN, 'rb').read()
print('=== BINARY ===')
print('path', BIN)
print('size', len(data))
print('sha256', hashlib.sha256(data).hexdigest())
print('imagebase', hex(L.IMAGEBASE))
print('text_va0', hex(L.TEXT_VA0), 'text_va1', hex(L.TEXT_VA1), 'text_vsz_end', hex(L.TEXT_VSZ_END))
print()

STACK_PAT = re.compile(r'\[ebp\s*\+\s*(0x[0-9a-fA-F]+|\d+)\]')


def stack_access(ins):
    res = {}
    for a, sz, mn, op in ins:
        parts = op.split(',')
        for idx, od in enumerate(parts):
            m = STACK_PAT.search(od)
            if not m:
                continue
            tok = m.group(1)
            off = int(tok, 16) if tok.lower().startswith('0x') else int(tok)
            is_write = (idx == 0 and mn in ('mov', 'movzx', 'movsx', 'lea', 'pop', 'xchg'))
            kind = 'write' if is_write else 'read'
            res.setdefault(off, []).append((a, mn, op, kind))
    return res


def dump_range(title, entry, limit=4000):
    print('===', title, hex(entry), '===')
    ext = L.extent(entry, limit)
    if not ext:
        print('EXTENT: NONE')
        return None
    start, end, ins = ext
    print('count', len(ins))
    print('start', hex(start))
    print('end', hex(end))
    print('last_insn', L.fmt(ins[-1]))
    print('rets', [hex(x) for x in L.rets(ins)])
    print('calls', [(hex(a), mn, op) for a, mn, op in L.calls(ins)])
    print('jccs', [(hex(a), mn, op) for a, mn, op in L.jccs(ins)])
    gr = L.global_refs(ins)
    print('global_refs', [(hex(a), mn, op, hex(v)) for a, mn, op, v in gr])
    sa = stack_access(ins)
    print('--- stack slots [ebp+off] ---')
    for off in (8, 0xc, 0x10, 0x14, 0x18):
        rec = sa.get(off, [])
        reads = [r for r in rec if r[3] == 'read']
        print('slot', hex(off), 'total', len(rec), 'reads', len(reads),
              'read_sites', [hex(r[0]) for r in reads],
              'all', [(hex(r[0]), r[1], r[3]) for r in rec])
    print('--- push/call sequence ---')
    for a, sz, mn, op in ins:
        if mn.startswith('push') or mn.startswith('call') or mn.startswith('ret'):
            print(L.fmt((a, sz, mn, op)))
    print('--- full disasm ---')
    for i in ins:
        print(L.fmt(i))
    print()
    return ins


ins_468c = dump_range('F1_7d468c', 0x7d468c)
ins_46b9 = dump_range('F2_7d46b9', 0x7d46b9)
ins_6cf0 = dump_range('F3_7d6cf0', 0x7d6cf0)
ins_cd790 = dump_range('F4_7cd790', 0x7cd790)

print('=== KEY INSTRUCTIONS (detail via one) ===')
for a in (0x7d468f, 0x7d4695):
    i = L.one(a)
    print('KEY', hex(a), (i.mnemonic + ' ' + i.op_str + ' | ' + i.bytes.hex()) if i else 'NONE')

print()
print('=== CHARSET ADDR HITS in 0x7cd790 body ===')
keys = ('0x87c59a', '0x87c590', '0x87c79c')
if ins_cd790:
    for a, sz, mn, op in ins_cd790:
        low = op.lower()
        for key in keys:
            if key in low:
                i = L.one(a)
                print(hex(a), key, (i.mnemonic + ' ' + i.op_str + ' | ' + i.bytes.hex()) if i else 'NONE')

print()
print('=== E8 CALL SITE SCAN (streaming, lite) ===')
ends, cnt = L.build_endmap(L.TEXT_VA0, L.TEXT_VA1)
starts = set(ends.values())
print('endmap_count', cnt, 'unique_starts', len(starts))
blob = L.bytes_at(L.TEXT_VA0, L.TEXT_VA1 - L.TEXT_VA0)
sites = {}
for site, tgt in L.e8_targets(blob, L.TEXT_VA0):
    if site not in starts:
        continue
    i = L.insn_at(site)
    if not i or i[2] != 'call':
        continue
    t = L._tgt(i[3])
    if t is not None:
        sites.setdefault(t, []).append(site)
for target in (0x7d468c, 0x7d46b9, 0x7d6cf0, 0x7cd790):
    lst = sites.get(target, [])
    print('target', hex(target), 'site_count', len(lst), 'sites', [hex(x) for x in lst])

print()
print('=== DONE ===')
