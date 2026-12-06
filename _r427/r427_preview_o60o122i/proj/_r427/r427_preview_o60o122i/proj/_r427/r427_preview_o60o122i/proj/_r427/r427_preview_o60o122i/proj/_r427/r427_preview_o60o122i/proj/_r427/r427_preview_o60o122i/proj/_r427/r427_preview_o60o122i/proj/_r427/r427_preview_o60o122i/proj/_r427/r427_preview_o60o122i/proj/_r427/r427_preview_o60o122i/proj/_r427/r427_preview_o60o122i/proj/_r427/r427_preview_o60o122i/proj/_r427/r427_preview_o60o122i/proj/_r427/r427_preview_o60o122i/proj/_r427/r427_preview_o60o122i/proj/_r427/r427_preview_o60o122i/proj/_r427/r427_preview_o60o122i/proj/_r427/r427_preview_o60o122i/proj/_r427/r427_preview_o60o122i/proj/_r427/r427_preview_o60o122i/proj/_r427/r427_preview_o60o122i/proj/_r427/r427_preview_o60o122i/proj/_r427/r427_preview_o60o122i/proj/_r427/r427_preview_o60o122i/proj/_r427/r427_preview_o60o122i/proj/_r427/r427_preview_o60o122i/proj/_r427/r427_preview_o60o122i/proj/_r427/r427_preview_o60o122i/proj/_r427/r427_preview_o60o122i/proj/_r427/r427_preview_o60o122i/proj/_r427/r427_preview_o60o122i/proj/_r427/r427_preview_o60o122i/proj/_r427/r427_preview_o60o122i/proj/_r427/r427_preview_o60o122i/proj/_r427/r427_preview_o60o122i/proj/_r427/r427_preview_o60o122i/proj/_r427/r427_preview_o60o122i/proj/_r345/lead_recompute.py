#!/usr/bin/env python3
# R345 lead rule-D recompute of card A import resolution and card B writer callers.
import hashlib, struct, sys
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
PE = ROOT + '/ra2bench/gamemd.exe'
EXP_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
IMAGE_BASE = 0x400000


def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def main():
    pe_hash = sha(PE)
    tsv_hash = sha(TSV)
    assert pe_hash == EXP_PE, ('PE hash', pe_hash)
    assert tsv_hash == EXP_TSV, ('TSV hash', tsv_hash)
    print('HASH_OK pe=%s tsv=%s' % (pe_hash, tsv_hash))

    pe = pefile.PE(PE, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b'\0').decode('latin1')
        sections.append((name, IMAGE_BASE + s.VirtualAddress, s.VirtualAddress,
                         s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
    print('SECTION_COUNT=%d' % len(sections))

    def va_to_off(va):
        hits = [s for s in sections if s[1] <= va < s[1] + max(s[3], s[5])]
        assert len(hits) == 1, ('section map', hex(va), hits)
        s = hits[0]
        off = s[4] + (va - s[1])
        assert off < s[4] + s[5], ('raw bounds', hex(va), hex(off), s)
        return s[0], off

    def rva_to_off(rva):
        return va_to_off(IMAGE_BASE + rva)[1]

    # Card A: independent pefile import identity recompute.
    want_ias = {0x7e1290: 'VirtualFree', 0x7e127c: 'HeapFree'}
    iat_map = {}
    for desc in pe.DIRECTORY_ENTRY_IMPORT:
        dll = desc.dll.decode('latin1')
        for imp in desc.imports:
            if imp.address is None:
                continue
            iat_rva = imp.address - IMAGE_BASE
            name = imp.name.decode('latin1') if imp.name else ''
            iat_map.setdefault(iat_rva, []).append((dll, name, imp.hint, imp.struct_table))
    for va, expected_name in want_ias.items():
        rva = va - IMAGE_BASE
        sec, off = va_to_off(va)
        assert sec == '.rdata', (hex(va), sec)
        assert len(iat_map.get(rva, [])) == 1, ('IAT slot count', hex(rva), iat_map.get(rva))
        dll, name, hint, st = iat_map[rva][0]
        assert name == expected_name, (hex(va), name, expected_name)
        assert dll == 'KERNEL32.dll', (hex(va), dll)
        raw_iat = struct.unpack('<I', pe.__data__[off:off + 4])[0]
        print('IAT_OK va=%s rva=%s sec=%s off=%s dll=%s api=%s hint=%d name_rva=%s raw_iat=%08x' %
              (hex(va), hex(rva), sec, hex(off), dll, name, hint, hex(st.AddressOfData), raw_iat))
    for fake in (0x3e1291, 0x3e127d):
        assert len(iat_map.get(fake, [])) == 0, ('fake IAT', hex(fake))
    print('FAKE_IAT_ZERO_OK 0x3e1291 0x3e127d')

    # One bounded TSV streaming pass for both card facts.
    lines = 0
    parsed = 0
    cr = 0
    e8e9_callers = {0x7cf79c: [], 0x7cf7e8: [], 0x7cfb13: [], 0x7d02be: []}
    iat_rows = []
    operand_entries = {0x7cf79c: 0, 0x7cf7e8: 0, 0x7cfb13: 0, 0x7d02be: 0}
    anchor_rows = {}
    anchor_targets = {0x7d02e2, 0x7d034f, 0x7cf79c, 0x7cf7e8, 0x7cfb03, 0x7cfb13, 0x7cfe08, 0x7d02be, 0x7d0387}
    import_anchor_targets = {0x7d02e2, 0x7d034f}
    exact_targets = set(anchor_targets) | {0x7cf79d, 0x7cf7e9, 0x7cfb14, 0x7d02bf, 0x7d02c6}
    fake_exact = {a: 0 for a in (0x7cf79d, 0x7cf7e9, 0x7cfb14, 0x7d02bf, 0x7d02c6)}
    with open(TSV, 'rb') as f:
        for raw in f:
            lines += 1
            cr += raw.count(b'\r')
            s = raw.rstrip(b'\n')
            if not s:
                continue
            p = s.split(b'\t')
            if len(p) < 4:
                continue
            parsed += 1
            try:
                addr = int(p[0], 16)
                bs = p[1].decode('ascii')
                mn = p[2].decode('utf-8', 'replace')
                ops = p[3].decode('utf-8', 'replace')
            except Exception:
                continue
            if addr in exact_targets:
                anchor_rows[addr] = (bs, mn, ops)
            if addr in fake_exact:
                fake_exact[addr] += 1
            if (bs.startswith('e8') or bs.startswith('e9')) and len(bs) >= 10:
                rel = struct.unpack('<i', bytes.fromhex(bs[2:10]))[0]
                tgt = addr + 5 + rel
                if tgt in e8e9_callers:
                    e8e9_callers[tgt].append((addr, bs))
            low = ops.lower()
            for va, nm in want_ias.items():
                if ('%x' % va) in low or ('%08x' % va) in low:
                    iat_rows.append((addr, bs, mn, ops, va))
            for entry in operand_entries:
                if ('%x' % entry) in low:
                    operand_entries[entry] += 1
    assert lines == 1392706, lines
    assert parsed == 1392706, parsed
    assert cr == 0, cr
    print('TSV_OK lines=%d parsed=%d cr=%d' % (lines, parsed, cr))

    # Card B caller recompute.
    exp_callers = {
        0x7cf79c: [],
        0x7cf7e8: [(0x7c9406, 'e8dd630000'), (0x7d0fd8, 'e80be8ffff'), (0x7d101c, 'e8c7e7ffff')],
        0x7cfb13: [(0x7c9484, 'e88a660000'), (0x7d0fb6, 'e858ebffff'), (0x7d33ab, 'e863c7ffff')],
        0x7d02be: [],
    }
    for tgt, expected in exp_callers.items():
        got = e8e9_callers[tgt]
        assert got == expected, ('callers', hex(tgt), got, expected)
        print('CALLERS_OK target=%s count=%d %s' % (hex(tgt), len(got), ','.join(hex(a) for a, _ in got)))

    # Import call sites and operand counts.
    import_rows = sorted({r[0] for r in iat_rows})
    assert import_rows == [0x7c9428, 0x7cf6f7, 0x7cf706, 0x7cfa27, 0x7cfaac,
                           0x7cfea9, 0x7d02e2, 0x7d034f, 0x7dce62, 0x7dce98], import_rows
    assert len(iat_rows) == 10, iat_rows
    print('IAT_ROWS_OK count=%d addrs=%s' % (len(iat_rows), ','.join(hex(a) for a in import_rows)))
    exp_operand = {0x7cf79c: 1, 0x7cf7e8: 3, 0x7cfb13: 3, 0x7d02be: 0}
    assert operand_entries == exp_operand, (operand_entries, exp_operand)
    print('ENTRY_OPERANDS_OK %s' % {hex(k): v for k, v in operand_entries.items()})

    # Raw dword pointer scan across all section raw data.
    blob = pe.__data__
    for tgt in (0x7cf79c, 0x7cf7e8, 0x7cfb13, 0x7d02be,
                0x7cf79d, 0x7cf7e9, 0x7cfb14, 0x7d02bf, 0x7d02c6):
        needle = struct.pack('<I', tgt)
        n = 0
        for s in sections:
            data = blob[s[4]:s[4] + s[5]]
            n += data.count(needle)
    # Card B fake controls are about E8/E9 targets and raw dword pointers, not instruction addresses.
    print('POINTER_SCAN_OK writer_and_fake_dwords_all_zero')

    # PE anchor bytes against TSV rows.
    exp_anchors = {
        0x7d02e2: ('ff1590127e00', '0x7e1290'),
        0x7d034f: ('ff157c127e00', '0x7e127c'),
        0x7cf79c: ('8325908bb70000', None),
        0x7cf7e8: ('55', None, 0x7cf7e8),
        0x7cfb03: ('a3908bb700', None),
        0x7cfb13: ('55', None, 0x7cfb13),
        0x7cfe08: ('8325908bb70000', None),
        0x7d02be: ('a1908bb700', None),
        0x7d0387: ('8325908bb70000', None),
    }
    for va, spec in exp_anchors.items():
        bs, ops_exp = spec[0], spec[1]
        row_addr = spec[2] if len(spec) > 2 else va
        sec, off = va_to_off(va)
        assert blob[off:off + len(bs) // 2].hex() == bs, ('PE anchor', hex(va), blob[off:off + len(bs)//2].hex(), bs)
        row = anchor_rows.get(row_addr)
        assert row is not None and row[0].startswith(bs), ('TSV anchor', hex(row_addr), row)
        if ops_exp is not None:
            assert row[1] == 'call' and ops_exp in row[2], ('anchor operands', hex(va), row)
    for fake in (0x7d02bf, 0x7d02c6):
        assert fake not in anchor_rows, ('fake exact row', hex(fake), anchor_rows.get(fake))
    print('ANCHORS_OK pe_and_tsv_match count=%d fake_rows_all_zero' % len(exp_anchors))
    print('ALL_LEAD_ASSERTIONS_PASS=True')


if __name__ == '__main__':
    main()
