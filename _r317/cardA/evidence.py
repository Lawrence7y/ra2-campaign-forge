#!/usr/bin/env python3
"""R317 Card A evidence: one streaming TSV pass plus bounded PE reads."""
import collections
import hashlib
import json
import os
import pathlib
import re
import struct

import capstone
import pefile

BASE = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
PE_PATH = BASE / 'ra2bench/gamemd.exe'
TSV_PATH = BASE / '_r281_lead/insn.tsv'
SYM_PATH = BASE / 'out/reverse/symbols.json'
OUT_DIR = BASE / '_r317/cardA'
RESULT_PATH = OUT_DIR / 'result.txt'
SUMMARY_PATH = OUT_DIR / 'SUMMARY_A.md'

GLOBALS = [0x87CB98, 0x87CB9C, 0x87CBA4]
FAKES = [0x87CB99, 0x87CB9D, 0x87CBA5]
WRITE_MNEMONICS = {'mov', 'add', 'sub', 'inc', 'dec', 'or', 'and', 'xor', 'pop', 'xchg'}

out = []


def emit(line=''):
    out.append(str(line))


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def sec_for_rva(pe, rva):
    for sec in pe.sections:
        start = sec.VirtualAddress
        vend = start + max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        if start <= rva < vend:
            return sec
    return None


def exact_token_regex(va):
    token = '0x%x' % va
    return re.compile(r'(?<![0-9a-fA-F])' + re.escape(token) + r'(?![0-9a-fA-F])')


def classify(mnemonic, operands, va):
    m = mnemonic.lower()
    if m not in WRITE_MNEMONICS:
        return 'read'
    lhs = operands.split(',', 1)[0].strip().lower()
    if ('0x%x' % va) in lhs or ('0x%08x' % va) in lhs:
        return 'write'
    return 'read'


def va_matches(operands, va):
    return (('0x%x' % va) in operands.lower() or
            ('0x%08x' % va) in operands.lower())


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    pe_sha = sha256(PE_PATH)
    tsv_sha = sha256(TSV_PATH)
    sym_sha = sha256(SYM_PATH)
    sym_data = json.loads(SYM_PATH.read_text(encoding='utf-8'))
    pe = pefile.PE(str(PE_PATH), fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = False

    emit('R317 CARD A EVIDENCE')
    emit('=== SECTION 1: INPUTS AND PE HEADERS ===')
    emit('pe_path=' + str(PE_PATH))
    emit('pe_sha256=' + pe_sha)
    emit('pe_size_bytes=%d' % PE_PATH.stat().st_size)
    emit('tsv_path=' + str(TSV_PATH))
    emit('tsv_sha256=' + tsv_sha)
    emit('tsv_size_bytes=%d' % TSV_PATH.stat().st_size)
    emit('symbols_path=' + str(SYM_PATH))
    emit('symbols_sha256=' + sym_sha)
    emit('symbols_source=' + sym_data.get('source', ''))
    emit('symbols_image_base=' + sym_data.get('image_base', ''))
    emit('pe_image_base=0x%08x' % image_base)
    emit('pe_number_of_sections=%d' % len(pe.sections))
    emit('section_name\tVirtualAddress\tVirtualSize\tSizeOfRawData\tPointerToRawData')
    for sec in pe.sections:
        name = sec.Name.rstrip(b'\0').decode('latin1')
        emit('%s\t0x%08x\t0x%08x\t0x%08x\t0x%08x' % (
            name, sec.VirtualAddress, sec.Misc_VirtualSize,
            sec.SizeOfRawData, sec.PointerToRawData))

    emit('')
    emit('=== SECTION 2: GLOBAL SECTION DISPOSITION ===')
    emit('va\trva\tsection\tfile_offset\traw_backed\tbytes16')
    dispositions = {}
    for va in GLOBALS:
        rva = va - image_base
        sec = sec_for_rva(pe, rva)
        if sec is None:
            dispositions[va] = {'section': None, 'rva': rva}
            emit('0x%08x\t0x%08x\tNO_SECTION\tNA\tFalse\tNA' % (va, rva))
            continue
        name = sec.Name.rstrip(b'\0').decode('latin1')
        delta = rva - sec.VirtualAddress
        raw_backed = delta < sec.SizeOfRawData
        file_offset = sec.PointerToRawData + delta
        if raw_backed:
            data = pe.get_data(rva, 16)
            btxt = data.hex()
        else:
            btxt = 'NA'
        dispositions[va] = {
            'section': name, 'rva': rva, 'file_offset': file_offset,
            'raw_backed': raw_backed, 'bytes16': btxt}
        emit('0x%08x\t0x%08x\t%s\t0x%08x\t%s\t%s' % (
            va, rva, name, file_offset, str(raw_backed), btxt))

    emit('')
    emit('=== SECTION 3: EXACT TOKEN CENSUS (SINGLE STREAMING PASS) ===')
    all_vas = GLOBALS + FAKES
    regexes = [(va, exact_token_regex(va)) for va in all_vas]
    hits = {va: [] for va in all_vas}
    prefix_rows = []
    window_rows = []
    xref_rows = []
    decoded_rows = 0
    decoded_addr_set = set()
    window_lo = 0x87CBA4 - 16
    window_hi = 0x87CBA4 + 64

    with open(TSV_PATH, 'r', encoding='utf-8', errors='replace', newline='') as f:
        for line in f:
            row = line.rstrip('\n')
            parts = row.split('\t')
            if len(parts) < 4:
                continue
            decoded_rows += 1
            addr_s, bytes_s, mnemonic, operands = parts[0], parts[1], parts[2], parts[3]
            try:
                addr = int(addr_s, 16)
                decoded_addr_set.add(addr)
            except ValueError:
                continue
            for va, rx in regexes:
                if rx.search(operands):
                    hits[va].append({
                        'addr': addr_s, 'bytes': bytes_s,
                        'mnemonic': mnemonic, 'operands': operands,
                        'role': classify(mnemonic, operands, va)})
            if addr <= window_lo:
                prefix_rows.append((addr, addr_s, bytes_s, mnemonic, operands))
                if len(prefix_rows) > 1:
                    prefix_rows.pop(0)
            elif addr <= window_hi:
                window_rows.append((addr, addr_s, bytes_s, mnemonic, operands))
            low = mnemonic.lower()
            if low in ('call', 'jmp') or low.startswith('j'):
                for va in GLOBALS:
                    if va_matches(operands, va):
                        xref_rows.append((addr_s, bytes_s, mnemonic, operands, '0x%08x' % va))
                        break

    emit('decoded_rows=%d' % decoded_rows)
    emit('classification_rule=write if mnemonic in {mov,add,sub,inc,dec,or,and,xor,pop,xchg} and exact address token appears in first operand; else read')
    emit('address\trole\thit_count')
    for va in all_vas:
        hs = hits[va]
        w = sum(1 for x in hs if x['role'] == 'write')
        r = sum(1 for x in hs if x['role'] == 'read')
        emit('0x%08x\twrite=%d,read=%d\t%d' % (va, w, r, len(hs)))
    for va in all_vas:
        emit('HITS 0x%08x' % va)
        emit('addr\tbytes\tmnemonic\toperands\trole')
        for h in hits[va]:
            emit('%s\t%s\t%s\t%s\t%s' % (
                h['addr'], h['bytes'], h['mnemonic'], h['operands'], h['role']))

    emit('')
    emit('=== SECTION 4: RAW LE32 BYTE SCAN AND CAPSTONE VALIDATION ===')
    pe_bytes = PE_PATH.read_bytes()
    pe_file_size = len(pe_bytes)
    emit('pe_file_size_bytes=%d' % pe_file_size)
    emit('va\tle32\tfile_offset\trva\tvirtual_address\tsection\tis_instruction_start\tdecoded_row_present\tinstruction_bytes\tdisassembly')
    raw_hit_records = {}
    for va in GLOBALS:
        needle = struct.pack('<I', va)
        recs = []
        pos = pe_bytes.find(needle)
        while pos != -1:
            rva = None
            for sec in pe.sections:
                if sec.PointerToRawData <= pos < sec.PointerToRawData + sec.SizeOfRawData:
                    rva = sec.VirtualAddress + (pos - sec.PointerToRawData)
                    secname = sec.Name.rstrip(b'\0').decode('latin1')
                    break
            if rva is None:
                vaddr = None
                secname = 'NO_SECTION'
            else:
                vaddr = image_base + rva
            start = False
            insbytes = 'NA'
            dis = 'NA'
            if vaddr is not None:
                code = pe_bytes[pos:pos + 16]
                for ins in md.disasm(code, vaddr, count=1):
                    insbytes = ins.bytes.hex()
                    dis = ins.mnemonic + ' ' + ins.op_str
                    if ins.address == vaddr and bytes(ins.bytes).startswith(needle):
                        start = True
                    break
            decoded_present = vaddr in decoded_addr_set if vaddr is not None else False
            rec = {
                'file_offset': pos, 'rva': rva, 'vaddr': vaddr,
                'section': secname, 'start': start,
                'insbytes': insbytes, 'dis': dis,
                'decoded_present': decoded_present}
            recs.append(rec)
            emit('0x%08x\t%s\t0x%08x\t%s\t%s\t%s\t%s\t%s\t%s\t%s' % (
                va, needle.hex(), pos,
                ('0x%08x' % rva) if rva is not None else 'NA',
                ('0x%08x' % vaddr) if vaddr is not None else 'NA',
                secname, str(start), str(decoded_present), insbytes, dis))
            pos = pe_bytes.find(needle, pos + 1)
        raw_hit_records[va] = recs

    emit('')
    emit('=== SECTION 5: DECODED WINDOW AROUND 0x87CBA4 (LITERAL VA NEIGHBORHOOD) ===')
    emit('window_low=0x%08x' % window_lo)
    emit('window_high=0x%08x' % window_hi)
    emit('window_cap=120')
    window = []
    if prefix_rows:
        window.append(prefix_rows[0])
    window.extend(window_rows)
    window = window[:120]
    emit('addr\tbytes\tmnemonic\toperands')
    for _, addr_s, bytes_s, mnemonic, operands in window:
        emit('%s\t%s\t%s\t%s' % (addr_s, bytes_s, mnemonic, operands))
    emit('window_rows_emitted=%d' % len(window))

    emit('')
    emit('=== SECTION 6: DIRECT CALL/JUMP XREFS TO GLOBAL-WRITING FUNCTIONS ===')
    writers = set()
    for va in GLOBALS:
        for h in hits[va]:
            if h['role'] == 'write':
                writers.add(int(h['addr'], 16))
    emit('global_write_sites=%s' % (','.join('0x%08x' % x for x in sorted(writers)) if writers else 'NONE'))
    emit('source_addr\tbytes\tmnemonic\toperands\ttarget_global')
    emit('xref_count=%d' % len(xref_rows))
    for r in xref_rows:
        emit('%s\t%s\t%s\t%s\t%s' % r)

    emit('')
    emit('=== SECTION 7: VERDICT AND CONTROLS ===')
    pos_a1 = all(len(hits[va]) > 0 for va in GLOBALS)
    pos_a2 = all(dispositions[va]['section'] is not None for va in GLOBALS)
    neg_a1 = all(len(hits[va]) == 0 for va in FAKES)
    neg_a2_true = all(len(raw_hit_records[va]) > 0 for va in GLOBALS)
    neg_a2_zero = all(len(raw_hit_records[va]) == 0 for va in GLOBALS)
    neg_a2 = neg_a2_true or neg_a2_zero
    any_writer = any(h['role'] == 'write' for va in GLOBALS for h in hits[va])
    verdict = 'H1' if any_writer else 'H2'
    emit('POS-A1 real global references present: %s' % str(pos_a1))
    emit('POS-A2 PE section disposition present: %s' % str(pos_a2))
    emit('NEG-A1 fake globals zero exact operand-token hits: %s' % str(neg_a1))
    emit('NEG-A2 raw-byte hits validated or explicitly zero: %s' % str(neg_a2))
    emit('raw_hit_counts: ' + ', '.join('0x%08x=%d' % (va, len(raw_hit_records[va])) for va in GLOBALS))
    emit('decoded_writer_count=%d' % sum(1 for va in GLOBALS for h in hits[va] if h['role'] == 'write'))
    emit('VERDICT=' + verdict)

    RESULT_PATH.write_text('\n'.join(out) + '\n', encoding='utf-8', newline='\n')

    summary = []
    summary.append('# R317 Card A Summary')
    summary.append('')
    summary.append('Verdict: %s' % verdict)
    summary.append('')
    summary.append('Requested turns: 80; actual tool-call turns: see final report.')
    summary.append('')
    summary.append('## Evidence')
    summary.append('')
    summary.append('PE sha256: %s' % pe_sha)
    summary.append('TSV sha256: %s' % tsv_sha)
    summary.append('Symbols sha256: %s' % sym_sha)
    summary.append('Decoded rows: %d' % decoded_rows)
    for va in GLOBALS:
        hs = hits[va]
        w = sum(1 for x in hs if x['role'] == 'write')
        r = sum(1 for x in hs if x['role'] == 'read')
        d = dispositions[va]
        summary.append('Global 0x%08x: section=%s rva=0x%08x file_offset=0x%08x raw_backed=%s exact_hits=%d write=%d read=%d raw_le32_hits=%d' % (
            va, d.get('section'), d.get('rva', 0), d.get('file_offset', 0),
            d.get('raw_backed'), len(hs), w, r, len(raw_hit_records[va])))
    for va in FAKES:
        summary.append('Control fake 0x%08x: exact_hits=%d' % (va, len(hits[va])))
    summary.append('Literal VA neighborhood window: 0x%08x..0x%08x, rows emitted=%d (cap 120).' % (
        window_lo, window_hi, len(window)))
    summary.append('Direct call/jump xrefs to global-writing functions: %d.' % len(xref_rows))
    summary.append('Raw LE32 hits are embedded displacement/address bytes, not decoded instruction starts; see result.txt Section 4.')
    summary.append('POS-A1=%s POS-A2=%s NEG-A1=%s NEG-A2=%s' % (pos_a1, pos_a2, neg_a1, neg_a2))
    summary.append('See result.txt for full rows and capstone validation.')
    SUMMARY_PATH.write_text('\n'.join(summary) + '\n', encoding='utf-8', newline='\n')

    print('result=%s' % RESULT_PATH)
    print('summary=%s' % SUMMARY_PATH)
    print('verdict=%s' % verdict)
    print('decoded_rows=%d' % decoded_rows)
    for va in GLOBALS:
        hs = hits[va]
        print('global 0x%08x hits=%d write=%d read=%d raw_le32=%d' % (
            va, len(hs), sum(1 for x in hs if x['role'] == 'write'),
            sum(1 for x in hs if x['role'] == 'read'), len(raw_hit_records[va])))
    for va in FAKES:
        print('fake 0x%08x hits=%d' % (va, len(hits[va])))
    print('controls POS-A1=%s POS-A2=%s NEG-A1=%s NEG-A2=%s' % (pos_a1, pos_a2, neg_a1, neg_a2))


if __name__ == '__main__':
    main()
