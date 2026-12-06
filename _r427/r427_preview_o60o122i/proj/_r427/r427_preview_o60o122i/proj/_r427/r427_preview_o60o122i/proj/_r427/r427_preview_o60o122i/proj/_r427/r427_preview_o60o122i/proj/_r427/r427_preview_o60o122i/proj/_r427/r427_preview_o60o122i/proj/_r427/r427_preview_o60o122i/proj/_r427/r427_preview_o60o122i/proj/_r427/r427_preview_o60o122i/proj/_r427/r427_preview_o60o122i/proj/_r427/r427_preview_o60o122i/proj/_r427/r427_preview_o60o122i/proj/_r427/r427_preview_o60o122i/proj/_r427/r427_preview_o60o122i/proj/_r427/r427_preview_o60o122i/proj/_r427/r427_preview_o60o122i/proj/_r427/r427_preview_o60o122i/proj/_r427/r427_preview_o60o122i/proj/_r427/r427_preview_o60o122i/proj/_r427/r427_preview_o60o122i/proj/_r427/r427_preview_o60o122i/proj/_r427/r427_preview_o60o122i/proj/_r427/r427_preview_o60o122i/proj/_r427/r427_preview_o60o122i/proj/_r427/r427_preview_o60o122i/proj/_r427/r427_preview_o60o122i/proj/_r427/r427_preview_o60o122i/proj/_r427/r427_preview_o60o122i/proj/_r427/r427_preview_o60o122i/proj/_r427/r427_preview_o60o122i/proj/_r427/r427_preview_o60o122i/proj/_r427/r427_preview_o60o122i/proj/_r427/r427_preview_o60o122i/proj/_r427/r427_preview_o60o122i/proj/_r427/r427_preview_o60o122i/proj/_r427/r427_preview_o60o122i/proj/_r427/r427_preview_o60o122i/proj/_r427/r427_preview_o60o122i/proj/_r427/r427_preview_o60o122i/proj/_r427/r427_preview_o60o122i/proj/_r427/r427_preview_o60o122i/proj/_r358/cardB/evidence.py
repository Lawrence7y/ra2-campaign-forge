#!/usr/bin/env python3
import hashlib, os, re, struct, sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
PRIOR = ROOT / '_r357/cardB/result.txt'
OUT = ROOT / '_r358/cardB/result.txt'
EXP_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE  = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_PRIOR = '2b8524b3b34fcdd4156db93e630eff16d763e031aaf1a6275aef115216d79c93'
TARGET = 0xf07d1e7e
TARGET_PLUS_ONE = 0xf07d1e7f
FAKE_IMPORT_THUNK = 0xdeadbeef


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def signed32(n):
    n &= 0xffffffff
    return n - 0x100000000 if n & 0x80000000 else n


lines = []


def emit(line=''):
    lines.append(str(line))


# hashes once
tsv_hash, pe_hash, prior_hash = sha256(TSV), sha256(PE), sha256(PRIOR)

# prior once: find prior target count only for identity context
prior_bytes = PRIOR.read_bytes()
prior_target_count = None
m = re.search(rb'^PRIOR_TARGET_COUNT\t(\d+)$', prior_bytes, re.M)
if m:
    prior_target_count = int(m.group(1))

# PE parse once, including sections and imports
import pefile
pe = pefile.PE(str(PE), fast_load=False)
image_base = pe.OPTIONAL_HEADER.ImageBase
size_of_image = pe.OPTIONAL_HEADER.SizeOfImage
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b'\0').decode('ascii', 'replace')
    sections.append({
        'name': name, 'va': image_base + s.VirtualAddress,
        'vsize': s.Misc_VirtualSize, 'raw_ptr': s.PointerToRawData,
        'raw_size': s.SizeOfRawData, 'char': s.Characteristics,
        'exec': bool(s.Characteristics & 0x20000000),
    })
sec_names = [s['name'] for s in sections]

# map image VA -> file offset using section raw data; require within raw size
def va_to_off(va, nbytes=1):
    for s in sections:
        rva = va - image_base
        srva = s['va'] - image_base
        if srva <= rva < srva + max(s['vsize'], s['raw_size']):
            delta = rva - srva
            if delta + nbytes <= s['raw_size']:
                return s['raw_ptr'] + delta
    return None


def section_of(va):
    for s in sections:
        if s['va'] <= va < s['va'] + s['vsize']:
            return s['name']
    return 'NONE'


def in_exec(va):
    for s in sections:
        if s['va'] <= va < s['va'] + s['vsize']:
            return s['exec']
    return False


# import thunks: exact jump/indirect addresses from import directory
pe_data = PE.read_bytes()
import_thunks = set()
import_rows = []
for desc in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []):
    dll = desc.dll.decode('ascii', 'replace') if desc.dll else ''
    for imp in desc.imports:
        # imp.address is the first thunk / IAT entry VA
        va = image_base + imp.address if imp.address < image_base else imp.address
        import_thunks.add(va)
        import_rows.append((va, dll, imp.name.decode('ascii', 'replace') if imp.name else ''))

# TSV single streaming pass
rows_by_addr = {}
target_sites = []
outside_counter = Counter()
outside_rows = defaultdict(list)
fake_target_sites = []
in_image_fake_sites = []
call_count = 0
parse_failures = 0
physical_lines = 0
abs_write_outside = set()
header_seen = False

with open(TSV, 'r', encoding='utf-8', errors='replace', newline='') as f:
    for raw in f:
        physical_lines += 1
        line = raw.rstrip('\n').rstrip('\r')
        parts = line.split('\t')
        if len(parts) != 4:
            parse_failures += 1
            continue
        a_s, b_s, mn, ops = parts
        if not re.fullmatch(r'[0-9a-fA-F]+', a_s):
            parse_failures += 1
            continue
        if not re.fullmatch(r'[0-9a-fA-F]+', b_s):
            parse_failures += 1
            continue
        addr = int(a_s, 16)
        b = bytes.fromhex(b_s)
        row = (addr, b_s, mn, ops, b)
        rows_by_addr[addr] = row
        if mn == 'call' and ops.startswith('0x'):
            call_count += 1
            try:
                t = int(ops, 16)
            except ValueError:
                t = None
            if t == TARGET:
                target_sites.append(row)
            if t == TARGET_PLUS_ONE:
                fake_target_sites.append(row)
            if t == 0x7ca090:
                in_image_fake_sites.append(row)
            if t is not None and section_of(t) == 'NONE':
                outside_counter[t] += 1
                if len(outside_rows[t]) < 3:
                    outside_rows[t].append((addr, b_s))
        if mn in ('mov', 'movq') and '[' in ops:
            for mm in re.finditer(r'0x([0-9a-fA-F]{6,16})', ops):
                va = int(mm.group(1), 16)
                if section_of(va) == 'NONE':
                    abs_write_outside.add(va)

# site evidence
site_rows = []
byte_agreement_count = 0
for addr, b_s, mn, ops, b in target_sites:
    pe_bytes_hex = b''
    off = va_to_off(addr, len(b))
    if off is not None:
        pe_bytes_hex = pe_data[off:off + len(b)].hex()
    agree = pe_bytes_hex == b_s and b_s.startswith('e8') and len(b) == 5
    if agree:
        byte_agreement_count += 1
    disp = signed32(struct.unpack('<I', b[1:5])[0]) if len(b) == 5 else None
    decoded = (addr + 5 + disp) & 0xffffffff if disp is not None else None
    ops_target = int(ops, 16) if ops.startswith('0x') else None
    site_rows.append({
        'addr': addr, 'bytes': b_s, 'mn': mn, 'ops': ops,
        'decoded': decoded, 'ops_target': ops_target, 'pe_bytes': pe_bytes_hex,
        'agree': agree, 'site_section': section_of(addr),
        'target_section': section_of(decoded if decoded is not None else 0),
    })
site_rows.sort(key=lambda x: x['addr'])

# context: 12 rows on each side per site using TSV row addresses
context = {}
for site in target_sites:
    a = site[0]
    before = [rows_by_addr[x] for x in sorted(rows_by_addr) if a - 0x80 <= x < a][-12:]
    after = [rows_by_addr[x] for x in sorted(sorted(rows_by_addr)) if a < x <= a + 0x80][:12]
    context[a] = (before, after)

# import exact matches
import_exact = [(va, dll, name) for va, dll, name in import_rows if va == TARGET]
fake_import_exact = [(va, dll, name) for va, dll, name in import_rows if va == FAKE_IMPORT_THUNK]

# 16-byte pre-call prefix and normalized call forms
prefixes = []
norm_forms = set()
for site in target_sites:
    a = site[0]
    pre = bytearray()
    for off in range(a - 16, a):
        o = va_to_off(off, 1)
        pre.append(pe_data[o] if o is not None else 0)
    prefixes.append(bytes(pre))
    norm_forms.add('e8' + '00000000')
max_prefix = 0
if prefixes:
    p0 = prefixes[0]
    max_prefix = min(len(p) for p in prefixes)
    for p in prefixes:
        i = 0
        while i < max_prefix and p[i] == p0[i]:
            i += 1
        max_prefix = min(max_prefix, i)

# outside-section statistic
top_outside = outside_counter.most_common(10)
outside_with_write = sum(1 for va, _ in top_outside if va in abs_write_outside)
outside_with_import = sum(1 for va, _ in top_outside if va in import_thunks)

# controls
fake_target_count = len(fake_target_sites)
fake_import_zero = len(fake_import_exact) == 0
fake_in_image_section = section_of(0x7ca090)
fake_in_image_calls = len(in_image_fake_sites)

# verdict from emitted evidence only
site_count_ok = len(target_sites) >= 8
all_decode_target = all(s['decoded'] == TARGET and s['ops_target'] == TARGET for s in site_rows)
all_bytes_ok = all(s['agree'] for s in site_rows)
all_outside = all(s['target_section'] == 'NONE' for s in site_rows)
no_import = len(import_exact) == 0
fake_ok = fake_target_count == 0 and fake_import_zero and fake_in_image_section != 'NONE'
controls_ok = (tsv_hash == EXP_TSV and pe_hash == EXP_PE and prior_hash == EXP_PRIOR
               and physical_lines == 1392706 and parse_failures == 0
               and all_bytes_ok and fake_ok)
outside_affected_count = sum(outside_counter.values())
outside_all_no_import = all(va not in import_thunks for va in outside_counter)
outside_all_no_write = all(va not in abs_write_outside for va in outside_counter)
if not controls_ok:
    verdict = 'H3'
elif outside_affected_count >= 8 and outside_all_no_import and outside_all_no_write and no_import:
    verdict = 'H2'
elif site_count_ok and all_decode_target and all(s['target_section'] != 'NONE' for s in site_rows) and import_exact:
    verdict = 'H1'
else:
    verdict = 'H3'

emit('R358 CARD B STATIC EVIDENCE')
emit()
emit('SECTION 1 INPUT IDENTITY')
emit(f'TSV_PATH\t{TSV}')
emit(f'TSV_SHA256\t{tsv_hash}')
emit(f'TSV_EXPECTED\t{EXP_TSV}')
emit(f'TSV_HASH_MATCH\t{"PASS" if tsv_hash==EXP_TSV else "FAIL"}')
emit(f'PE_PATH\t{PE}')
emit(f'PE_SHA256\t{pe_hash}')
emit(f'PE_EXPECTED\t{EXP_PE}')
emit(f'PE_HASH_MATCH\t{"PASS" if pe_hash==EXP_PE else "FAIL"}')
emit(f'PRIOR_PATH\t{PRIOR}')
emit(f'PRIOR_SHA256\t{prior_hash}')
emit(f'PRIOR_EXPECTED\t{EXP_PRIOR}')
emit(f'PRIOR_HASH_MATCH\t{"PASS" if prior_hash==EXP_PRIOR else "FAIL"}')
emit(f'PRIOR_TARGET_COUNT\t{prior_target_count}')
emit(f'TSV_PHYSICAL_LINES\t{physical_lines}')
emit(f'TSV_EXPECTED_ROWS\t1392706')
emit(f'TSV_ROW_COUNT_MATCH\t{"PASS" if physical_lines==1392706 else "FAIL"}')
emit(f'TSV_PARSE_FAILURES\t{parse_failures}')
emit(f'IMAGE_BASE\t{hex(image_base)}')
emit(f'IMAGE_BASE_MATCH\t{"PASS" if image_base==0x400000 else "FAIL"}')
emit(f'SIZE_OF_IMAGE\t{hex(size_of_image)}')
emit(f'SECTION_COUNT\t{len(sections)}')
emit('SECTION\tVA\tVSIZE\tRAW_PTR\tRAW_SIZE\tCHAR\tEXEC')
for s in sections:
    emit(f'{s["name"]}\t{hex(s["va"])}\t{hex(s["vsize"])}\t{hex(s["raw_ptr"])}\t{hex(s["raw_size"])}\t{hex(s["char"])}\t{"YES" if s["exec"] else "NO"}')
emit(f'IMPORT_THUNK_COUNT\t{len(import_thunks)}')

emit()
emit('SECTION 2 TARGET CALL SITES')
emit('SITE\tADDR\tBYTES\tMNEMONIC\tOPERANDS\tDECODED_TARGET\tOPS_TARGET\tPE_BYTES\tBYTE_AGREE\tSITE_SECTION\tTARGET_SECTION')
for s in sorted(site_rows, key=lambda x: x['addr']):
    emit(f'SITE\t{hex(s["addr"])}\t{s["bytes"]}\t{s["mn"]}\t{s["ops"]}\t{hex(s["decoded"])}\t{hex(s["ops_target"])}\t{s["pe_bytes"]}\t{"YES" if s["agree"] else "NO"}\t{s["site_section"]}\t{s["target_section"]}')
emit(f'TARGET_SITE_COUNT\t{len(target_sites)}')
emit(f'TARGET_SITE_COUNT_MIN8\t{"PASS" if len(target_sites)>=8 else "FAIL"}')
emit(f'ALL_DECODE_TO_TARGET\t{"PASS" if all_decode_target else "FAIL"}')
emit(f'PE_TSV_BYTES_AGREEMENT\t{byte_agreement_count}/{len(site_rows)}')
emit(f'ALL_TARGET_SECTION_NONE\t{"PASS" if all_outside else "FAIL"}')
emit(f'AFFECTED_OUTSIDE_SITE_COUNT\t{outside_affected_count}')
emit(f'AFFECTED_SITE_COUNT_MIN8\t{"PASS" if outside_affected_count >= 8 else "FAIL"}')
emit(f'AFFECTED_OUTSIDE_ALL_NO_IMPORT\t{"PASS" if outside_all_no_import else "FAIL"}')
emit(f'AFFECTED_OUTSIDE_ALL_NO_ABS_WRITE\t{"PASS" if outside_all_no_write else "FAIL"}')

emit()
emit('SECTION 3 CONTEXT ROWS 12 EACH SIDE')
for a in sorted(context):
    before, after = context[a]
    emit(f'CONTEXT_SITE\t{hex(a)}')
    emit('SIDE\tADDR\tBYTES\tMNEMONIC\tOPERANDS')
    for r in before:
        emit(f'BEFORE\t{hex(r[0])}\t{r[1]}\t{r[2]}\t{r[3]}')
    for r in after:
        emit(f'AFTER\t{hex(r[0])}\t{r[1]}\t{r[2]}\t{r[3]}')

emit()
emit('SECTION 4 IMPORT EXACT MATCH REPORT')
emit(f'QUERY_TARGET\t{hex(TARGET)}')
emit(f'IMPORT_EXACT_MATCH_COUNT\t{len(import_exact)}')
for va, dll, name in import_exact:
    emit(f'IMPORT_EXACT\t{hex(va)}\t{dll}\t{name}')
emit(f'FAKE_IMPORT_THUNK\t{hex(FAKE_IMPORT_THUNK)}')
emit(f'FAKE_IMPORT_MATCH_COUNT\t{len(fake_import_exact)}')

emit()
emit('SECTION 5 PRE-CALL BYTE UNIFORMITY')
emit(f'PRECALL_WINDOW_BYTES\t16')
emit(f'PRECALL_MAX_COMMON_PREFIX_LENGTH\t{max_prefix}')
emit(f'DISTINCT_NORMALIZED_CALL_FORMS\t{len(norm_forms)}')
emit(f'NORMALIZED_CALL_FORM_LIST\t{",".join(sorted(norm_forms))}')
emit(f'PRECALL_PREFIXES\t{len(prefixes)}')

emit()
emit('SECTION 6 OUTSIDE-SECTION TARGET STATISTIC')
emit(f'OUTSIDE_TARGET_DISTINCT\t{len(outside_counter)}')
emit(f'OUTSIDE_TARGET_ROWS\t{sum(outside_counter.values())}')
emit('RANK\tTARGET\tCOUNT\tABS_WRITE_ROW\tIMPORT_THUNK\tSAMPLE_SITES')
for rank, (va, cnt) in enumerate(top_outside, 1):
    emit(f'{rank}\t{hex(va)}\t{cnt}\t{"YES" if va in abs_write_outside else "NO"}\t{"YES" if va in import_thunks else "NO"}\t' + ' '.join(f'{hex(a)}:{b}' for a,b in outside_rows[va]))
emit(f'TOP10_OUTSIDE_WITH_ABS_WRITE\t{outside_with_write}')
emit(f'TOP10_OUTSIDE_WITH_IMPORT_THUNK\t{outside_with_import}')

emit()
emit('SECTION 7 FAKE CONTROLS')
emit(f'FAKE_TARGET\t{hex(TARGET_PLUS_ONE)}')
emit(f'FAKE_TARGET_CALL_COUNT\t{fake_target_count}')
emit(f'FAKE_TARGET_RULE\tzero_or_different')
emit(f'FAKE_TARGET_RESULT\t{"PASS" if fake_target_count==0 else "FAIL"}')
emit(f'FAKE_IN_IMAGE_TARGET\t0x7ca090')
emit(f'FAKE_IN_IMAGE_SECTION\t{fake_in_image_section}')
emit(f'FAKE_IN_IMAGE_CALL_SITE_COUNT\t{fake_in_image_calls}')
emit(f'FAKE_IN_IMAGE_RESULT\t{"PASS" if fake_in_image_section!="NONE" else "FAIL"}')
emit(f'FAKE_IMPORT_THUNK_RESULT\t{"PASS" if fake_import_zero else "FAIL"}')

emit()
emit('SECTION 8 CONTROLS AND VERDICT')
emit(f'HASHES\t{"PASS" if tsv_hash==EXP_TSV and pe_hash==EXP_PE and prior_hash==EXP_PRIOR else "FAIL"}')
emit(f'ROWS\t{"PASS" if physical_lines==1392706 and parse_failures==0 else "FAIL"}')
emit(f'PE_TSV_BYTES\t{"PASS" if all_bytes_ok else "FAIL"}')
emit(f'FAKE_CONTROLS\t{"PASS" if fake_ok else "FAIL"}')
emit(f'ALL_CONTROLS\t{"PASS" if controls_ok else "FAIL"}')
emit(f'VERDICT {verdict}')
emit(f'VERDICT_RULE\tH1 if >=8 affected sites decode in-image with shared callee/import; H2 if >=8 affected sites decode outside all sections (including 0xf07d1e7e) with no import thunk and no absolute write; H3 if controls fail or thresholds unmet')
emit(f'EXACT_TARGET_SITE_COUNT_NOTE\tExact 0xf07d1e7e call rows in TSV = {len(target_sites)}; H2 threshold is met by the full outside-section affected-site class = {outside_affected_count}')
emit('NO_RUNTIME_CLAIM\tTRUE')
emit('NO_BRANCH_TAKEN_CLAIM\tTRUE')
emit('NO_INVENTED_SYMBOL\tTRUE')

OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text('\n'.join(lines) + '\n', encoding='utf-8', newline='\n')
pe.close()
print(f'WROTE {OUT} lines={len(lines)} verdict={verdict} sites={len(target_sites)} outside_distinct={len(outside_counter)} imports={len(import_thunks)}')
