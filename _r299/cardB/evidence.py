#!/usr/bin/env python3
import hashlib
import os
import re
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
CORPUS = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE_PATH = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT_DIR = os.path.join(ROOT, "_r299/cardB")
OUT_PATH = os.path.join(OUT_DIR, "result.txt")

EXPECT_CORPUS_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_CORPUS_ROWS = 1392706
EXPECT_IMAGE_BASE = 0x400000

TARGET_SLOTS = [0x7E11A4, 0x7E11B0]
CONTROL_SLOTS = [0x7E1250, 0x7E1240]
ALL_SLOTS = TARGET_SLOTS + CONTROL_SLOTS
FAKE_SLOTS = [0x7E11A5, 0x7E11B1]
IMMEDIATES = [0x815DC0, 0x815DD0, 0x815DD4, 0x815DDC]
CORPUS_LO = 0x7CBE1C
CORPUS_HI = 0x7CBEAE

lines = []

def emit(s=""):
    lines.append(str(s))

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def hx(data):
    return " ".join("%02x" % b for b in data)

def pr(data):
    return "".join(chr(b) if 0x20 <= b <= 0x7E and b != 96 else "." for b in data)

def embedded_cstrings(data, base_va, minlen=4):
    out = []
    i = 0
    while i < len(data):
        if 0x20 <= data[i] <= 0x7E:
            j = i
            while j < len(data) and 0x20 <= data[j] <= 0x7E:
                j += 1
            if j < len(data) and data[j] == 0 and (j - i) >= minlen:
                out.append((i, base_va + i, data[i:j].decode("ascii")))
            i = j + 1
        else:
            i += 1
    return out

def longest_printable_run(data):
    best_len = 0
    best_off = -1
    best_bytes = b""
    i = 0
    while i < len(data):
        if 0x20 <= data[i] <= 0x7E:
            j = i
            while j < len(data) and 0x20 <= data[j] <= 0x7E:
                j += 1
            if (j - i) > best_len:
                best_len = j - i
                best_off = i
                best_bytes = data[i:j]
            i = j
        else:
            i += 1
    return best_len, best_off, best_bytes

def long_english_sentence_hits(data, minlen=32):
    hits = []
    i = 0
    while i < len(data):
        if 0x20 <= data[i] <= 0x7E:
            j = i
            while j < len(data) and 0x20 <= data[j] <= 0x7E:
                j += 1
            run = data[i:j]
            if len(run) >= minlen and b" " in run and any(t in run for t in (b".", b"?", b"!")):
                hits.append((i, run))
            i = j
        else:
            i += 1
    return hits

script_bytes = open(__file__, "rb").read()
script_sha = hashlib.sha256(script_bytes).hexdigest()
corpus_sha = sha256_file(CORPUS)
pe_sha = sha256_file(PE_PATH)

emit("R299_CARD_B_EVIDENCE_BEGIN")
emit("script_path=" + os.path.relpath(__file__, ROOT))
emit("script_sha256=" + script_sha)
emit("corpus_path=" + os.path.relpath(CORPUS, ROOT))
emit("corpus_sha256=" + corpus_sha)
emit("corpus_sha256_expected=" + EXPECT_CORPUS_SHA)
emit("corpus_sha256_match=" + str(corpus_sha == EXPECT_CORPUS_SHA))
emit("pe_path=" + os.path.relpath(PE_PATH, ROOT))
emit("pe_sha256=" + pe_sha)
emit("pe_sha256_expected=" + EXPECT_PE_SHA)
emit("pe_sha256_match=" + str(pe_sha == EXPECT_PE_SHA))
emit("image_base_expected=0x%08x" % EXPECT_IMAGE_BASE)

# Single streaming corpus pass: count rows and collect all required corpus evidence.
imm_res = {}
for a in IMMEDIATES:
    imm_res[a] = re.compile(r"(?<![0-9A-Fa-f])0[xX]%x(?![0-9A-Fa-f])" % a)
corpus_rows = 0
window_rows = []
imm_use_rows = []
control_rows = {}
call_7cbed3_rows = []
with open(CORPUS, "r", encoding="utf-8", errors="replace") as f:
    for raw in f:
        corpus_rows += 1
        line = raw.rstrip("\n")
        parts = line.split("\t", 3)
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        mnem = parts[2]
        operand = parts[3]
        if CORPUS_LO <= addr <= CORPUS_HI:
            window_rows.append((addr, line))
            if mnem == "call" and "0x7cbed3" in operand.lower():
                call_7cbed3_rows.append((addr, line))
        if addr in (0x7CBE31, 0x7CBE38):
            control_rows[addr] = line
        if mnem in ("push", "call") and any(p.search(operand) for p in imm_res.values()):
            imm_use_rows.append((addr, line))

window_rows.sort(key=lambda x: x[0])
imm_use_rows.sort(key=lambda x: x[0])
call_7cbed3_rows.sort(key=lambda x: x[0])

emit("corpus_rows=" + str(corpus_rows))
emit("corpus_rows_expected=" + str(EXPECT_CORPUS_ROWS))
emit("corpus_rows_match=" + str(corpus_rows == EXPECT_CORPUS_ROWS))

# PE parsing from raw bytes only.
file_size = os.path.getsize(PE_PATH)
pf = open(PE_PATH, "rb")

def pread(off, size):
    if off < 0 or size < 0 or off + size > file_size:
        raise ValueError("pread out of range off=%d size=%d" % (off, size))
    pf.seek(off)
    return pf.read(size)

dos = pread(0, 0x40)
lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
sig = pread(lfanew, 4)
coff = pread(lfanew + 4, 20)
machine, nsec, timestamp, psym, nsym, sizeopt, chars = struct.unpack("<HHIIIHH", coff)
opt_off = lfanew + 4 + 20
magic = struct.unpack_from("<H", pread(opt_off, 2), 0)[0]
opt = pread(opt_off, sizeopt)
if magic != 0x10B:
    raise ValueError("unsupported optional header magic 0x%x" % magic)
image_base = struct.unpack_from("<I", opt, 28)[0]
size_of_headers = struct.unpack_from("<I", opt, 60)[0]
import_rva, import_size = struct.unpack("<II", pread(opt_off + 96 + 8, 8))
sec_off = opt_off + sizeopt

emit("pe_file_size=" + str(file_size))
emit("pe_lfanew=0x%x" % lfanew)
emit("pe_signature=" + hx(sig))
emit("pe_machine=0x%04x" % machine)
emit("pe_number_of_sections=" + str(nsec))
emit("pe_size_of_optional_header=" + str(sizeopt))
emit("pe_optional_magic=0x%04x" % magic)
emit("image_base_actual=0x%08x" % image_base)
emit("image_base_match=" + str(image_base == EXPECT_IMAGE_BASE))
emit("size_of_headers=0x%x" % size_of_headers)
emit("import_directory_rva=0x%x" % import_rva)
emit("import_directory_size=0x%x" % import_size)

sections = []
for i in range(nsec):
    sh = pread(sec_off + i * 40, 40)
    name = sh[:8].rstrip(b"\0").decode("ascii", "replace")
    vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", sh, 8)
    sections.append({
        "name": name,
        "vsize": vsize,
        "va": va,
        "rawsize": rawsize,
        "rawptr": rawptr,
    })

emit("section_table_begin")
for s in sections:
    emit("section name=%s va=0x%08x vaddr=0x%08x vsize=0x%x rawptr=0x%x rawsize=0x%x" % (
        s["name"], image_base + s["va"], s["va"], s["vsize"], s["rawptr"], s["rawsize"]))
emit("section_table_end")

def section_for_va(va):
    rva = va - image_base
    for s in sections:
        delta = rva - s["va"]
        span = max(s["vsize"], s["rawsize"])
        if 0 <= delta < span:
            return s
    return None

def raw_remaining(off):
    for s in sections:
        if s["rawptr"] <= off < s["rawptr"] + s["rawsize"]:
            return s["rawptr"] + s["rawsize"] - off
    return file_size - off

def rva_to_off(rva, size=1):
    if rva < size_of_headers:
        off = rva
        if off + size <= min(file_size, size_of_headers):
            return off
        return None
    for s in sections:
        delta = rva - s["va"]
        if 0 <= delta < s["rawsize"]:
            off = s["rawptr"] + delta
            if off + size <= file_size and delta + size <= s["rawsize"]:
                return off
    return None

def read_rva(rva, size):
    off = rva_to_off(rva, size)
    if off is None:
        raise ValueError("rva not raw-mapped rva=0x%x size=%d" % (rva, size))
    return pread(off, size)

def read_u32_rva(rva):
    return struct.unpack("<I", read_rva(rva, 4))[0]

def cstr_at_rva(rva, maxlen=1024):
    off = rva_to_off(rva, 1)
    if off is None:
        return None
    avail = min(maxlen, raw_remaining(off), file_size - off)
    data = pread(off, avail)
    z = data.find(b"\0")
    if z < 0:
        return None
    return data[:z]

imports = []
descriptors = []
desc_idx = 0
while import_size >= 20 and desc_idx * 20 < import_size and desc_idx < 1024:
    d_rva = import_rva + desc_idx * 20
    d = read_rva(d_rva, 20)
    oft, ts, fc, name_rva, ft = struct.unpack("<IIIII", d)
    if (oft, ts, fc, name_rva, ft) == (0, 0, 0, 0, 0):
        break
    dll = cstr_at_rva(name_rva)
    dll = dll.decode("ascii", "replace") if dll is not None else "<unreadable>"
    descriptors.append((desc_idx, d_rva, oft, name_rva, ft, dll))
    for idx in range(10000):
        oft_entry = read_u32_rva(oft + idx * 4)
        ft_entry = read_u32_rva(ft + idx * 4)
        if oft_entry == 0 and ft_entry == 0:
            break
        if oft_entry & 0x80000000:
            kind = "ordinal"
            sym = "ordinal:%d" % (oft_entry & 0xFFFF)
            hint = None
        else:
            kind = "name"
            nb = cstr_at_rva(oft_entry)
            if nb is None:
                sym = "<unreadable>"
                hint = None
            else:
                hint = struct.unpack("<H", read_rva(oft_entry, 2))[0]
                name_bytes = read_rva(oft_entry + 2, 512)
                z = name_bytes.find(b"\0")
                if z < 0:
                    sym = "<unterminated>"
                else:
                    sym = name_bytes[:z].decode("ascii", "replace")
        imports.append({
            "desc": desc_idx,
            "idx": idx,
            "oft_rva": oft,
            "ft_rva": ft,
            "oft_entry": oft_entry,
            "ft_entry": ft_entry,
            "iat_va": image_base + ft + idx * 4,
            "kind": kind,
            "hint": hint,
            "name": sym,
            "dll": dll,
        })
    desc_idx += 1

name_count = sum(1 for e in imports if e["kind"] == "name")
ordinal_count = sum(1 for e in imports if e["kind"] == "ordinal")
by_iat = {e["iat_va"]: e for e in imports}

emit("import_descriptors_parsed=" + str(len(descriptors)))
emit("import_entries_parsed=" + str(len(imports)))
emit("import_by_name_entries=" + str(name_count))
emit("import_by_ordinal_entries=" + str(ordinal_count))
emit("import_descriptor_table_begin")
for desc_idx, d_rva, oft, name_rva, ft, dll in descriptors:
    emit("descriptor index=%d desc_rva=0x%x oft_rva=0x%x name_rva=0x%x ft_rva=0x%x dll=%s" % (
        desc_idx, d_rva, oft, name_rva, ft, dll))
emit("import_descriptor_table_end")

emit("requested_import_slot_mapping_begin")
for va in ALL_SLOTS:
    e = by_iat.get(va)
    if e is None:
        emit("slot=0x%08x status=NOT_LISTED" % va)
    else:
        emit("slot=0x%08x status=LISTED desc=%d idx=%d kind=%s hint=%s name=%s dll=%s oft_rva=0x%x ft_rva=0x%x oft_entry=0x%08x ft_entry=0x%08x" % (
            va, e["desc"], e["idx"], e["kind"],
            "none" if e["hint"] is None else str(e["hint"]),
            e["name"], e["dll"], e["oft_rva"], e["ft_rva"], e["oft_entry"], e["ft_entry"]))
emit("requested_import_slot_mapping_end")

emit("fake_slot_negative_controls_begin")
for va in FAKE_SLOTS:
    emit("fake_slot=0x%08x listed=%s" % (va, str(va in by_iat)))
emit("fake_slot_negative_controls_end")

def emit_window(label, va, size):
    rva = va - image_base
    s = section_for_va(va)
    off = rva_to_off(rva, size)
    emit("%s_va=0x%08x rva=0x%08x section=%s raw_off=%s" % (
        label, va, rva, "NONE" if s is None else s["name"],
        "UNAVAILABLE" if off is None else "0x%x" % off))
    if off is None:
        emit("%s_hex=UNAVAILABLE" % label)
        emit("%s_ascii=UNAVAILABLE" % label)
        return None
    data = pread(off, size)
    emit("%s_hex=%s" % (label, hx(data)))
    emit("%s_ascii=%s" % (label, pr(data)))
    return data

emit("iat_48_byte_windows_begin")
for va in ALL_SLOTS:
    emit_window("iat_0x%08x" % va, va, 48)
emit("iat_48_byte_windows_end")

emit("immediate_128_byte_windows_begin")
window_data = {}
for va in IMMEDIATES:
    label = "imm_0x%08x" % va
    data = emit_window(label, va, 128)
    window_data[va] = data
    if data is None:
        emit("%s_strings=UNAVAILABLE" % label)
        continue
    ss = embedded_cstrings(data, va, 4)
    emit("%s_string_count=%d" % (label, len(ss)))
    for off, sva, text in ss:
        emit("%s_string off=%d va=0x%08x len=%d text=%s" % (label, off, sva, len(text), text))
emit("immediate_128_byte_windows_end")

emit("immediate_pointer_interpretation_begin")
for va in IMMEDIATES:
    label = "ptr_from_0x%08x" % va
    off = rva_to_off(va - image_base, 4)
    if off is None:
        emit("%s=UNAVAILABLE" % label)
        continue
    ptr = struct.unpack("<I", pread(off, 4))[0]
    s = section_for_va(ptr)
    emit("%s_first4=%s value=0x%08x target_section=%s" % (
        label, hx(pread(off, 4)), ptr, "NONE" if s is None else s["name"]))
    if s is None:
        emit("%s_target_status=OUTSIDE_ALL_SECTIONS" % label)
        continue
    toff = rva_to_off(ptr - image_base, 32)
    if toff is None:
        emit("%s_target_hex=UNAVAILABLE" % label)
        emit("%s_target_ascii=UNAVAILABLE" % label)
    else:
        td = pread(toff, 32)
        emit("%s_target_rva=0x%x target_raw_off=0x%x" % (label, ptr - image_base, toff))
        emit("%s_target_hex=%s" % (label, hx(td)))
        emit("%s_target_ascii=%s" % (label, pr(td)))
emit("immediate_pointer_interpretation_end")

emit("corpus_window_begin lo=0x%08x hi=0x%08x" % (CORPUS_LO, CORPUS_HI))
emit("corpus_window_rows=%d" % len(window_rows))
for addr, line in window_rows:
    emit("corpus_window " + line)
emit("corpus_window_end")

emit("corpus_immediate_use_rows_begin")
emit("corpus_immediate_use_rows=%d" % len(imm_use_rows))
for addr, line in imm_use_rows:
    emit("corpus_imm_use " + line)
emit("corpus_immediate_use_rows_end")

emit("corpus_call_0x7cbed3_rows_begin")
emit("corpus_call_0x7cbed3_rows=%d" % len(call_7cbed3_rows))
for addr, line in call_7cbed3_rows:
    emit("corpus_call_target " + line)
emit("corpus_call_0x7cbed3_rows_end")

emit("positive_controls_begin")
gpa = by_iat.get(0x7E1250)
emit("pos_getprocaddress_slot=0x7e1250 name=%s match=%s" % (
    "NOT_LISTED" if gpa is None else gpa["name"], str(gpa is not None and gpa["name"] == "GetProcAddress")))
gmha = by_iat.get(0x7E1240)
emit("pos_getmodulehandlea_slot=0x7e1240 name=%s match=%s" % (
    "NOT_LISTED" if gmha is None else gmha["name"], str(gmha is not None and gmha["name"] == "GetModuleHandleA")))
d0 = window_data.get(0x815DD0)
qav_hits = []
if d0 is not None:
    for off, sva, text in embedded_cstrings(d0, 0x815DD0, 4):
        if "?AV" in text:
            qav_hits.append((off, sva, text))
emit("pos_qav_at_0x815dd0_count=%d" % len(qav_hits))
for off, sva, text in qav_hits:
    emit("pos_qav_at_0x815dd0 off=%d va=0x%08x bytes=%s text=%s" % (
        off, sva, hx(text.encode("ascii")), text))
for addr in (0x7CBE31, 0x7CBE38):
    emit("pos_corpus_row_0x%08x_exists=%s" % (addr, str(addr in control_rows)))
    if addr in control_rows:
        emit("pos_corpus_row_0x%08x=%s" % (addr, control_rows[addr]))
emit("positive_controls_end")

emit("negative_controls_begin")
for va in FAKE_SLOTS:
    emit("neg_fake_slot_0x%08x_not_listed=%s" % (va, str(va not in by_iat)))
emit("neg_long_english_sentence_rule=printable_run_len>=32 and contains_space and contains_one_of_dot_question_exclamation")
for va in IMMEDIATES:
    data = window_data.get(va)
    if data is None:
        emit("neg_0x%08x=UNAVAILABLE" % va)
        continue
    blen, boff, bbytes = longest_printable_run(data)
    hits = long_english_sentence_hits(data, 32)
    emit("neg_0x%08x_longest_printable_run_len=%d offset=%d bytes=%s" % (va, blen, boff, hx(bbytes)))
    emit("neg_0x%08x_long_english_sentence_hits=%d" % (va, len(hits)))
emit("negative_controls_end")

emit("integrity_script_cr_bytes=%d" % script_bytes.count(b"\r"))
emit("integrity_script_backtick_bytes=%d" % script_bytes.count(bytes([96])))
emit("result_hash_definition=sha256 over LF joined lines up to and including this definition line plus final LF")

payload = ("\n".join(lines) + "\n").encode("utf-8")
emit("integrity_result_cr_bytes=%d" % payload.count(b"\r"))
emit("integrity_result_backtick_bytes=%d" % payload.count(bytes([96])))
payload = ("\n".join(lines) + "\n").encode("utf-8")
result_sha = hashlib.sha256(payload).hexdigest()
emit("result_sha256=" + result_sha)
emit("R299_CARD_B_EVIDENCE_END")

pf.close()
final = ("\n".join(lines) + "\n").encode("utf-8")
os.makedirs(OUT_DIR, exist_ok=True)
with open(OUT_PATH, "wb") as f:
    f.write(final)
print(final.decode("utf-8"), end="")
