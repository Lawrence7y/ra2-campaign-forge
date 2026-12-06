import hashlib
import os
import re
import struct
import pefile

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE_FILE = BASE + "/ra2bench/gamemd.exe"
OUT = BASE + "/_r349/cardB/result.txt"

EXP_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706

out = []
def emit(s):
    out.append(str(s))

def norm_int(v):
    if v is None:
        return None
    if isinstance(v, int):
        return v
    s = str(v).strip()
    if s.lower().startswith("0x"):
        return int(s, 16)
    return int(s, 10)

# ---------- one bounded PE pass ----------
with open(PE_FILE, "rb") as f:
    pe_data = f.read()
pe_sha = hashlib.sha256(pe_data).hexdigest()
pe = pefile.PE(data=pe_data, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
imagebase = pe.OPTIONAL_HEADER.ImageBase
size_of_image = pe.OPTIONAL_HEADER.SizeOfImage

sections = []
for s in pe.sections:
    sections.append((
        s.Name.rstrip(b"\0").decode("ascii", "replace"),
        s.VirtualAddress,
        s.Misc_VirtualSize,
        s.PointerToRawData,
        s.SizeOfRawData,
    ))

iat_map = {}
init_slots = set()
init_info = []
for desc in pe.DIRECTORY_ENTRY_IMPORT:
    dll = desc.dll.decode("ascii", "replace") if isinstance(desc.dll, bytes) else str(desc.dll)
    for e in desc.imports:
        slot = norm_int(e.address)
        if slot is None:
            continue
        name = e.name.decode("ascii", "replace") if isinstance(e.name, bytes) else (str(e.name) if e.name is not None else "ORDINAL")
        hint = norm_int(e.hint)
        iat_map[slot] = (dll, name, hint)
        if name == "InitializeCriticalSection":
            init_slots.add(slot)
            init_info.append((slot, dll, name, hint))

target_byte_forms = set()
for slot in init_slots:
    target_byte_forms.add((b"\xff\x15" + struct.pack("<I", slot)).hex())

def pe_bytes_at(addr, nbytes):
    try:
        rva = addr - imagebase
        off = pe.get_offset_from_rva(rva)
        if off < 0 or off + nbytes > len(pe_data):
            return None
        return pe_data[off:off + nbytes]
    except Exception:
        return None

def check_pe_bytes(addr, bs_hex):
    try:
        want = bytes.fromhex(bs_hex)
    except Exception:
        return "PARSE_FAIL"
    got = pe_bytes_at(addr, len(want))
    if got is None:
        return "OUT_OF_RANGE"
    return "OK" if got == want else "MISMATCH:" + got.hex()

def resolve_indirect(ops):
    m = re.match(r"^(?:dword|qword) ptr \[(0x[0-9a-fA-F]+)\]$", ops.strip())
    if not m:
        return None
    slot = int(m.group(1), 16)
    return slot, iat_map.get(slot)

CALL_RE = re.compile(r"^dword ptr \[(0x[0-9a-fA-F]+)\]$")

# ---------- one bounded TSV streaming pass ----------
tsv_sha = hashlib.sha256()
line_count = 0
cr_count = 0
parse_fail = 0
cur = []
prev_ret_addr = None
bodies = []
calls = []
fake_addrs = set()
fake_seen = {}

emit("=== SECTION 1: SOURCE INTEGRITY ===")
emit("TSV path " + TSV)
emit("TSV sha256 " + "/".join([]) if False else "TSV sha256 " + "")
emit("TSV sha256 " + "PLACEHOLDER_TSV_SHA")
emit("TSV expected sha256 " + EXP_TSV_SHA)
emit("TSV sha256 expected match PLACEHOLDER_TSV_MATCH")
emit("TSV physical lines PLACEHOLDER_TSV_LINES")
emit("TSV expected rows " + str(EXP_ROWS))
emit("TSV row count expected match PLACEHOLDER_TSV_ROWS_MATCH")
emit("PE path " + PE_FILE)
emit("PE sha256 " + "PLACEHOLDER_PE_SHA")
emit("PE expected sha256 " + EXP_PE_SHA)
emit("PE sha256 expected match PLACEHOLDER_PE_MATCH")
emit("TSV parse failures PLACEHOLDER_PARSE_FAIL")
emit("TSV CR-terminated lines PLACEHOLDER_CR")
emit("IMAGE_BASE " + hex(imagebase))
emit("SIZE_OF_IMAGE " + hex(size_of_image))
emit("SECTION_TABLE name rva vsize rawptr rawsize")
for n, va, vs, rp, rs in sections:
    emit("SECTION " + n + " " + hex(va) + " " + hex(vs) + " " + hex(rp) + " " + hex(rs))
emit("INIT_IMPORTS slot dll name hint")
for slot, dll, name, hint in init_info:
    emit("INIT_IMPORT " + hex(slot) + " " + dll + " " + name + " " + (hex(hint) if hint is not None else "NONE"))
emit("INIT_SLOTS " + ",".join(hex(s) for s in sorted(init_slots)))
emit("TARGET_BYTE_FORMS " + ",".join(sorted(target_byte_forms)))

with open(TSV, "rb") as f:
    for raw in f:
        tsv_sha.update(raw)
        line_count += 1
        line = raw[:-1] if raw.endswith(b"\n") else raw
        if line.endswith(b"\r"):
            cr_count += 1
            line = line[:-1]
        s = line.decode("utf-8", "replace")
        parts = s.split("\t")
        if len(parts) != 4:
            parse_fail += 1
            continue
        a_s, b_s, mnem, ops = parts
        try:
            addr = int(a_s, 16)
            b_low = b_s.lower()
            bytes.fromhex(b_low)
        except Exception:
            parse_fail += 1
            continue
        m = mnem.lower()
        row = (addr, b_low, m, ops)
        if addr in fake_addrs:
            fake_seen[addr] = row
        if re.match(r"^ret(\b|$)", m):
            hit = [r for r in cur if r[1] in target_byte_forms]
            if hit:
                body_rows = cur + [row]
                body = {
                    "prev_ret": prev_ret_addr,
                    "end_ret": addr,
                    "entry": body_rows[0][0],
                    "rows": body_rows,
                }
                bidx = len(bodies)
                bodies.append(body)
                for r in hit:
                    calls.append({
                        "addr": r[0],
                        "bytes": r[1],
                        "body": bidx,
                        "slot": int(re.search(r"\[(0x[0-9a-fA-F]+)\]", r[3]).group(1), 16),
                    })
                    fake_addrs.add(r[0] + 1)
            cur = []
            prev_ret_addr = addr
        else:
            cur.append(row)

tsv_sha_hex = tsv_sha.hexdigest()

# patch placeholders in already-emitted strings
patched = []
for line in out:
    line = line.replace("PLACEHOLDER_TSV_SHA", tsv_sha_hex)
    line = line.replace("PLACEHOLDER_TSV_MATCH", "YES" if tsv_sha_hex == EXP_TSV_SHA else "NO")
    line = line.replace("PLACEHOLDER_TSV_LINES", str(line_count))
    line = line.replace("PLACEHOLDER_TSV_ROWS_MATCH", "YES" if line_count == EXP_ROWS else "NO")
    line = line.replace("PLACEHOLDER_PE_SHA", pe_sha)
    line = line.replace("PLACEHOLDER_PE_MATCH", "YES" if pe_sha == EXP_PE_SHA else "NO")
    line = line.replace("PLACEHOLDER_PARSE_FAIL", str(parse_fail))
    line = line.replace("PLACEHOLDER_CR", str(cr_count))
    if line.endswith("TSV sha256 "):
        continue
    patched.append(line)
out = patched

emit("=== SECTION 2: LITERAL InitializeCriticalSection CALL SITES ===")
emit("CALL_COUNT " + str(len(calls)))
emit("CALL addr bytes slot dll function hint body_index pe_bytes_check")
for c in calls:
    dll, name, hint = iat_map.get(c["slot"], ("UNRESOLVED", "UNRESOLVED", None))
    emit("CALL " + hex(c["addr"]) + " " + c["bytes"] + " " + hex(c["slot"]) + " " + dll + " " + name + " " + (hex(hint) if hint is not None else "NONE") + " " + str(c["body"]) + " " + check_pe_bytes(c["addr"], c["bytes"]))

emit("=== SECTION 3: BODY GROUPS BY EXACT BOUNDARY PAIR ===")
groups = {}
for c in calls:
    b = bodies[c["body"]]
    key = (b["prev_ret"], b["end_ret"])
    groups.setdefault(key, []).append(c["addr"])
emit("GROUP_COUNT " + str(len(groups)))
emit("GROUP prev_ret end_ret row_count call_count call_addrs")
for (pr, er), addrs in sorted(groups.items()):
    bidx = next(i for i, b in enumerate(bodies) if b["prev_ret"] == pr and b["end_ret"] == er)
    emit("GROUP " + (hex(pr) if pr is not None else "NONE") + " " + hex(er) + " " + str(len(bodies[bidx]["rows"])) + " " + str(len(addrs)) + " " + ",".join(hex(a) for a in sorted(addrs)))

emit("=== SECTION 4: PER-BODY INSTRUCTION ROWS AND COUNTS ===")
for i, b in enumerate(bodies):
    emit("BODY " + str(i) + " prev_ret " + (hex(b["prev_ret"]) if b["prev_ret"] is not None else "NONE") + " end_ret " + hex(b["end_ret"]) + " entry " + hex(b["entry"]) + " row_count " + str(len(b["rows"])))
    emit("BODY_PE_CHECK " + str(i) + " entry " + check_pe_bytes(b["entry"], b["rows"][0][1]) + " final_ret " + check_pe_bytes(b["end_ret"], b["rows"][-1][1]))
    for r in b["rows"]:
        emit("ROW " + str(i) + " " + hex(r[0]) + " " + r[1] + " " + r[2] + " " + r[3])

emit("=== SECTION 5: TABLE REFERENCES 0x87c2a8 AND 0x87c2a0 ===")
TABLE_RE = re.compile(r"(?<![0-9a-fA-F])0x(87c2a8|87c2a0)(?![0-9a-fA-F])", re.I)
for i, b in enumerate(bodies):
    counts = {"87c2a8": 0, "87c2a0": 0}
    emit("BODY_TABLE_REF " + str(i))
    for r in b["rows"]:
        for mm in TABLE_RE.finditer(r[3]):
            t = mm.group(1).lower()
            counts[t] += 1
            emit("TABLE_HIT " + str(i) + " " + hex(r[0]) + " 0x" + t + " " + r[1] + " " + r[2] + " " + r[3])
    emit("BODY_TABLE_COUNT " + str(i) + " 0x87c2a8 " + str(counts["87c2a8"]) + " 0x87c2a0 " + str(counts["87c2a0"]))

emit("=== SECTION 6: VTABLE-LIKE IMMEDIATE HITS AND WRITES ===")
IMM_RE = re.compile(r"0x[0-9a-fA-F]+")
WRITE_MNEMONICS = ("mov", "movq", "movd", "stosd", "xchg")
for i, b in enumerate(bodies):
    hits = 0
    writes = 0
    emit("BODY_VTABLE " + str(i))
    for r in b["rows"]:
        imms = []
        for x in IMM_RE.findall(r[3]):
            try:
                v = int(x, 16)
            except Exception:
                continue
            if imagebase <= v < imagebase + size_of_image:
                imms.append(v)
        if imms:
            dst = r[3].split(",", 1)[0]
            is_write = "[" in dst and any(r[2].startswith(w) for w in WRITE_MNEMONICS)
            hits += 1
            if is_write:
                writes += 1
            emit("VTABLE_HIT " + str(i) + " " + hex(r[0]) + " " + r[1] + " " + r[2] + " " + r[3] + " imms " + ",".join(hex(v) for v in imms) + " write " + ("YES" if is_write else "NO"))
    emit("BODY_VTABLE_COUNT " + str(i) + " hits " + str(hits) + " writes " + str(writes))

emit("=== SECTION 7: TRACKED GLOBAL REFERENCES ===")
TRACKED = ("0xb78b88", "0xb78b90", "0xb78b98")
for i, b in enumerate(bodies):
    emit("BODY_TRACKED " + str(i))
    for g in TRACKED:
        cnt = 0
        for r in b["rows"]:
            if g in r[3].lower():
                cnt += 1
                dst = r[3].split(",", 1)[0]
                cls = "WRITE" if g in dst.lower() and "[" in dst else "READ"
                emit("TRACKED_HIT " + str(i) + " " + g + " " + hex(r[0]) + " " + r[1] + " " + r[2] + " " + r[3] + " " + cls)
        emit("BODY_TRACKED_COUNT " + str(i) + " " + g + " " + str(cnt))

emit("=== SECTION 8: INDIRECT IAT CALLS PER BODY ===")
for i, b in enumerate(bodies):
    emit("BODY_IAT_CALLS " + str(i))
    for r in b["rows"]:
        res = resolve_indirect(r[3]) if r[2] == "call" else None
        if res is None:
            continue
        slot, info = res
        if info:
            dll, name, hint = info
            emit("IAT_CALL " + str(i) + " " + hex(r[0]) + " " + r[1] + " " + hex(slot) + " " + dll + " " + name + " " + (hex(hint) if hint is not None else "NONE"))
        else:
            emit("IAT_CALL " + str(i) + " " + hex(r[0]) + " " + r[1] + " " + hex(slot) + " UNRESOLVED UNRESOLVED NONE")

emit("=== SECTION 9: CONTROLS ===")
emit("POSITIVE_CONTROL tsv_sha " + ("PASS" if tsv_sha_hex == EXP_TSV_SHA else "FAIL") + " " + tsv_sha_hex)
emit("POSITIVE_CONTROL pe_sha " + ("PASS" if pe_sha == EXP_PE_SHA else "FAIL") + " " + pe_sha)
emit("POSITIVE_CONTROL row_count " + ("PASS" if line_count == EXP_ROWS else "FAIL") + " " + str(line_count))
emit("POSITIVE_CONTROL call_count_10 " + ("PASS" if len(calls) == 10 else "FAIL") + " " + str(len(calls)))
pc_all = all(iat_map.get(c["slot"], ("?", "?", None))[1] == "InitializeCriticalSection" for c in calls)
emit("POSITIVE_CONTROL all_calls_resolve_to_InitCS " + ("PASS" if pc_all else "FAIL"))
pc_pe = all(check_pe_bytes(c["addr"], c["bytes"]) == "OK" for c in calls)
emit("POSITIVE_CONTROL pe_tsv_bytes_at_calls " + ("PASS" if pc_pe else "FAIL"))
for c in calls:
    fake = c["addr"] + 1
    row = fake_seen.get(fake)
    if row is None:
        emit("NEGATIVE_CONTROL fake_site " + hex(fake) + " after " + hex(c["addr"]) + " PASS no_row")
    else:
        is_match = row[1] in target_byte_forms or (resolve_indirect(row[3]) is not None and resolve_indirect(row[3])[0] in init_slots)
        emit("NEGATIVE_CONTROL fake_site " + hex(fake) + " after " + hex(c["addr"]) + (" FAIL matching_import_slot_call" if is_match else " PASS nonmatching_row " + row[1] + " " + row[2] + " " + row[3]))
nc_all = True
for c in calls:
    fake = c["addr"] + 1
    row = fake_seen.get(fake)
    if row is not None:
        is_match = row[1] in target_byte_forms or (resolve_indirect(row[3]) is not None and resolve_indirect(row[3])[0] in init_slots)
        if is_match:
            nc_all = False
emit("NEGATIVE_CONTROL all_fake_sites " + ("PASS" if nc_all else "FAIL"))
emit("BODY_COUNT " + str(len(bodies)))
emit("GROUP_COUNT " + str(len(groups)))
emit("END_OF_EVIDENCE")

with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(out) + "\n")
print("WROTE", OUT, "lines", len(out), "calls", len(calls), "bodies", len(bodies), "groups", len(groups))
