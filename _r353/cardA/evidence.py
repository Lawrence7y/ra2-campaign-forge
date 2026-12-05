import hashlib
import os
import re
import collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
OUTDIR = BASE + "/_r353/cardA"
RESULT = OUTDIR + "/result.txt"

EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706
TARGET = 0x7C93E8
FAKE_TARGET = 0x7C93E9
HELPERS = {0x7CD9F5, 0x7CDA56}
BODY_ROW_CAP = 256

lines_out = []
def emit(s=""):
    lines_out.append(str(s))

def hx(addr):
    return "0x%08x" % (addr & 0xFFFFFFFF)

def fmt_row(r):
    addr, b, mn, ops, ln = r
    return "%s %s %s %s" % (hx(addr), b, mn, ops)

def norm(s):
    return re.sub(r"\s+", "", s).lower()

def is_ret(mn):
    return mn == "ret" or mn.startswith("retn") or mn.startswith("retf")

def is_branch(mn):
    return mn.startswith("j") or mn in ("loop", "loope", "loopne", "jecxz")

pe = pefile.PE(PE, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
pe_data = pe.__data__
pe_sha = hashlib.sha256(pe_data).hexdigest()
image_base = pe.OPTIONAL_HEADER.ImageBase

sections = []
for s in pe.sections:
    try:
        name = s.Name.decode("utf-8", "replace").rstrip("\x00")
    except Exception:
        name = ""
    sections.append((name, s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))

iat_map = {}
for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
    try:
        dll = entry.dll.decode("utf-8", "replace")
    except Exception:
        dll = str(entry.dll)
    for imp in entry.imports:
        if imp.name:
            try:
                fname = imp.name.decode("utf-8", "replace")
            except Exception:
                fname = str(imp.name)
        else:
            fname = "ordinal:%d" % imp.ordinal
        iat_map[imp.address] = (dll, fname, imp.hint)

def rva_to_off(rva):
    for name, va, vsize, praw, rawsize in sections:
        span = max(vsize, rawsize)
        if va <= rva < va + span:
            off = praw + (rva - va)
            if 0 <= off < len(pe_data):
                return off
    return None

def pe_bytes_at(va, n):
    rva = va - image_base
    off = rva_to_off(rva)
    if off is None or off + n > len(pe_data):
        return None
    return pe_data[off:off + n]

def resolve_va(va):
    if va in iat_map:
        d, f, h = iat_map[va]
        return "IAT %s %s hint=%s" % (d, f, h)
    rva = va - image_base
    for name, sva, vsize, praw, rawsize in sections:
        if sva <= rva < sva + max(vsize, rawsize):
            return "SECTION %s" % name
    return "UNRESOLVED"

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False

def decode_at(va):
    data = pe_bytes_at(va, 16)
    if data is None:
        return None
    for insn in md.disasm(data, va, count=1):
        return (insn.mnemonic, insn.op_str)
    return None

tsv_hasher = hashlib.sha256()
line_count = 0
parse_failures = []
deque12 = collections.deque(maxlen=12)
calls = []
fake_target_calls = []
non_e8_refs = []
body_rows = []
body_mode = False
body_ret_count = 0
body_stop_reason = None
last_ret_addr = None
func_start_addr = None
pending_func_start = False
first_addr = None
seen_addrs = set()

with open(TSV, "rb") as f:
    for raw in f:
        line_count += 1
        tsv_hasher.update(raw)
        try:
            text = raw.decode("utf-8")
            if text.endswith("\n"):
                text = text[:-1]
            if text.endswith("\r"):
                text = text[:-1]
            parts = text.split("\t")
            if len(parts) < 4:
                raise ValueError("field_count")
            addr_s, bytes_s, mn, ops = parts[0], parts[1], parts[2], "\t".join(parts[3:])
            addr = int(addr_s, 16)
            raw_bytes = bytes.fromhex(bytes_s)
        except Exception as e:
            if len(parse_failures) < 20:
                parse_failures.append((line_count, repr(raw[:100]), str(e)))
            continue

        row = (addr, bytes_s, mn, ops, line_count)
        if first_addr is None:
            first_addr = addr
        seen_addrs.add(addr)

        if pending_func_start:
            func_start_addr = addr
            pending_func_start = False

        ret_now = is_ret(mn)
        if ret_now:
            last_ret_addr = addr
            pending_func_start = True

        if addr == TARGET:
            body_mode = True
        if body_mode:
            body_rows.append(row)
            if ret_now:
                body_ret_count += 1
                if body_ret_count >= 2:
                    body_mode = False
                    body_stop_reason = "second_ret"
            if body_mode and len(body_rows) >= BODY_ROW_CAP:
                body_mode = False
                body_stop_reason = "row_cap"
            if body_mode and len(body_rows) == 1 and ret_now:
                body_mode = False
                body_stop_reason = "first_ret_only"

        is_call = (mn == "call")
        is_e8 = bytes_s.lower().startswith("e8")
        computed = None
        if is_call and is_e8 and len(raw_bytes) >= 5:
            rel = int.from_bytes(raw_bytes[1:5], "little", signed=True)
            computed = (addr + 5 + rel) & 0xFFFFFFFF
        op_targets = [int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]+)", ops)]

        if is_call and is_e8 and (computed == TARGET or TARGET in op_targets):
            rec = {
                "addr": addr,
                "bytes": bytes_s,
                "mn": mn,
                "ops": ops,
                "pre": list(deque12),
                "post": [],
                "func_start": func_start_addr if func_start_addr is not None else first_addr,
                "last_ret_before": last_ret_addr,
                "next_ret_after": None,
                "computed": computed,
            }
            calls.append(rec)
        elif is_call and is_e8 and (computed == FAKE_TARGET or FAKE_TARGET in op_targets):
            fake_target_calls.append(row)

        if ("7c93e8" in ops.lower()) and not (is_call and is_e8):
            non_e8_refs.append(row)

        for rec in calls:
            if rec["addr"] != addr and len(rec["post"]) < 8:
                rec["post"].append(row)
        if ret_now:
            for rec in calls:
                if rec["next_ret_after"] is None and addr > rec["addr"]:
                    rec["next_ret_after"] = addr

        deque12.append(row)

tsv_sha = tsv_hasher.hexdigest()

def classify_key(pre_rows):
    pushes = [r for r in pre_rows if r[2].startswith("push")]
    if not pushes:
        return "unknown", "", pushes
    last = pushes[-1]
    ops = last[3].strip()
    if re.fullmatch(r"(0x)?9", ops, re.I):
        return "immediate_9", ops, pushes
    if re.fullmatch(r"(0x)?[0-9a-fA-F]+", ops):
        return "other_immediate", ops, pushes
    if re.search(r"\[\s*(esp|ebp)", ops, re.I):
        return "stack_derived", ops, pushes
    if re.search(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di)\b", ops, re.I):
        return "register_derived", ops, pushes
    return "unknown", ops, pushes

for rec in calls:
    kf, ko, pushes = classify_key(rec["pre"])
    rec["key_form"] = kf
    rec["key_operand"] = ko
    rec["pushes"] = pushes

key_counts = collections.Counter(r["key_form"] for r in calls)

emit("=== R353 CARD A EVIDENCE ===")
emit()
emit("--- 1. INPUTS AND HASHES ---")
emit("TSV_PATH %s" % TSV)
emit("TSV_SHA256 %s" % tsv_sha)
emit("TSV_SHA256_EXPECTED %s" % EXPECT_TSV)
emit("TSV_SHA256_MATCH %s" % (tsv_sha == EXPECT_TSV))
emit("PE_PATH %s" % PE)
emit("PE_SHA256 %s" % pe_sha)
emit("PE_SHA256_EXPECTED %s" % EXPECT_PE)
emit("PE_SHA256_MATCH %s" % (pe_sha == EXPECT_PE))
emit("TSV_PHYSICAL_LINES %d" % line_count)
emit("TSV_EXPECTED_ROWS %d" % EXPECT_ROWS)
emit("TSV_ROWCOUNT_MATCH %s" % (line_count == EXPECT_ROWS))
emit("TSV_PARSE_FAILURES %d" % len(parse_failures))
for item in parse_failures:
    emit("PARSE_FAILURE line=%d raw=%s err=%s" % item)
emit("IMAGE_BASE %s" % hx(image_base))
emit("SECTION_COUNT %d" % len(sections))
for name, va, vsize, praw, rawsize in sections:
    emit("SECTION name=%s va=%s vsize=%s rawptr=%s rawsize=%s" % (name, hx(va), hx(vsize), hx(praw), hx(rawsize)))
emit("IAT_ENTRY_COUNT %d" % len(iat_map))

emit()
emit("--- 2. BODY OF 0x7C93E8 ---")
if body_rows:
    emit("BODY_START %s" % hx(body_rows[0][0]))
    emit("BODY_END %s" % hx(body_rows[-1][0]))
    emit("BODY_ROW_COUNT %d" % len(body_rows))
    emit("BODY_STOP_REASON %s" % body_stop_reason)
    ret_rows = [r for r in body_rows if is_ret(r[2])]
    emit("BODY_RET_COUNT %d" % len(ret_rows))
    for i, r in enumerate(ret_rows, 1):
        emit("BODY_RET_%d %s" % (i, fmt_row(r)))
    if len(ret_rows) < 2:
        emit("BODY_SECOND_RET absent with cap=%d" % BODY_ROW_CAP)
    emit("BODY_ROWS_BEGIN")
    for r in body_rows:
        emit(fmt_row(r))
    emit("BODY_ROWS_END")
    pushes = [r for r in body_rows if r[2].startswith("push")]
    emit("BODY_PUSH_COUNT %d" % len(pushes))
    for r in pushes:
        emit("BODY_PUSH %s" % fmt_row(r))
    bcalls = [r for r in body_rows if r[2] == "call"]
    emit("BODY_CALL_COUNT %d" % len(bcalls))
    for r in bcalls:
        b = bytes.fromhex(r[1])
        comp = (r[0] + 5 + int.from_bytes(b[1:5], "little", signed=True)) & 0xFFFFFFFF if r[1].lower().startswith("e8") and len(b) >= 5 else None
        extra = ""
        if comp is not None:
            extra = " resolved=%s %s" % (hx(comp), "HELPER" if comp in HELPERS else resolve_va(comp))
        emit("BODY_CALL %s%s" % (fmt_row(r), extra))
    for helper in sorted(HELPERS):
        hits = [r for r in bcalls if r[1].lower().startswith("e8") and ((r[0] + 5 + int.from_bytes(bytes.fromhex(r[1])[1:5], "little", signed=True)) & 0xFFFFFFFF) == helper]
        emit("BODY_DIRECT_CALL_TO_%s count=%d" % (hx(helper), len(hits)))
        for r in hits:
            emit("BODY_DIRECT_CALL %s" % fmt_row(r))
    stores = [r for r in body_rows if "[" in r[3] and r[2].startswith("mov")]
    emit("BODY_STORE_COUNT %d" % len(stores))
    for r in stores:
        addrs = [int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]+)", r[3])]
        res = " ".join("%s:%s" % (hx(a), resolve_va(a)) for a in addrs)
        emit("BODY_STORE %s resolved=%s" % (fmt_row(r), res if res else "none"))
    body_iat_calls = []
    for r in bcalls:
        for a in [int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]+)", r[3])]:
            if a in iat_map:
                d, fn, hint = iat_map[a]
                body_iat_calls.append((r, a, d, fn, hint))
    emit("BODY_IAT_CALL_COUNT %d" % len(body_iat_calls))
    for r, a, d, fn, hint in body_iat_calls:
        emit("BODY_IAT_CALL %s iat=%s dll=%s func=%s hint=%s" % (fmt_row(r), hx(a), d, fn, hint))
    if not body_iat_calls:
        emit("BODY_IAT_CALL_COUNT 0 explicit_none")
else:
    emit("BODY_NOT_FOUND")

emit()
emit("--- 3. CORPUS E8 CALLERS OF 0x7C93E8 ---")
emit("REAL_CALL_COUNT %d" % len(calls))
for rec in calls:
    emit("CALL %s bytes=%s mnemonic=%s operands=%s computed=%s" % (
        hx(rec["addr"]), rec["bytes"], rec["mn"], rec["ops"],
        hx(rec["computed"]) if rec["computed"] is not None else "none"))
emit("FAKE_TARGET_CALL_COUNT %d" % len(fake_target_calls))
for r in fake_target_calls:
    emit("FAKE_TARGET_CALL %s" % fmt_row(r))
emit("NON_E8_OR_INDIRECT_REF_COUNT %d" % len(non_e8_refs))
for r in non_e8_refs:
    emit("NON_E8_OR_INDIRECT_REF %s" % fmt_row(r))

emit()
emit("--- 4. CALL SITE WINDOWS ---")
for rec in calls:
    emit()
    emit("CALL_SITE %s" % hx(rec["addr"]))
    emit("CALL_ROW %s %s %s %s" % (hx(rec["addr"]), rec["bytes"], rec["mn"], rec["ops"]))
    emit("FUNC_START %s" % (hx(rec["func_start"]) if rec["func_start"] is not None else "none"))
    emit("FUNC_END %s" % (hx(rec["next_ret_after"]) if rec["next_ret_after"] is not None else "none"))
    emit("LAST_RET_BEFORE %s" % (hx(rec["last_ret_before"]) if rec["last_ret_before"] is not None else "none"))
    emit("PRE12_COUNT %d" % len(rec["pre"]))
    emit("PRE12_BEGIN")
    for r in rec["pre"]:
        emit(fmt_row(r))
    emit("PRE12_END")
    emit("PRE_PUSH_COUNT %d" % len(rec["pushes"]))
    for r in rec["pushes"]:
        emit("PRE_PUSH %s" % fmt_row(r))
    emit("KEY_FORM %s" % rec["key_form"])
    emit("KEY_OPERAND %s" % rec["key_operand"])
    emit("POST8_COUNT %d" % len(rec["post"]))
    emit("POST8_BEGIN")
    for r in rec["post"]:
        emit(fmt_row(r))
    emit("POST8_END")
    tb = [r for r in rec["post"] if r[2] in ("test", "cmp") or is_branch(r[2])]
    emit("POST_TEST_CMP_BRANCH_COUNT %d" % len(tb))
    for r in tb:
        emit("POST_TCB %s" % fmt_row(r))
    if not tb:
        emit("POST_TEST_CMP_BRANCH_COUNT 0 explicit_none")

emit()
emit("--- 5. KEY CLASSIFICATION ---")
for cls in ("immediate_9", "other_immediate", "register_derived", "stack_derived", "unknown"):
    emit("KEY_CLASS %s count=%d" % (cls, key_counts.get(cls, 0)))
for rec in calls:
    emit("KEY_SITE %s form=%s operand=%s" % (hx(rec["addr"]), rec["key_form"], rec["key_operand"]))

emit()
emit("--- 6. IAT CALLS IN EMITTED WINDOWS ---")
window_rows = []
for rec in calls:
    window_rows.extend(rec["pre"])
    window_rows.extend(rec["post"])
if body_rows:
    window_rows.extend(body_rows)
uniq = {}
for r in window_rows:
    uniq[(r[0], r[1], r[2], r[3])] = r
window_rows = sorted(uniq.values(), key=lambda x: x[0])
iat_calls = []
for r in window_rows:
    if r[2] != "call":
        continue
    for a in [int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]+)", r[3])]:
        if a in iat_map:
            d, fn, hint = iat_map[a]
            iat_calls.append((r, a, d, fn, hint))
emit("IAT_CALL_COUNT %d" % len(iat_calls))
for r, a, d, fn, hint in iat_calls:
    emit("IAT_CALL site=%s row=%s iat=%s dll=%s func=%s hint=%s" % (hx(r[0]), fmt_row(r), hx(a), d, fn, hint))
if not iat_calls:
    emit("IAT_CALL_COUNT 0 explicit_none")

emit()
emit("--- 7. BYTE AGREEMENT AND CONTROLS ---")
def byte_check(r, label):
    b = bytes.fromhex(r[1])
    pb = pe_bytes_at(r[0], len(b))
    ok = pb is not None and pb.hex() == r[1].lower()
    emit("%s site=%s tsv=%s pe=%s match=%s" % (label, hx(r[0]), r[1], pb.hex() if pb is not None else "none", ok))
    return ok

all_controls = []
for rec in calls:
    r = (rec["addr"], rec["bytes"], rec["mn"], rec["ops"], 0)
    all_controls.append(("POSITIVE_CALL", byte_check(r, "BYTE_CHECK_CALL")))
    dec = decode_at(rec["addr"])
    pos_ok = dec is not None and dec[0] == rec["mn"] and norm(dec[1]) == norm(rec["ops"])
    emit("POSITIVE_DECODE_CALL site=%s decoded=%s %s expected=%s %s pass=%s" % (
        hx(rec["addr"]), dec[0] if dec else "none", dec[1] if dec else "none", rec["mn"], rec["ops"], pos_ok))
    all_controls.append(("POSITIVE_DECODE_CALL", pos_ok))
    fa = rec["addr"] + 1
    fdec = decode_at(fa)
    neg_ok = fdec is None or not (fdec[0] == rec["mn"] and norm(fdec[1]) == norm(rec["ops"]))
    emit("NEGATIVE_FAKE_CALL_SITE site=%s decoded=%s %s differs=%s tsv_row_present=%s" % (
        hx(fa), fdec[0] if fdec else "none", fdec[1] if fdec else "none", neg_ok, fa in seen_addrs))
    all_controls.append(("NEGATIVE_FAKE_CALL_SITE", neg_ok))

fdec = decode_at(FAKE_TARGET)
fneg = fdec is None or not (fdec[0] == "call" and norm(fdec[1]) == norm("0x7c93e8"))
emit("NEGATIVE_FAKE_TARGET addr=%s decoded=%s %s no_matching_call_rows=%s differs=%s" % (
    hx(FAKE_TARGET), fdec[0] if fdec else "none", fdec[1] if fdec else "none",
    len(fake_target_calls) == 0, fneg))
all_controls.append(("NEGATIVE_FAKE_TARGET", fneg and len(fake_target_calls) == 0))

store_rows = []
for r in window_rows:
    if "[" in r[3] and r[2].startswith("mov"):
        store_rows.append(r)
for r in store_rows:
    all_controls.append(("BYTE_CHECK_STORE", byte_check(r, "BYTE_CHECK_STORE")))
    dec = decode_at(r[0])
    pos_ok = dec is not None and dec[0] == r[2] and norm(dec[1]) == norm(r[3])
    emit("POSITIVE_DECODE_STORE site=%s decoded=%s %s expected=%s %s pass=%s" % (
        hx(r[0]), dec[0] if dec else "none", dec[1] if dec else "none", r[2], r[3], pos_ok))
    all_controls.append(("POSITIVE_DECODE_STORE", pos_ok))
    fa = r[0] + 1
    fdec = decode_at(fa)
    neg_ok = fdec is None or not (fdec[0] == r[2] and norm(fdec[1]) == norm(r[3]))
    emit("NEGATIVE_FAKE_STORE addr=%s decoded=%s %s differs=%s" % (
        hx(fa), fdec[0] if fdec else "none", fdec[1] if fdec else "none", neg_ok))
    all_controls.append(("NEGATIVE_FAKE_STORE", neg_ok))

for a in sorted(iat_map.keys()):
    emit("IAT_CONTROL iat=%s dll=%s func=%s hint=%s" % (hx(a), iat_map[a][0], iat_map[a][1], iat_map[a][2]))

emit()
emit("--- 8. CONTROL SUMMARY ---")
emit("HASH_ROW_CONTROLS tsv_sha=%s pe_sha=%s rows=%s" % (
    tsv_sha == EXPECT_TSV, pe_sha == EXPECT_PE, line_count == EXPECT_ROWS))
fails = [name for name, ok in all_controls if not ok]
emit("CONTROL_CHECK_COUNT %d" % len(all_controls))
emit("CONTROL_FAIL_COUNT %d" % len(fails))
for name in fails:
    emit("CONTROL_FAIL %s" % name)
emit("CONTROLS_PASS %s" % (len(fails) == 0 and tsv_sha == EXPECT_TSV and pe_sha == EXPECT_PE and line_count == EXPECT_ROWS))

os.makedirs(OUTDIR, exist_ok=True)
with open(RESULT, "w", newline="\n") as f:
    f.write("\n".join(lines_out) + "\n")
print("RESULT_WRITTEN %s lines=%d calls=%d key_counts=%s controls=%d fails=%d" % (
    RESULT, len(lines_out), len(calls), dict(key_counts), len(all_controls), len(fails)))
