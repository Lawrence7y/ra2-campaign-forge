#!/usr/bin/env python3
"""R355 Card B: one TSV streaming pass plus one PE parse, one output write."""

import hashlib
import re
import pefile
from collections import deque

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r355/cardB/result.txt"
EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706
SITES = [0x4a4798, 0x52bbee, 0x52bc60, 0x52bd08]
FAKE_SITES = set(s + 1 for s in SITES)
TARGET = 0x7ca090
FAKE_TARGET = TARGET + 1
PRE_N = 12
POST_N = 20

BRANCHES = set(
    "je jne jz jnz jg jge jl jle ja jae jb jbe js jns jo jno jp jnp jc jnc "
    "jcxz jecxz jmp loop loope loopz loopne loopnz".split()
)
IMM_RE = re.compile(r"0x[0-9a-f]+")
IAT_RE = re.compile(r"\[[^\]]*?(0x[0-9a-fA-F]+)[^\]]*\]")

lines = []


def emit(text=""):
    lines.append(str(text))


def hx(n):
    return "0x%x" % n


# ---------------------------------------------------------------- one TSV pass
tsv_hash = hashlib.sha256()
physical = 0
parse_fail = 0
first_addr = None
pre = deque(maxlen=PRE_N)
ret_next = {}
prev_ret_idx = None
rets = []
site_rows = {}
pre_snap = {}
post_state = {}
post_done = {}
fake_site_any = []
fake_site_target = []
fake_target_rows = []
all_target_e8 = 0

with open(TSV, "rb") as fh:
    for raw in fh:
        physical += 1
        tsv_hash.update(raw)
        try:
            text = raw.decode("utf-8").rstrip("\r\n")
            parts = text.split("\t")
            if len(parts) != 4:
                raise ValueError("field count")
            addr = int(parts[0], 16)
            bs = parts[1].lower()
            int(bs, 16)
            mnem = parts[2].lower()
            ops = parts[3]
        except (UnicodeDecodeError, ValueError):
            parse_fail += 1
            continue

        if first_addr is None:
            first_addr = addr
        if prev_ret_idx is not None:
            ret_next[prev_ret_idx] = addr
        prev_ret_idx = physical if mnem == "ret" else None
        if mnem == "ret":
            rets.append((physical, addr, bs))

        calc = None
        if mnem == "call" and bs.startswith("e8") and len(bs) == 10:
            disp = int.from_bytes(bytes.fromhex(bs[2:]), "little", signed=True)
            calc = (addr + 5 + disp) & 0xFFFFFFFF
            if calc == TARGET:
                all_target_e8 += 1
            if addr in FAKE_SITES:
                fake_site_any.append((physical, addr, bs, hx(calc)))
                if calc == TARGET:
                    fake_site_target.append((physical, addr, bs, hx(calc)))
            if calc == FAKE_TARGET:
                fake_target_rows.append((physical, addr, bs, hx(calc)))

        if addr in SITES and addr not in site_rows:
            site_rows[addr] = (physical, (addr, bs, mnem, ops), calc)
            pre_snap[addr] = list(pre)
            post_state[addr] = [POST_N, []]
        if post_state:
            done = []
            for st, state in post_state.items():
                if state[0] > 0:
                    state[1].append((addr, bs, mnem, ops))
                    state[0] -= 1
                    if state[0] == 0:
                        done.append(st)
            for st in done:
                post_done[st] = post_state.pop(st)[1]

        pre.append((addr, bs, mnem, ops))

tsv_sha = tsv_hash.hexdigest()
ret_by_idx = {idx: (addr, bs) for idx, addr, bs in rets}

# ------------------------------------------------------------------ one PE parse
with open(PE, "rb") as fh:
    pe_data = fh.read()
pe_sha = hashlib.sha256(pe_data).hexdigest()
pe = pefile.PE(data=pe_data, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
pe.parse_data_directories(
    directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
)
import_map = {}
try:
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode("ascii", errors="replace")
        for imp in entry.imports:
            name = imp.name.decode("ascii", errors="replace") if imp.name else "ORDINAL"
            import_map[imp.address] = (dll, name, imp.hint)
except AttributeError:
    pass

# ----------------------------------------------------------------------- output
emit("R355_CARD_B_EVIDENCE")
emit("TSV_PATH " + TSV)
emit("PE_PATH " + PE)
emit("EXPECTED_TSV_SHA256 " + EXP_TSV)
emit("ACTUAL_TSV_SHA256 " + tsv_sha)
emit("TSV_HASH_MATCH " + str(tsv_sha == EXP_TSV))
emit("EXPECTED_PE_SHA256 " + EXP_PE)
emit("ACTUAL_PE_SHA256 " + pe_sha)
emit("PE_HASH_MATCH " + str(pe_sha == EXP_PE))
emit("TSV_PHYSICAL_LINE_COUNT " + str(physical))
emit("EXPECTED_ROW_COUNT " + str(EXP_ROWS))
emit("ROW_COUNT_MATCH " + str(physical == EXP_ROWS))
emit("TSV_PARSE_FAILURES " + str(parse_fail))
emit("IMAGE_BASE " + hx(image_base))
emit("SECTION_COUNT " + str(len(pe.sections)))
for sec in pe.sections:
    emit(
        "SECTION "
        + sec.Name.decode("ascii", errors="replace").rstrip("\x00")
        + " VA "
        + hx(sec.VirtualAddress)
        + " VSIZE "
        + hx(sec.Misc_VirtualSize)
        + " RAWPTR "
        + hx(sec.PointerToRawData)
        + " RAWSIZE "
        + hx(sec.SizeOfRawData)
    )
emit("ALL_E8_ROWS_TO_0x7ca090 " + str(all_target_e8))
emit("SITE_ROW_COUNT " + str(len(site_rows)))
emit("EXPECTED_SITE_ROW_COUNT 4")
emit("SITE_ROW_COUNT_MATCH " + str(len(site_rows) == 4))

region_set = set()
shape_set = set()
site_data = {}
byte_agree = {}

for st in SITES:
    emit("")
    emit("=== SITE " + hx(st) + " ===")
    if st not in site_rows:
        emit("SITE_FOUND 0")
        continue
    line_no, (addr, bs, mnem, ops), calc = site_rows[st]
    emit("SITE_FOUND 1")
    emit("TSV_LINE " + str(line_no))
    emit("SITE_ADDR " + hx(addr))
    emit("RAW_E8_BYTES " + bs)
    emit("MNEMONIC " + mnem)
    emit("EXACT_OPERANDS " + ops)
    emit("BYTES_TARGET " + hx(calc))
    emit("OPERAND_TARGET_MATCH " + str(ops.strip().lower() == hx(TARGET)))
    emit("BYTES_OPERAND_TARGET_MATCH " + str(calc == TARGET))

    rva = addr - image_base
    pe_bytes = None
    for sec in pe.sections:
        va = sec.VirtualAddress
        span = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        if va <= rva < va + span:
            off = sec.PointerToRawData + (rva - va)
            pe_bytes = pe_data[off : off + 5].hex()
            break
    agree = pe_bytes == bs and bs.startswith("e8")
    byte_agree[st] = agree
    emit("PE_RVA " + hx(rva))
    emit("PE_BYTES " + str(pe_bytes))
    emit("PE_TSV_BYTES_AGREE " + str(agree))

    prev_idx = None
    next_idx = None
    for idx, ra, rb in rets:
        if idx < line_no:
            prev_idx = idx
        elif idx > line_no:
            next_idx = idx
            break
    prev_ret = ret_by_idx.get(prev_idx, (None, None))
    next_ret = ret_by_idx.get(next_idx, (None, None))
    func_start = ret_next.get(prev_idx, first_addr)
    func_end = next_ret[0]
    region_set.add((func_start, func_end))
    emit("PRECEDING_RET_ADDR " + str(hx(prev_ret[0]) if prev_ret[0] is not None else "NONE"))
    emit("PRECEDING_RET_LINE " + str(prev_idx if prev_idx is not None else 0))
    emit("FOLLOWING_RET_ADDR " + str(hx(next_ret[0]) if next_ret[0] is not None else "NONE"))
    emit("FOLLOWING_RET_LINE " + str(next_idx if next_idx is not None else 0))
    emit("FUNC_START " + hx(func_start))
    emit("FUNC_END " + str(hx(func_end) if func_end is not None else "NONE"))

    emit("PRE_WINDOW_ROWS " + str(len(pre_snap[st])))
    for ra, rb, rm, ro in pre_snap[st]:
        emit("PRE " + hx(ra) + " " + rb + " " + rm + " " + ro)
    pushes = [(ra, ro) for ra, rb, rm, ro in pre_snap[st] if rm == "push"]
    emit("PRE_PUSH_COUNT " + str(len(pushes)))
    for ra, ro in pushes:
        emit("PRE_PUSH " + hx(ra) + " " + ro)
    imms = [(ra, ro) for ra, ro in pushes if IMM_RE.fullmatch(ro.strip())]
    emit("PRE_IMMEDIATE_PUSH_COUNT " + str(len(imms)))
    for ra, ro in imms:
        emit("PRE_IMMEDIATE_PUSH " + hx(ra) + " " + ro)
    key = imms[-1][1].strip() if imms else "NONE"
    emit("IMMEDIATE_KEY_OPERAND " + key)

    post = post_done.get(st, [])
    emit("POST_WINDOW_ROWS " + str(len(post)))
    for ra, rb, rm, ro in post:
        emit("POST " + hx(ra) + " " + rb + " " + rm + " " + ro)

    tests = [(ra, rm, ro) for ra, rb, rm, ro in post if rm in ("test", "cmp")]
    branches = [(ra, rm, ro) for ra, rb, rm, ro in post if rm in BRANCHES or rm.startswith("j")]
    emit("POST_TEST_CMP_COUNT " + str(len(tests)))
    for ra, rm, ro in tests:
        emit("POST_TEST_CMP " + hx(ra) + " " + rm + " " + ro)
    emit("POST_BRANCH_COUNT " + str(len(branches)))
    for ra, rm, ro in branches:
        emit("POST_BRANCH " + hx(ra) + " " + rm + " " + ro)

    norm = []
    for ra, rm, ro in tests:
        norm.append(rm + " " + ro.strip())
    for ra, rm, ro in branches:
        mt = IMM_RE.search(ro)
        if mt:
            tgt = int(mt.group(0), 16)
            nops = IMM_RE.sub("+" + hx(tgt - st), ro.strip(), count=1)
        else:
            nops = ro.strip()
        norm.append(rm + " " + nops)
    shape = " | ".join(norm) if norm else "NONE"
    shape_set.add(shape)
    emit("POST_CALL_SHAPE_RAW " + shape)
    emit("POST_CALL_SHAPE_NORMALIZED " + shape)
    emit("SHAPE_TEST_CMP_PRESENT " + str(len(tests) > 0))
    emit("SHAPE_BRANCH_PRESENT " + str(len(branches) > 0))
    site_data[st] = (func_start, func_end, shape)

# ------------------------------------------------------------- IAT in windows
emit("")
emit("=== IAT_RESOLUTION_IN_EMITTED_WINDOWS ===")
iat_rows = []
for st in SITES:
    if st not in site_rows:
        continue
    rowset = list(pre_snap[st]) + [site_rows[st][1]] + post_done.get(st, [])
    for ra, rb, rm, ro in rowset:
        if rm == "call" and "[" in ro:
            mt = IAT_RE.search(ro)
            va = int(mt.group(1), 16) if mt else None
            info = import_map.get(va) if va is not None else None
            iat_rows.append((st, ra, ro, va, info))
emit("IAT_CALL_ROWS_IN_WINDOWS " + str(len(iat_rows)))
emit("IAT_RESOLVED " + str(sum(1 for r in iat_rows if r[4] is not None)))
emit("IAT_UNRESOLVED " + str(sum(1 for r in iat_rows if r[4] is None)))
if not iat_rows:
    emit("IAT_DETAIL NONE")
for st, ra, ro, va, info in iat_rows:
    if info:
        emit(
            "IAT "
            + hx(st)
            + " "
            + hx(ra)
            + " "
            + ro
            + " DLL "
            + info[0]
            + " FUNC "
            + info[1]
            + " HINT "
            + str(info[2])
        )
    else:
        emit("IAT " + hx(st) + " " + hx(ra) + " " + ro + " DLL 0 FUNC 0 HINT 0 UNRESOLVED")

# ----------------------------------------------------------------- fake controls
emit("")
emit("=== FAKE_CONTROLS ===")
emit("FAKE_SITE_OFFSETS " + ", ".join(hx(s) for s in sorted(FAKE_SITES)))
emit("FAKE_SITE_ANY_E8_ROWS " + str(len(fake_site_any)))
emit("FAKE_SITE_TARGET_0x7ca090_E8_ROWS " + str(len(fake_site_target)))
emit("FAKE_SITE_CONTROL_PASS " + str(len(fake_site_any) == 0 and len(fake_site_target) == 0))
for row in fake_site_any:
    emit("FAKE_SITE_HIT " + " ".join(str(x) for x in row))
emit("FAKE_TARGET " + hx(FAKE_TARGET))
emit("FAKE_TARGET_E8_CALL_ROWS " + str(len(fake_target_rows)))
emit("FAKE_TARGET_CONTROL_PASS " + str(len(fake_target_rows) == 0))
for row in fake_target_rows:
    emit("FAKE_TARGET_HIT " + " ".join(str(x) for x in row))
emit("POSITIVE_CONTROL_SITE_ROWS " + str(len(site_rows)))

# -------------------------------------------------------------- counts/verdict
emit("")
emit("=== COUNTS ===")
emit("DISTINCT_ENCLOSING_REGIONS " + str(len(region_set)))
emit("DISTINCT_POST_CALL_SHAPES " + str(len(shape_set)))
for reg in sorted(region_set):
    emit("REGION " + hx(reg[0]) + " " + str(hx(reg[1]) if reg[1] is not None else "NONE"))
for i, shape in enumerate(sorted(shape_set)):
    emit("SHAPE_CLASS_" + str(i) + " " + shape)
emit("REGION_CLASS_SINGLE " + str(1 if len(region_set) == 1 else 0))
emit("REGION_CLASS_MULTIPLE " + str(1 if len(region_set) >= 2 else 0))
emit("SHAPE_CLASS_SINGLE " + str(1 if len(shape_set) == 1 else 0))
emit("SHAPE_CLASS_MULTIPLE " + str(1 if len(shape_set) >= 2 else 0))

hash_ok = tsv_sha == EXP_TSV and pe_sha == EXP_PE and physical == EXP_ROWS and parse_fail == 0
bytes_ok = len(byte_agree) == 4 and all(byte_agree.values())
fake_ok = len(fake_site_any) == 0 and len(fake_target_rows) == 0 and len(site_rows) == 4
controls_ok = hash_ok and bytes_ok and fake_ok

emit("")
emit("=== CONTROLS ===")
emit("CONTROL_HASHES_AND_ROWCOUNT " + str(hash_ok))
emit("CONTROL_PE_TSV_BYTES_AT_SITES " + str(bytes_ok))
emit("CONTROL_FAKE_PASS " + str(fake_ok))
emit("CONTROL_ALL_PASS " + str(controls_ok))
if not controls_ok:
    verdict = "H3"
elif len(region_set) >= 2 or len(shape_set) >= 2:
    verdict = "H2"
elif len(region_set) == 1 and len(shape_set) == 1:
    verdict = "H1"
else:
    verdict = "H3"
emit("H1_SUPPORT " + str(1 if controls_ok and len(region_set) == 1 and len(shape_set) == 1 else 0))
emit("H2_SUPPORT " + str(1 if controls_ok and (len(region_set) >= 2 or len(shape_set) >= 2) else 0))
emit("H3_SUPPORT " + str(1 if not controls_ok else 0))
emit("VERDICT " + verdict)

with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(lines) + "\n")

print("WROTE", OUT, "LINES", len(lines), "VERDICT", verdict)
