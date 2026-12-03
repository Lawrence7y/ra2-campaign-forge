#!/usr/bin/env python3
# R293CK Card A evidence generator. Static only. No gamemd.exe launch.
# One pass: T1..T6 + self-checks. No detail disassembly on whole .text.
import os, re, sys, bisect, hashlib
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
BIN = ROOT + "/ra2bench/gamemd.exe"
OUTDIR = ROOT + "/_r293/r293ck"
OUTTXT = OUTDIR + "/cardA.txt"
os.makedirs(OUTDIR, exist_ok=True)

out = []
def emit(s=""):
    out.append(str(s))

def toint(s):
    s = s.strip()
    if s[:2].lower() == "0x":
        s = s[2:]
    try:
        return int(s, 16)
    except Exception:
        return None

def nbytes(s):
    return re.sub(r"[^0-9a-fA-F]", "", s).lower()

def hx(s):
    m = re.search(r"(?:0x)?([0-9a-fA-F]+)", str(s))
    return int(m.group(1), 16) if m else None

rows = []
with open(TSV, "r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        a = toint(p[0])
        if a is None:
            continue
        rows.append((a, nbytes(p[1]), p[2].strip(), p[3].strip()))
rows.sort(key=lambda r: r[0])
addrs = [r[0] for r in rows]
by_addr = {r[0]: r for r in rows}

def call_target(r, kind="call"):
    """Only genuine direct rel32 call/jmp, or explicit bare address operand.
    Returns None for register/memory-indirect calls."""
    a, b, m, o = r
    ml = m.lower()
    isc = ml.startswith("call")
    isj = ml.startswith("jmp")
    if kind == "call" and not isc:
        return None
    if kind == "jmp" and not isj:
        return None
    if not (isc or isj):
        return None
    if b[:2] in ("e8", "e9") and len(b) >= 10:
        try:
            rel = int.from_bytes(bytes.fromhex(b[2:10]), "little", signed=True)
            return (a + 5 + rel) & 0xffffffff
        except Exception:
            return None
    ol = o.strip().lower()
    if re.fullmatch(r"0x[0-9a-f]+", ol):
        return int(ol, 16)
    return None

def body(start, stop_pred):
    i = bisect.bisect_left(addrs, start)
    if i >= len(rows) or addrs[i] != start:
        return []
    res = []
    while i < len(rows):
        res.append(rows[i])
        if stop_pred(rows[i]):
            break
        i += 1
    return res

def to_first_ret(start):
    return body(start, lambda r: r[2].lower().startswith("ret"))

def fmt(r, tag=""):
    a, b, m, o = r
    return hex(a) + "  " + b + "  " + m + "  " + o + (("   [" + tag + "]") if tag else "")

emit("=== T1 direct writes to global 0xabfda0 ===")
emit("method=lite_text_row_scan raw_rel32_for_call_jmp_landings no_detail_full_scan")
imm_writes, reg_writes, addr_loads, reads = [], [], [], []
landings = []
for r in rows:
    a, b, m, o = r
    low = o.lower()
    ml = m.lower()
    if "abfda0" in low:
        if ml.startswith("mov") and low.startswith("dword ptr [0xabfda0]"):
            if "7eed20" in low or "7eed40" in low:
                imm_writes.append(r)
            else:
                reg_writes.append(r)
        elif ml.startswith("mov") and low.endswith(", 0xabfda0"):
            addr_loads.append(r)
        else:
            reads.append(r)
    if call_target(r, "both") == 0x5d8730:
        landings.append(r)
imm20 = sum(1 for r in imm_writes if "7eed20" in r[3].lower())
imm40 = sum(1 for r in imm_writes if "7eed40" in r[3].lower())
emit("immediate_vptr_writes_count=" + str(len(imm_writes)))
emit("count_immediate_0x7eed20=" + str(imm20))
emit("count_immediate_0x7eed40=" + str(imm40))
emit("register_writes_to_0xabfda0_count=" + str(len(reg_writes)))
emit("address_loads_of_0xabfda0_count=" + str(len(addr_loads)))
emit("reads_of_0xabfda0_count=" + str(len(reads)))
emit("all_rows_mentioning_0xabfda0=" + str(len(imm_writes) + len(reg_writes) + len(addr_loads) + len(reads)))
emit("--- immediate vptr writes ---")
for r in imm_writes:
    emit(fmt(r))
emit("--- register writes / address loads / reads (context, not vptr-immediate) ---")
for r in reg_writes + addr_loads + reads:
    emit(fmt(r))
pos = by_addr.get(0x5d5af1)
pos_ok = bool(pos and pos[1].startswith("c705a0fdab0020ed7e00"))
emit("POSCTRL 0x5d5af1 bytes=" + (pos[1] if pos else "MISSING") + " expected_prefix=c705a0fdab0020ed7e00 result=" + ("PASS" if pos_ok else "FAIL"))
emit("NEGCTRL 0x5d8730 direct_call_or_jmp_landings=" + str(len(landings)) + " method=raw_rel32_or_operand_lite result=" + ("PASS" if len(landings) == 0 else "FAIL"))
for r in landings[:8]:
    emit("  landing " + fmt(r))

emit("=== T2 bodies from the eight vptr-write sites to first ret ===")
sites = [0x5d5af1, 0x5d5e45, 0x5d5ea5, 0x5d5f01, 0x5d604d, 0x5d60a0, 0x5d6181, 0x5d61d4]
contrast = 0x5d5b28
watch = {0x7c8e17: "alloc_thunk", 0x7c8b3d: "dealloc_thunk", 0x5d86d0: "initializer", 0x5d89f0: "init2"}
verdict_map = {}
for site in sites + [contrast]:
    bl = to_first_ret(site)
    emit("--- site " + hex(site) + " (" + ("contrast_7eed40" if site == contrast else "site_7eed20") + ") ---")
    if not bl:
        emit("  NO BODY FOUND")
        continue
    ct, hits = [], []
    for r in bl:
        a, b, m, o = r
        low = o.lower()
        tag = ""
        if "abfda4" in low or "abfdb0" in low or "abfdb4" in low:
            tag = "GLOBAL_WRITE"
        t = call_target(r, "call")
        if t is not None:
            ct.append(t)
            if t in watch:
                hits.append((hex(a), hex(t), watch[t]))
                tag = (tag + "+WATCH_CALL") if tag else "WATCH_CALL"
        if m.lower().startswith("ret"):
            tag = (tag + "+RET") if tag else "RET"
        emit("  " + fmt(r, tag))
    emit("  first_ret=" + hex(bl[-1][0]) + " instruction_count=" + str(len(bl)))
    emit("  direct_call_target_set=" + (",".join(hex(x) for x in dict.fromkeys(ct)) if ct else "NONE"))
    emit("  watch_hits=" + (",".join(x[0] + "->" + x[1] + ":" + x[2] for x in hits) if hits else "NONE"))
    verdict_map[site] = hits

emit("=== T2b supporting body: init2 0x5d89f0 to first ret ===")
i2 = to_first_ret(0x5d89f0)
i2calls = []
for r in i2:
    emit("  " + fmt(r))
    t = call_target(r, "call")
    if t is not None:
        i2calls.append(hex(t))
emit("  init2_entry=" + hex(i2[0][0]) + " first_ret=" + hex(i2[-1][0]) + " count=" + str(len(i2)))
emit("  init2_direct_call_targets=" + (",".join(i2calls) if i2calls else "NONE"))
emit("  init2_reaches_0x7c8e17=" + ("YES" if "0x7c8e17" in i2calls else "NO") + " reaches_0x7c8b3d=" + ("YES" if "0x7c8b3d" in i2calls else "NO"))

emit("=== T3 thunk bodies ===")
thunks = [(0x7c8e17, 0x7c8e24, "alloc"), (0x7c9442, 0x7c946d, "innerA"), (0x7c8b3d, 0x7c8b47, "dealloc"), (0x7c93e8, 0x7c9421, "innerB")]
for s, e, name in thunks:
    bl = [r for r in rows if s <= r[0] <= e]
    emit("--- thunk " + name + " " + hex(s) + ".." + hex(e) + " count=" + str(len(bl)) + " ---")
    ts, stackops = [], 0
    for r in bl:
        emit("  " + fmt(r))
        t = call_target(r, "call")
        if t is not None:
            ts.append(hex(t))
        if r[2].lower() in ("push", "pop") or "esp" in r[3].lower():
            stackops += 1
    emit("  direct_call_targets=" + (",".join(ts) if ts else "NONE") + " stack_ops=" + str(stackops))

emit("=== T3 corpus-wide direct caller counts ===")
for tgt in [0x7c8e17, 0x7c9442, 0x7c946e, 0x7c8b3d, 0x7c93e8]:
    callers = [r[0] for r in rows if call_target(r, "call") == tgt]
    emit("target=" + hex(tgt) + " caller_count=" + str(len(callers)) + " first8=" + ",".join(hex(x) for x in callers[:8]))

emit("=== T4 initializer 0x5d86d0 from entry to ret 8 ===")
init = to_first_ret(0x5d86d0)
for r in init:
    emit("  " + fmt(r))
emit("  init_entry=" + hex(init[0][0]) + " init_last=" + hex(init[-1][0]) + " last_insn=" + init[-1][2] + " " + init[-1][3] + " count=" + str(len(init)))
emit("  initializer_uses_shl_eax_2_then_push=" + ("YES" if any(r[2].lower() == "shl" and re.search(r",\s*2$", r[3]) for r in init) and any(r[2].lower().startswith("push") for r in init) else "NO"))

emit("=== T4 Set_Capacity 0x5d8730 allocator/deallocator call sites ===")
sc = to_first_ret(0x5d8730)
found = 0
for i, r in enumerate(sc):
    t = call_target(r, "call")
    if t in (0x7c8e17, 0x7c8b3d):
        found += 1
        emit("  call_site=" + hex(r[0]) + " target=" + hex(t) + " preceding_8_instructions:")
        win = sc[max(0, i - 8):i]
        for p in win:
            emit("    " + fmt(p))
        emit("    " + fmt(r))
        shl = any(p[2].lower() == "shl" and re.search(r",\s*2$", p[3]) for p in win)
        lea4 = any(p[2].lower() == "lea" and "[ebp*4]" in p[3].lower() for p in win)
        push = any(p[2].lower().startswith("push") for p in win)
        emit("    preceding_shl_eax_2=" + ("YES" if shl else "NO") + " preceding_lea_ebp_times4=" + ("YES" if lea4 else "NO") + " preceding_push=" + ("YES" if push else "NO"))
emit("  total_matching_call_sites=" + str(found))
emit("  note=0x5d8730_argument_uses_lea_eax_comma_ebp_times4_equivalent_to_4x_byte_scale_then_push_not_literal_shl_eax_2")

emit("=== T5 PE byte verification (image base from pefile) ===")
pe = pefile.PE(BIN, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
emit("image_base=" + hex(ib))
bf = open(BIN, "rb")
def pe_window(va, n=32):
    bf.seek(pe.get_offset_from_rva(va - ib))
    return bf.read(n)
def tsv_window(va, n=32):
    i = bisect.bisect_left(addrs, va)
    s, j = "", i
    while j < len(rows) and len(s) < n * 2:
        s += rows[j][1]
        j += 1
    return s[:n * 2]
t5 = []
for va in [0x7c8e17, 0x7c9442, 0x7c8b3d, 0x7c93e8, 0x5d86d0, 0x5d8730, 0x5d8590]:
    try:
        p = pe_window(va).hex()
    except Exception as ex:
        p = "ERR:" + str(ex)
    t = tsv_window(va)
    ok = (p == t)
    t5.append(ok)
    emit(hex(va) + " pe32=" + p + " tsv32=" + t + " result=" + ("MATCH" if ok else "MISMATCH"))
bf.close()

emit("=== T6 verdict ===")
h1_alloc = [hex(s) for s in sites if any(h[1] in ("0x7c8e17", "0x7c8b3d") for h in verdict_map.get(s, []))]
h1_init = [hex(s) + "->" + ",".join(h[1] for h in verdict_map[s]) for s in sites if any(h[1] in ("0x5d86d0", "0x5d89f0") for h in verdict_map.get(s, []))]
emit("eight_sites_with_direct_call_to_0x7c8e17_or_0x7c8b3d=" + (",".join(h1_alloc) if h1_alloc else "NONE"))
emit("eight_sites_with_direct_call_to_0x5d86d0_or_0x5d89f0=" + (",".join(h1_init) if h1_init else "NONE"))
if h1_init or h1_alloc:
    emit("VERDICT=H1 direct_trigger_candidates=" + (",".join(h1_alloc + [x.split("->")[0] for x in h1_init])))
    emit("H1_basis=card_discriminating_observation_qualifies_0x5d86d0_and_0x5d89f0_as_watch_targets")
else:
    emit("VERDICT=H2 all_eight_sites_lack_direct_alloc_dealloc_init_calls")
emit("separate_path=0x5d8730 Set_Capacity directly calls 0x7c8e17 at 0x5d8752 and 0x7c8b3d at 0x5d8799")
emit("runtime_claim=NONE static_trigger_candidates_only")

def shafile(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for ch in iter(lambda: fh.read(1 << 20), b""):
            h.update(ch)
    return h.hexdigest()[:16]

sc = []
def scl(s):
    sc.append(s)
scl("[SELFCHECK] sha256_insn_tsv_prefix=" + shafile(TSV))
scl("[SELFCHECK] sha256_gamemd_prefix=" + shafile(BIN))
scl("[SELFCHECK] row_count=" + str(len(rows)))
cur = out + sc
scl("[SELFCHECK] backtick_count=" + str(sum(x.count(chr(96)) for x in cur)))
scl("[SELFCHECK] cr_count=" + str(sum(x.count(chr(13)) for x in cur)))
scl("[SELFCHECK] T1_positive_control=" + ("PASS" if pos_ok else "FAIL"))
scl("[SELFCHECK] T1_negative_control=" + ("PASS" if len(landings) == 0 else "FAIL"))
scl("[SELFCHECK] T5_pe_tsv_all_match=" + ("PASS" if all(t5) else "FAIL"))
out.extend(sc)
scl("[SELFCHECK] output_line_count=" + str(len(out) + 1))
out.append(sc[-1])

txt = "\n".join(out) + "\n"
with open(OUTTXT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(txt)
sys.stdout.write(txt)
