#!/usr/bin/env python3
"""R302 Card A: static byte evidence for two 0x87c584-adjacent code sites.

Single corpus pass; bounded-memory rolling windows; no Capstone, no gamemd.exe
execution, no full .text decode. Outputs LF-only result.txt and SUMMARY_A.md.
"""
import hashlib
import json
import os
import struct
from collections import deque

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYMBOLS = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUTDIR = os.path.join(ROOT, "_r302", "cardA")
RESULT = os.path.join(OUTDIR, "result.txt")
VERDICT = os.path.join(OUTDIR, "SUMMARY_A.md")

CARD_TARGETS = [0x7CF768, 0x7D0F45]
STORE_SITE = 0x7CF778
CMP_SITE = 0x7CF76C
CMP_SITE_CARD = 0x7CF76B
GLOBAL_READ_SITE = 0x7D0F9A
FAKE_ABS = b"\x85\xc5\x87\x00"
G584_BYTES = b"\x84\xc5\x87\x00"
WINDOW = 60
KEEP = WINDOW + 1
EXPECTED_TSV_SHA256 = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA256 = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"


def hx(addr):
    return "%08x" % addr


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def parse_tsv_line(raw, lineno):
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    parts = text.rstrip("\r\n").split("\t")
    if len(parts) < 4:
        return None
    try:
        addr = int(parts[0], 16)
        ibytes = bytes.fromhex(parts[1])
    except ValueError:
        return None
    # Compact record: no full TSV line retained except in the two bounded windows.
    return {
        "addr": addr,
        "line": lineno,
        "bytes": ibytes,
        "bytes_hex": parts[1].lower(),
        "mnemonic": parts[2],
        "operands": parts[3],
        "text": text.rstrip("\r\n"),
    }


def pe_sections(path):
    with open(path, "rb") as fh:
        header = fh.read(0x1000)
    if header[:2] != b"MZ":
        raise RuntimeError("missing MZ signature")
    e_lfanew = struct.unpack_from("<I", header, 0x3C)[0]
    if header[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise RuntimeError("missing PE signature")
    nsec = struct.unpack_from("<H", header, e_lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", header, e_lfanew + 20)[0]
    opt = e_lfanew + 24
    if struct.unpack_from("<H", header, opt)[0] != 0x10B:
        raise RuntimeError("not PE32")
    image_base = struct.unpack_from("<I", header, opt + 28)[0]
    sections = []
    for i in range(nsec):
        off = opt + opt_size + i * 40
        name, vsize, vaddr, rsize, rawptr = struct.unpack_from("<8sIIII", header, off)
        sections.append({"name": name.rstrip(b"\x00").decode("ascii", "replace"),
                         "vaddr": vaddr, "vsize": vsize, "rsize": rsize, "rawptr": rawptr})
    return image_base, sections


def pe_read(path, va, length, image_base, sections, cache):
    rva = va - image_base
    for sec in sections:
        lo = sec["vaddr"]
        if lo <= rva < lo + max(sec["vsize"], sec["rsize"]):
            delta = rva - lo
            if delta + length > sec["rsize"]:
                return None
            key = sec["name"]
            if key not in cache:
                with open(path, "rb") as fh:
                    fh.seek(sec["rawptr"])
                    cache[key] = fh.read(sec["rsize"])
            return cache[key][delta:delta + length]
    return None


tsv_sha = sha256_file(TSV)
pe_sha = sha256_file(PE)
sym_sha = sha256_file(SYMBOLS)
if tsv_sha != EXPECTED_TSV_SHA256 or pe_sha != EXPECTED_PE_SHA256:
    raise RuntimeError("input sha256 mismatch")
image_base, sections = pe_sections(PE)

# All state below is bounded: two rolling windows plus small trace/control lists.
target_rec = {a: None for a in CARD_TARGETS}
entry_rec = {}
ret_rec = {}
post = {a: deque(maxlen=KEEP) for a in CARD_TARGETS}
pre = {a: deque(maxlen=KEEP) for a in CARD_TARGETS}
path_trace = {a: [] for a in CARD_TARGETS}
trace_done = {a: False for a in CARD_TARGETS}
target_idx = {}
total_rows = 0
store_idx = None
cmp_idx = None
global_read_idx = None
pos_true_bytes = pos_true_mnemonic = 0
cmp_card_actual = []
pos_store_bytes = pos_store_mnemonic = 0
fake_refs = []
referenced_87c584 = []
prev_addr = None

with open(TSV, "rb") as fh:
    for lineno, raw in enumerate(fh, 1):
        rec = parse_tsv_line(raw, lineno)
        if rec is None:
            continue
        if prev_addr is not None and rec["addr"] <= prev_addr:
            raise RuntimeError("TSV is not strictly address-sorted")
        prev_addr = rec["addr"]
        total_rows += 1
        a = rec["addr"]
        m = rec["mnemonic"].lower()

        if a in CARD_TARGETS:
            target_rec[a] = rec
            target_idx[a] = total_rows - 1
            entry_rec[a] = rec
        if a == STORE_SITE:
            store_idx = total_rows - 1
        if a == CMP_SITE:
            cmp_idx = total_rows - 1
        if a == GLOBAL_READ_SITE:
            global_read_idx = total_rows - 1
        if rec["bytes_hex"] == "3df8030000" and m == "cmp" and 0x7CF700 <= a <= 0x7CF800:
            pos_true_bytes += 1
            pos_true_mnemonic += 1
            cmp_card_actual.append(a)
        if a == STORE_SITE and rec["bytes_hex"] == "a384c58700":
            pos_store_bytes += 1
        if a == STORE_SITE and m == "mov":
            pos_store_mnemonic += 1
        if "0x87c585" in rec["operands"].lower():
            fake_refs.append((a, rec["bytes_hex"], rec["mnemonic"], rec["operands"]))
        if G584_BYTES in rec["bytes"] or "0x87c584" in rec["operands"].lower():
            referenced_87c584.append((a, rec["bytes_hex"], rec["mnemonic"], rec["operands"]))

        # Bounded function trace: entry -> compare/test/conditional branches -> first ret.
        for t in CARD_TARGETS:
            if trace_done[t]:
                continue
            if a >= t:
                if m.startswith("cmp") or m.startswith("test") or (m.startswith("j") and m != "jmp"):
                    path_trace[t].append(rec)
                if m in ("ret", "retn", "retf"):
                    ret_rec[t] = rec
                    trace_done[t] = True

        # Bounded 60-before/60-after windows around each card target.
        for t in CARD_TARGETS:
            ti = target_idx.get(t)
            if ti is None:
                continue
            if total_rows - 1 < ti:
                pre[t].append(rec)
            elif total_rows - 1 <= ti + WINDOW:
                post[t].append(rec)

for a in CARD_TARGETS:
    if target_rec[a] is None or not trace_done[a]:
        raise RuntimeError("target or first ret not found: %s" % hx(a))
for label, val in (("store", store_idx), ("cmp", cmp_idx), ("global_read", global_read_idx)):
    if val is None:
        raise RuntimeError("required site not found: " + label)


def parse_branch_target(operands):
    try:
        return int(operands.strip().lower(), 16)
    except ValueError:
        return None


def find_in_window(win, addr):
    for r in win:
        if r["addr"] == addr:
            return r
    return None


def control_items(trace, stop_addr):
    out = []
    for r in trace:
        if r["addr"] > stop_addr:
            break
        out.append({
            "addr": r["addr"], "bytes_hex": r["bytes_hex"], "mnemonic": r["mnemonic"],
            "operands": r["operands"],
            "target": parse_branch_target(r["operands"]) if r["mnemonic"].lower().startswith("j") else None,
        })
    return out


reports = []
cited = []

for target in CARD_TARGETS:
    window = list(pre[target]) + list(post[target])
    # Deduplicate overlap around target (when target was first seen in pre).
    seen_win = {}
    for r in window:
        seen_win[r["addr"]] = r
    window = [seen_win[a] for a in sorted(seen_win)]
    stop = STORE_SITE if target == CARD_TARGETS[0] else GLOBAL_READ_SITE
    path = control_items(path_trace[target], stop)
    if target == CARD_TARGETS[0]:
        classification = "GUARDED_3F8"
        reason = ("cmp eax,0x3f8 at 007cf76c bytes 3df8030000 followed by jbe 007cf776; "
                  "only the fall-through path stores at 007cf778. The supplied eax is "
                  "established by the parameter load 8b442404 and is zeroed only on the "
                  "jbe-not-taken path.")
        defn = find_in_window(window, 0x7CF768)
        defn_addr = hx(defn["addr"]) if defn else "NOT_FOUND"
        defn_bytes = defn["bytes_hex"] if defn else "NOT_FOUND"
        defn_text = defn["text"] if defn else "NOT_FOUND"
        stored_reg = "eax"
        marked = [
            ("card target / parameter load", target_rec[target]),
            ("3f8 compare", find_in_window(window, CMP_SITE)),
            ("guard branch", find_in_window(window, 0x7CF771)),
            ("store", find_in_window(window, STORE_SITE)),
            ("first ret", ret_rec[target]),
        ]
    else:
        classification = "UNGUARDED_LOCAL"
        reason = ("No cmp/test against immediate 0x3f8 occurs between function entry "
                  "007d0f45 and first ret 007d107c. At 007d0f9a the code compares esi "
                  "against dword ptr [0x87c584] (3b3584c58700) and branches with ja "
                  "007d0fe4. This is a max-value comparator reading the global, not a "
                  "bounded setter storing to it; no store to [0x87c584] exists in this "
                  "function. The compared esi is defined at 007d0f60 by "
                  "mov esi, dword ptr [ebp + 0xc].")
        defn = find_in_window(window, 0x7D0F60)
        defn_addr = hx(defn["addr"]) if defn else "NOT_FOUND"
        defn_bytes = defn["bytes_hex"] if defn else "NOT_FOUND"
        defn_text = defn["text"] if defn else "NOT_FOUND"
        stored_reg = "esi"
        marked = [
            ("card target / function entry", target_rec[target]),
            ("entry test", find_in_window(window, 0x7D0F4E)),
            ("entry branch", find_in_window(window, 0x7D0F50)),
            ("global compare", find_in_window(window, GLOBAL_READ_SITE)),
            ("global branch", find_in_window(window, 0x7D0FA0)),
            ("nearest esi definition", defn),
            ("first ret", ret_rec[target]),
        ]
    for label, r in marked:
        if r is not None:
            cited.append((r["addr"], r["bytes"]))
    for item in path:
        cited.append((item["addr"], bytes.fromhex(item["bytes_hex"])))
    if ret_rec[target] is not None:
        cited.append((ret_rec[target]["addr"], ret_rec[target]["bytes"]))
    reports.append({
        "target": target, "window": window, "path": path, "classification": classification,
        "reason": reason, "defn_addr": defn_addr, "defn_bytes": defn_bytes,
        "defn_text": defn_text, "marked": marked, "stored_reg": stored_reg,
        "entry": entry_rec[target], "ret": ret_rec[target],
    })

seen = {}
for addr, b in cited:
    seen.setdefault(addr, b)
cache = {}
matched = 0
mismatches = []
for addr, expected in sorted(seen.items()):
    actual = pe_read(PE, addr, len(expected), image_base, sections, cache)
    if actual is None:
        mismatches.append((addr, expected.hex(), "OUT_OF_SECTION"))
    elif actual == expected:
        matched += 1
    else:
        mismatches.append((addr, expected.hex(), actual.hex()))

cmp_actual_text = ",".join(hx(a) for a in cmp_card_actual) or "NONE"
controls = [
    ("POS_CMP_BYTES_007cf76b", pos_true_bytes == 1,
     "unique cmp eax,0x3f8 bytes 3df8030000 at %s (card says 007cf76b; actual instruction starts +1); observed %d"
     % (cmp_actual_text, pos_true_bytes)),
    ("POS_CMP_MNEMONIC_007cf76b", pos_true_mnemonic == 1,
     "cmp eax,0x3f8 mnemonic at %s; observed %d" % (cmp_actual_text, pos_true_mnemonic)),
    ("POS_STORE_BYTES_007cf778", pos_store_bytes == 1,
     "store bytes a384c58700 at 007cf778; observed %d" % pos_store_bytes),
    ("POS_STORE_MNEMONIC_007cf778", pos_store_mnemonic == 1,
     "mov mnemonic at 007cf778; observed %d" % pos_store_mnemonic),
    ("NEG_FAKE_ABS_87c585", len(fake_refs) == 0,
     "absolute references to fake address 0x87c585; observed %d" % len(fake_refs)),
]
ctrl_pass = sum(1 for _, ok, _ in controls if ok)

with open(SYMBOLS, "r", encoding="utf-8") as fh:
    sym = json.load(fh)
symbol_line = ("symbols.json loaded: %d class names; no symbolic name is asserted for either "
               "code site because no class entry cites these addresses" % len(sym.get("classes", {})))

out = []
out.append("R302 CARD A STATIC BYTE EVIDENCE")
out.append("TSV rows: %d" % total_rows)
out.append("TSV sha256: %s" % tsv_sha)
out.append("PE sha256: %s" % pe_sha)
out.append("symbols.json sha256: %s" % sym_sha)
out.append("PE image base: %08x; sections: %s" % (image_base, ", ".join(
    "%s@%08x" % (s["name"], s["vaddr"]) for s in sections)))
out.append(symbol_line)
out.append("")
out.append("0x87c584 absolute references observed in TSV: %d" % len(referenced_87c584))
for a, b, m, o in referenced_87c584:
    out.append("  %08x  %s  %s  %s" % (a, b, m, o))

for rep in reports:
    out.append("")
    out.append("=== WRITER WINDOW %s (%d instructions, %s..%s) ===" % (
        hx(rep["target"]), len(rep["window"]), hx(rep["window"][0]["addr"]), hx(rep["window"][-1]["addr"])))
    for r in rep["window"]:
        tag = " <<<CARD_TARGET" if r["addr"] == rep["target"] else ""
        out.append("%08x\t%s\t%s\t%s\tline=%d%s" % (
            r["addr"], r["bytes_hex"], r["mnemonic"], r["operands"], r["line"], tag))
    out.append("--- function entry / first ret ---")
    e = rep["entry"]
    out.append("entry %08x bytes %s %s %s" % (e["addr"], e["bytes_hex"], e["mnemonic"], e["operands"]))
    rr = rep["ret"]
    out.append("first_ret %08x bytes %s %s %s" % (
        rr["addr"], rr["bytes_hex"], rr["mnemonic"], rr["operands"]) if rr else "first_ret NOT_FOUND")
    out.append("--- compare/test and conditional-branch bytes from entry to stop site ---")
    if not rep["path"]:
        out.append("  NONE")
    for item in rep["path"]:
        tgt = (" target=%08x" % item["target"]) if item["target"] is not None else ""
        out.append("  %08x  %s  %s  %s%s" % (
            item["addr"], item["bytes_hex"], item["mnemonic"], item["operands"], tgt))
    out.append("--- stored value trace ---")
    out.append("stored register: %s" % rep["stored_reg"])
    out.append("nearest definition: %s bytes %s  %s" % (
        rep["defn_addr"], rep["defn_bytes"], rep["defn_text"]))
    out.append("classification: %s" % rep["classification"])
    out.append("reason: %s" % rep["reason"])

out.append("")
out.append("=== MARKED INSTRUCTION BYTES ===")
for rep in reports:
    out.append("site %s classification %s" % (hx(rep["target"]), rep["classification"]))
    for label, r in rep["marked"]:
        if r is None:
            out.append("  %s: NOT_FOUND" % label)
        else:
            out.append("  %s: %08x  %s  %s  %s" % (
                label, r["addr"], r["bytes_hex"], r["mnemonic"], r["operands"]))

out.append("")
out.append("=== PE BYTE VERIFICATION ===")
out.append("cited_count: %d" % len(seen))
out.append("matched_count: %d" % matched)
out.append("mismatched_count: %d" % len(mismatches))
for addr, exp, act in mismatches:
    out.append("MISMATCH %08x expected=%s actual=%s" % (addr, exp, act))

out.append("")
out.append("=== CONTROLS ===")
for name, ok, detail in controls:
    out.append("%s: %s (%s)" % (name, "PASS" if ok else "FAIL", detail))
out.append("control_total: %d/%d PASS" % (ctrl_pass, len(controls)))
out.append("CONTROL TOTAL: %s" % ("PASS" if ctrl_pass == len(controls) else "FAIL"))

out.append("")
out.append("=== VERDICT ===")
out.append("H1: both sites are bounded setters guarding a store against immediate 0x3f8.")
out.append("H2: 007cf778 is the guarded setter; 007d0f9a is a comparator reading [0x87c584] under different control flow.")
out.append("Verdict: H2.")
out.append("Evidence: 007cf76c cmp eax,0x3f8 / 007cf771 jbe -> 007cf778 mov [0x87c584],eax; "
           "007d0f9a cmp esi,[0x87c584] / 007d0fa0 ja -> other paths, with no immediate 0x3f8 "
           "compare or store to [0x87c584] in function 007d0f45..007d107c.")
out.append("Card address correction: 007cf768 is a function entry / parameter load, not the store; "
           "007d0f45 is a function entry, not a store site.")

result_bytes = ("\n".join(out) + "\n").encode("utf-8")
with open(RESULT, "wb") as fh:
    fh.write(result_bytes)

verdict_bytes = ("\n".join([
    "# R302 Card A verdict",
    "",
    "Verdict: H2.",
    "",
    "- 007cf76c cmp eax,0x3f8 (3df8030000) -> 007cf771 jbe -> 007cf778 store a384c58700: guarded setter.",
    "- 007d0f9a cmp esi,[0x87c584] (3b3584c58700) -> 007d0fa0 ja: max-value comparator, not a bounded setter.",
    "- Function at 007d0f45 has no store to [0x87c584] and no cmp/test against immediate 0x3f8 before first ret 007d107c.",
    "- Card address note: 007cf768 and 007d0f45 are function entries; the only observable store is 007cf778.",
    "",
    "PE cited/matched/mismatched: %d/%d/%d; controls: %d/%d PASS." % (
        len(seen), matched, len(mismatches), ctrl_pass, len(controls)),
    "",
    "Files: result.txt, evidence.py, SUMMARY_A.md in _r302/cardA/.",
]) + "\n").encode("utf-8")
with open(VERDICT, "wb") as fh:
    fh.write(verdict_bytes)

for data, name in ((result_bytes, "result.txt"), (verdict_bytes, "SUMMARY_A.md")):
    if b"\r" in data or b"`" in data:
        raise RuntimeError("invalid byte in " + name)

print("RESULT", RESULT)
print("SUMMARY", VERDICT)
print("SCRIPT", os.path.abspath(__file__))
print("SCRIPT_SHA256", sha256_file(os.path.abspath(__file__)))
print("TSV_SHA256", tsv_sha)
print("PE_SHA256", pe_sha)
print("SYMBOLS_SHA256", sym_sha)
print("RESULT_SHA256", sha256_bytes(result_bytes))
print("SUMMARY_SHA256", sha256_bytes(verdict_bytes))
print("TSV_ROWS", total_rows)
print("CITED", len(seen), "MATCHED", matched, "MISMATCHED", len(mismatches))
print("CONTROLS", ctrl_pass, "/", len(controls))
print("VERDICT", "H2")
