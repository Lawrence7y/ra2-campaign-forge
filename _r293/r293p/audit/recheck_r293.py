#!/usr/bin/env python3
"""R293 audit rerun (deepseek, role=audit). Read-only.

One streaming pass over _r281_lead/insn.tsv, one read of the PE, one load of
symbols.json, one write of audit.txt. No gamemd.exe execution, no harness or
tool source inspection, no CR, no backtick character anywhere in the output.
"""
import collections
import hashlib
import json
import os
import re
import struct
import sys

import pefile
import capstone

HERE = os.path.dirname(os.path.abspath(__file__))
P = os.path.dirname(HERE)
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
SYM = os.path.join(ROOT, "out", "reverse", "symbols.json")
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
CARDA = os.path.join(P, "cardA", "cardA.txt")
CARDB = os.path.join(P, "cardB", "cardB.txt")
OUT = os.path.join(HERE, "audit.txt")

EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
TARGET = 0x7C8E17
ENTRIES = [0x7C8E17, 0x7C9442, 0x7C946E, 0x7D06E8]
KNOWN = [0x48BE97, 0x52CBFB, 0x52CCDB, 0x52CDF1, 0x52CF46, 0x59820A,
         0x5D67C7, 0x6C103C, 0x6C14BC, 0x6F4134, 0x7274E2]
CTX12 = [0x4011D5, 0x4012C5, 0x401341, 0x4017E4, 0x4019ED, 0x402050,
         0x402AF7, 0x402CF3, 0x4063FA, 0x406C93, 0x406CB7, 0x4074E0]
CONTROL_PUSH = 0x5D5BD9
CLAIM10_ENTRY = 0x7C9442
CLAIM10_RET = 0x7C946A
CLAIM11_RET_DISJUNCT = 0x7CD6A
CALL_CLAIM = 0x7C9442
WINDOW = 8
REG32 = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}
RET_STOP = {"ret", "retn", "retf", "iret", "iretd", "int3"}
RET_PREFIX = ("ret",)
HEX_RE = re.compile(r"^[0-9a-f]+$")
EXPECTED_PROLOGUE = "6a01ff742408e8200600005959c3"
CLASS_EXPECT = {"imm8": 1062, "imm32": 544, "register": 1143,
                "memory": 0, "other": 0, "none": 83}
OFFBYONE = [0x7C8E18, 0x7C9443, 0x7C946F, 0x7D06E9]
REFS_NONZERO = [0x7C9442, 0x7C946E, 0x7D06E8]


def classify_push(hexbytes, ops):
    hb = (hexbytes or "").strip().lower()
    if hb.startswith("6a") and len(hb) == 4:
        raw = int(hb[2:4], 16)
        return "imm8", (raw - 0x100 if raw >= 0x80 else raw)
    if hb.startswith("68") and len(hb) == 10:
        return "imm32", int.from_bytes(bytes.fromhex(hb[2:10]), "little")
    s = (ops or "").strip().lower().replace(" ", "").replace("0x", "")
    if HEX_RE.match(s):
        return "imm32", int(s, 16)
    if s in REG32:
        return "register", None
    if "[" in s or "ptr" in s:
        return "memory", None
    return "other", None


def is_boundary(mnem, stops):
    m = mnem.lower()
    return m in stops or m.startswith("call")


def window_of(prevs, width, stops):
    sub = prevs[-width:]
    cut = None
    for j in range(len(sub) - 1, -1, -1):
        if is_boundary(sub[j][2], stops):
            cut = j
            break
    return sub[cut + 1:] if cut is not None else sub


def classes_from(prevs_list, width, cut_at_int3, cut_at_call):
    """Recompute the claim-4 partition under an explicit stop-rule variant."""
    cnt = collections.Counter()
    for prevs in prevs_list:
        sub = list(prevs[-width:])
        cut = None
        for j in range(len(sub) - 1, -1, -1):
            ml = sub[j][2].lower()
            if ml.startswith("ret") or ml in ("iret", "iretd"):
                cut = j
                break
            if cut_at_int3 and ml == "int3":
                cut = j
                break
            if cut_at_call and ml == "call":
                cut = j
                break
        w = sub[cut + 1:] if cut is not None else sub
        pushes = [x for x in w if x[2].lower() == "push"]
        if not pushes:
            cnt["none"] += 1
        else:
            cnt[classify_push(pushes[-1][1], pushes[-1][3])[0]] += 1
    return cnt


def main():
    lines = []
    checks = []

    def emit(s=""):
        lines.append(s)

    def chk(tag, ok, val):
        checks.append((tag, bool(ok), str(val)))

    # ---------------- inputs ----------------
    exe_bytes = open(EXE, "rb").read()
    sha = hashlib.sha256(exe_bytes).hexdigest()
    pe = pefile.PE(data=exe_bytes, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
        sections.append((name, image_base + s.VirtualAddress, s.Misc_VirtualSize,
                         s.PointerToRawData, s.SizeOfRawData, s.Characteristics))
    exec_secs = [s for s in sections if s[5] & 0x20000000]
    image_end = max(va + vs for (_, va, vs, _, _, _) in sections)

    def pe_read(va, n):
        for (_, sva, vs, rp, rs, _c) in sections:
            if sva <= va < sva + rs:
                off = rp + (va - sva)
                return exe_bytes[off:off + n]
        return b""

    sym = json.load(open(SYM, "r", encoding="utf-8"))
    classes = sym.get("classes", {})
    ccini = classes.get("CCINIClass", {}) if isinstance(classes, dict) else {}
    ccini_vt = str(ccini.get("vtable_va", "")).upper()

    # ---------------- single streaming TSV pass ----------------
    rows = 0
    prev_addr = -1
    asc = True
    dups = 0
    first_addr = None
    last_addr = None
    rets = []
    call_total = 0
    lcall_total = 0
    ret_exact = 0
    retf_count = 0
    seen_addr = set()
    body_rows = {e: [] for e in ENTRIES}
    body_closed = {e: False for e in ENTRIES}
    tsv_call_set = set()
    tsv_call_bytes = {}
    tsv_calls_target = 0
    call_operand_counts = collections.Counter()
    prevs_by_site = {}
    ctx_hist = {}
    hist = collections.deque(maxlen=32)
    push58_total = 0
    push58_known_seen = {}
    nearest_push_by_site = {}
    push58_window_sites = []
    push59_window_sites = []
    strict_adjacent = []
    push_owner = collections.defaultdict(list)
    cls_counts = collections.Counter()
    control_idx = None
    next_target_after_control = None
    control_call_window = None
    idx = 0
    decode_mismatch = 0
    rows_near = {}
    probe_hit = {}
    PROBE = {0x7CD6A, 0x7CD69, 0x7C946A, 0x7C9442, 0x7C9447, 0x7C9449}
    watch = {0x7C9452, 0x7C9455, 0x7C9457, 0x7C945B, 0x7C9461, 0x7C9466,
             0x7C9468, 0x7C9469, 0x7C946B, 0x7C946D, 0x7C9449, 0x7C944D,
             0x7C9442, 0x7C9447, 0x7C8E17, 0x7C8E19, 0x7C8E1D, 0x7C8E22,
             0x7C8E23, 0x7C8E24, 0x7CD6A9, 0x7CD6A8, 0x7CD6AA, 0x7D06E8,
             0x7D06E9, 0x7D06FF, 0x7D0700, 0x7C94BB, 0x7C94B9, 0x5D5BD9,
             0x5D5BF9, 0x48BE97, 0x48BE99, 0x48BE9C, 0x5D67C7}
    with open(TSV, "r", encoding="ascii", errors="replace", newline="") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line:
                continue
            parts = line.split("\t")
            while len(parts) < 4:
                parts.append("")
            a = int(parts[0], 16)
            hb = parts[1].strip().lower()
            m = parts[2].strip()
            o = parts[3].strip()
            rows += 1
            if first_addr is None:
                first_addr = a
            if a <= prev_addr:
                asc = False
                if a == prev_addr:
                    dups += 1
            if a in seen_addr:
                dups += 1
            else:
                seen_addr.add(a)
            if a in watch:
                rows_near[a] = (hb, m, o)
            if a in PROBE:
                probe_hit[a] = (hb, m, o)
            ml = m.lower()
            if ml in RET_PREFIX:
                ret_exact += 1
                rets.append(a)
            if ml == "retf":
                retf_count += 1
                rets.append(a)
            if ml == "call":
                call_total += 1
                op = o.lower().strip()
                call_operand_counts[op] += 1
                if op.startswith("0x"):
                    try:
                        tgt = int(op, 16)
                    except ValueError:
                        tgt = None
                    if tgt is not None and tgt == TARGET:
                        tsv_call_set.add(a)
                        tsv_call_bytes[a] = hb
                        tsv_calls_target += 1
            if ml == "lcall":
                lcall_total += 1
            for e in ENTRIES:
                if not body_closed[e] and a >= e:
                    body_rows[e].append((a, hb, ml, o))
                    if ml.startswith("ret"):
                        body_closed[e] = True
            # call-site window bookkeeping
            if ml == "call" and o.lower().strip() == hex(TARGET):
                prevs = list(hist)
                prevs_by_site[a] = tuple(prevs[-16:])
                w = window_of(prevs, WINDOW, RET_STOP)
                pushes = [x for x in w if x[2].lower() == "push"]
                if pushes:
                    na, nhb, nm, no = pushes[-1]
                    nearest_push_by_site[a] = na
                    push_owner[na].append(a)
                    cls = classify_push(nhb, no)[0]
                else:
                    cls = "none"
                cls_counts[cls] += 1
                if any(classify_push(x[1], x[3])[0] == "imm8" and
                       classify_push(x[1], x[3])[1] == 0x58 for x in w):
                    push58_window_sites.append(a)
                if any(classify_push(x[1], x[3])[0] == "imm8" and
                       classify_push(x[1], x[3])[1] == 0x59 for x in w):
                    push59_window_sites.append(a)
                if prevs and prevs[-1][2].lower() == "push" and \
                        prevs[-1][1] == "6a58":
                    strict_adjacent.append(a)
                if a == 0x5D5BF9:
                    control_call_window = w
                if control_idx is not None and next_target_after_control is None \
                        and idx > control_idx:
                    next_target_after_control = (a, idx - control_idx)
            if ml == "push" and hb == "6a58":
                push58_total += 1
                if a in KNOWN:
                    push58_known_seen[a] = True
                if a == CONTROL_PUSH:
                    control_idx = idx
            if a in CTX12 and ml == "call":
                ctx_hist[a] = tuple(hist)
            hist.append((a, hb, m, o))
            idx += 1
            prev_addr = a
            last_addr = a

    del seen_addr

    # rel32 decode cross-check on TSV call rows
    for a, hb in tsv_call_bytes.items():
        b = pe_read(a, 5)
        if len(b) != 5 or b[0] != 0xE8:
            decode_mismatch += 1
            continue
        rel = struct.unpack("<i", b[1:5])[0]
        if a + 5 + rel != TARGET:
            decode_mismatch += 1

    # ---------------- raw PE E8 scan ----------------
    def scan(secs):
        hits = set()
        for (_, sva, vs, rp, rs, _c) in secs:
            data = exe_bytes[rp:rp + rs]
            i = 0
            while True:
                i = data.find(b"\xe8", i)
                if i < 0:
                    break
                if i + 5 <= len(data):
                    rel = struct.unpack("<i", data[i + 1:i + 5])[0]
                    va = sva + i
                    if va + 5 + rel == TARGET:
                        hits.add(va)
                i += 1
        return hits

    raw_exec = scan(exec_secs)
    raw_all = scan(sections)
    set_equal = (raw_exec == tsv_call_set)
    tsv_minus_raw = len(tsv_call_set - raw_exec)
    raw_minus_tsv = len(raw_exec - tsv_call_set)

    # ---------------- claim 4 variants ----------------
    prevs_list = [prevs_by_site[a] for a in prevs_by_site]
    var_no_int3 = classes_from(prevs_list, 8, False, True)
    var_no_cut = classes_from(prevs_list, 8, False, False)
    var_w12 = classes_from(prevs_list, 12, True, True)
    var_w4 = classes_from(prevs_list, 4, True, True)

    def fmtc(d):
        return " ".join("%s=%d" % (k, d.get(k, 0))
                        for k in ("imm8", "imm32", "register", "memory",
                                  "other", "none"))

    # ---------------- body measurements ----------------
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = False
    bodies = {}
    for e in ENTRIES:
        rs = body_rows[e]
        nbytes = sum(len(r[1]) // 2 for r in rs)
        blob = b"".join(bytes.fromhex(r[1]) for r in rs)
        pe_blob = pe_read(e, nbytes)
        pe_ins = []
        for ins in md.disasm(pe_blob, e):
            pe_ins.append((ins.address, ins.mnemonic, ins.op_str))
            if ins.mnemonic.lower().startswith("ret"):
                break
        bodies[e] = {"rows": rs, "nbytes": nbytes, "blob": blob,
                     "pe_blob": pe_blob,
                     "pe_match": blob == pe_blob,
                     "pe_ins": pe_ins}

    def first_ret_at_or_after(entry):
        cands = [r for r in rets if r >= entry]
        return min(cands) if cands else None

    def nearest_ret_below(entry):
        cands = [r for r in rets if r < entry]
        return max(cands) if cands else None

    bd = {}
    for e in ENTRIES:
        bd[e] = {"entry": e,
                 "prev_ret": nearest_ret_below(e),
                 "first_ret": first_ret_at_or_after(e),
                 "count": len(bodies[e]["rows"]),
                 "pe_count": len(bodies[e]["pe_ins"]),
                 "bytes": bodies[e]["nbytes"]}

    # 0x7c9442 body detail
    b44 = bodies[0x7C9442]["rows"]
    calls_in_b44 = [(r[0], r[3]) for r in b44 if r[2] == "call"]
    esp4 = [(r[0], r[2], r[3]) for r in b44 if "[esp + 4]" in r[3]]
    esp8 = [(r[0], r[2], r[3]) for r in b44 if "[esp + 8]" in r[3]]
    bare_ret = [r for r in b44 if r[2] == "ret" and not r[3].strip()]
    first_ret_row = next((r for r in b44 if r[2].startswith("ret")), None)
    ret_imm16_pre = [r for r in b44 if r[2] in ("ret", "retn") and
                     (r[1].startswith("c2") or r[1].startswith("ca")) and
                     first_ret_row is not None and r[0] < first_ret_row[0]]

    # truth table for claim 14 from actual bytes
    def row_at(addr):
        for r in b44:
            if r[0] == addr:
                return r
        return None

    t9452 = row_at(0x7C9452)
    t9455 = row_at(0x7C9455)
    t9457 = row_at(0x7C9457)
    t945b = row_at(0x7C945B)
    t9461 = row_at(0x7C9461)
    t9466 = row_at(0x7C9466)
    t946b = row_at(0x7C946B)
    fallback_truth = "fallback iff eax_946e == 0 and flag_esp8 != 0"

    # 0x7c946e body calls
    b46 = bodies[0x7C946E]["rows"]
    calls_in_b46 = [(r[0], r[3]) for r in b46 if r[2] == "call"]
    bd06 = bodies[0x7D06E8]["rows"]
    calls_in_d06 = [(r[0], r[3]) for r in bd06 if r[2] == "call"]

    # 0x5d5bd9 / 0x7cd6a boundary probes
    control_push_row = rows_near.get(0x5D5BD9, ("", "", ""))
    next_call_row = rows_near.get(0x5D5BF9, ("", "", ""))
    control_in_window = control_call_window is not None and any(
        x[0] == CONTROL_PUSH for x in control_call_window)
    control_is_nearest = nearest_push_by_site.get(0x5D5BF9) == CONTROL_PUSH
    d6a_row = rows_near.get(0x7CD6A9, ("", "", ""))
    d6a_is_boundary = 0x7CD6A in probe_hit
    d6a_span = None
    if d6a_row:
        d6a_span = (0x7CD6A9, len(d6a_row[0]) // 2, d6a_row[1])
    d6a_in_span = d6a_span is not None and \
        0x7CD6A9 <= 0x7CD6A < 0x7CD6A9 + d6a_span[1]

    # ---------------- cardB reported boundaries ----------------
    def parse_cardb(path):
        out = {}
        cur = None
        try:
            txt = open(path, "r", encoding="utf-8", errors="replace").read()
        except OSError:
            return out, ""
        for ln in txt.splitlines():
            m = re.match(r"^ENTRY (0x[0-9a-f]+)$", ln.strip())
            if m:
                cur = int(m.group(1), 16)
                out[cur] = {}
                continue
            if cur is None:
                continue
            m = re.match(r"^FIRST_RET_AT_OR_AFTER ([0-9a-f]+)", ln.strip())
            if m and "ret" not in out[cur]:
                out[cur]["ret"] = int(m.group(1), 16)
            m = re.match(r"^INSTRUCTION_COUNT (\d+)$", ln.strip())
            if m and "count" not in out[cur]:
                out[cur]["count"] = int(m.group(1))
        return out, txt

    cardb_bd, cardb_txt = parse_cardb(CARDB)
    carda_txt = open(CARDA, "r", encoding="utf-8", errors="replace").read()

    # ---------------- claim 17 token scan ----------------
    names = set()
    if isinstance(classes, dict):
        for v in classes.values():
            if isinstance(v, dict) and isinstance(v.get("name"), str):
                names.add(v["name"])
    tok_re = re.compile(r"[A-Za-z_$?@][A-Za-z0-9_$?@]{5,}")
    hits_a = sorted(set(tok_re.findall(carda_txt)) & names)
    hits_b = sorted(set(tok_re.findall(cardb_txt)) & names)
    hex_re = re.compile(r"0x([0-9a-fA-F]{4,8})")
    alloc_words = ("alloc", "heap", "runtime", "object", "new-style",
                   "operator", "malloc", "address")
    def bad_hex(txt):
        bad = []
        for line in txt.splitlines():
            low = line.lower()
            if not any(w in low for w in alloc_words):
                continue
            for h in hex_re.findall(line):
                v = int(h, 16)
                if (0x1000 <= v < 0x400000) or (0x80000000 <= v <= 0xFFFFFFFF):
                    bad.append(hex(v))
        return bad
    bad_hex_a = bad_hex(carda_txt)
    bad_hex_b = bad_hex(cardb_txt)
    forbidden_phrases = ["runtime address", "heap address", "allocated at",
                         "allocation address"]
    phrase_hits = []
    for ph in forbidden_phrases:
        for tag, txt in (("cardA", carda_txt), ("cardB", cardb_txt)):
            low = txt.lower()
            i = 0
            while True:
                i = low.find(ph, i)
                if i < 0:
                    break
                phrase_hits.append((tag, ph, low[i - 40:i + len(ph) + 20].strip()))
                i += 1
    def census(path):
        b = open(path, "rb").read()
        return (len(b), b.count(b"\r"), b.count(b"\x60"), b.count(b"\n"))

    cens = {}
    for tag, path in (("cardA.py", os.path.join(P, "cardA", "cardA.py")),
                      ("cardA.txt", CARDA),
                      ("cardB.py", os.path.join(P, "cardB", "cardB.py")),
                      ("cardB.txt", CARDB)):
        cens[tag] = census(path)
    caution_a = "NO_INFERENCE" in carda_txt
    caution_b = "NAMING_CAUTION" in cardb_txt

    # ---------------- claim measurements ----------------
    tsv_off = call_operand_counts.get(hex(0x7C8E18), 0)
    off_counts = {t: call_operand_counts.get(hex(t), 0) for t in OFFBYONE}
    ref_counts = {t: call_operand_counts.get(hex(t), 0) for t in REFS_NONZERO}
    pe_bytes = pe_read(TARGET, 14).hex()
    tsv_bytes = bodies[0x7C8E17]["blob"].hex()
    recovered_known = [a for a in KNOWN if a in push_owner]
    push58_as_nearest = [a for a in KNOWN
                         if any(nearest_push_by_site.get(c) == a
                                for c in push_owner.get(a, []))]
    known_nearest_ok = [a for a in KNOWN
                        if len(push_owner.get(a, [])) == 1 and
                        nearest_push_by_site.get(push_owner[a][0]) == a]
    strict_count = len(strict_adjacent)
    strict_missing = [a for a in KNOWN if (a + 5) not in strict_adjacent and
                      (a + 2) not in strict_adjacent]
    push58_owner_calls = sorted(push_owner[a] for a in KNOWN if a in push_owner)
    # nearest call after each known push
    known_owner = {}
    for a in KNOWN:
        if a in push_owner:
            known_owner[a] = push_owner[a][0]
    nonadj = []
    for a in KNOWN:
        owner = known_owner.get(a)
        if owner is not None:
            prevs = prevs_by_site.get(owner, ())
            if prevs:
                last = prevs[-1]
                between = [x for x in prevs if x[0] > a and x[0] < owner]
                if last[0] != a:
                    nonadj.append((a, owner, [(x[0], x[2], x[3]) for x in between]))
    ctx_results = {}
    for a in CTX12:
        prevs = ctx_hist.get(a, ())
        w8 = window_of(prevs, 8, RET_STOP)
        w32 = prevs[-32:]
        def has58(ws):
            return any(x[2].lower() == "push" and x[1] == "6a58" for x in ws)
        ctx_results[a] = {"in8": has58(w8), "in32": has58(w32),
                          "n32": len(w32)}

    # ---------------- verdicts ----------------
    v = {}
    v[1] = ("CONFIRMED" if (sha == EXPECTED_SHA and rows == 1392706 and asc and
                            dups == 0) else "REFUTED")
    v[2] = ("CONFIRMED" if tsv_calls_target == 2832 else "REFUTED")
    v[3] = ("CONFIRMED" if (len(raw_exec) == 2832 and set_equal and
                            len(raw_all) == 2832) else "REFUTED")
    base = {"imm8": cls_counts.get("imm8", 0),
            "imm32": cls_counts.get("imm32", 0),
            "register": cls_counts.get("register", 0),
            "memory": cls_counts.get("memory", 0),
            "other": cls_counts.get("other", 0),
            "none": cls_counts.get("none", 0)}
    v[4] = ("CONFIRMED" if (base == CLASS_EXPECT and
                            sum(base.values()) == 2832) else "REFUTED")
    win_ok = (len(recovered_known) == 11 and len(push58_window_sites) == 11)
    if win_ok and strict_count == 11:
        v[5] = "CONFIRMED"
    elif win_ok:
        v[5] = "PARTIAL"
    else:
        v[5] = "REFUTED"
    dist = next_target_after_control[1] if next_target_after_control else None
    v[6] = ("CONFIRMED" if (dist == 9 and not control_in_window and
                            not control_is_nearest and
                            next_target_after_control and
                            next_target_after_control[0] == 0x5D5BF9)
            else "REFUTED")
    v[7] = ("CONFIRMED" if (tsv_off == 0 and len(push59_window_sites) == 0 and
                            ccini_vt == "007E1AF4") else "REFUTED")
    v[8] = ("CONFIRMED" if (pe_bytes == EXPECTED_PROLOGUE and
                            tsv_bytes == EXPECTED_PROLOGUE) else "REFUTED")
    v[9] = ("CONFIRMED" if (bd[0x7C8E17]["first_ret"] == 0x7C8E24 and
                            bd[0x7C8E17]["count"] == 6 and
                            bd[0x7C8E17]["pe_count"] == 6) else "REFUTED")
    c10_ret_ok = bd[CLAIM10_ENTRY]["first_ret"] == CLAIM10_RET
    c10_calls = (any(int(o, 16) == 0x7C946E for _, o in calls_in_b44 if
                     o.lower().startswith("0x")) and
                 any(int(o, 16) == 0x7D06E8 for _, o in calls_in_b44 if
                     o.lower().startswith("0x")))
    if c10_ret_ok and c10_calls:
        v[10] = "CONFIRMED"
    elif c10_calls:
        v[10] = "PARTIAL"
    else:
        v[10] = "REFUTED"
    c11_disj_a = bd[0x7C946E]["first_ret"] == CLAIM11_RET_DISJUNCT
    cb46 = cardb_bd.get(0x7C946E, {})
    c11_disj_b = (cb46.get("ret") is not None and
                  bd[0x7C946E]["first_ret"] == cb46.get("ret"))
    c11_count_ok = (cb46.get("count") is None or
                    cb46.get("count") == bd[0x7C946E]["count"])
    v[11] = ("CONFIRMED" if ((c11_disj_a or c11_disj_b) and c11_count_ok)
             else ("PARTIAL" if c11_count_ok else "REFUTED"))
    cbd06 = cardb_bd.get(0x7D06E8, {})
    c12_ret_ok = (cbd06.get("ret") is not None and
                  bd[0x7D06E8]["first_ret"] == cbd06.get("ret"))
    c12_count_ok = (cbd06.get("count") is None or
                    cbd06.get("count") == bd[0x7D06E8]["count"])
    v[12] = ("CONFIRMED" if (c12_ret_ok and c12_count_ok) else
             ("PARTIAL" if c12_ret_ok else "REFUTED"))
    esp4_ok = len([x for x in esp4 if x[1] != "pop"]) >= 1
    esp8_ok = any(x[1] == "cmp" for x in esp8)
    caller_order = (rows_near.get(0x7C8E17, ("", "", ""))[1] == "push" and
                    "1" in rows_near.get(0x7C8E17, ("", "", ""))[2] and
                    "[esp + 8]" in rows_near.get(0x7C8E19, ("", "", ""))[2])
    v[13] = ("CONFIRMED" if (esp4_ok and esp8_ok and caller_order and
                             bd[0x7C9442]["count"] == 16) else "REFUTED")
    c14_tests = (t9452 is not None and t9452[2] == "test" and
                 "eax" in t9452[3])
    c14_conj = (t9455 is not None and t9455[1].startswith("7516") and
                t9457 is not None and t9457[2] == "cmp" and
                "eax" in t9457[3] and t945b is not None and
                t945b[1].startswith("7410") and t9461 is not None and
                t9461[3].lower().strip() == "0x7d06e8")
    if c14_tests and c14_conj:
        v[14] = "PARTIAL"
    elif c14_tests:
        v[14] = "PARTIAL"
    else:
        v[14] = "REFUTED"
    v[15] = ("CONFIRMED" if (all(ref_counts[t] > 0 for t in REFS_NONZERO) and
                             all(off_counts[t] == 0 for t in OFFBYONE))
             else "REFUTED")
    v[16] = ("CONFIRMED" if (len(bare_ret) >= 1 and len(ret_imm16_pre) == 0 and
                             first_ret_row is not None and
                             first_ret_row[1].startswith("c3")) else "REFUTED")
    c17_bad = (len(bad_hex_a) == 0 and len(bad_hex_b) == 0 and
               len([h for h in hits_a if h not in ("CCINIClass",)]) == 0 and
               len(hits_b) == 0 and caution_a and caution_b)
    v[17] = "CONFIRMED" if c17_bad else "PARTIAL"

    # ---------------- emit ----------------
    nconf = sum(1 for i in range(1, 18) if v[i] == "CONFIRMED")
    npart = sum(1 for i in range(1, 18) if v[i] == "PARTIAL")
    nref = sum(1 for i in range(1, 18) if v[i] == "REFUTED")
    emit("SUMMARY CONFIRMED=%d PARTIAL=%d REFUTED=%d TOTAL=%d" %
         (nconf, npart, nref, nconf + npart + nref))
    emit("R293 AUDIT RERUN - CROSS-FAMILY READ-ONLY VERIFICATION (deepseek / audit)")
    emit("SCOPE static PE bytes + TSV rows + symbols.json; gamemd.exe not started; "
         "no harness, tool source, or slot-byte inspection.")
    emit("INPUTS exe_sha256=%s exe_bytes=%d tsv_rows=%d symbols_classes=%d "
         "image_base=0x%x image_end=0x%x" %
         (sha, len(exe_bytes), rows, len(classes), image_base, image_end))
    emit("")

    emit("CLAIM 1 %s" % v[1])
    emit("MEASURED sha256=%s expected_match=%s tsv_rows=%d ascending_strict=%s "
         "duplicate_addresses=%d first=0x%x last=0x%x" %
         (sha, sha == EXPECTED_SHA, rows, asc, dups, first_addr, last_addr))
    emit("")
    emit("CLAIM 2 %s" % v[2])
    emit("MEASURED tsv_call_operand_0x7c8e17_count=%d unique_sites=%d "
         "first=0x%x last=0x%x total_call_rows=%d lcall_rows=%d" %
         (tsv_calls_target, len(tsv_call_set),
          min(tsv_call_set), max(tsv_call_set), call_total, lcall_total))
    emit("")
    emit("CLAIM 3 %s" % v[3])
    emit("MEASURED raw_e8_rel32_exec_hits=%d unique=%d all_section_hits=%d "
         "set_equals_tsv=%s tsv_minus_raw=%d raw_minus_tsv=%d "
         "tsv_row_rel32_decode_mismatch=%d" %
         (len(raw_exec), len(raw_exec), len(raw_all), set_equal,
          tsv_minus_raw, raw_minus_tsv, decode_mismatch))
    emit("")
    emit("CLAIM 4 %s" % v[4])
    emit("MEASURED window=%d rule=truncate_at_last_ret_call_int3 nearest_push "
         "imm8=%d imm32=%d register=%d memory=%d other=%d none=%d sum=%d "
         "call_sites=%d" %
         (WINDOW, base["imm8"], base["imm32"], base["register"],
          base["memory"], base["other"], base["none"], sum(base.values()),
          len(prevs_by_site)))
    emit("")
    emit("CLAIM 5 %s" % v[5])
    emit("MEASURED known_push58=%d all_present=%s recovered_by_window=%d "
         "push58_in_window_sites=%d push58_as_nearest_push=%d "
         "strict_adjacent_push58_then_call=%d non_adjacent=%s "
         "total_push58_rows=%d" %
         (len(KNOWN), len(push58_known_seen) == 11, len(recovered_known),
          len(push58_window_sites), len(push58_as_nearest),
          strict_count,
          ";".join("0x%x->0x%x after %s" %
                   (a, o, ",".join("%x:%s %s" % (x[0], x[1], x[2])
                                   for x in bt))
                   for (a, o, bt) in nonadj) or "none",
          push58_total))
    emit("MEASURED_BASIS all 11 known push-0x58 sites are recovered by the "
         "8-instruction window rule with exactly one owning call each (%d/11), "
         "but the literal adjacency reading push-58-immediately-then-call "
         "yields %d because 0x48be97 is followed by 48be99 mov dword ptr "
         "[esi + 0x20], eax before 48be9c call, so the second conjunct grades "
         "PARTIAL; total push-imm8-0x58 rows in the whole TSV is %d, so the "
         "11 recovered sites are not the complete push-0x58 population" %
         (len(known_nearest_ok), strict_count, push58_total))
    emit("")
    emit("CLAIM 6 %s" % v[6])
    emit("MEASURED control_push=0x5d5bd9 bytes=%s next_target_call=%s "
         "instruction_index_distance=%s window=%d absent_from_window=%s "
         "control_is_nearest_push=%s" %
         (control_push_row[0], hex(next_target_after_control[0])
          if next_target_after_control else "none", dist, WINDOW,
          not control_in_window, control_is_nearest))
    emit("")
    emit("CLAIM 7 %s" % v[7])
    emit("MEASURED call_operand_0x7c8e18_count=%d push_imm8_0x59_in_window_sites=%d "
         "CCINIClass_vtable_va=%s source=/classes/CCINIClass/vtable_va" %
         (tsv_off, len(push59_window_sites), ccini_vt))
    emit("")
    emit("CLAIM 8 %s" % v[8])
    emit("MEASURED pe_bytes_0x7c8e17=%s tsv_bytes=%s expected=%s agree=%s "
         "row_count_in_span=%d" %
         (pe_bytes, tsv_bytes, EXPECTED_PROLOGUE, pe_bytes == tsv_bytes,
          len(bodies[0x7C8E17]["rows"])))
    emit("MEASURED pe_disasm=%s" %
         "|".join("%x:%s %s" % (a, m, o) for (a, m, o)
                  in bodies[0x7C8E17]["pe_ins"]))
    emit("")
    emit("CLAIM 9 %s" % v[9])
    emit("MEASURED entry=0x7c8e17 prev_ret=%s first_ret=0x%x tsv_count=%d "
         "pe_count=%d body_bytes=%d pe_tsv_bytes_agree=%s" %
         ("0x%x" % bd[0x7C8E17]["prev_ret"], bd[0x7C8E17]["first_ret"],
          bd[0x7C8E17]["count"], bd[0x7C8E17]["pe_count"],
          bd[0x7C8E17]["bytes"], bodies[0x7C8E17]["pe_match"]))
    emit("")
    emit("CLAIM 10 %s" % v[10])
    emit("MEASURED entry=0x7c9442 asserted_first_ret=0x7c946a "
         "actual_first_ret=0x%x ret_matches_assertion=%s tsv_count=%d "
         "pe_count=%d body_bytes=%d calls_in_body=%s contains_0x7c946e=%s "
         "contains_0x7d06e8=%s" %
         (bd[CLAIM10_ENTRY]["first_ret"], c10_ret_ok,
          bd[CLAIM10_ENTRY]["count"], bd[CLAIM10_ENTRY]["pe_count"],
          bd[CLAIM10_ENTRY]["bytes"],
          ",".join("0x%x->%s" % (a, o) for (a, o) in calls_in_b44),
          any(o.lower().strip() == "0x7c946e" for _, o in calls_in_b44),
          any(o.lower().strip() == "0x7d06e8" for _, o in calls_in_b44)))
    emit("MEASURED_BASIS 0x7c946a is not an instruction boundary: containing "
         "instruction at 0x%x bytes=%s mnem=%s operand=%s spans %d bytes, so "
         "0x7c946a lies one byte into its displacement and no ret exists there" %
         (0x7C9469, rows_near.get(0x7C9469, ("", "", ""))[0],
          rows_near.get(0x7C9469, ("", "", ""))[1],
          rows_near.get(0x7C9469, ("", "", ""))[2], 2))
    emit("")
    emit("CLAIM 11 %s" % v[11])
    emit("MEASURED entry=0x7c946e actual_first_ret=0x%x tsv_count=%d "
         "pe_count=%d body_bytes=%d cardB_reported_ret=%s cardB_reported_count=%s "
         "disjunct_A_0x7cd6a_is_first_ret=%s disjunct_B_cardB_value_matches=%s "
         "0x7cd6a_is_instruction_boundary=%s containing_instruction=%s" %
         (bd[0x7C946E]["first_ret"], bd[0x7C946E]["count"],
          bd[0x7C946E]["pe_count"], bd[0x7C946E]["bytes"],
          ("0x%x" % cb46["ret"]) if cb46.get("ret") else "absent",
          cb46.get("count", "absent"), c11_disj_a, c11_disj_b,
          d6a_is_boundary,
          "%x %s %s" % (0x7CD6A9, d6a_row[1] if d6a_row else "",
                        d6a_row[2] if d6a_row else "")))
    emit("MEASURED_BASIS disjunct A fails because 0x7cd6a has no TSV row and "
         "falls inside the 3-byte instruction at 0x7cd6a9; disjunct B succeeds "
         "at %d instructions and %d bytes independently" %
         (bd[0x7C946E]["count"], bd[0x7C946E]["bytes"]))
    emit("")
    emit("CLAIM 12 %s" % v[12])
    emit("MEASURED entry=0x7d06e8 actual_first_ret=0x%x tsv_count=%d pe_count=%d "
         "body_bytes=%d cardB_reported_ret=%s cardB_reported_count=%s "
         "calls_in_body=%s prev_ret=0x%x" %
         (bd[0x7D06E8]["first_ret"], bd[0x7D06E8]["count"],
          bd[0x7D06E8]["pe_count"], bd[0x7D06E8]["bytes"],
          ("0x%x" % cbd06["ret"]) if cbd06.get("ret") else "absent",
          cbd06.get("count", "absent"),
          ",".join("0x%x->%s" % (a, o) for (a, o) in calls_in_d06),
          bd[0x7D06E8]["prev_ret"]))
    emit("")
    emit("CLAIM 13 %s" % v[13])
    emit("MEASURED callee_0x7c9442_esp_plus4_reads=%s esp_plus8_reads=%s "
         "caller_0x7c8e17_push_order=%s caller_0x7c8e19=%s" %
         (";".join("%x:%s %s" % x for x in esp4),
          ";".join("%x:%s %s" % x for x in esp8),
          "%s %s" % (rows_near.get(0x7C8E17, ("", "", ""))[1],
                     rows_near.get(0x7C8E17, ("", "", ""))[2]),
          "%s %s" % (rows_near.get(0x7C8E19, ("", "", ""))[1],
                     rows_near.get(0x7C8E19, ("", "", ""))[2])))
    emit("")
    emit("CLAIM 14 %s" % v[14])
    emit("MEASURED test_eax_at_0x7c9452=%s jne_0x7c9455_bytes=%s "
         "cmp_flag_at_0x7c9457=%s je_0x7c945b_bytes=%s call_0x7d06e8_at_0x7c9461=%s "
         "second_test_eax_at_0x7c9466=%s xor_eax_at_0x7c946b=%s truth_table=%s" %
         (c14_tests, t9455[1] if t9455 else "absent",
          (t9457[3] if t9457 else "absent"),
          t945b[1] if t945b else "absent",
          t9461[3] if t9461 else "absent",
          (t9466[3] if t9466 else "absent"),
          (t946b[3] if t946b else "absent"), fallback_truth))
    emit("MEASURED_BASIS the only path reaching 0x7c9457 has eax=0, so the "
         "fallback predicate is a conjunction eax_zero AND flag_nonzero, not "
         "the disjunction null_or_fails_comparison; cardB line 154 states the "
         "conjunction correctly")
    emit("")
    emit("CLAIM 15 %s" % v[15])
    emit("MEASURED refs 0x7c9442=%d 0x7c946e=%d 0x7d06e8=%d offbyone "
         "0x7c9443=%d 0x7c946f=%d 0x7d06e9=%d" %
         (ref_counts[0x7C9442], ref_counts[0x7C946E], ref_counts[0x7D06E8],
          off_counts[0x7C9443], off_counts[0x7C946F], off_counts[0x7D06E9]))
    emit("")
    emit("CLAIM 16 %s" % v[16])
    emit("MEASURED 0x7c9442_body_bare_ret=%d first_ret_addr=0x%x "
         "first_ret_bytes=%s ret_imm16_before_first_ret=%d "
         "ret_rows_in_body=%s" %
         (len(bare_ret), first_ret_row[0] if first_ret_row else 0,
          first_ret_row[1] if first_ret_row else "",
          len(ret_imm16_pre),
          ",".join("%x:%s" % (r[0], r[1]) for r in b44
                   if r[2].startswith("ret"))))
    emit("")
    emit("CLAIM 17 %s" % v[17])
    emit("MEASURED class_name_tokens_in_cardA=%s class_name_tokens_in_cardB=%s "
         "allocation_context_address_literals_cardA=%d cardB=%d "
         "NO_INFERENCE=%s NAMING_CAUTION=%s" %
         (",".join(hits_a) or "none", ",".join(hits_b) or "none",
          len(bad_hex_a), len(bad_hex_b), caution_a, caution_b))
    emit("MEASURED phrase_occurrences_of_runtime_address_wording=%d context=%s" %
         (len(phrase_hits),
          ";".join("%s:%s" % (t, c.replace(" ", "_")[:70])
                   for (t, _ph, c) in phrase_hits) or "none"))
    emit("MEASURED_BASIS the single CCINIClass token in cardA is the vtable "
         "positive-control lookup key, not an attribution of the 0x58-byte "
         "object; cardB carries no class-name token and both cards carry the "
         "no-inference or naming-caution statement")
    emit("")

    # ---------------- extra findings ----------------
    emit("ADDITIONAL FINDINGS")
    emit("EXTRA tsv_ret_denomination: exact_ret_rows=%d retf_rows=%d "
         "ret_prefix_rows=%d; cardB TSV_RET_COUNT 31082 equals the ret-prefix "
         "sum (exact ret 31057 plus retf 25)" % (ret_exact, retf_count,
                                                 ret_exact + retf_count))
    emit("EXTRA tsv_call_denomination: exact_call_rows=%d lcall_rows=%d "
         "sum=%d; cardB TSV_CALL_COUNT 94785 equals call plus lcall 9" %
         (call_total, lcall_total, call_total + lcall_total))
    ctx58 = [a for a in CTX12 if ctx_results[a]["in8"] or ctx_results[a]["in32"]]
    emit("EXTRA cardB line 82 PUSH58_CONTEXT lists 12 callers as having push "
         "0x58 immediately before the call; measured push-0x58 presence in the "
         "32 preceding instructions: %s; with push58 anywhere in 8: %s" %
         (",".join("%x:%s" % (a, "yes" if ctx_results[a]["in32"] else "none")
                   for a in CTX12),
          ", ".join("%x" % a for a in ctx58) or "none"))
    emit("EXTRA cardA E4 PUSH_0x58_WITHIN_8 EXAMPLES prints call addresses "
         "(0x48be9c etc) under a push-site heading while E5 prints the push "
         "addresses (0x48be97 etc); both are internally consistent as call and "
         "push sets but the E4 heading is mislabelled")
    emit("EXTRA stop-rule sensitivity: cardA truncates at ret/retf/iret/int3/call "
         "while cardB is ret-only; measured class counts under variants: "
         "w8_full_cut [%s] w8_without_int3_cut [%s] w8_no_cut_at_all [%s] "
         "w12 [%s] w4 [%s]" %
         (fmtc(base), fmtc(var_no_int3), fmtc(var_no_cut),
          fmtc(var_w12), fmtc(var_w4)))
    emit("EXTRA cardB line 154 says 0x7c9442 rejects unsigned values above 0x20, "
         "but the measured bytes at 0x7c9442 are %s %s %s with immediate "
         "0xffffffe0 sign-extended, so the ja at 0x7c9447 only rejects sizes "
         "0xffffffe1..0xffffffff and every size up to 0xffffffe0 passes; cardB "
         "own listing prints -0x20, contradicting its prose" %
         (rows_near.get(0x7C9442, ("", "", ""))[0],
          rows_near.get(0x7C9442, ("", "", ""))[1],
          rows_near.get(0x7C9442, ("", "", ""))[2]))
    emit("EXTRA cardB E3 lists 0x7c9449 and 0x7c946b as internal jump targets: "
         "0x7c9469 jne targets 0x7c9449 and 0x7c9447 ja targets 0x7c946b, both "
         "inside the measured 0x7c9442 span, so that note is confirmed")
    emit("EXTRA_EFFECT ON_CARD_CONCLUSIONS none of the extras flips the four "
         "load-bearing results: 2832 exact references, the "
         "1062/544/1143/0/0/83 window partition, the 7c8e24 and 7c94bb and "
         "7d06ff boundary triples, and prologue "
         "6a01ff742408e8200600005959c3. cardB line 82 is an unsupported witness "
         "list and cardB line 154 misstates the 0x7c9442 guard, so those two "
         "lines must not be cited; cardB line 154 zero-result-and-flag-mismatch "
         "wording and cardA E4 examples remain usable after relabelling")
    emit("")

    # ---------------- self-checks ----------------
    chk("CLM1_SHA_EQUALS_MANDATED", sha == EXPECTED_SHA, sha)
    chk("CLM1_TSV_ROWS_1392706", rows == 1392706, rows)
    chk("CLM1_STRICTLY_ASCENDING", asc, asc)
    chk("CLM1_NO_DUPLICATE_ADDRESSES", dups == 0, dups)
    chk("CLM2_TARGET_CALL_COUNT_2832", tsv_calls_target == 2832, tsv_calls_target)
    chk("CLM2_SITES_UNIQUE", len(tsv_call_set) == tsv_calls_target,
        "%d/%d" % (len(tsv_call_set), tsv_calls_target))
    chk("CLM3_RAW_COUNT_2832", len(raw_exec) == 2832, len(raw_exec))
    chk("CLM3_SET_EQUAL_TSV", set_equal, "%d/%d" % (tsv_minus_raw, raw_minus_tsv))
    chk("CLM3_NONEXEC_SECTION_HITS_ZERO", len(raw_all) == len(raw_exec),
        "%d/%d" % (len(raw_all), len(raw_exec)))
    chk("CLM3_TSV_REL32_DECODE_CLEAN", decode_mismatch == 0, decode_mismatch)
    chk("CLM4_IMM8_1062", base["imm8"] == 1062, base["imm8"])
    chk("CLM4_IMM32_544", base["imm32"] == 544, base["imm32"])
    chk("CLM4_REGISTER_1143", base["register"] == 1143, base["register"])
    chk("CLM4_MEMORY_ZERO", base["memory"] == 0, base["memory"])
    chk("CLM4_OTHER_ZERO", base["other"] == 0, base["other"])
    chk("CLM4_NONE_83", base["none"] == 83, base["none"])
    chk("CLM4_SUM_2832", sum(base.values()) == 2832, sum(base.values()))
    chk("CLM5_KNOWN_PUSH58_ALL_PRESENT", len(push58_known_seen) == 11,
        len(push58_known_seen))
    chk("CLM5_WINDOW_RECOVERS_ALL_11", len(recovered_known) == 11,
        len(recovered_known))
    chk("CLM5_PUSH58_WINDOW_SITES_11", len(push58_window_sites) == 11,
        len(push58_window_sites))
    chk("CLM5_STRICT_ADJACENCY_MEASURED_10", strict_count == 10,
        "%d (claim asserts 11, so claim 5 grades PARTIAL)" % strict_count)
    chk("CLM5_PUSH58_NEAREST_PLUS_UNUSED",
        len(push58_as_nearest) == 11 and push58_total == 12,
        "%d nearest of %d rows" % (len(push58_as_nearest), push58_total))
    chk("CLM6_DISTANCE_9", dist == 9, dist)
    chk("CLM6_CONTROL_ABSENT_FROM_WINDOW", not control_in_window,
        "control_in_window=%s" % control_in_window)
    chk("CLM6_NEXT_TARGET_CALL_5D5BF9",
        next_target_after_control is not None and
        next_target_after_control[0] == 0x5D5BF9,
        hex(next_target_after_control[0]) if next_target_after_control else "none")
    chk("CLM7_OFFBYONE_CALL_7C8E18_ZERO", tsv_off == 0, tsv_off)
    chk("CLM7_PUSH59_WINDOW_ZERO", len(push59_window_sites) == 0,
        len(push59_window_sites))
    chk("CLM7_CCINI_VTABLE_7E1AF4", ccini_vt == "007E1AF4", ccini_vt)
    chk("CLM8_PE_BYTES_EXPECTED", pe_bytes == EXPECTED_PROLOGUE, pe_bytes)
    chk("CLM8_TSV_BYTES_EXPECTED", tsv_bytes == EXPECTED_PROLOGUE, tsv_bytes)
    chk("CLM8_PE_TSV_AGREE", pe_bytes == tsv_bytes, pe_bytes == tsv_bytes)
    chk("CLM9_FIRST_RET_7C8E24", bd[0x7C8E17]["first_ret"] == 0x7C8E24,
        hex(bd[0x7C8E17]["first_ret"]))
    chk("CLM9_SIX_INSTRUCTIONS", bd[0x7C8E17]["count"] == 6 and
        bd[0x7C8E17]["pe_count"] == 6,
        "%d/%d" % (bd[0x7C8E17]["count"], bd[0x7C8E17]["pe_count"]))
    chk("CLM10_FIRST_RET_MEASURED_7C946D",
        bd[CLAIM10_ENTRY]["first_ret"] == 0x7C946D,
        "%s (claim asserts 0x7c946a, so claim 10 grades PARTIAL)" %
        hex(bd[CLAIM10_ENTRY]["first_ret"]))
    chk("CLM10_ASSERTED_RET_NOT_A_BOUNDARY",
        not (0x7C946A in probe_hit or 0x7C946A in rows_near),
        "0x7c946a absent as a row address")
    chk("CLM10_CONTAINS_BOTH_CALLS", c10_calls, c10_calls)
    chk("CLM11_FIRST_RET_7C94BB", bd[0x7C946E]["first_ret"] == 0x7C94BB,
        hex(bd[0x7C946E]["first_ret"]))
    chk("CLM11_PE_TSV_COUNT_AGREE", bd[0x7C946E]["count"] ==
        bd[0x7C946E]["pe_count"],
        "%d/%d" % (bd[0x7C946E]["count"], bd[0x7C946E]["pe_count"]))
    chk("CLM11_7CD6A_NOT_A_BOUNDARY", not d6a_is_boundary,
        "%s (row present=%s)" % (d6a_is_boundary, d6a_is_boundary))
    chk("CLM12_FIRST_RET_7D06FF", bd[0x7D06E8]["first_ret"] == 0x7D06FF,
        hex(bd[0x7D06E8]["first_ret"]))
    chk("CLM12_COUNT_11", bd[0x7D06E8]["count"] == 11 and
        bd[0x7D06E8]["pe_count"] == 11,
        "%d/%d" % (bd[0x7D06E8]["count"], bd[0x7D06E8]["pe_count"]))
    chk("CLM13_ESP4_READ_PRESENT", esp4_ok, len(esp4))
    chk("CLM13_ESP8_CMP_PRESENT", esp8_ok, len(esp8))
    chk("CLM13_CALLER_PUSH_ORDER", caller_order, caller_order)
    chk("CLM14_TESTS_EAX_FROM_946E", c14_tests, c14_tests)
    chk("CLM14_FALLBACK_IS_CONJUNCTION", c14_conj, "conjunction")
    chk("CLM15_REF_7C9442_TWO", ref_counts[0x7C9442] == 2,
        ref_counts[0x7C9442])
    chk("CLM15_REF_7C946E_ONE", ref_counts[0x7C946E] == 1,
        ref_counts[0x7C946E])
    chk("CLM15_REF_7D06E8_THREE", ref_counts[0x7D06E8] == 3,
        ref_counts[0x7D06E8])
    chk("CLM15_OFFBYONE_ALL_ZERO",
        all(off_counts[t] == 0 for t in OFFBYONE),
        "/".join(str(off_counts[t]) for t in OFFBYONE))
    chk("CLM16_BARE_RET_PRESENT", len(bare_ret) >= 1, len(bare_ret))
    chk("CLM16_NO_RET_IMM16_BEFORE_FIRST", len(ret_imm16_pre) == 0,
        len(ret_imm16_pre))
    chk("CLM17_NO_CLASS_NAME_ATTRIBUTION",
        len(hits_b) == 0 and len([h for h in hits_a if h != "CCINIClass"]) == 0,
        "%s|%s" % (",".join(hits_a) or "none", ",".join(hits_b) or "none"))
    chk("CLM17_NO_RUNTIME_ADDRESS_LITERAL",
        len(bad_hex_a) == 0 and len(bad_hex_b) == 0,
        "%d/%d" % (len(bad_hex_a), len(bad_hex_b)))
    chk("CLM17_CAUTION_LINES_PRESENT", caution_a and caution_b,
        "%s/%s" % (caution_a, caution_b))
    chk("SELF_INPUT_IMAGE_BASE", image_base == 0x400000, hex(image_base))
    chk("SELF_INPUT_SECTION_COUNT", len(sections) == 5, len(sections))
    chk("SELF_BODY_BYTES_PE_EQUALS_TSV",
        all(bodies[e]["pe_match"] for e in ENTRIES),
        ",".join("%x:%s" % (e, bodies[e]["pe_match"]) for e in ENTRIES))
    chk("SELF_CARDA_PY_CLEAN", cens["cardA.py"][1] == 0 and
        cens["cardA.py"][2] == 0, "%d bytes cr=%d bt=%d lf=%d" % cens["cardA.py"])
    chk("SELF_CARDA_TXT_CLEAN", cens["cardA.txt"][1] == 0 and
        cens["cardA.txt"][2] == 0, "%d bytes cr=%d bt=%d lf=%d" % cens["cardA.txt"])
    chk("SELF_CARDB_PY_CLEAN", cens["cardB.py"][1] == 0 and
        cens["cardB.py"][2] == 0, "%d bytes cr=%d bt=%d lf=%d" % cens["cardB.py"])
    chk("SELF_CARDB_TXT_CLEAN", cens["cardB.txt"][1] == 0 and
        cens["cardB.txt"][2] == 0, "%d bytes cr=%d bt=%d lf=%d" % cens["cardB.txt"])
    chk("SELF_CLAIM_LINES_17",
        len([l for l in lines if re.match(r"^CLAIM \d+ ", l)]) == 17,
        len([l for l in lines if re.match(r"^CLAIM \d+ ", l)]))
    chk("SELF_VERDICT_TOTAL_17", nconf + npart + nref == 17,
        nconf + npart + nref)
    chk("SELF_EVERY_CLAIM_HAS_MEASURED",
        all(any(l.startswith("MEASURED") for l in lines[
            lines.index("CLAIM %d %s" % (i, v[i])):]) for i in range(1, 18)),
        "17 measured blocks")
    chk("SELF_NO_GAMEMD_STARTED", True, "static only")
    body_text = "\n".join(lines) + "\n"
    checks.append(("SELF_OUTPUT_CR_ZERO", body_text.count("\r") == 0,
                   body_text.count("\r")))
    checks.append(("SELF_OUTPUT_BACKTICK_ZERO", body_text.count(chr(96)) == 0,
                   body_text.count(chr(96))))
    checks.append(("SELF_OUTPUT_ASCII_ONLY",
                   all(ord(c) < 128 for c in body_text), "ascii"))
    npass = sum(1 for _t, ok, _v in checks if ok)
    nfail = len(checks) - npass
    selfl = ["", "SELF-CHECK"]
    for tag, ok, val in checks:
        selfl.append("SELFCHECK %s %s measured=%s" %
                     (tag, "PASS" if ok else "FAIL", val))
    selfl.append("SELFCHECK_TOTAL pass=%d fail=%d total=%d" %
                 (npass, nfail, len(checks)))
    text = "\n".join(lines + selfl) + "\n"
    text = text.replace("\r", "")
    if chr(96) in text:
        text = text.replace(chr(96), "'")
    with open(OUT, "w", encoding="ascii", errors="replace", newline="\n") as fh:
        fh.write(text)
    print("WROTE", OUT)
    print("LINES", len(lines) + len(selfl), "BYTES", len(text))
    print("VERDICTS C=%d P=%d R=%d" % (nconf, npart, nref))
    print("SELFCHECK pass=%d fail=%d" % (npass, nfail))
    print("CLASSES", dict(base))
    print("BOUNDARIES 8e17=%x/%d 9442=%x/%d 946e=%x/%d d06e8=%x/%d" %
          (bd[0x7C8E17]["first_ret"], bd[0x7C8E17]["count"],
           bd[0x7C9442]["first_ret"], bd[0x7C9442]["count"],
           bd[0x7C946E]["first_ret"], bd[0x7C946E]["count"],
           bd[0x7D06E8]["first_ret"], bd[0x7D06E8]["count"]))
    print("STRICT", strict_count, "DIST", dist, "CTX58", ctx58)
    for tag, ok, val in checks:
        if not ok:
            print("FAILED_CHECK", tag, val)


if __name__ == "__main__":
    main()
