#!/usr/bin/env python3
"""R295 round3 card A: origin of the 0x7ee350 vptr used at 0x7ac571.
Single-pass corpus forensics; no capstone detail=True, no binary execution.
"""
import os
import sys
import re
import bisect
from collections import deque
import hashlib
import struct
from array import array

ROOT = "/home/t628/projects/ra2-campaign-forge"
CORPUS = os.path.join(ROOT, "_r281_lead/insn.tsv")
PEFILE = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r295/round3/a")

EXP_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_CO_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_LINES = 1392706

CONST = 0x7ee350
STORE_VA = 0x5c1530
CALL_VA = 0x7ac571
INIT_VA = 0x5c1470
FAKE_VA = 0x12345678
FAKE_VT = 0x7ee354
RET_BYTES = {"c3", "5bc3", "5fc3", "c9c3"}
REG_RE = re.compile(r"^(eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp|al|bl|cl|dl)$", re.I)
ESI_WR_MN = {"mov", "lea", "xchg", "pop", "and", "or", "xor"}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_line(raw):
    s = raw.rstrip("\r\n")
    parts = s.split("\t")
    if len(parts) < 4:
        parts = re.split(r"\s+", s, 3)
    if len(parts) < 4:
        return None
    va = int(parts[0].strip().lower().replace("0x", ""), 16)
    hx = parts[1].strip().lower().replace(" ", "").replace("0x", "")
    hx = re.sub(r"[^0-9a-f]", "", hx)
    return va, hx, parts[2].strip(), parts[3].strip(), s


def classify(va, hx, mn, ops):
    """Return (class, target) for mov* lines whose operands contain 0x7ee350."""
    op1 = ops.split(",", 1)[0].strip()
    if mn.startswith("push"):
        return "push", ""
    if mn.startswith("cmp") or mn.startswith("test"):
        return "compare", ""
    if "[" in op1 and "]" in op1:
        m = re.search(r"\[([^\]]*)\]", op1)
        return "immediate_store_to_memory", (m.group(1).strip() if m else op1)
    if REG_RE.match(op1):
        return "register_load", op1
    return "other", op1


def is_cc_pad(hx):
    return len(hx) >= 2 and len(hx) % 2 == 0 and hx == "cc" * (len(hx) // 2)


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    print("=== R295 round3 card A : static evidence ===")
    pe_sha = sha256_file(PEFILE)
    co_sha = sha256_file(CORPUS)
    print("PE path:", PEFILE)
    print("PE sha256:", pe_sha, "expected:", EXP_PE_SHA,
          "MATCH" if pe_sha == EXP_PE_SHA else "MISMATCH")
    print("CORPUS path:", CORPUS)
    print("CORPUS sha256:", co_sha, "expected:", EXP_CO_SHA,
          "MATCH" if co_sha == EXP_CO_SHA else "MISMATCH")

    vas = array("I")
    lines_by_va = {}
    mov_const = []          # (lineno, va, hx, mn, ops, raw, cls, target)
    all_const = []          # (lineno, va, hx, mn, ops, raw) any mnemonic
    fake_vt_stores = 0
    store_hits = []         # (lineno, va, hx, mn, ops, raw, target, ret_snapshot, cc_snapshot)
    call_snapshot = None
    ring = deque(maxlen=81)  # 80 preceding lines + the call line itself
    edges = {}              # target VA -> list of (caller VA, hx, lineno)
    last_ret = None
    last_cc = None
    malformed = 0
    lineno = 0

    with open(CORPUS, "r", encoding="utf-8", errors="replace") as f:
        for lineno, raw in enumerate(f, 1):
            p = parse_line(raw)
            if p is None:
                malformed += 1
                continue
            va, hx, mn, ops, s = p
            vas.append(va)
            if va not in lines_by_va:
                lines_by_va[va] = (lineno, hx, mn, ops, s)

            # function-boundary trackers (state BEFORE this line is used)
            if hx in RET_BYTES:
                last_ret = (lineno, va, hx)
            if is_cc_pad(hx):
                last_cc = (lineno, va, hx)

            if "0x%x" % CONST in ops.lower():
                all_const.append((lineno, va, hx, mn, ops, s))
                if mn.lower().startswith("mov"):
                    cls, target = classify(va, hx, mn, ops)
                    rec = (lineno, va, hx, mn, ops, s, cls, target)
                    mov_const.append(rec)
                    if cls == "immediate_store_to_memory":
                        store_hits.append(rec + (last_ret, last_cc))
            if "0x%x" % FAKE_VT in ops.lower() and mn.lower().startswith("mov"):
                cls, _ = classify(va, hx, mn, ops)
                if cls == "immediate_store_to_memory":
                    fake_vt_stores += 1

            if mn.lower() in ("call", "jmp") and hx[:2] in ("e8", "e9") and len(hx) >= 10:
                try:
                    rel = int.from_bytes(bytes.fromhex(hx[2:10]), "little", signed=True)
                except ValueError:
                    rel = None
                if rel is not None:
                    tgt = (va + 5 + rel) & 0xffffffff
                    edges.setdefault(tgt, []).append((va, hx, lineno))

            ring.append((lineno, va, hx, mn, ops, s))
            if va == CALL_VA:
                call_snapshot = (last_ret, last_cc, lineno, hx, mn, ops, s)
                call_ring = list(ring)
                window = call_ring[:-1]  # 80 lines strictly before the call

    nlines = lineno
    print("CORPUS line count: %d (expected %d) %s" %
          (nlines, EXP_LINES, "MATCH" if nlines == EXP_LINES else "MISMATCH"))
    print("Malformed/unparsed lines:", malformed)
    print("Distinct VAs indexed:", len(lines_by_va))

    sorted_ok = all(vas[i] <= vas[i + 1] for i in range(len(vas) - 1))
    va_index = vas if sorted_ok else array("I", sorted(vas))
    print("Corpus VA order nondecreasing:", sorted_ok)

    def va_exists(v):
        i = bisect.bisect_left(va_index, v)
        return i < len(va_index) and va_index[i] == v

    print("\n=== STEP 2: all mov* lines with operand literal 0x%x ===" % CONST)
    classes = {}
    for rec in mov_const:
        classes[rec[6]] = classes.get(rec[6], 0) + 1
    print("mov* literal-line count:", len(mov_const))
    print("Class counts:", dict(sorted(classes.items())))
    print("All-mnemonic literal-line count (supplementary):", len(all_const))
    sup = {}
    for rec in all_const:
        k = rec[3]
        sup[k] = sup.get(k, 0) + 1
    print("All-mnemonic breakdown:", dict(sorted(sup.items())))
    for rec in mov_const:
        ln, va, hx, mn, ops, raw, cls, target = rec
        print("L=%d VA=0x%x bytes=%s mn=%s class=%s target=[%s] :: %s" %
              (ln, va, hx, mn, cls, target, raw))

    print("\n=== STEP 3: enclosing function for each immediate store to memory ===")
    print("Rule: nearest preceding corpus line whose byte string is exactly one of "
          "{c3, 5b c3, 5f c3, c9 c3} is the retired boundary; the following line is "
          "the function start. Nearest preceding line whose bytes are only 0xcc "
          "repeated is reported as int3 padding.")
    for rec in store_hits:
        ln, va, hx, mn, ops, raw, cls, target, ret, cc = rec
        print("STORE L=%d VA=0x%x bytes=%s slot/target=[%s] %s" % (ln, va, hx, target, raw))
        if ret:
            start_line = ret[0] + 1
            start_va = vas[start_line - 1] if 0 < start_line <= len(vas) else -1
            print("  preceding ret boundary: L=%d VA=0x%x bytes=%s -> function start "
                  "L=%d VA=0x%x" % (ret[0], ret[1], ret[2], start_line, start_va))
        else:
            print("  preceding ret boundary: NONE (start of corpus)")
        if cc:
            print("  preceding int3 padding: L=%d VA=0x%x bytes=%s" % (cc[0], cc[1], cc[2]))
        else:
            print("  preceding int3 padding: NONE")

    print("\n=== STEP 4: 80-line window ending at VA 0x%x ===" % CALL_VA)
    if call_snapshot is None:
        print("CALL SITE NOT FOUND")
    else:
        ret, cc, cln, chx, cmn, cops, craw = call_snapshot
        print("call line: L=%d %s" % (cln, craw))
        if ret:
            start_line = ret[0] + 1
            start_va = vas[start_line - 1] if 0 < start_line <= len(vas) else -1
            print("caller function ret boundary: L=%d VA=0x%x bytes=%s -> function start "
                  "L=%d VA=0x%x" % (ret[0], ret[1], ret[2], start_line, start_va))
        else:
            start_va, start_line = -1, -1
            print("caller function ret boundary: NONE")
        if cc:
            print("caller function preceding int3 padding: L=%d VA=0x%x bytes=%s" %
                  (cc[0], cc[1], cc[2]))
        else:
            print("caller function preceding int3 padding: NONE")
        print("--- window (%d lines) ---" % len(window))
        for w in window:
            print("L=%d VA=0x%x %s" % (w[0], w[1], w[5]))
        print("--- end window ---")

        esi_write = None
        for w in reversed(list(window)):
            if w[0] >= cln:
                continue
            mn = w[3].lower()
            if mn in ESI_WR_MN:
                operands = [o.strip() for o in w[4].split(",")]
                hit = None
                if mn == "xchg":
                    if "esi" in operands:
                        hit = operands[0] if operands[1] == "esi" else operands[1]
                elif operands and operands[0] == "esi":
                    hit = operands[1] if len(operands) > 1 else ""
                if hit is not None:
                    esi_write = (w, hit)
                    break
        if esi_write:
            w, src = esi_write
            print("most recent esi write before call: L=%d VA=0x%x mn=%s operands=%s "
                  "source=[%s] :: %s" % (w[0], w[1], w[3], w[4], src, w[5]))
        else:
            print("most recent esi write before call: NONE in window")

        n_lit = sum(1 for w in window if ("0x%x" % CONST) in w[4].lower())
        print("window literal 0x%x occurrences: %d" % (CONST, n_lit))
        init_entries = {INIT_VA}
        for rec in store_hits:
            ret = rec[8]
            if ret and ret[0] + 1 <= len(vas):
                init_entries.add(vas[ret[0]])
        e8_hits = []
        for w in window:
            hx = w[2]
            if hx[:2] != "e8" or len(hx) < 10:
                continue
            try:
                rel = int.from_bytes(bytes.fromhex(hx[2:10]), "little", signed=True)
            except ValueError:
                continue
            tgt = (w[1] + 5 + rel) & 0xffffffff
            if tgt in init_entries or tgt == INIT_VA:
                e8_hits.append((w[0], w[1], hx, tgt))
        print("window direct E8 calls to initializer entries %s: %d" %
              (sorted("0x%x" % v for v in init_entries), len(e8_hits)))
        for h in e8_hits:
            print("  E8 L=%d VA=0x%x bytes=%s target=0x%x" % h)

    print("\n=== STEP 5: direct E8/E9 edges ===")
    def print_edges(target, label):
        es = edges.get(target, [])
        print("%s: target=0x%x direct E8/E9 edge count=%d target_in_corpus=%s" %
              (label, target, len(es), va_exists(target)))
        for va, hx, ln in es:
            print("  caller VA=0x%x bytes=%s L=%d (target 0x%x %s)" %
                  (va, hx, ln, target, "FOUND" if va_exists(target) else "NOT-IN-CORPUS"))
        return es

    init_edges = print_edges(INIT_VA, "edges into initializer 0x%x" % INIT_VA)
    if call_snapshot and call_snapshot[0]:
        sline = call_snapshot[0][0] + 1
        caller_start = vas[sline - 1] if 0 < sline <= len(vas) else -1
    else:
        caller_start = -1
    call_edges = print_edges(caller_start, "edges into caller function 0x%x" % caller_start)
    init_callers = set(v for v, _, _ in init_edges)
    call_callers = set(v for v, _, _ in call_edges)
    common = sorted(init_callers & call_callers)
    print("common direct callers of both functions: %d %s" %
          (len(common), ["0x%x" % v for v in common]))
    print("E8/E9 decoded edge records total: %d distinct targets: %d" %
          (sum(len(v) for v in edges.values()), len(edges)))

    print("\n=== STEP 6: controls ===")
    ctrl = {}
    hit = lines_by_va.get(STORE_VA)
    ok = (hit is not None and hit[1] == "c70650e37e00")
    ctrl["positive_store"] = ok
    print("POS-C1 store VA 0x%x bytes c70650e37e00: %s (found=%s bytes=%s)" %
          (STORE_VA, "PASS" if ok else "FAIL", hit is not None,
           hit[1] if hit else "N/A"))
    hitc = lines_by_va.get(CALL_VA)
    okc = (hitc is not None and hitc[1] == "ff16" and
           hitc[3].replace(" ", "").lower() == "dwordptr[esi]")
    ctrl["positive_call"] = okc
    print("POS-C2 call VA 0x%x bytes ff16 operand dword ptr [esi]: %s (found=%s "
          "bytes=%s operand=%s)" % (CALL_VA, "PASS" if okc else "FAIL",
          hitc is not None, hitc[1] if hitc else "N/A", hitc[3] if hitc else "N/A"))
    fake_lines = sum(1 for v in vas if v == FAKE_VA)
    with open(PEFILE, "rb") as f:
        pdata = f.read()
    pat = struct.pack("<I", FAKE_VA)
    aligned_hits = sum(1 for off in range(0, len(pdata) - 3, 4) if pdata[off:off + 4] == pat)
    unaligned_hits = sum(1 for off in range(0, len(pdata) - 3) if pdata[off:off + 4] == pat)
    okf = (fake_lines == 0 and aligned_hits == 0)
    ctrl["negative_va"] = okf
    print("NEG-C1 fabricated VA 0x%x: corpus lines=%d aligned PE LE dword hits=%d "
          "(all-offset hits=%d): %s" % (FAKE_VA, fake_lines, aligned_hits,
          unaligned_hits, "PASS" if okf else "FAIL"))
    ctrl["negative_vt"] = (fake_vt_stores == 0)
    print("NEG-C2 fabricated vtable 0x%x immediate-store lines=%d: %s" %
          (FAKE_VT, fake_vt_stores, "PASS" if ctrl["negative_vt"] else "FAIL"))
    ctrl["sha_pe"] = pe_sha == EXP_PE_SHA
    ctrl["sha_corpus"] = co_sha == EXP_CO_SHA
    ctrl["line_count"] = nlines == EXP_LINES
    print("SHA/line-count controls: PE=%s CORPUS=%s LINES=%s" %
          ("PASS" if ctrl["sha_pe"] else "FAIL",
           "PASS" if ctrl["sha_corpus"] else "FAIL",
           "PASS" if ctrl["line_count"] else "FAIL"))

    print("\n=== VERDICT ===")
    stores = [r for r in store_hits]
    print("immediate stores of 0x%x to memory: %d" % (CONST, len(stores)))
    print("direct callers of initializer: %d; direct callers of 0x7ac571 function: %d; "
          "common: %d" % (len(init_callers), len(call_callers), len(common)))
    print("window esi write: %s" % ("yes" if esi_write else "no"))
    if len(stores) == 1 and len(common) > 0:
        verdict = "H1"
        reason = ("sole immediate store plus a shared direct-caller path makes the same "
                  "object plausible")
    else:
        verdict = "H2"
        reason = ("no sole-store/shared-caller combination: the object at 0x7ac571 must "
                  "originate from a distinct store or another propagation path")
    print("Verdict: %s (%s)" % (verdict, reason))
    print("DONE-A %s" % verdict)
    return 0 if all(ctrl.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
