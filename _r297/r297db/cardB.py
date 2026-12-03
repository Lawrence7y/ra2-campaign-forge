#!/usr/bin/env python3
"""R297DB cardB: streaming static caller-interface comparison.

Two streaming passes over _r281_lead/insn.tsv; only ~7.3k direct-call hits and
two small function bodies are retained.  detail=True is used only for a 5-byte
capstone self-test, never for bulk .text disassembly.
"""
import hashlib
import os
import re
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OPT_DETAIL

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.join(ROOT, "_r297", "r297db", "cardB.txt")

ALLOC = 0x7C8E17
FREE = 0x7C8B3D
TARGETS = (ALLOC, FREE)
CALL_RE = re.compile(r"^(?:call\s+)?(?:near\s+ptr\s+)?0x([0-9a-fA-F]+)$", re.I)
WRITE_MNEMS = {"mov", "add", "sub", "and", "or", "xor", "inc", "dec",
               "shl", "shr", "neg", "not", "xchg", "bts", "btr", "btc"}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def call_target(mnem, op):
    if mnem.lower() != "call":
        return None
    m = CALL_RE.match(op.strip())
    return int(m.group(1), 16) if m else None


def norm_bytes(s):
    return s.replace(" ", "").strip().lower()


def fmt(addr, raw, mnem, op):
    return "%08x  %-24s %-7s %s" % (addr, raw, mnem, op)


def self_test():
    failures = []

    def check(name, got, want):
        if got != want:
            failures.append("%s: got %r want %r" % (name, got, want))

    check("call_target positive alloc", call_target("call", "0x7c8e17"), ALLOC)
    check("call_target positive free", call_target("call", "0x7c8b3d"), FREE)
    check("call_target negative jmp", call_target("jmp", "0x7c8e17"), None)
    check("call_target negative offset", call_target("call", "[eax+4]"), None)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    ins = list(md.disasm(bytes.fromhex("e800000000"), 0x401000))
    check("capstone detail one instruction", len(ins), 1)
    check("capstone operand parse", call_target(ins[0].mnemonic, ins[0].op_str), 0x401005)
    check("target ordering", [hex(x) for x in TARGETS], ["0x7c8e17", "0x7c8b3d"])
    return failures


def stream_rows():
    with open(TSV, "r", encoding="utf-8", errors="replace") as fh:
        for lineno, raw in enumerate(fh, 1):
            raw = raw.rstrip("\n")
            if not raw:
                continue
            parts = raw.split("\t")
            if len(parts) != 4:
                continue
            try:
                addr = int(parts[0].strip(), 16)
            except ValueError:
                continue
            mnem = parts[2].strip()
            yield lineno, addr, parts[1].strip(), mnem, parts[3].strip()


def main():
    out = []
    def emit(s=""):
        out.append(s)

    sha_tsv = sha256_file(TSV)
    sha_pe = sha256_file(PE)
    emit("R297DB cardB: alloc/free caller-interface comparison")
    emit("corpus=%s" % TSV)
    emit("binary=%s" % PE)
    emit("sha256(insn.tsv)=%s" % sha_tsv)
    emit("sha256(gamemd.exe)=%s" % sha_pe)
    emit("targets: 0x7c8e17=allocator thunk candidate; 0x7c8b3d=destructor/free shell candidate")
    emit()

    failures = self_test()

    calls = []
    bodies = {ALLOC: [], FREE: []}
    body_open = {ALLOC: False, FREE: False}
    total_lines = 0
    call_7c8e18 = 0
    alloc_anchor_hits = []

    host_start = None
    new_host = True

    # Pass 1: stream corpus, keep only direct-call hits and two entry bodies.
    for lineno, addr, raw, mnem, op in stream_rows():
        total_lines += 1
        if new_host:
            host_start = addr
            new_host = False

        tgt = call_target(mnem, op)
        if tgt in TARGETS:
            calls.append((addr, raw, mnem, op, host_start, lineno, tgt))
            if addr in (0x5D8704, 0x5D8172):
                alloc_anchor_hits.append((addr, tgt, host_start))
        elif tgt == 0x7C8E18:
            call_7c8e18 += 1

        for entry in TARGETS:
            if body_open[entry]:
                bodies[entry].append((addr, raw, mnem, op))
                if mnem.lower().startswith("ret"):
                    body_open[entry] = False
            elif addr == entry:
                body_open[entry] = True
                bodies[entry].append((addr, raw, mnem, op))
                if mnem.lower().startswith("ret"):
                    body_open[entry] = False

        if mnem.lower().startswith("ret"):
            new_host = True

    emit("corpus_lines=%d" % total_lines)
    emit("self_test_failures=%d" % len(failures))
    for f in failures:
        emit("SELFTEST_FAIL " + f)
    emit()

    # ---- T1 ----
    emit("== T1 direct call sites ==")
    hosts_by_target = {}
    for t in TARGETS:
        sub = sorted((c for c in calls if c[6] == t), key=lambda c: c[0])
        hosts = sorted(set(c[4] for c in sub))
        hosts_by_target[t] = set(hosts)
        emit("T1 target=0x%06x call_sites=%d unique_hosts=%d" % (t, len(sub), len(hosts)))
        emit("T1 host_starts=" + ",".join("0x%06x" % h for h in hosts))
        for addr, raw, mnem, op, host, lineno, tgt in sub:
            emit("T1 call 0x%06x bytes=%s %s %s host=0x%06x line=%d" %
                 (addr, raw, mnem, op, host, lineno))
        emit()

    inter = sorted(hosts_by_target[ALLOC] & hosts_by_target[FREE])

    # ---- T2 ----
    emit("== T2 host intersection ==")
    emit("T2 intersection_count=%d" % len(inter))
    if not inter:
        emit("T2 zero intersection; no same-host direct-call pairing evidence")
    else:
        pair_by_host = {}
        for h in inter:
            pair = sorted((c for c in calls if c[4] == h), key=lambda c: c[0])
            pair_by_host[h] = pair
            order = " -> ".join("0x%06x@0x%06x" % (c[6], c[0]) for c in pair)
            emit("T2 host=0x%06x pair_calls=%d order=%s" % (h, len(pair), order))

        center_keys = {}
        for h, pair in pair_by_host.items():
            for c in pair:
                center_keys[c[5]] = (h, c[0], c[6])
        rows = list(stream_rows())
        for idx, row in enumerate(rows):
            ln = row[0]
            if ln not in center_keys:
                continue
            h, caddr, tgt = center_keys[ln]
            emit("T2 window host=0x%06x call@0x%06x target=0x%06x" % (h, caddr, tgt))
            for r in rows[max(0, idx-8):idx+9]:
                emit("T2   " + fmt(r[1], r[2], r[3], r[4]))
        emit()

    # ---- T3 ----
    emit("== T3 entry function bodies ==")
    for t in TARGETS:
        body = bodies[t]
        emit("T3 entry=0x%06x body_lines=%d" % (t, len(body)))
        if not body:
            emit("T3   MISSING in TSV")
            emit()
            continue
        for addr, raw, mnem, op in body:
            emit("T3   " + fmt(addr, raw, mnem, op))
        cts = sorted(set(x for x in (call_target(m, o) for _, _, m, o in body) if x is not None))
        emit("T3 direct_call_targets=" + ",".join("0x%06x" % x for x in cts))
        writes = []
        for addr, raw, mnem, op in body:
            m = mnem.lower()
            first = op.split(",", 1)[0].strip()
            is_mem = "[" in first and "]" in first
            if (m in WRITE_MNEMS and is_mem) or (m == "pop" and is_mem):
                writes.append(fmt(addr, raw, mnem, op))
        emit("T3 memory_write_instructions=%d" % len(writes))
        for w in writes:
            emit("T3   " + w)
        pushes = [x for x in body if x[2].lower() == "push"]
        pops = [x for x in body if x[2].lower() == "pop"]
        rets = [x for x in body if x[2].lower().startswith("ret")]
        emit("T3 push_count=%d pop_count=%d ret_count=%d ret_mnemonics=%s" %
             (len(pushes), len(pops), len(rets),
              ",".join(x[2] + " " + x[3] for x in rets)))
        emit("T3 stack_shape: ret_c3=%s ret_imm4=%s ret_imm8=%s" % (
            any(x[2].lower() == "ret" and not x[3].strip() for x in rets),
            any(x[2].lower() == "ret" and x[3].strip().lower() == "4" for x in rets),
            any(x[2].lower() == "ret" and x[3].strip().lower() == "8" for x in rets)))
        emit()

    # ---- T4 ----
    emit("== T4 PE raw byte verification ==")
    pe = pefile.PE(PE, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    secs = [s for s in pe.sections if s.Name.rstrip(b"\x00").decode(errors="replace") == ".text"]
    if not secs:
        raise RuntimeError("no .text section")
    sec = secs[0]
    text_va = image_base + sec.VirtualAddress
    text_bytes = sec.get_data()
    emit("T4 pe_image_base=0x%08x text_rva=0x%08x text_va=0x%08x text_size=%d" %
         (image_base, sec.VirtualAddress, text_va, len(text_bytes)))
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    for t in TARGETS:
        off = t - text_va
        win = text_bytes[off:off + 32]
        emit("T4 entry=0x%06x file_offset_in_text=0x%x hex32=%s" % (t, off, win.hex()))
        cap = []
        for i in md.disasm(win, t):
            cap.append((i.address, i.bytes.hex(), i.mnemonic, i.op_str))
            if len(cap) >= 8:
                break
        for c in cap:
            emit("T4   capstone %08x %-24s %-7s %s" % c)
        first6 = bodies[t][:6]
        emit("T4   TSV first6_count=%d capstone_count=%d" % (len(first6), len(cap)))
        for idx, (addr, raw, mnem, op) in enumerate(first6):
            if idx < len(cap) and addr == cap[idx][0] and norm_bytes(raw) == cap[idx][1] and mnem == cap[idx][2] and norm_bytes(op) == norm_bytes(cap[idx][3]):
                emit("T4   MATCH idx=%d %s" % (idx, fmt(addr, raw, mnem, op)))
            else:
                emit("T4   DIFF idx=%d tsv=%s cap=%s" %
                     (idx, fmt(addr, raw, mnem, op), cap[idx] if idx < len(cap) else "MISSING"))
        emit()

    # ---- T5 ----
    emit("== T5 verdict ==")
    seq_by_host = {}
    for c in calls:
        if c[6] in TARGETS:
            seq_by_host.setdefault(c[4], []).append(c)
    ordered_pairs = 0
    reverse_pairs = 0
    alloc_first_hosts = []
    for h in inter:
        seq = sorted(seq_by_host.get(h, []), key=lambda c: c[0])
        kinds = [c[6] for c in seq]
        if ALLOC in kinds and FREE in kinds:
            if kinds.index(ALLOC) < kinds.index(FREE):
                ordered_pairs += 1
                alloc_first_hosts.append(h)
            else:
                reverse_pairs += 1
    emit("T5 ordered_alloc_then_free_hosts=%d reverse_or_mixed_hosts=%d" % (ordered_pairs, reverse_pairs))
    emit("T5 alloc_first_host_sample=" + ",".join("0x%06x" % h for h in alloc_first_hosts[:20]))
    emit("T5 verdict=%s intersection_count=%d ordered_alloc_then_free=%d" % ("H1" if ordered_pairs else "H2", len(inter), ordered_pairs))
    emit("T5 note=static direct-call host separation only; no runtime object lifetime claim")
    emit("T5 control_positive=alloc_anchor_0x5d8704_or_0x5d8172_hits=%d" % len(alloc_anchor_hits))
    for addr, tgt, host in alloc_anchor_hits:
        emit("T5   anchor call@0x%06x target=0x%06x host=0x%06x" % (addr, tgt, host))
    emit("T5 control_negative=call_0x7c8e18_hits=%d" % call_7c8e18)
    emit("T5 self_test_failures=%d" % len(failures))
    emit("T5 sha256_insn=%s" % sha_tsv)
    emit("T5 sha256_pe=%s" % sha_pe)

    with open(OUT, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")
    print("WROTE", OUT, "lines", len(out))
    print("SUMMARY", "calls_alloc=%d" % len([c for c in calls if c[6] == ALLOC]),
          "calls_free=%d" % len([c for c in calls if c[6] == FREE]),
          "hosts_alloc=%d" % len(hosts_by_target[ALLOC]),
          "hosts_free=%d" % len(hosts_by_target[FREE]),
          "intersection=%d" % len(inter),
          "selftest_failures=%d" % len(failures))


if __name__ == "__main__":
    sys.exit(main())
