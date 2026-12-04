#!/usr/bin/env python3
"""R297T Card A: one-pass static indirect-reference evidence for 12 vptr-store bodies.

Reads insn.tsv once in streaming mode plus bounded PE reads; writes result.txt.
No dynamic execution, no full detail disassembly, no runtime inference.
"""
from __future__ import annotations

import hashlib
import os
import re
import sys
import time
from collections import Counter, OrderedDict, defaultdict

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
OUTDIR = BASE + "/_r297/indirect"
RESULT = OUTDIR + "/result.txt"

EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000

BODIES = [
    "49db6a", "5a6502", "5a82d2", "6263cd", "626791", "626998",
    "626aac", "626c5e", "626d97", "627017", "62716a", "697097",
]
FAKES = [
    "49db6b", "5a6503", "5a82d3", "6263ce", "626792", "626999",
    "626aad", "626c5f", "626d98", "627018", "62716b", "697098",
]
ANCHORS = [
    "49df1d", "49e134", "5a65ba", "5a8376", "626423", "6267f8",
    "6269e4", "626b06", "626caa", "626de6", "62706d", "62719f", "697355",
]
EXACT_E8_POS = "7c8e17"
EXACT_E8_FAKE = "7c8e18"
VTABLE_HEAD = "7e5bc4"
VTABLE_FAKE = "7e5bc5"
INDIRECT_TARGET = "7e127c"


def token_re(hexaddr: str) -> re.Pattern:
    """Exact hex token with boundaries, tolerating optional 0x prefix."""
    return re.compile(r"(?<![0-9a-fA-F])(?:0x)?" + hexaddr + r"(?![0-9a-fA-F])", re.I)


WATCH = {a: token_re(a) for a in BODIES + FAKES + [VTABLE_HEAD, VTABLE_FAKE, INDIRECT_TARGET]}
E8_POS_INT = int(EXACT_E8_POS, 16)
E8_FAKE_INT = int(EXACT_E8_FAKE, 16)


def file_digest(path: str) -> dict:
    h = hashlib.sha256()
    size = lf = cr = 0
    with open(path, "rb") as f:
        while True:
            block = f.read(1 << 20)
            if not block:
                break
            h.update(block)
            size += len(block)
            lf += block.count(b"\n")
            cr += block.count(b"\r")
    return {"sha256": h.hexdigest(), "bytes": size, "LF": lf, "CR": cr}


def categorize(mnemonic: str, operand: str, address_hex: str, raw_bytes: str, hit: str) -> str:
    m = mnemonic.lower()
    o = operand.strip().lower()
    if m.startswith("call"):
        return "call"
    if m.startswith("jmp"):
        return "jmp"
    if m in {"je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle",
             "jo", "jno", "js", "jns", "jc", "jnc", "jp", "jnp", "jcxz", "jecxz", "jrcxz", "loop", "loope", "loopne"}:
        return "branch"
    if m.startswith("push"):
        return "push"
    if m.startswith("mov"):
        return "mov"
    if m in {"nop", "ret", "add", "sub", "cmp", "test", "and", "or", "xor", "inc", "dec",
             "lea", "pop", "imul", "mul", "idiv", "div", "neg", "not", "shl", "shr", "sar", "rol", "ror"}:
        return "other"
    if o == "":
        return "reg"
    if o.startswith("dword ptr") or o.startswith("word ptr") or o.startswith("byte ptr") or o.startswith("["):
        return "mem"
    if re.match(r"^-?(0x[0-9a-f]+|[0-9]+)$", o):
        return "imm"
    if "ptr" in o:
        return "indirect"
    return "other"


def compute_e8_target(address_hex: str, raw_bytes: str) -> int | None:
    b = raw_bytes.strip().lower()
    if len(b) < 10 or not b.startswith("e8"):
        return None
    try:
        disp = int.from_bytes(bytes.fromhex(b[2:10]), "little")
    except ValueError:
        return None
    return (int(address_hex, 16) + len(b) // 2 + disp) & 0xFFFFFFFF


def rva_to_raw(pe_data: bytes, rva: int) -> int | None:
    import struct
    if len(pe_data) < 0x40 or pe_data[:2] != b"MZ":
        return None
    pe_off = struct.unpack_from("<I", pe_data, 0x3C)[0]
    if pe_off + 24 > len(pe_data) or pe_data[pe_off:pe_off + 4] != b"PE\0\0":
        return None
    nsec = struct.unpack_from("<H", pe_data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", pe_data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_size
    for i in range(nsec):
        o = sec_off + i * 40
        if o + 40 > len(pe_data):
            break
        vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", pe_data, o + 8)
        span = max(vsize, rsize)
        if vaddr <= rva < vaddr + span:
            delta = rva - vaddr
            if delta >= rsize:
                return None  # virtual-only tail, no bounded file bytes available
            return raddr + delta
    return None


def scan_tsv():
    hits = defaultdict(list)
    rows_at = {}
    e8_targets = Counter()
    indirect_total = 0
    indirect_first = []
    rows = 0
    malformed = 0
    with open(TSV, "r", encoding="utf-8", errors="replace") as f:
        for lineno, line in enumerate(f, 1):
            rows = lineno
            line = line.rstrip("\n")
            parts = line.split("\t")
            if len(parts) < 4:
                malformed += 1
                continue
            addr, raw, mnemonic, operand = parts[0], parts[1], parts[2], "\t".join(parts[3:])
            key = addr.lower()
            if key in watch_rows:
                watch_rows[key].append((lineno, addr, raw, mnemonic, operand))
            mlow = mnemonic.lower()
            olow = operand.strip().lower()
            if mlow.startswith("call") or mlow.startswith("jmp"):
                if olow.startswith("dword ptr"):
                    indirect_total += 1
                    if len(indirect_first) < 10:
                        indirect_first.append((lineno, addr, raw, mnemonic, operand))
            tgt = compute_e8_target(addr, raw)
            if tgt is not None:
                e8_targets[tgt] += 1
            for name, pat in WATCH.items():
                if pat.search(operand):
                    cat = categorize(mnemonic, operand, addr, raw, name)
                    hits[name].append((lineno, addr, raw, mnemonic, operand, cat))
    return {
        "rows": rows, "malformed": malformed, "hits": hits, "rows_at": watch_rows,
        "e8_targets": e8_targets, "indirect_total": indirect_total,
        "indirect_first": indirect_first,
    }


watch_rows = defaultdict(list)
for _a in BODIES + FAKES + ANCHORS:
    watch_rows[_a]


def main():
    started = time.time()
    os.makedirs(OUTDIR, exist_ok=True)
    tsv_meta = file_digest(TSV)
    pe_meta = file_digest(PE)
    with open(PE, "rb") as f:
        pe_data = f.read()

    d = scan_tsv()
    hits = d["hits"]
    rows_at = d["rows_at"]
    e8_targets = d["e8_targets"]

    out = []
    w = out.append
    w("R297T CARD A - INDIRECT/OPERAND-TEXT EVIDENCE FOR 12 VPTR-STORE BODIES")
    w("Static decoded evidence only. No runtime identity, heap state, allocation success, or dynamic target inference.")
    w("")

    w("=== 1. CORPUS METADATA ===")
    for name, meta, exp in (("TSV", tsv_meta, EXPECTED_TSV_SHA), ("PE", pe_meta, EXPECTED_PE_SHA)):
        w(f"{name} path: {TSV if name == 'TSV' else PE}")
        w(f"{name} sha256: {meta['sha256']} expected {exp} match={meta['sha256'] == exp}")
        w(f"{name} bytes: {meta['bytes']} LF: {meta['LF']} CR: {meta['CR']}")
    w(f"TSV decoded rows (LF-delimited): {d['rows']} expected 1392706 match={d['rows'] == 1392706}")
    w(f"TSV malformed rows (<4 tab fields): {d['malformed']}")
    w("")

    w("=== 2. BODY ENTRY AND ANCHOR VERIFICATION ===")
    w("-- 12 body entries: exact row present in TSV --")
    for a in BODIES:
        r = rows_at.get(a, [])
        w(f"body {a}: rows={len(r)} first={r[0] if r else 'NONE'}")
    w("-- 13 store anchors: exact row must be a mov storing 0x7e5bc4, inside one of the 12 bodies --")
    anchor_ok = []
    for a in ANCHORS:
        r = rows_at.get(a, [])
        ok = bool(r) and r[0][3].lower().startswith("mov") and re.search(r"0x7e5bc4(?![0-9a-fA-F])", r[0][4], re.I) is not None
        va = int(a, 16)
        containing = [b for b in BODIES if int(b, 16) <= va]
        owner = max(containing, key=lambda b: int(b, 16)) if containing else "NONE"
        if r and r[0][0] and False:
            pass
        anchor_ok.append(ok)
        w(f"anchor {a}: rows={len(r)} row={r[0] if r else 'NONE'} store_ok={ok} nearest_preceding_body={owner}")
    w(f"anchors_total={len(ANCHORS)} anchors_ok={sum(anchor_ok)}")
    w("")

    w("=== 3. HITS AND PER-ENTRY CENSUS ===")
    w("-- all exact-token operand hits for the 12 body entries --")
    for a in BODIES:
        hl = hits.get(a, [])
        w(f"[{a}] exact-token operand hits={len(hl)}")
        for lineno, addr, raw, mnemonic, operand, cat in hl:
            w(f"  line={lineno} addr={addr} bytes={raw} mnemonic={mnemonic} operands={operand} category={cat}")
    w("-- census: body entries and fake plus-one entries --")
    w("entry\te8_call_exact\top_call\top_jmp\top_branch\tind_call\tind_jmp\ttotal_op_hits")
    for a in BODIES + FAKES:
        hl = hits.get(a, [])
        cats = Counter(x[5] for x in hl)
        # Exact E8 computed-target calls to this entry, from the single scanned E8 census.
        ec = e8_targets.get(int(a, 16), 0)
        w(f"{a}\t{ec}\t{cats['call']}\t{cats['jmp']}\t{cats['branch']}\t"
          f"{cats['indirect_call']}\t{cats['indirect_jmp']}\t{len(hl)}")
    w("")

    w("=== 4. GLOBAL INDIRECT-ROW CENSUS ===")
    w(f"rows with mnemonic starting call/jmp and operand starting 'dword ptr': {d['indirect_total']}")
    if d["indirect_first"]:
        w("first ten such rows:")
        for lineno, addr, raw, mnemonic, operand in d["indirect_first"]:
            w(f"  line={lineno} addr={addr} bytes={raw} mnemonic={mnemonic} operands={operand}")
        w("indirect-row positive control: PRESENT")
    else:
        w("first ten such rows: none")
        w("indirect-row positive control: corpus provides no indirect-row positive control")
    ih = hits.get(INDIRECT_TARGET, [])
    w(f"operand-only text hits for known indirect target 0x{INDIRECT_TARGET}: {len(ih)}")
    for r in ih:
        w(f"  line={r[0]} addr={r[1]} bytes={r[2]} mnemonic={r[3]} operands={r[4]} category={r[5]}")
    w("")

    w("=== 5. POSITIVE AND NEGATIVE CONTROLS ===")
    e8p = e8_targets.get(E8_POS_INT, 0)
    e8f = e8_targets.get(E8_FAKE_INT, 0)
    w(f"E8 exact-target calls to 0x{EXACT_E8_POS}: {e8p} (expected >=2832) pass={e8p >= 2832}")
    w(f"E8 exact-target calls to fake 0x{EXACT_E8_FAKE}: {e8f} (expected 0) pass={e8f == 0}")
    vh = len(hits.get(VTABLE_HEAD, []))
    vf = len(hits.get(VTABLE_FAKE, []))
    w(f"operand-text hits for 0x{VTABLE_HEAD}: {vh} (expected 13) pass={vh == 13}")
    w(f"operand-text hits for fake 0x{VTABLE_FAKE}: {vf} (expected 0) pass={vf == 0}")
    fake_total = sum(len(hits.get(f, [])) for f in FAKES)
    w(f"fake plus-one entries total operand-text/call/jmp hits: {fake_total} (expected 0) pass={fake_total == 0}")
    w("")

    w("=== 6. PE BYTE VERIFICATION (BOUNDED READS) ===")
    w("Note: plus-one byte differs only where the next byte differs from the entry byte;")
    w("11 NOP-padded entries begin with repeated 0x90, so their plus-one byte is also 0x90.")
    w("entry\tpe_byte_at_entry\tpe_byte_at_entry_plus_10\tplus_one_pe_byte\tplus_one_differs\tpe_matches_tsv")
    for a in BODIES:
        va = int(a, 16)
        r = rows_at.get(a, [])
        tsv_bytes = r[0][2] if r else ""
        off = rva_to_raw(pe_data, va - IMAGE_BASE)
        off1 = rva_to_raw(pe_data, va + 1 - IMAGE_BASE)
        peb = pe_data[off:off + max(1, len(tsv_bytes) // 2)] if off is not None else b""
        pe_hex = peb.hex()
        plus = pe_data[off1] if off1 is not None else -1
        first = pe_data[off] if off is not None else -1
        differs = plus != first
        match = bool(pe_hex) and pe_hex == tsv_bytes.lower()
        plus10 = pe_data[off + 10] if off is not None and off + 10 < len(pe_data) else -1
        w(f"{a}\t{first:02x}\t{plus10:02x}\t{plus:02x}\t{differs}\t{match}")
    w("")

    w("=== 7. VERDICT INPUTS ===")
    h1_terms = []
    total_branch = 0
    for a in BODIES:
        hl = hits.get(a, [])
        cats = Counter(x[5] for x in hl)
        total_branch += cats["branch"]
        ec = e8_targets.get(int(a, 16), 0)
        if ec or cats["call"] or cats["jmp"] or cats["indirect_call"] or cats["indirect_jmp"]:
            h1_terms.append(a)
    w(f"body entries with call/jmp/indirect evidence: {h1_terms if h1_terms else 'NONE'}")
    w(f"total operand-text branch hits across 12 bodies: {total_branch}")
    w(f"branch hits are reported separately and are not counted as calls")
    controls_ok = (e8p >= 2832 and e8f == 0 and vh == 13 and vf == 0 and fake_total == 0
                   and all(x is True for x in anchor_ok) and d['rows'] == 1392706
                   and tsv_meta['sha256'] == EXPECTED_TSV_SHA and pe_meta['sha256'] == EXPECTED_PE_SHA)
    w(f"controls_ok={controls_ok}")
    if h1_terms:
        w("verdict_input=H1")
    elif controls_ok:
        w("verdict_input=H2")
    else:
        w("verdict_input=INCONCLUSIVE_CONTROLS_FAILED")
    w(f"elapsed_seconds={time.time() - started:.3f}")

    text = "\n".join(out) + "\n"
    with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)

    rh = hashlib.sha256(text.encode("utf-8")).hexdigest()
    rlf = text.count("\n")
    rcr = text.count("\r")
    rbt = text.count("`")
    with open(RESULT, "a", encoding="utf-8", newline="\n") as f:
        f.write(f"RESULT_SHA256 {rh} LF {rlf} CR {rcr} BACKTICKS {rbt}\n")
    print(f"WROTE {RESULT} sha256={rh} LF={rlf} CR={rcr} backticks={rbt} rows={d['rows']} elapsed={time.time()-started:.3f}s")


if __name__ == "__main__":
    main()
