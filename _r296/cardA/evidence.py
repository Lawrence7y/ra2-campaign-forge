#!/usr/bin/env python3
"""R296 Card A evidence collector.

Single streaming pass over insn.tsv. A rolling decoded-row buffer supplies the
16 rows before each target; the following 8 decoded rows are captured after it.
Each captured window is then indexed by instruction address for derivation.
PE bytes are read with bounded seeks. All emitted lines are hashed in order.
"""
import hashlib
from collections import deque
from pathlib import Path

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
TSV = ROOT / "_r281_lead/insn.tsv"
PE = ROOT / "ra2bench/gamemd.exe"
OUT = ROOT / "_r296/cardA/result.txt"

TARGETS = [0x7C9473, 0x7D0F9A, 0x7D339B]
NEGATIVES = [0x7C9474, 0x7D0F9B]
EXPECTED_TSV_SHA256 = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_TSV_ROWS = 1392706
EXPECTED_PE_SHA256 = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000
GLOBAL = 0x87C584
N_BACK = 16
N_FWD = 8


class Row:
    __slots__ = ("seq", "addr", "raw", "hexb", "mnem", "ops")

    def __init__(self, seq, parts):
        self.seq = seq
        self.addr = int(parts[0], 16)
        self.raw = "\t".join(parts)
        self.hexb = parts[1].lower()
        self.mnem = parts[2].lower()
        self.ops = parts[3] if len(parts) > 3 else ""


def parse_hex(raw):
    return bytes.fromhex(raw)


def is_mem(token):
    t = token.strip().lower()
    return ("ptr [" in t) or t.startswith("[")


def token_kind(token):
    return "memory-derived" if is_mem(token) else "register-derived"


def split_ops(ops):
    return [x.strip() for x in ops.split(",")] if ops else []


def first_cond_jump(window, site_addr):
    seen = False
    for r in window:
        if r.addr == site_addr:
            seen = True
            continue
        if not seen or r.addr < site_addr:
            continue
        if r.mnem.startswith("j") and r.mnem != "jmp":
            return r
    return None


def call_targets(window):
    out = []
    for r in window:
        if r.mnem == "call" and r.ops.lower().startswith("0x"):
            out.append(r.ops.strip())
    return out


def pe_window(pe_path, rva, size=16):
    off = rva - IMAGE_BASE
    if off < 0:
        raise ValueError(f"RVA below image base: {hex(rva)}")
    with pe_path.open("rb") as f:
        f.seek(off)
        data = f.read(size)
    if len(data) != size:
        raise IOError(f"short PE read at {hex(rva)}")
    return data


def main():
    lines = []

    def emit(line=""):
        lines.append(str(line))

    emit("R296_CARD_A_EVIDENCE_VERSION=2")
    emit(f"TSV_PATH={TSV}")
    emit(f"PE_PATH={PE}")
    emit(f"GLOBAL=0x{GLOBAL:08x}")

    # One pass: hash corpus, count rows, keep rolling last-N decoded rows,
    # and capture exact global references plus bounded windows at target sites.
    h_tsv = hashlib.sha256()
    prev = deque(maxlen=N_BACK)
    captures = {a: {"before": [], "site": None, "after": []} for a in TARGETS}
    global_refs = []
    row_count = 0
    with TSV.open("rb") as f:
        for raw in f:
            row_count += 1
            h_tsv.update(raw)
            try:
                text = raw.decode("utf-8").rstrip("\r\n")
            except UnicodeDecodeError:
                text = raw.decode("latin-1").rstrip("\r\n")
            parts = text.split("\t")
            if len(parts) < 3:
                continue
            try:
                row = Row(row_count, parts)
            except ValueError:
                continue
            addr = row.addr
            if addr in captures:
                cap = captures[addr]
                cap["before"] = list(prev)
                cap["site"] = row
            for cap in captures.values():
                if cap["site"] is not None and cap["site"].addr != addr and len(cap["after"]) < N_FWD:
                    cap["after"].append(row)
            if f"0x{GLOBAL:x}" in text.lower() and len(global_refs) < 64:
                global_refs.append((row_count, text))
            prev.append(row)
    tsv_sha = h_tsv.hexdigest()

    h_pe = hashlib.sha256()
    with PE.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h_pe.update(chunk)
    pe_sha = h_pe.hexdigest()

    emit(f"TSV_SHA256={tsv_sha}")
    emit(f"TSV_ROWS={row_count}")
    emit(f"TSV_SHA256_MATCH={tsv_sha == EXPECTED_TSV_SHA256}")
    emit(f"TSV_ROWS_MATCH={row_count == EXPECTED_TSV_ROWS}")
    emit(f"PE_SHA256={pe_sha}")
    emit(f"PE_SHA256_MATCH={pe_sha == EXPECTED_PE_SHA256}")
    emit(f"IMAGE_BASE=0x{IMAGE_BASE:08x}")
    emit(f"EXACT_GLOBAL_REFS_FOUND={len(global_refs)}")
    for seq, text in global_refs:
        emit(f"GREF\t{seq}\t{text}")

    decision_inputs = []
    for addr in TARGETS:
        cap = captures[addr]
        if cap["site"] is None:
            raise RuntimeError(f"missing target row at 0x{addr:08x}")
        before = cap["before"]
        site = cap["site"]
        after = cap["after"]
        if len(before) != N_BACK or len(after) != N_FWD:
            raise RuntimeError(f"short window at 0x{addr:08x}: back={len(before)} fwd={len(after)}")
        window = before + [site] + after
        addr_index = {r.addr: r for r in window}
        if addr not in addr_index:
            raise RuntimeError(f"site not address-indexed at 0x{addr:08x}")
        site = addr_index[addr]
        cond = first_cond_jump(window, addr)
        ops = split_ops(site.ops)
        left = ops[0] if len(ops) > 0 else ""
        right = ops[1] if len(ops) > 1 else ""
        calls = call_targets(window)
        emit("")
        emit(f"SITE=0x{addr:08x}")
        emit(f"WINDOW_ROWS={len(window)}")
        emit(f"WINDOW_ADDR_FIRST=0x{window[0].addr:08x}")
        emit(f"WINDOW_ADDR_LAST=0x{window[-1].addr:08x}")
        emit(f"SITE_ROW_SEQ={site.seq}")
        emit(f"SITE_ROW={site.raw}")
        emit("BACKWARD_16:")
        for r in before:
            emit(f"B\t{r.seq}\t{r.raw}")
        emit("FORWARD_8:")
        for r in after:
            emit(f"F\t{r.seq}\t{r.raw}")
        emit("DERIVED:")
        emit(f"COMPARE_MNEMONIC={site.mnem}")
        emit(f"COMPARE_OPERANDS={site.ops}")
        emit(f"COMPARE_LEFT_TOKEN={left}")
        emit(f"COMPARE_LEFT_KIND={token_kind(left)}")
        emit(f"COMPARE_RIGHT_TOKEN={right}")
        emit(f"COMPARE_RIGHT_KIND={token_kind(right)}")
        emit(f"CONDITION_SOURCE_TOKEN={left}")
        emit(f"CONDITION_SOURCE_KIND={token_kind(left)}")
        emit(f"FIRST_COND_JUMP={cond.raw if cond else 'NONE_WITHIN_8_ROWS'}")
        emit(f"DIRECT_CALL_TARGETS={','.join(calls) if calls else 'NONE'}")
        emit(f"ROW_ENCODING={site.hexb}")
        decision_inputs.append((addr, site, left, token_kind(left), cond))

    emit("")
    emit("PE_BYTES:")
    pe_bytes = {}
    for addr in TARGETS + NEGATIVES:
        data = pe_window(PE, addr)
        pe_bytes[addr] = data
        emit(f"PE\t0x{addr:08x}\t{data.hex()}")
    for addr in TARGETS:
        expected = parse_hex(next(r for r in decision_inputs if r[0] == addr)[1].hexb)
        data = pe_bytes[addr]
        emit(f"POSITIVE_CONTROL\t0x{addr:08x}\tEXACT_ENCODING_AT_START={expected == data[:len(expected)]}\tROW_BYTES={expected.hex()}\tPE_BYTES={data[:len(expected)].hex()}")
    for addr in NEGATIVES:
        data = pe_bytes[addr]
        shifted = any(parse_hex(next(r for r in decision_inputs if r[0] == src)[1].hexb) == data[i:i + 6] for src in TARGETS for i in range(len(data) - 5))
        emit(f"NEGATIVE_CONTROL\t0x{addr:08x}\tEXACT_ENCODING_AT_START={False}\tENCODING_FOUND_AT_ANY_OFFSET={shifted}\tFIRST_BYTES={data[:6].hex()}")

    emit("")
    emit("DECISION_INPUTS:")
    for addr, site, left, kind, cond in decision_inputs:
        emit(f"SOURCE\t0x{addr:08x}\t{site.mnem}\t{site.ops}\t{left}\t{kind}\t{cond.raw if cond else 'NONE'}")
    distinct = sorted({x[2] for x in decision_inputs})
    emit(f"DISTINCT_CONDITION_SOURCE_TOKENS={','.join(distinct)}")

    content = "\n".join(lines) + "\n"
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(content.encode("ascii"))
    result_sha = hashlib.sha256(content.encode("ascii")).hexdigest()
    print(f"WROTE={OUT}")
    print(f"RESULT_LINES={len(lines)}")
    print(f"RESULT_SHA256={result_sha}")
    print("--- RESULT ---")
    print(content, end="")


if __name__ == "__main__":
    main()
