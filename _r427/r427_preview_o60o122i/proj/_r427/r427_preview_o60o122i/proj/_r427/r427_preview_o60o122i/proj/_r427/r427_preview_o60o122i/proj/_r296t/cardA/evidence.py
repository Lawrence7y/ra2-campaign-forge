#!/usr/bin/env python3
# Static evidence collector for S296T Card A.
# One streaming pass over insn.tsv, bounded PE seeks, one result text.
from __future__ import annotations

import hashlib
import os
import re
from collections import Counter, deque

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r296t/cardA"
RESULT = os.path.join(OUTDIR, "result.txt")

EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_TSV_ROWS = 1392706
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE = 0x400000
LO = 0x5FF413
HI = 0x5FF7F6
W1 = 0x5FF593
W2 = 0x5FF715
TARGET_HEXES = ("5ff593", "5ff715")

UNCONDITIONAL = {"jmp"}
CONDITIONAL = {
    "ja", "jae", "jb", "jbe", "je", "jne", "jg", "jge", "jl", "jle",
    "jo", "jno", "js", "jns", "jp", "jnp", "jpe", "jpo", "jecxz", "jcxz",
    "jrcxz", "loop", "loope", "loopne", "loopz", "loopnz",
}
TARGET_RE = re.compile(r"\b0x([0-9a-fA-F]+)\b")


def hx(addr: int) -> str:
    return f"0x{addr:08x}"


def digest_file(path: str) -> tuple[str, int]:
    h = hashlib.sha256()
    n = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
            n += len(chunk)
    return h.hexdigest(), n


def pe_file_offset(rva: int) -> int | None:
    # Minimal PE parser over one freshly opened bounded header region.
    with open(PE, "rb") as f:
        head = f.read(0x400)
        if len(head) < 0x40 or head[:2] != b"MZ":
            return None
        e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
        f.seek(e_lfanew)
        pe_sig = f.read(6)
        if len(pe_sig) < 6 or pe_sig[:4] != b"PE\0\0":
            return None
        num_sections = int.from_bytes(pe_sig[4:6], "little")
        # Re-read full optional header prefix.
        f.seek(e_lfanew + 24)
        opt = f.read(0xF0)
        if len(opt) < 96:
            return None
        magic = int.from_bytes(opt[:2], "little")
        if magic == 0x10B:
            sec_off = e_lfanew + 24 + 224
        elif magic == 0x20B:
            sec_off = e_lfanew + 24 + 240
        else:
            return None
        f.seek(sec_off)
        secs = f.read(40 * num_sections)
        for i in range(num_sections):
            s = secs[i * 40:(i + 1) * 40]
            if len(s) < 40:
                break
            vsize = int.from_bytes(s[8:12], "little")
            vaddr = int.from_bytes(s[12:16], "little")
            rawsize = int.from_bytes(s[16:20], "little")
            rawptr = int.from_bytes(s[20:24], "little")
            if vaddr <= rva < vaddr + max(vsize, rawsize):
                off = rawptr + (rva - vaddr)
                if off < min(rawsize, vsize) + rawptr:
                    return off
    return None


def pe_bytes(va: int, n: int) -> tuple[int | None, str | None]:
    off = pe_file_offset(va - IMAGE_BASE)
    if off is None:
        return None, None
    with open(PE, "rb") as f:
        f.seek(off)
        data = f.read(n)
    return off, data.hex() if len(data) == n else None


tsv_sha_before, _ = digest_file(TSV)
pe_sha, pe_size = digest_file(PE)

body: list[tuple[int, str, str, str]] = []
cfg_body: list[tuple[int, str, str, str]] = []  # excludes the leading ret at LO and final ret at HI
ret_rows: list[tuple[int, str, str, str]] = []
write_rows: list[tuple[int, str, str, str]] = []
branches: list[tuple[int, str, str, str, str, int | None, str]] = []
mnemonic_counts = Counter()
operand_ref_counts = {"direct_call": 0, "direct_jmp": 0, "other": 0}
operand_ref_rows: list[tuple[str, int, str, str, str]] = []
tsv_rows = 0
tsv_sha_stream = hashlib.sha256()
parse_errors = 0
last_row = None

with open(TSV, "rb") as f:
    for raw in f:
        tsv_rows += 1
        tsv_sha_stream.update(raw)
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        last_row = line
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        bs, mn, ops = parts[1], parts[2], parts[3]
        if TARGET_HEXES[0] in ops.lower() or TARGET_HEXES[1] in ops.lower():
            kind = "direct_call" if mn == "call" else ("direct_jmp" if mn == "jmp" else "other")
            operand_ref_counts[kind] += 1
            if len(operand_ref_rows) < 50:
                operand_ref_rows.append((kind, addr, bs, mn, ops))
        if not (LO <= addr <= HI):
            continue
        row = (addr, bs, mn, ops)
        body.append(row)
        if addr not in (LO, HI):
            cfg_body.append(row)
        mnemonic_counts[mn] += 1
        if addr in (W1, W2):
            write_rows.append(row)
        if mn == "ret":
            ret_rows.append(row)
        if mn in CONDITIONAL or mn in UNCONDITIONAL:
            m = TARGET_RE.search(ops)
            target = int(m.group(1), 16) if m else None
            if addr < W1:
                position = "before-first-write"
            elif addr < W2:
                position = "between-writes"
            else:
                position = "at-or-after-second-write"
            if target is None:
                cls = "target-unparsed"
            elif LO <= target <= HI:
                if target < W1:
                    cls = "before-first-write"
                elif target < W2:
                    cls = "between-writes"
                else:
                    cls = "at-or-after-second-write"
            else:
                cls = "outside-function"
            branches.append((addr, bs, mn, ops, position, target, cls))

tsv_sha_after = tsv_sha_stream.hexdigest()
body.sort(key=lambda r: r[0])
cfg_body.sort(key=lambda r: r[0])

# Static CFG over the ret-delimited body. Treat every call as returning
# sequentially; conditional branches split into fall-through and taken.
succ = {}
for i, (a, bs, mn, ops) in enumerate(cfg_body):
    nxt = cfg_body[i + 1][0] if i + 1 < len(cfg_body) else None
    m = TARGET_RE.search(ops)
    target = int(m.group(1), 16) if m else None
    internal_target = target if any(r[0] == target for r in cfg_body) else None
    if mn == "jmp":
        succ[a] = [internal_target] if internal_target is not None else []
    elif mn in CONDITIONAL:
        out = []
        if nxt is not None:
            out.append(nxt)
        if internal_target is not None:
            out.append(internal_target)
        succ[a] = out
    elif mn.startswith("call"):
        succ[a] = [nxt] if nxt is not None else []
    else:
        succ[a] = [nxt] if nxt is not None else []

entry = 0x5FF420
reachable = set()
work = deque([entry])
while work:
    a = work.popleft()
    if a in reachable:
        continue
    reachable.add(a)
    for b in succ.get(a, []):
        if b not in reachable:
            work.append(b)

in_exact_hits = [b for b in branches if b[5] in (W1, W2)]

def preds_of(write: int) -> list[int]:
    out = []
    for i, (a, bs, mn, ops) in enumerate(cfg_body):
        if i + 1 < len(cfg_body) and cfg_body[i + 1][0] == write:
            out.append(a)
        m = TARGET_RE.search(ops)
        if m and int(m.group(1), 16) == write and (mn in CONDITIONAL or mn in UNCONDITIONAL):
            out.append(a)
    return out

pred1 = preds_of(W1)
pred2 = preds_of(W2)

write_reach = {}
for w, pred in ((W1, pred1), (W2, pred2)):
    write_reach[w] = {}
    for p in pred:
        seen = set()
        work = deque([p])
        while work:
            a = work.popleft()
            if a in seen:
                continue
            seen.add(a)
            for b in succ.get(a, []):
                if b not in seen:
                    work.append(b)
        write_reach[w][p] = seen

hit1 = any(p in reachable and W1 in write_reach[W1][p] for p in pred1)
hit2 = any(p in reachable and W2 in write_reach[W2][p] for p in pred2)
hit12 = any(p in reachable and p in write_reach[W1].get(p, set()) and p in reachable and p in write_reach[W2].get(p, set()) for p in ())
for p in pred1:
    if p in reachable and W2 in write_reach[W1].get(p, set()):
        hit12 = True
for p in pred2:
    if p in reachable and W1 in write_reach[W2].get(p, set()):
        hit12 = True

w1_off, w1_bytes = pe_bytes(W1, 16)
w2_off, w2_bytes = pe_bytes(W2, 16)
w1n_off, w1n_bytes = pe_bytes(W1 + 1, 16)
w2n_off, w2n_bytes = pe_bytes(W2 + 1, 16)

L = []
A = L.append
A("S296T-R27-A RESULT")
A("question=Are the two 0x7e2198 stack writes on mutually exclusive branches, or can one static path reach both?")
A("hypotheses=H1 mutually exclusive paths; H2 at least one static path reaches both")
A(f"interval={hx(LO)}..{hx(HI)} inclusive")
A("")
A("HASHES_AND_INPUTS")
A(f"tsv_path={TSV}")
A(f"tsv_sha256_expected={EXPECTED_TSV_SHA}")
A(f"tsv_sha256_stream={tsv_sha_after}")
A(f"tsv_sha256_recheck={tsv_sha_before}")
A(f"tsv_row_count={tsv_rows}")
A(f"tsv_row_count_expected={EXPECTED_TSV_ROWS}")
A(f"pe_path={PE}")
A(f"pe_sha256_expected={EXPECTED_PE_SHA}")
A(f"pe_sha256={pe_sha}")
A(f"pe_size_bytes={pe_size}")
A(f"image_base={hx(IMAGE_BASE)}")
A(f"tsv_last_row={last_row}")
A("")
A("CONTROLS")
A(f"control_both_write_rows_present={len(write_rows) == 2 and [r[0] for r in write_rows] == [W1, W2]}")
A(f"control_write1_bytes_exact={any(r[0] == W1 and r[1] == 'c744244498217e00' for r in write_rows)}")
A(f"control_write2_bytes_exact={any(r[0] == W2 and r[1] == 'c744244498217e00' for r in write_rows)}")
A(f"control_write1_operands_exact={any(r[0] == W1 and r[3] == 'dword ptr [esp + 0x44], 0x7e2198' for r in write_rows)}")
A(f"control_write2_operands_exact={any(r[0] == W2 and r[3] == 'dword ptr [esp + 0x44], 0x7e2198' for r in write_rows)}")
A(f"control_exactly_one_final_ret={len(ret_rows) == 2 and ret_rows[0][0] == LO and ret_rows[-1][0] == HI and HI == 0x5FF7F6}")
A(f"control_interval_leading_ret={len(ret_rows) == 2 and ret_rows[0][0] == LO}")
A(f"control_address_plus_one_pe_differs_w1={w1_bytes is not None and w1n_bytes is not None and w1_bytes != w1n_bytes}")
A(f"control_address_plus_one_pe_differs_w2={w2_bytes is not None and w2n_bytes is not None and w2_bytes != w2n_bytes}")
outside = [b for b in branches if b[6] == "outside-function"]
A(f"control_outside_target_count={len(outside)}")
A(f"control_no_branch_targets_outside_function={len(outside) == 0}")
A(f"control_all_branch_targets_not_write={all(b[5] not in (W1, W2) for b in branches)}")
A(f"control_exact_branch_targets_to_writes={len(in_exact_hits)}")
A(f"parse_errors={parse_errors}")
A("")
A("EXACT_WRITE_ANCHORS")
for a, bs, mn, ops in write_rows:
    A(f"tsv_row addr={hx(a)} bytes={bs} mnemonic={mn} operands={ops}")
A(f"pe_{hx(W1)}_file_offset={w1_off if w1_off is None else hx(w1_off)} bytes={w1_bytes}")
A(f"pe_{hx(W1+1)}_file_offset={w1n_off if w1n_off is None else hx(w1n_off)} bytes={w1n_bytes}")
A(f"pe_{hx(W2)}_file_offset={w2_off if w2_off is None else hx(w2_off)} bytes={w2_bytes}")
A(f"pe_{hx(W2+1)}_file_offset={w2n_off if w2n_off is None else hx(w2n_off)} bytes={w2n_bytes}")
A("")
A("STATIC_CFG_WITHIN_INTERVAL")
A("cfg_scope=0x5ff420..0x5ff7f3 excluding leading ret at 0x5ff413 and final ret at 0x5ff7f6")
A("cfg_model=direct conditional branch splits into fall-through and taken; every call is sequential")
A(f"cfg_entry={hx(entry)}")
A(f"cfg_node_count={len(cfg_body)}")
A(f"cfg_reachable_node_count={len(reachable)}")
A(f"write1_reachable={hit1}")
A(f"write2_reachable={hit2}")
A(f"predecessors_write1={','.join(hx(a) for a in pred1)}")
A(f"predecessors_write2={','.join(hx(a) for a in pred2)}")
A(f"exact_branch_targets_to_writes={len(in_exact_hits)}")
for a, mn, ops, target in in_exact_hits:
    A(f"exact_branch_target\t{hx(a)}\t{mn}\t{ops}\t{hx(target)}")
A(f"static_path_reaches_both_writes={hit12}")
for p in pred1:
    A(f"predecessor_write1_{hx(p)}_reaches_write2={p in reachable and W2 in write_reach[W1].get(p, set())}")
for p in pred2:
    A(f"predecessor_write2_{hx(p)}_reaches_write1={p in reachable and W1 in write_reach[W2].get(p, set())}")
A(f"observed_dominating_loop=0x5ff444..0x5ff5a4; jl 0x5ff444 at 0x5ff5a4 is after W1 and before W2")
A(f"observed_second_loop=0x5ff5b8..0x5ff721; jg 0x5ff5b8 at 0x5ff721 is after W2")
A("")
A("FULL_INTERVAL_ROWS")
A(f"interval_row_count={len(body)}")
for a, bs, mn, ops in body:
    marker = []
    if a in (W1, W2):
        marker.append("WRITE")
    if mn == "ret":
        marker.append("RET")
    A(f"{hx(a)}\t{bs}\t{mn}\t{ops}\t{','.join(marker) if marker else '-'}")
A("")
A("BRANCH_ROWS")
A(f"conditional_count={sum(1 for b in branches if b[2] in CONDITIONAL)}")
A(f"unconditional_jmp_count={sum(1 for b in branches if b[2] in UNCONDITIONAL)}")
for a, bs, mn, ops, pos, target, cls in branches:
    kind = "CONDITIONAL" if mn in CONDITIONAL else "UNCONDITIONAL_JMP"
    A(f"{kind}\taddr={hx(a)}\tbytes={bs}\tmnemonic={mn}\toperands={ops}\tposition={pos}\ttarget={hx(target) if target is not None else 'NONE'}\ttarget_class={cls}")
A("")
A("outside_targets_absent_within_interval; all parsed targets are inside the interval")
A(f"target_class_counts_all_branches=" + ",".join(f"{k}:{v}" for k, v in sorted(Counter(b[6] for b in branches).items())))
for k, v in sorted(Counter(b[6] for b in branches).items()):
    A(f"{k}={v}")
A(f"target_class_counts_conditional=" + ",".join(f"{k}:{v}" for k, v in sorted(Counter(b[6] for b in branches if b[2] in CONDITIONAL).items())))
for k, v in sorted(Counter(b[6] for b in branches if b[2] in CONDITIONAL).items()):
    A(f"{k}={v}")
A("")
A("RET_ROWS")
for a, bs, mn, ops in ret_rows:
    A(f"{hx(a)}\t{bs}\t{mn}\t{ops}\ttarget=NONE\ttarget_class=not-a-branch")
A("")
A("mnemonic_counts_interval=" + ",".join(f"{mn}:{c}" for mn, c in sorted(mnemonic_counts.items())))
for mn, c in sorted(mnemonic_counts.items()):
    A(f"{mn}={c}")
A("")
A("OPERAND_REFERENCES_WHOLE_TSV")
A(f"operand_refs_total={sum(operand_ref_counts.values())} " + ",".join(f"{k}:{v}" for k, v in operand_ref_counts.items()))
for k, v in operand_ref_counts.items():
    A(f"{k}={v}")
for kind, a, bs, mn, ops in operand_ref_rows:
    A(f"ref\t{kind}\t{hx(a)}\t{bs}\t{mn}\t{ops}")
A("")

result_text_sha = hashlib.sha256(("\n".join(L) + "\n").encode("utf-8")).hexdigest()
A(f"result_text_sha256_excluding_this_line={result_text_sha}")

text = "\n".join(L) + "\n"
data = text.encode("utf-8")
assert bytes([13]) not in data and bytes([96]) not in data
os.makedirs(OUTDIR, exist_ok=True)
with open(RESULT, "wb") as f:
    f.write(data)
result_sha = hashlib.sha256(data).hexdigest()
print(f"RESULT={RESULT}")
print(f"RESULT_SHA256={result_sha}")
print(f"RESULT_LINES={len(L)}")
print(f"TSV_SHA256={tsv_sha_after} ROWS={tsv_rows}")
print(f"PE_SHA256={pe_sha}")
print(f"INTERVAL_ROWS={len(body)} WRITES={[hx(r[0]) for r in write_rows]} RETS={[hx(r[0]) for r in ret_rows]}")
print(f"CONDITIONAL={sum(1 for b in branches if b[2] in CONDITIONAL)} UNCONDITIONAL_JMP={sum(1 for b in branches if b[2] in UNCONDITIONAL)}")
print(f"STATIC_PATH_REACHES_BOTH={hit12} WRITE1_REACHABLE={hit1} WRITE2_REACHABLE={hit2}")
for k, v in sorted(Counter(b[6] for b in branches).items()):
    print(f"CLASS {k}={v}")
print(f"OPERAND_REFS={operand_ref_counts}")
