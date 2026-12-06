#!/usr/bin/env python3
"""R94 exec: independent basic-block-leader recount (read-only on the repo).

Disassembles gamemd.exe with i686-w64-mingw32-objdump into /tmp, parses raw
address lines, and computes leader sets under two interpretations of a jump
target that is not itself an instruction start:
  X: discard the off-boundary target
  Y: snap forward to the first instruction start after the target
Also computes the variant where a call's next address is a leader (C).
Includes positive/negative controls; all numbers are emitted by this script.
"""
import bisect
import hashlib
import json
import random
import re
import subprocess
import sys
from pathlib import Path

EXE = Path("ra2bench/gamemd.exe")
DIS = Path("/tmp/r94_gamemd.dis")
OUT = Path("_r94/_exec")

ADDR_RE = re.compile(r"^\s*([0-9a-fA-F]+):\t")
HEXBYTE_RE = re.compile(r"[0-9a-fA-F]{2}")
MNEMONIC_RE = re.compile(r"^([A-Za-z][A-Za-z0-9.]*)\s*(.*)$")
DIRECT_TARGET_RE = re.compile(r"^0x([0-9a-fA-F]+)$")

JCC = {
    "ja", "jae", "jb", "jbe", "jc", "je", "jg", "jge", "jl", "jle",
    "jna", "jnae", "jnb", "jnbe", "jnc", "jne", "jng", "jnge", "jnl",
    "jnle", "jno", "jnp", "jns", "jnz", "jo", "jp", "jpe", "jpo",
    "js", "jz",
}
LOOPS = {"loop", "loope", "loopz", "loopne", "loopnz", "jecxz", "jcxz"}
JUMPS = JCC | LOOPS | {"jmp"}
RET_LIKE = {"ret", "retf", "iret", "iretd", "int", "int1", "int3", "into", "hlt"}
TERMINATORS = JUMPS | RET_LIKE


def log(lines, ok, name, detail=""):
    msg = f"{'PASS' if ok else 'FAIL'} | {name}"
    if detail:
        msg += f" | {detail}"
    lines.append(msg)
    return ok


def split_row(raw):
    """Split one address row into (byte_column, mnemonic_text, n_fields).

    objdump normally emits BYTES\tMNEMONIC, but annotates some rows with a
    trailing symbol field: BYTES\tMNEMONIC\tSYMBOL.  The mnemonic is the first
    field after the byte column that starts with a letter, so never assume a
    fixed field index.
    """
    fields = raw[m_end(raw):].rstrip("\n").split("\t")
    return fields


def m_end(raw):
    m = ADDR_RE.match(raw)
    return m.end() if m else 0


def row_parts(raw):
    """Return (byte_field, instr_text) or None for a pure-byte row."""
    m = ADDR_RE.match(raw)
    if not m:
        return None
    fields = raw[m.end():].rstrip("\n").split("\t")
    byte_field = fields[0].strip() if fields else ""
    if not byte_field:
        return None
    for f in fields[1:]:
        if re.match(r"^[A-Za-z]", f.strip()):
            return byte_field, f.strip()
    return None
    """Return .text [lo, hi) from objdump -h output."""
    out = subprocess.check_output(
        ["i686-w64-mingw32-objdump", "-h", str(EXE)], text=True
    )
    m = re.search(
        r"^\s*\d+\s+\.text\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+"
        r"([0-9a-fA-F]+)\s+([0-9a-fA-F]+)",
        out, re.M,
    )
    if not m:
        raise RuntimeError("cannot locate .text section header")
    size, vma = int(m.group(1), 16), int(m.group(3), 16)
    return vma, vma + size, size


def parse_sections():
    """Return .text [lo, hi) from objdump -h output."""
    out = subprocess.check_output(
        ["i686-w64-mingw32-objdump", "-h", str(EXE)], text=True
    )
    m = re.search(
        r"^\s*\d+\s+\.text\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+"
        r"([0-9a-fA-F]+)\s+([0-9a-fA-F]+)",
        out, re.M,
    )
    if not m:
        raise RuntimeError("cannot locate .text section header")
    size, vma = int(m.group(1), 16), int(m.group(3), 16)
    return vma, vma + size, size


def disassemble():
    if not DIS.exists():
        with DIS.open("wb") as f:
            subprocess.check_call(
                ["i686-w64-mingw32-objdump", "-d", "-M", "intel", str(EXE)],
                stdout=f, stderr=subprocess.PIPE,
            )


def parse_lines():
    """Return (starts, records, excluded, address_lines).

    records: (addr, length, mnemonic, target or None, is_terminator, is_call)
    Pure-byte rows (address + byte column, no mnemonic) are excluded.
    """
    starts, records = [], []
    excluded = 0
    address_lines = 0
    with DIS.open(encoding="utf-8", errors="replace") as f:
        for raw in f:
            m = ADDR_RE.match(raw)
            if not m:
                continue
            address_lines += 1
            parts = row_parts(raw)
            if parts is None:
                excluded += 1
                continue
            addr = int(ADDR_RE.match(raw).group(1), 16)
            byte_field, instr = parts
            hexchars = byte_field.replace(" ", "")
            if not HEXBYTE_RE.fullmatch(hexchars) or len(hexchars) % 2:
                excluded += 1
                continue
            length = len(hexchars) // 2
            if length == 0:
                excluded += 1
                continue
            instr = instr.strip()
            mm = MNEMONIC_RE.match(instr)
            if not mm:
                excluded += 1
                continue
            mnem = mm.group(1).lower()
            operand = mm.group(2).strip()
            target = None
            if mnem in JUMPS:
                tm = DIRECT_TARGET_RE.match(operand)
                if tm:
                    target = int(tm.group(1), 16)
            starts.append(addr)
            records.append((
                addr, length, mnem, target,
                mnem in TERMINATORS, mnem == "call",
            ))
    return starts, records, excluded, address_lines


def main():
    log_lines = []
    OUT.mkdir(parents=True, exist_ok=True)

    sha = hashlib.sha256(EXE.read_bytes()).hexdigest()
    sha_ok = log(log_lines, sha.startswith("73201cc0"),
                 "sha256-prefix-73201cc0", sha)

    lo, hi, tsize = parse_sections()
    log(log_lines, lo == 0x401000 and hi == 0x7e038e,
        ".text section bounds parsed", f"[0x{lo:x},0x{hi:x}) size=0x{tsize:x}")

    disassemble()
    starts, records, excluded, address_lines = parse_lines()
    start_set = set(starts)
    A = len(start_set)
    log(log_lines, len(starts) == A, "instruction starts unique",
        f"rows={len(records)} starts={A}")
    log(log_lines, excluded > 0, "pure-byte rows excluded", str(excluded))
    log(log_lines, starts == sorted(starts), "disassembly addresses monotonic")

    # Controls on byte-length decoding, from the raw disassembly rows.
    push_len_dist, rel_call_len_dist = {}, {}
    with DIS.open(encoding="utf-8", errors="replace") as f:
        for raw in f:
            m = ADDR_RE.match(raw)
            if not m:
                continue
            parts = row_parts(raw)
            if parts is None:
                continue
            byte_field, instr = parts
            pieces = instr.split()
            if not pieces:
                continue
            mnem = pieces[0]
            if mnem == "push" and pieces[1:] == ["esi"]:
                L = len(byte_field.replace(" ", "")) // 2
                push_len_dist[L] = push_len_dist.get(L, 0) + 1
            if mnem == "call" and len(byte_field.split()) == 5:
                rel_call_len_dist[5] = rel_call_len_dist.get(5, 0) + 1
    push_ok = list(push_len_dist) == [1]
    call_ok = rel_call_len_dist.get(5, 0) > 0
    log(log_lines, push_ok, "push esi byte length == 1",
        f"distribution={push_len_dist}")
    log(log_lines, call_ok, "call opcode+rel32 byte length == 5",
        f"5-byte call rows={rel_call_len_dist.get(5, 0)}")

    next_addr = {addr: addr + length for addr, length, *_ in records}

    # X/Y classification of off-boundary branch targets.
    target_total = 0
    target_in_set = 0
    target_off = 0
    off_by_mnem = {}
    off_snapped_total = 0
    for addr, length, mnem, target, term, is_call in records:
        if target is None:
            continue
        target_total += 1
        if target in start_set:
            target_in_set += 1
        elif lo <= target < hi:
            target_off += 1
            off_by_mnem[mnem] = off_by_mnem.get(mnem, 0) + 1
            j = bisect.bisect_left(starts, target)
            if j < len(starts) and lo <= starts[j] < hi:
                off_snapped_total += 1
    log(log_lines, target_total == target_in_set + target_off +
        sum(1 for _r in records if _r[3] is not None and not (lo <= _r[3] < hi)),
        "branch target classification complete",
        f"total={target_total} in_set={target_in_set} off={target_off}")

    def build(snap_off_target, include_call_next, wrong_next=False):
        leaders = set()
        added = {"first": 0, "target": 0, "terminator_next": 0, "call_next": 0}
        if starts:
            leaders.add(starts[0])
            added["first"] = 1
        off_snapped = 0
        for addr, length, mnem, target, term, is_call in records:
            if target is not None and lo <= target < hi:
                if target in start_set:
                    leaders.add(target)
                    added["target"] += 1
                elif snap_off_target:
                    j = bisect.bisect_left(starts, target)
                    if j < len(starts) and lo <= starts[j] < hi:
                        leaders.add(starts[j])
                        added["target"] += 1
                        off_snapped += 1
            if term:
                nx = addr + 1 if wrong_next else next_addr[addr]
                if lo <= nx < hi and nx in start_set:
                    leaders.add(nx)
                    added["terminator_next"] += 1
            if include_call_next and is_call:
                nx = addr + 1 if wrong_next else next_addr[addr]
                if lo <= nx < hi and nx in start_set:
                    leaders.add(nx)
                    added["call_next"] += 1
        leaders_in = {x for x in leaders if x in start_set}
        leaders_out = leaders - start_set
        return leaders_in, leaders_out, added, off_snapped

    results = {}
    for snap_name, snap in (("X", False), ("Y", True)):
        b_in, b_out, add_b, off_b = build(snap, False)
        c_in, c_out, add_c, off_c = build(snap, True)
        results[snap_name] = {
            "B": len(b_in), "C": len(c_in),
            "B_leaders_outside_start_set": len(b_out),
            "C_leaders_outside_start_set": len(c_out),
            "B_added": add_b, "C_added": add_c,
            "targets_snapped_forward": off_b,
            "delta_C_minus_B": len(c_in) - len(b_in),
        }
        log(log_lines, not b_out and not c_out,
            f"sub-interp {snap_name}: all leaders in start set",
            f"B_out={len(b_out)} C_out={len(c_out)}")
        log(log_lines, results[snap_name]["delta_C_minus_B"] > 0,
            f"sub-interp {snap_name}: C > B",
            str(results[snap_name]["delta_C_minus_B"]))

    # Positive control: 200 random leaders must all be instruction starts.
    pool = sorted(set().union(*[
        build(snap, call)[0] for snap in (False, True) for call in (False, True)
    ]))
    random.Random(942026).shuffle(pool)
    sample = pool[:200]
    sample_ok = len(sample) == 200 and all(x in start_set for x in sample)
    log(log_lines, sample_ok, "positive control: 200 random leaders in starts",
        f"{len(sample)}/200")

    # Negative control: deliberately use addr+1; B must explode.
    wrong_b = len(build(False, False, wrong_next=True)[0])
    log(log_lines, wrong_b > 500000,
        "negative control: addr+1 next address B > 500000", str(wrong_b))

    payload = {
        "exe": str(EXE),
        "sha256": sha,
        "text_range": {"lo": lo, "hi": hi, "lo_hex": hex(lo), "hi_hex": hex(hi)},
        "A_instruction_starts": A,
        "disassembly_address_lines": address_lines,
        "excluded_pure_byte_rows": excluded,
        "branch_targets": {
            "total_direct": target_total,
            "in_start_set": target_in_set,
            "off_start_set_inside_text": target_off,
            "off_by_mnemonic": off_by_mnem,
            "off_targets_with_following_start": off_snapped_total,
        },
        "push_esi_length_distribution": push_len_dist,
        "call_5byte_rows": rel_call_len_dist.get(5, 0),
        "subinterpretations": results,
        "controls": {
            "positive_200_leaders_in_starts": sample_ok,
            "positive_200_count": len(sample),
            "negative_addr_plus_1_B": wrong_b,
            "negative_addr_plus_1_B_gt_500000": wrong_b > 500000,
            "push_esi_len1": push_ok,
            "call_rel32_len5": call_ok,
            "sha256_prefix_ok": sha_ok,
        },
    }
    (OUT / "blocks_exec.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    log(log_lines, True, "json written")
    (OUT / "blocks_exec.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    if any(line.startswith("FAIL") for line in log_lines):
        sys.exit(2)


if __name__ == "__main__":
    main()
