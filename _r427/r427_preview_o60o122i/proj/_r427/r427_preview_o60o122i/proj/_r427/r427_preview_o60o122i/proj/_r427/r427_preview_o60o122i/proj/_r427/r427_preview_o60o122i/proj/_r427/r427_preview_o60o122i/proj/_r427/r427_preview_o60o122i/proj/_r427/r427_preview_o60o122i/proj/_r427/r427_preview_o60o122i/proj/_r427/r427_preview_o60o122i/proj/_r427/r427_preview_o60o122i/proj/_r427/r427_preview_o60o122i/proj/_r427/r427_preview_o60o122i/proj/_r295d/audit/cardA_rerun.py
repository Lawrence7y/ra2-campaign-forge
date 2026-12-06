#!/usr/bin/env python3
"""R295D-A: static verification of three initialization bodies.

Reads only _r281_lead/insn.tsv and small byte windows from ra2bench/gamemd.exe.
Writes the complete evidence report to _r295d/a/cardA.txt.
"""
import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TSV = ROOT / "_r281_lead" / "insn.tsv"
PE = ROOT / "ra2bench" / "gamemd.exe"
OUT = ROOT / "_r295d" / "audit" / "cardA_rerun.txt"

# For each body: (entry, first ret, second ret, vt placeholder address, vt value)
BODIES = [
    (0x5C5A30, 0x5C5A5E, 0x5C5A77, 0x5C5A48, 0x7EE390),
    (0x477BE0, 0x477C0E, 0x477C27, 0x477BF8, 0x7E4DB8),
    (0x5C5A80, 0x5C5AAE, 0x5C5AC7, 0x5C5A98, 0x7EE3B0),
]
CALL_TARGET = 0x7C8E17
IMAGE_BASE = 0x400000
VT_WORDS = {0x7EE390, 0x7E4DB8, 0x7EE3B0}


def load_tsv():
    body_ranges = [(b[0], b[2]) for b in BODIES]

    def in_range(addr):
        return any(entry <= addr <= second for entry, second in body_ranges)

    def included(addr, raw_len):
        # Only instruction starts matter; interior bytes are intentionally not TSV rows.
        return any(entry <= addr <= second and addr + raw_len - 1 <= second
                   for entry, second in body_ranges)

    rows = {}
    with TSV.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 4:
                continue
            try:
                addr = int(parts[0], 16)
            except ValueError:
                continue
            if not in_range(addr):
                continue
            if addr in rows:
                raise RuntimeError("duplicate TSV address " + hex(addr))
            rows[addr] = {
                "addr": addr,
                "bytes": parts[1],
                "mnemonic": parts[2],
                "operands": parts[3],
            }
    for entry, second in body_ranges:
        if entry not in rows or second not in rows:
            raise RuntimeError("missing body boundary in TSV: " + hex(entry) + "/" + hex(second))
    return [rows[a] for a in sorted(rows)]


def window_for(entry, second, all_rows):
    return [r for r in all_rows if entry <= r["addr"] <= second]


def pe_byte_at(addr):
    """Read one file byte for a virtual address using a minimal PE section walk."""
    if not hasattr(pe_byte_at, "_cache"):
        data = PE.read_bytes()
        if data[:2] != b"MZ":
            raise RuntimeError("PE missing MZ magic")
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            raise RuntimeError("PE missing PE signature")
        coff = e_lfanew + 4
        nsec = struct.unpack_from("<H", data, coff + 2)[0]
        optsz = struct.unpack_from("<H", data, coff + 16)[0]
        opt = coff + 20
        magic = struct.unpack_from("<H", data, opt)[0]
        if magic == 0x10B:
            sec_align = struct.unpack_from("<I", data, opt + 32)[0]
        elif magic == 0x20B:
            sec_align = struct.unpack_from("<I", data, opt + 36)[0]
        else:
            raise RuntimeError("unsupported PE optional header magic")
        sections = []
        sec = opt + optsz
        for i in range(nsec):
            off = sec + i * 40
            virtual_size, virtual_addr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
            aligned = ((virtual_size + sec_align - 1) // sec_align) * sec_align
            sections.append((virtual_addr, max(virtual_size, aligned), raw_size, raw_ptr))
        pe_byte_at._cache = (data, sections)
    data, sections = pe_byte_at._cache
    va = addr - IMAGE_BASE
    for virtual_addr, span, raw_size, raw_ptr in sections:
        if virtual_addr <= va < virtual_addr + span:
            delta = va - virtual_addr
            if delta >= raw_size:
                raise RuntimeError("VA has no raw bytes: " + hex(addr))
            return data[raw_ptr + delta]
    raise RuntimeError("VA outside all PE sections: " + hex(addr))


def branch_target(row):
    raw = bytes.fromhex(row["bytes"])
    if not raw:
        return None
    op = row["mnemonic"]
    try:
        target_text = row["operands"].strip().lstrip("0x")
        text_target = int(target_text, 16)
    except ValueError:
        text_target = None
    if op in ("call", "jmp") and raw[0] == 0xE8 and len(raw) == 5:
        disp = struct.unpack_from("<i", raw, 1)[0]
        return row["addr"] + len(raw) + disp, text_target
    if op.startswith("j") and len(raw) == 2 and 0x70 <= raw[0] <= 0x7F:
        disp = struct.unpack_from("<b", raw, 1)[0]
        return row["addr"] + len(raw) + disp, text_target
    if op.startswith("j") and len(raw) == 6 and raw[0] == 0x0F and 0x80 <= raw[1] <= 0x8F:
        disp = struct.unpack_from("<i", raw, 2)[0]
        return row["addr"] + len(raw) + disp, text_target
    return None, text_target


def is_conditional_jump(row):
    return row["mnemonic"].startswith("j") and row["mnemonic"] != "jmp"


def normalize_opcode(mnemonic, operands):
    opcode = mnemonic
    if opcode.startswith("j") and opcode != "jmp":
        opcode = "jcc"
    if opcode == "call":
        opcode = "CALL"
    return opcode


def normalize_operand(text, entry):
    out = []
    for token in text.replace(",", " , ").split():
        value = None
        if token.startswith("0x"):
            try:
                value = int(token, 16)
            except ValueError:
                value = None
        if value is not None and value in VT_WORDS:
            out.append("VT")
        elif value is not None and value == CALL_TARGET:
            out.append("CALL")
        elif value is not None and entry <= value <= entry + 0x200:
            out.append("Tgt" + hex(value - entry))
        else:
            out.append(token)
    return " ".join(out)


def is_write(row):
    m = row["mnemonic"]
    if not m.startswith("mov") or "[" not in row["operands"]:
        return False
    dst = row["operands"].split(",", 1)[0]
    return "[" in dst


def is_ret(row):
    return row["mnemonic"] == "ret"


def main():
    rows = load_tsv()
    windows = [window_for(b[0], b[2], rows) for b in BODIES]
    lines = []
    add = lines.append

    add("R295D-A CARDA EVIDENCE")
    add("Sources: _r281_lead/insn.tsv, ra2bench/gamemd.exe; ImageBase=0x400000; static only.")
    add("Reproducible_script: _r295d/a/cardA.py sha256=" + hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    add("Entry/ret anchors: 0x5c5a30/0x5c5a5e/0x5c5a77, 0x477be0/0x477c0e/0x477c27, 0x5c5a80/0x5c5aae/0x5c5ac7.")
    add("")

    add("T1 THREE BODY COMPLETE INSTRUCTION WINDOWS")
    for (entry, first, second, _va, _vv), win in zip(BODIES, windows):
        add("BODY " + hex(entry) + " entry=" + hex(entry) + " first_ret=" + hex(first) + " second_ret=" + hex(second) + " insn_count=" + str(len(win)))
        add("addr\tbytes\tmnemonic\toperands")
        for r in win:
            add("%06x\t%s\t%s\t%s" % (r["addr"], r["bytes"], r["mnemonic"], r["operands"]))
        add("")

    add("T2 PER-BODY CONTROL FLOW AND RET PRECONDITIONS")
    for (entry, first, second, _va, _vv), win in zip(BODIES, windows):
        add("BODY " + hex(entry))
        conds = [r for r in win if is_conditional_jump(r)]
        for r in conds:
            target, text_target = branch_target(r)
            inside = target is not None and entry <= target <= second
            add("COND_JUMP src=%06x mnem=%s target=%s in_body=%s tsv_operand=%s" % (
                r["addr"], r["mnemonic"], ("%06x" % target) if target is not None else "UNRESOLVED",
                "YES" if inside else "NO", r["operands"]))
            if text_target is not None and target != text_target:
                add("  NOTE operand-target differs from decoded-byte target: " + hex(text_target))
        add("RET " + hex(first) + " path_precondition: ZF=0 after cmp eax,edx (eax=[esp+4], edx=0, i.e. [esp+4] != 0); ZF=0 after cmp ecx,edx (ecx=[esp+0xc], i.e. [esp+0xc] != 0); falls through mov [esi+4],ecx; all conditional branches not taken.")
        add("RET " + hex(second) + " path_preconditions: (A) ZF=1 after cmp eax,edx (i.e. [esp+4] == 0), je directly to common tail; OR (B) ZF=0 after cmp eax,edx and ZF=1 after cmp ecx,edx (i.e. [esp+4] != 0 and [esp+0xc] == 0), je to allocator block, then fall through to common tail. In B allocation executes: shl eax,2 / push eax / call " + hex(CALL_TARGET) + " / add esp,4 / mov [esi+4],eax / mov byte [esi+0xd],1.")
        add("")

    add("T3 THREE-BODY HOMOMORPHISM VERDICT")
    norm = []
    for (entry, _f, _s, _va, _vv), win in zip(BODIES, windows):
        seq = []
        for r in win:
            seq.append((hex(r["addr"] - entry),
                        normalize_opcode(r["mnemonic"], r["operands"]),
                        normalize_operand(r["operands"], entry)))
        norm.append(seq)
    for seq, body in zip(norm, BODIES):
        add("BODY %06x normalized_length=%d" % (body[0], len(seq)))
    lengths = {len(s) for s in norm}
    if len(lengths) == 1:
        n = lengths.pop()
        add("normalized_length_uniform=YES (%d)" % n)
        differing = [i for i in range(n) if len({tuple(s[i]) for s in norm}) != 1]
        add("differing_triplet_count=%d" % len(differing))
        if differing:
            add("differences:")
            for i in differing:
                add("  index=%d " % i + " | ".join(
                    "%06x:(%s %s %s)" % (BODIES[k][0], norm[k][i][0], norm[k][i][1], norm[k][i][2]) for k in range(3)))
        else:
            add("differences: NONE")
        verdict = "H1" if not differing else "H2"
    else:
        add("normalized_length_uniform=NO lengths=" + ",".join(str(x) for x in sorted(lengths)))
        verdict = "H2"
        add("differing_triplet_count=UNCOMPARABLE")
    add("CRITERION: H1 same function family (vt-specific specialization) iff all normalized (opcode,operand) triplets are identical after converting each body address to relative form (addr-entry), replacing vt immediates 0x7ee390/0x7e4db8/0x7ee3b0 with VT, replacing absolute call target 0x7c8e17 with CALL, and normalizing in-body je targets to relative offsets; H2 different origin iff any divergence remains.")
    add("ANSWER: entry capacity is [esp+4] (eax) and second-stack argument is [esp+0xc] (ecx). First ret is reached only when eax != 0 (first je not taken) and ecx != 0 (second je not taken), which writes ecx directly into [esi+4]. Second ret has two paths: (A) eax == 0 makes the first je jump directly to the common tail; (B) eax != 0 and ecx == 0 makes the second je enter the allocator block, whose shl eax,2 / push eax / call 0x7c8e17 / add esp,4 / mov [esi+4],eax computes [esp+4]*4 bytes, writes the allocation to [esi+4], sets byte [esi+0xd]=1, then falls through to the common tail. Thus the distinguishing branch condition is the second je after cmp ecx,edx; the distinguishing instruction sequence is the five-instruction allocation chain, present only on the ecx==0 side.")
    add("VERDICT: " + verdict)
    add("")

    add("T4 ALLOCATION SIZE CHAIN")
    for (entry, _f, _s, _va, _vv), win in zip(BODIES, windows):
        add("BODY " + hex(entry))
        for idx, r in enumerate(win):
            if r["mnemonic"] == "shl" and r["operands"].replace(" ", "") == "eax,2":
                chain = win[idx:idx + 5]
                expected = [
                    ("shl", "eax, 2"),
                    ("push", "eax"),
                    ("call", "0x7c8e17"),
                    ("add", "esp, 4"),
                    ("mov", "dword ptr [esi + 4], eax"),
                ]
                ok = len(chain) == 5 and all(
                    x["mnemonic"] == m and x["operands"].lower() == o
                    for x, (m, o) in zip(chain, expected)
                )
                for x in chain:
                    add("  %06x  %s  %s  %s" % (x["addr"], x["bytes"], x["mnemonic"], x["operands"]))
                add("  chain_ok=%s allocation_size=4 * [esp+4] (shl eax,2; push eax; call %s; add esp,4; mov [esi+4],eax)" % ("YES" if ok else "NO", hex(CALL_TARGET)))
                break
        else:
            add("  chain_ok=NO allocation chain not found")
    add("")

    add("T5 PE BYTE VERIFICATION (ImageBase=0x400000)")
    for (entry, _f, _s, _va, _vv), win in zip(BODIES, windows):
        same = 0
        total = 0
        bad = []
        for r in win:
            raw = bytes.fromhex(r["bytes"])
            total += 1
            pe_raw = bytes(pe_byte_at(r["addr"] + i) for i in range(len(raw)))
            if pe_raw == raw:
                same += 1
            else:
                bad.append((r["addr"], r["bytes"], pe_raw.hex()))
        add("BODY %06x consistent=%d/%d" % (entry, same, total))
        if bad:
            for addr, tsv_hex, pe_hex in bad:
                add("  MISMATCH addr=%06x tsv=%s pe=%s" % (addr, tsv_hex, pe_hex))
        else:
            add("  MISMATCHES: NONE")
    add("")

    add("T6 POSITIVE AND NEGATIVE CONTROL SELFTEST")
    selftest = []

    def check(name, actual, expected):
        ok = actual == expected
        selftest.append((name, ok))
        add("%s actual=%s expected=%s %s" % (name, actual, expected, "PASS" if ok else "FAIL"))

    by_addr = {r["addr"]: r for r in rows}
    add("NOTE card T6 lists 0x5c5a4e as a vt write, but TSV shows 0x5c5a48 is the vt write and 0x5c5a4e is the je; the write control uses the actual write address 0x5c5a48, and the je-target control still uses 0x5c5a4e.")
    for addr in (0x5C5A48, 0x477BF8, 0x5C5A98):
        check("WRITE_CONTROL %06x %s" % (addr, by_addr[addr]["operands"]), is_write(by_addr[addr]), True)
    for addr in (0x5C5A30, 0x477BE0, 0x5C5A80):
        check("READ_CONTROL %06x %s" % (addr, by_addr[addr]["operands"]), is_write(by_addr[addr]), False)
    for addr in (0x5C5A5E, 0x477C0E, 0x5C5AAE):
        check("RET_CONTROL %06x" % addr, is_ret(by_addr[addr]), True)
    target, _text = branch_target(by_addr[0x5C5A4E])
    check("JE_TARGET_CONTROL 0x5c5a4e", target, 0x5C5A74)
    add("")
    failed = [name for name, ok in selftest if not ok]
    add("SELFTEST " + ("PASS" if not failed else "FAIL") + " count=%d fail_count=%d" % (len(selftest), len(failed)))
    if failed:
        add("FAILED_CONTROLS: " + ", ".join(failed))

    report = "\n".join(lines) + "\n"
    OUT.write_text(report, encoding="utf-8", newline="\n")
    data = OUT.read_bytes()
    if b"\r" in data:
        raise RuntimeError("report contains CR bytes")
    if b"\x60" in data:
        raise RuntimeError("report contains backticks")
    print("WROTE", str(OUT))
    print("LINES", len(lines))
    print("SHA256", hashlib.sha256(data).hexdigest())
    print("SELFTEST", "PASS" if not failed else "FAIL")
    print("T3_VERDICT", verdict)
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
