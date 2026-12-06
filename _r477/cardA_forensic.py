#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R477 card A: static forensic proof for KERNEL32!GetTickCount IAT call chain.

Usage:
    cd /home/t628/projects/ra2-campaign-forge
    python3 _r477/cardA_forensic.py > _r477/cardA_evidence.txt 2>&1

Only static reads are performed. No process is started. The full .text is never
converted to a detail=True Capstone object list: byte-pattern scans are raw
bytes.find(); xref scans are chunked disasm_lite(); detail=True is used only in
small windows around confirmed hit sites.
"""

import hashlib
import re
import struct
import sys
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXE = ROOT / "ra2bench" / "gamemd.exe"
OUT_DIR = ROOT / "_r477"
SUMMARY = OUT_DIR / "cardA_summary.md"

EXPECTED_IMAGE_BASE = 0x400000
EXPECTED_FIRST_THUNK = 0x3E10D0
EXPECTED_OFT = 0x793150
EXPECTED_IDX = 26
EXPECTED_IAT_VA = 0x7E1138
ANCHOR = bytes.fromhex("ff1538117e00")


class Log:
    def __init__(self):
        self.lines = []

    def __call__(self, text=""):
        s = str(text)
        print(s)
        self.lines.append(s)


def u16(b):
    return struct.unpack("<H", b[:2])[0]


def u32(b):
    return struct.unpack("<I", b[:4])[0]


def dec_name(x):
    if isinstance(x, bytes):
        return x.decode("ascii", "replace")
    return "" if x is None else str(x)


def find_all(data, needle):
    out = []
    start = 0
    while True:
        i = data.find(needle, start)
        if i < 0:
            break
        out.append(i)
        start = i + 1
    return out


def parse_hex(text):
    m = re.search(r"0x([0-9a-fA-F]+)", str(text))
    return int(m.group(1), 16) if m else None


def cs_detail():
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OPT_SYNTAX_INTEL

    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = True
    cs.syntax = CS_OPT_SYNTAX_INTEL
    return cs


def cs_lite():
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OPT_SYNTAX_INTEL

    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = False
    cs.syntax = CS_OPT_SYNTAX_INTEL
    return cs


def disasm_window(cs, data, start_off, end_off, base_va):
    if end_off <= start_off:
        return []
    return list(cs.disasm(data[start_off:end_off], base_va + start_off))


def reaches_call(lite_cs, data, cand_off, call_off, base_va):
    if cand_off > call_off:
        return False, 0
    last_end = base_va + cand_off
    count = 0
    for addr, size, _mn, _op in lite_cs.disasm_lite(
        data[cand_off:call_off], base_va + cand_off
    ):
        last_end = addr + size
        count += 1
        if last_end > base_va + call_off:
            return False, count
    return last_end == base_va + call_off, count


def decode_from_start(detail_cs, data, start_off, base_va, max_insns=20000):
    insns = []
    for insn in detail_cs.disasm(data[start_off:], base_va + start_off):
        insns.append(insn)
        if len(insns) >= max_insns:
            break
    return insns


def build_func_map(detail_cs, data, text_start_off, call_off, base_va):
    """Decode forward from the nearest preceding ret/int3 boundary.

    A true function entry follows an aligned boundary in this x86 image. Searching
    backward for arbitrary prologue bytes is unreliable because `sub esp,...`
    also occurs mid-function. Starting from the nearest ret/int3 boundary keeps
    the call on a linear decode path and yields a defensible function start.
    """
    # Pin an alignment point just before the call by decoding forward from a
    # bounded window ending at the call. This avoids whole-section detail state.
    probe_lo = max(text_start_off, call_off - 512)
    probe_insns = list(detail_cs.disasm(data[probe_lo:call_off], base_va + probe_lo))
    align_off = None
    for x in probe_insns:
        if x.address + x.size == base_va + call_off:
            align_off = x.address - base_va
            break
    if align_off is None:
        return None

    # Walk backward instruction-by-instruction (small windows until alignment)
    # to find the closest preceding ret/int3 boundary on the same decode path.
    start_off = None
    start_evidence = None
    cursor = call_off
    while cursor > text_start_off and cursor - text_start_off < 262144:
        win = max(text_start_off, cursor - 256)
        win_insns = list(detail_cs.disasm(data[win:cursor], base_va + win))
        if not win_insns:
            break
        boundary_found = False
        for x in reversed(win_insns):
            if x.mnemonic.startswith("ret") or x.mnemonic == "int3":
                start_off = x.address + x.size - base_va
                start_evidence = "preceding_%s_on_call_alignment" % x.mnemonic
                boundary_found = True
                break
        if boundary_found:
            break
        cursor = win
    if start_off is None:
        start_off = align_off
        start_evidence = "aligned_window_start_no_ret"

    insns = decode_from_start(detail_cs, data, start_off, base_va, max_insns=20000)
    call_va = base_va + call_off
    idx = next((i for i, x in enumerate(insns) if x.address == call_va), None)
    if idx is None:
        # Fallback: decode directly from the alignment point.
        insns = decode_from_start(detail_cs, data, align_off, base_va, max_insns=20000)
        idx = next((i for i, x in enumerate(insns) if x.address == call_va), None)
        if idx is None:
            return None
        start_off = align_off
        start_evidence = "call_alignment_fallback"
    return start_off, start_evidence, insns, idx


def find_function_end_from_insns(insns, call_idx, base_va):
    for x in insns[call_idx + 1 :]:
        if x.mnemonic.startswith("ret"):
            end_off = x.address + x.size - base_va
            return {
                "end_off": end_off,
                "end_va": x.address,
                "end_mnem": x.mnemonic,
                "end_op": x.op_str,
                "end_bytes": bytes(x.bytes).hex(),
                "kind": "ret",
            }
        if x.mnemonic == "int3":
            return {
                "end_off": x.address - base_va,
                "end_va": x.address,
                "end_mnem": x.mnemonic,
                "end_op": x.op_str,
                "end_bytes": bytes(x.bytes).hex(),
                "kind": "int3",
            }
    return None


def eax_access(insn):
    from capstone import CS_AC_READ, CS_AC_WRITE
    from capstone.x86 import X86_OP_REG, X86_REG_EAX

    read = False
    write = False
    try:
        rr = set(insn.regs_read())
        rw = set(insn.regs_write())
        read = X86_REG_EAX in rr
        write = X86_REG_EAX in rw
    except Exception:
        for op in insn.operands:
            if op.type == X86_OP_REG and op.reg == X86_REG_EAX:
                if op.access & CS_AC_READ:
                    read = True
                if op.access & CS_AC_WRITE:
                    write = True
    return read, write




def e8_xrefs_to(lite_cs, data, text_va, target_va):
    count = 0
    examples = []
    scanned = 0
    cursor = 0
    chunk = 65536
    while cursor < len(data):
        end = min(len(data), cursor + chunk)
        last_end = None
        for addr, size, mn, op in lite_cs.disasm_lite(data[cursor:end], text_va + cursor):
            ins_end = addr + size
            if ins_end > text_va + end:
                break
            scanned += 1
            last_end = ins_end
            if mn.lower() != "call":
                continue
            off = addr - text_va
            if off < 0 or off + 5 > len(data) or data[off] != 0xE8:
                continue
            rel = struct.unpack("<i", data[off + 1 : off + 5])[0]
            if ins_end == addr + 5 and addr + 5 + rel == target_va:
                count += 1
                if len(examples) < 12:
                    examples.append(addr)
        if last_end is None or last_end <= text_va + cursor:
            cursor = end
        else:
            cursor = last_end - text_va
    return count, examples, scanned


def main():
    log = Log()
    checks = []

    def check(name, ok, detail=""):
        passed = bool(ok)
        checks.append((name, passed, detail))
        log("[PASS] " + name + " :: " + detail if passed else "[FAIL] " + name + " :: " + detail)

    log("=== R477 CARD A STATIC FORENSIC EVIDENCE ===")
    log("MODE=static_only ; NO gamemd.exe execution ; NO Win32/DirectDraw injection")
    log("EXE=" + str(EXE))
    log("SCRIPT_SHA256=" + hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    log("SCRIPT_LINE_COUNT=" + str(len(Path(__file__).read_text(encoding="utf-8").splitlines())))
    exe_bytes = EXE.read_bytes()
    log("EXE_SHA256=" + hashlib.sha256(exe_bytes).hexdigest())
    log("EXE_SIZE=" + str(len(exe_bytes)))

    try:
        import pefile
    except Exception:
        log("FATAL: pefile import failed")
        traceback.print_exc(file=sys.stdout)
        return 2

    pe = pefile.PE(str(EXE), fast_load=False)
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
    )
    log("PEFILE_VERSION=" + str(getattr(pefile, "__version__", "unknown")))
    log("IMAGE_BASE_FILE=0x%X" % pe.OPTIONAL_HEADER.ImageBase)
    log("IMAGE_BASE_EXPECTED=0x%X" % EXPECTED_IMAGE_BASE)
    check(
        "ImageBase 与背景口径一致",
        pe.OPTIONAL_HEADER.ImageBase == EXPECTED_IMAGE_BASE,
        "file=0x%X expected=0x%X" % (pe.OPTIONAL_HEADER.ImageBase, EXPECTED_IMAGE_BASE),
    )

    if not getattr(pe, "DIRECTORY_ENTRY_IMPORT", None):
        log("FATAL: no import directory")
        return 2

    kernel = None
    for desc in pe.DIRECTORY_ENTRY_IMPORT:
        dll = dec_name(desc.dll)
        log("IMPORT_DLL=" + dll + " imports=" + str(len(desc.imports)))
        if dll.lower() == "kernel32.dll":
            kernel = desc
    if kernel is None:
        log("FATAL: KERNEL32.dll import descriptor not found")
        return 2

    ft = kernel.struct.FirstThunk
    oft = kernel.struct.OriginalFirstThunk
    log("KERNEL32_FIRST_THUNK=0x%X" % ft)
    log("KERNEL32_ORIGINAL_FIRST_THUNK=0x%X" % oft)
    check(
        "FirstThunk 与背景口径一致",
        ft == EXPECTED_FIRST_THUNK,
        "file=0x%X expected=0x%X" % (ft, EXPECTED_FIRST_THUNK),
    )
    check(
        "OriginalFirstThunk 与背景口径一致",
        oft == EXPECTED_OFT,
        "file=0x%X expected=0x%X" % (oft, EXPECTED_OFT),
    )

    def idx_name(idx):
        if idx < 0 or idx >= len(kernel.imports):
            return "<out-of-range>"
        return dec_name(kernel.imports[idx].name)

    idx26_name = idx_name(EXPECTED_IDX)
    idx26_hint = kernel.imports[EXPECTED_IDX].hint
    log("KERNEL32_IDX26_NAME=" + idx26_name)
    log("KERNEL32_IDX26_HINT=0x%X (%d)" % (idx26_hint, idx26_hint))
    log("KERNEL32_IDX26_ADDRESS_FIELD=0x%X" % kernel.imports[EXPECTED_IDX].address)
    check(
        "独立读取 KERNEL32 idx26 名称为 GetTickCount",
        idx26_name.lower() == "gettickcount",
        "idx=%d name=%s hint=0x%X" % (EXPECTED_IDX, idx26_name, idx26_hint),
    )

    wrong_idx = 25 if EXPECTED_IDX != 25 else 27
    wrong_name = idx_name(wrong_idx)
    log("NEG_CTRL_WRONG_IDX=%d NAME=%s" % (wrong_idx, wrong_name))
    check(
        "负向控制：错 idx 名称不同",
        wrong_name.lower() != "gettickcount",
        "idx=%d name=%s" % (wrong_idx, wrong_name),
    )

    # Independent IMAGE_IMPORT_BY_NAME read via OriginalFirstThunk[26].
    oft_slot_rva = oft + 4 * EXPECTED_IDX
    oft_slot_bytes = pe.get_data(oft_slot_rva, 4)
    oft_slot_val = u32(oft_slot_bytes)
    log("OFT26_SLOT_RVA=0x%X" % oft_slot_rva)
    log("OFT26_SLOT_BYTES=" + oft_slot_bytes.hex())
    log("OFT26_SLOT_VALUE=0x%X" % oft_slot_val)
    check(
        "OFT[26] 非 ordinal 导入",
        (oft_slot_val & 0x80000000) == 0,
        "value=0x%X" % oft_slot_val,
    )
    ibn_rva = oft_slot_val & 0x7FFFFFFF
    ibn_raw = pe.get_data(ibn_rva, 512)
    nul = ibn_raw.find(b"\x00", 2)
    if nul < 0:
        log("FATAL: IMAGE_IMPORT_BY_NAME not NUL terminated")
        return 2
    ibn_bytes = ibn_raw[: nul + 1]
    ibn_hint = u16(ibn_bytes[:2])
    ibn_name = ibn_bytes[2:-1].decode("ascii", "replace")
    log("IMPORT_BY_NAME_RVA=0x%X" % ibn_rva)
    log("IMPORT_BY_NAME_BYTES=" + ibn_bytes.hex())
    log("IMPORT_BY_NAME_HINT=0x%X (%d)" % (ibn_hint, ibn_hint))
    log("IMPORT_BY_NAME_NAME=" + ibn_name)
    check(
        "OFT[26] 指向的 IMAGE_IMPORT_BY_NAME 名称与 pefile 一致",
        ibn_name.lower() == idx26_name.lower() and ibn_hint == idx26_hint,
        "ibn=%s hint=0x%X pefile=%s hint=0x%X"
        % (ibn_name, ibn_hint, idx26_name, idx26_hint),
    )

    # IAT slot: VA of the slot is fixed by the thunk array; raw file content is
    # printed and compared as requested, but an unbound FirstThunk normally
    # stores the hint/name RVA rather than the eventual resolved function VA.
    iat_rva = ft + 4 * EXPECTED_IDX
    iat_va = pe.OPTIONAL_HEADER.ImageBase + iat_rva
    iat_file_off = pe.get_offset_from_rva(iat_rva)
    with EXE.open("rb") as fh:
        fh.seek(iat_file_off)
        iat_slot_file_bytes = fh.read(4)
    if len(iat_slot_file_bytes) != 4:
        log("FATAL: short read at IAT file offset")
        return 2
    iat_slot_value = u32(iat_slot_file_bytes)
    log("IAT_SLOT_RVA=0x%X" % iat_rva)
    log("IAT_SLOT_VA=0x%X" % iat_va)
    log("IAT_SLOT_VA_EXPECTED=0x%X" % EXPECTED_IAT_VA)
    log("IAT_SLOT_FILE_OFFSET=0x%X" % iat_file_off)
    log("IAT_SLOT_FILE_BYTES=" + iat_slot_file_bytes.hex())
    log("IAT_SLOT_FILE_VALUE=0x%X" % iat_slot_value)
    log(
        "IAT_SLOT_CONTENT_EQUALS_EXPECTED_VA="
        + ("YES" if iat_slot_value == EXPECTED_IAT_VA else "NO")
    )
    if iat_slot_value != EXPECTED_IAT_VA:
        log(
            "NOTE: 0x%X 是 IAT 槽的 VA；文件内 FirstThunk 初值 0x%X 通常是 IMAGE_IMPORT_BY_NAME RVA，"
            "加载器在运行时写入函数地址。按卡要求保留显式对比，但不把文件初值相等作为通过条件。"
            % (EXPECTED_IAT_VA, iat_slot_value)
        )
    check(
        "IAT 槽 VA 与预期一致",
        iat_va == EXPECTED_IAT_VA,
        "computed=0x%X expected=0x%X" % (iat_va, EXPECTED_IAT_VA),
    )

    # .text raw section data.
    text_sec = None
    for sec in pe.sections:
        if sec.Name.rstrip(b"\x00") == b".text":
            text_sec = sec
            break
    if text_sec is None:
        log("FATAL: .text section not found")
        return 2
    text_data = text_sec.get_data()
    text_rva = text_sec.VirtualAddress
    text_va = pe.OPTIONAL_HEADER.ImageBase + text_rva
    text_ptr = text_sec.PointerToRawData
    log("TEXT_SECTION=.text")
    log("TEXT_VIRTUAL_ADDRESS=0x%X" % text_rva)
    log("TEXT_VIRTUAL_SIZE=0x%X" % text_sec.Misc_VirtualSize)
    log("TEXT_SIZE_OF_RAW_DATA=0x%X" % text_sec.SizeOfRawData)
    log("TEXT_POINTER_TO_RAW_DATA=0x%X" % text_ptr)
    log("TEXT_RAW_LEN=%d" % len(text_data))
    log("TEXT_RAW_SHA256=" + hashlib.sha256(text_data).hexdigest())

    def off_to_va(off):
        return text_va + (off - text_ptr)

    anchor_hits = find_all(text_data, ANCHOR)
    log("ANCHOR_HEX=" + ANCHOR.hex())
    log("ANCHOR_HIT_COUNT=%d" % len(anchor_hits))
    for i, off in enumerate(anchor_hits, 1):
        log(
            "ANCHOR_HIT_%d FILE_OFF=0x%X RVA=0x%X VA=0x%X BYTES=%s"
            % (i, off, text_rva + (off - text_ptr), off_to_va(off), text_data[off : off + 6].hex())
        )

    # Negative controls. "shift +1/+2" is tested both as shifted byte sequences
    # and as exact-anchor matches starting at hit_off+1 / hit_off+2.
    ctrl_p1_seq = ANCHOR[1:] + ANCHOR[:1]
    ctrl_p2_seq = ANCHOR[2:] + ANCHOR[:2]
    ctrl_last01 = bytes.fromhex("ff1538117e01")
    ctrl_deadbeef = bytes.fromhex("deadbeef")
    h_p1_seq = find_all(text_data, ctrl_p1_seq)
    h_p2_seq = find_all(text_data, ctrl_p2_seq)
    h_p1_off = [
        o + 1
        for o in anchor_hits
        if o + 1 + len(ANCHOR) <= len(text_data)
        and text_data[o + 1 : o + 1 + len(ANCHOR)] == ANCHOR
    ]
    h_p2_off = [
        o + 2
        for o in anchor_hits
        if o + 2 + len(ANCHOR) <= len(text_data)
        and text_data[o + 2 : o + 2 + len(ANCHOR)] == ANCHOR
    ]
    h_last01 = find_all(text_data, ctrl_last01)
    h_deadbeef = find_all(text_data, ctrl_deadbeef)
    log("NEG_CTRL_SHIFT_PLUS1_SEQ=" + ctrl_p1_seq.hex() + " HITS=" + str(len(h_p1_seq)))
    log("NEG_CTRL_SHIFT_PLUS2_SEQ=" + ctrl_p2_seq.hex() + " HITS=" + str(len(h_p2_seq)))
    log("NEG_CTRL_ANCHOR_AT_HIT_PLUS1_COUNT=" + str(len(h_p1_off)))
    log("NEG_CTRL_ANCHOR_AT_HIT_PLUS2_COUNT=" + str(len(h_p2_off)))
    log("NEG_CTRL_LAST_BYTE_01=" + ctrl_last01.hex() + " HITS=" + str(len(h_last01)))
    log("NEG_CTRL_DEADBEEF=" + ctrl_deadbeef.hex() + " HITS=" + str(len(h_deadbeef)))
    neg_all_zero = not any([h_p1_seq, h_p2_seq, h_p1_off, h_p2_off, h_last01, h_deadbeef])
    check(
        "反控：错锚 +1/+2、末字节 01、deadbeef 均 0 命中",
        neg_all_zero,
        "p1seq=%d p2seq=%d p1off=%d p2off=%d last01=%d deadbeef=%d"
        % (len(h_p1_seq), len(h_p2_seq), len(h_p1_off), len(h_p2_off), len(h_last01), len(h_deadbeef)),
    )

    # Positive control: a real imported kernel32 API with the same FF15 form.
    pos_candidates = []
    for nm in ("HeapFree", "VirtualQuery"):
        idx = next((i for i, imp in enumerate(kernel.imports) if dec_name(imp.name) == nm), None)
        if idx is None:
            log("POS_CTRL_CANDIDATE=" + nm + " NOT_IMPORTED")
            continue
        p_iat_rva = ft + 4 * idx
        p_iat_va = pe.OPTIONAL_HEADER.ImageBase + p_iat_rva
        p_anchor = b"\xff\x15" + struct.pack("<I", p_iat_va)
        p_hits = find_all(text_data, p_anchor)
        log(
            "POS_CTRL_CANDIDATE=%s IDX=%d IAT_VA=0x%X ANCHOR=%s HITS=%d"
            % (nm, idx, p_iat_va, p_anchor.hex(), len(p_hits))
        )
        pos_candidates.append((nm, idx, p_iat_va, p_anchor, p_hits))
    if not pos_candidates:
        log("FATAL: no positive-control candidate found")
        return 2
    pos = next(
        (c for c in pos_candidates if c[0] == "HeapFree" and len(c[4]) > 0),
        next((c for c in pos_candidates if len(c[4]) > 0), pos_candidates[0]),
    )
    pos_name, pos_idx, pos_iat_va, pos_anchor, pos_hits = pos
    log(
        "POS_CTRL_SELECTED=%s IDX=%d IAT_VA=0x%X ANCHOR=%s HITS=%d"
        % (pos_name, pos_idx, pos_iat_va, pos_anchor.hex(), len(pos_hits))
    )
    for i, off in enumerate(pos_hits[:8], 1):
        log(
            "POS_CTRL_HIT_%d FILE_OFF=0x%X RVA=0x%X VA=0x%X"
            % (i, off, text_rva + (off - text_ptr), off_to_va(off))
        )
    check(
        "正控：真实 FF15 IAT 裸锚非零命中",
        len(pos_hits) > 0,
        "name=%s hits=%d" % (pos_name, len(pos_hits)),
    )

    dcs = cs_detail()
    lcs = cs_lite()
    xref_cache = {}
    records = []

    for n, off in enumerate(anchor_hits, 1):
        call_va = off_to_va(off)
        log("")
        log("=== HIT SITE %d/%d FILE_OFF=0x%X VA=0x%X ===" % (n, len(anchor_hits), off, call_va))

        one = list(dcs.disasm(text_data[off : off + 16], call_va, count=1))
        if not one:
            log("FATAL: Capstone produced no instruction at hit")
            check("站点 %d 单指令 detail 反汇编" % n, False, "no instruction")
            continue
        ins = one[0]
        call_bytes = bytes(ins.bytes)
        call_target = parse_hex(ins.op_str)
        log(
            "CALL_INSN VA=0x%X MNEM=%s OP=%s BYTES=%s TARGET=0x%s"
            % (
                ins.address,
                ins.mnemonic,
                ins.op_str,
                call_bytes.hex(),
                "%X" % call_target if call_target is not None else "None",
            )
        )
        call_ok = (
            call_bytes == ANCHOR
            and ins.mnemonic == "call"
            and call_target == EXPECTED_IAT_VA
        )
        check(
            "站点 %d 命中确为 call [0x7E1138]" % n,
            call_ok,
            "bytes=%s mnem=%s target=%s" % (call_bytes.hex(), ins.mnemonic, ins.op_str),
        )

        fmap = build_func_map(dcs, text_data, text_ptr, off, text_va)
        if fmap is None:
            log("FATAL: function decode path containing call not located")
            check("站点 %d 函数起点定位" % n, False, "not found")
            continue
        fstart_off, fdesc, func_insns, call_idx = fmap
        fstart_va = off_to_va(fstart_off)
        log(
            "FUNC_START FILE_OFF=0x%X VA=0x%X EVIDENCE=%s INSNS_TO_CALL=%d"
            % (fstart_off, fstart_va, fdesc, call_idx)
        )
        log("FUNC_PROLOGUE_BYTES=" + text_data[fstart_off : min(fstart_off + 24, off)].hex())

        fend = find_function_end_from_insns(func_insns, call_idx, text_va)
        if fend is None:
            log("FATAL: function ret/int3 end not located")
            check("站点 %d 函数终点定位" % n, False, "not found")
            continue
        fend["int3_pad_len"] = 0
        p = fend["end_off"]
        while p < len(text_data) and text_data[p] == 0xCC:
            p += 1
        fend["int3_pad_len"] = p - fend["end_off"]
        log(
            "FUNC_END VA=0x%X FILE_OFF=0x%X KIND=%s INSN=%s %s BYTES=%s INT3_PAD=%d"
            % (
                fend["end_va"],
                fend["end_off"],
                fend["kind"],
                fend["end_mnem"],
                fend["end_op"],
                fend["end_bytes"],
                fend["int3_pad_len"],
            )
        )

        if call_idx is None:
            log("FATAL: call site not on linear decode from function start")
            check("站点 %d 函数边界与 call 对齐" % n, False, "call not decoded in function")
            continue
        log("FUNC_INSN_COUNT_TOTAL=%d CALL_INDEX_IN_FUNC=%d" % (len(func_insns), call_idx))

        first_eax = None
        for x in func_insns[call_idx + 1 :]:
            rr, rw = eax_access(x)
            if rr or rw:
                first_eax = (x, rr, rw)
                break
        if first_eax is None:
            log("EAX_FIRST_ACCESS_AFTER_CALL=NONE before function end")
        else:
            x, rr, rw = first_eax
            log(
                "EAX_FIRST_ACCESS_AFTER_CALL VA=0x%X BYTES=%s INSN=%s %s READ=%d WRITE=%d"
                % (x.address, bytes(x.bytes).hex(), x.mnemonic, x.op_str, int(rr), int(rw))
            )

        ctx_start_off = max(text_ptr, off - 256)
        ctx_va = text_va + off
        ctx_insns = list(dcs.disasm(text_data[ctx_start_off : off + 1024], text_va + ctx_start_off))
        ctx_idx = next((i for i, x in enumerate(ctx_insns) if x.address == ctx_va), None)
        if ctx_idx is None or ctx_idx < 12:
            ctx_start_off = max(text_ptr, off - 512)
            ctx_insns = list(dcs.disasm(text_data[ctx_start_off : off + 1024], text_va + ctx_start_off))
            ctx_idx = next((i for i, x in enumerate(ctx_insns) if x.address == ctx_va), None)
        if ctx_idx is None:
            log("FATAL: call site missing from context decode")
            check("站点 %d context 反汇编" % n, False, "call missing")
            continue
        before = min(12, ctx_idx)
        after = min(12, len(ctx_insns) - ctx_idx - 1)
        log(
            "CONTEXT_START_FILE_OFF=0x%X CONTEXT_START_VA=0x%X CALL_INDEX=%d BEFORE=%d AFTER=%d"
            % (ctx_start_off, off_to_va(ctx_start_off), ctx_idx, before, after)
        )
        online = max(0, ctx_idx - 12)
        hi = min(len(ctx_insns), ctx_idx + 13)
        for i in range(online, hi):
            x = ctx_insns[i]
            mark = "CALL" if i == ctx_idx else ("PRE " if i < ctx_idx else "POST")
            log(
                "  %s VA=0x%X BYTES=%-20s %s %s"
                % (mark, x.address, bytes(x.bytes).hex(), x.mnemonic, x.op_str)
            )
        check(
            "站点 %d 前后至少 12 条指令 detail 上下文" % n,
            before >= 12 and after >= 12,
            "before=%d after=%d" % (before, after),
        )

        if fstart_va not in xref_cache:
            cnt, examples, scanned = e8_xrefs_to(lcs, text_data, text_va, fstart_va)
            xref_cache[fstart_va] = (cnt, examples, scanned)
        xcnt, xexamples, xscanned = xref_cache[fstart_va]
        log(
            "E8_XREFS_TO_FUNC VA=0x%X COUNT=%d CHUNK_SCAN_INSNS=%d EXAMPLES=%s"
            % (
                fstart_va,
                xcnt,
                xscanned,
                ",".join("0x%X" % a for a in xexamples) if xexamples else "NONE",
            )
        )

        records.append(
            {
                "n": n,
                "hit_off": off,
                "call_va": call_va,
                "call_ok": call_ok,
                "fstart_va": fstart_va,
                "fdesc": fdesc,
                "fend_va": fend["end_va"],
                "fend_kind": fend["kind"],
                "eax": first_eax,
                "before": before,
                "after": after,
                "xcount": xcnt,
                "xexamples": xexamples,
            }
        )

    if len(anchor_hits) == 0:
        hypothesis = "H3"
    elif len(anchor_hits) == 1:
        hypothesis = "H1"
    else:
        hypothesis = "H2"
    log("")
    log("=== HYPOTHESIS ===")
    log("ANCHOR_HIT_COUNT=%d" % len(anchor_hits))
    log("VERIFIED_SITE_COUNT=%d" % len(records))
    log("HYPOTHESIS=%s" % hypothesis)
    log(
        "HYPOTHESIS_BASIS=实测 .text 裸锚 ff1538117e00 命中 %d 处；逐一 detail 反汇编确认 %d 处。"
        % (len(anchor_hits), len(records))
    )
    check(
        "H 判定与实测命中数一致",
        (hypothesis == "H1" and len(anchor_hits) == 1)
        or (hypothesis == "H2" and len(anchor_hits) > 1)
        or (hypothesis == "H3" and len(anchor_hits) == 0),
        "hypothesis=%s hits=%d" % (hypothesis, len(anchor_hits)),
    )
    check(
        "全部真实站点 call 字节与目标核验",
        all(r["call_ok"] for r in records) and len(records) == len(anchor_hits),
        "records=%d hits=%d" % (len(records), len(anchor_hits)),
    )
    check(
        "全部真实站点具备前后 12 条 detail 上下文",
        all(r["before"] >= 12 and r["after"] >= 12 for r in records),
        "min_before=%s min_after=%s"
        % (
            min([r["before"] for r in records], default=0),
            min([r["after"] for r in records], default=0),
        ),
    )

    all_pass = all(ok for _n, ok, _d in checks)
    status = "ALL_PASS" if all_pass else "HAS_FAIL"
    log("")
    log("=== SELF-TEST SUMMARY ===")
    for name, ok, detail in checks:
        log(("PASS " if ok else "FAIL ") + name + " :: " + detail)
    log("CHECKS_TOTAL=%d CHECKS_PASS=%d CHECKS_FAIL=%d" % (
        len(checks), sum(1 for _n, ok, _d in checks if ok), sum(1 for _n, ok, _d in checks if not ok)
    ))
    log("FINAL_STATUS=" + status)

    def eax_str(r):
        if r["eax"] is None:
            return "无（函数结束前未出现 EAX 访问）"
        x, rr, rw = r["eax"]
        return "0x%X: %s %s（读=%d 写=%d）" % (x.address, x.mnemonic, x.op_str, int(rr), int(rw))

    summary = []
    summary.append("# R477 卡 A 执行摘要")
    summary.append("")
    summary.append("- 模式：纯静态取证；未启动 `gamemd.exe`，未做 Win32/DirectDraw 动态采样。")
    summary.append("- 二进制：`ra2bench/gamemd.exe`，SHA256=" + hashlib.sha256(exe_bytes).hexdigest() + "。")
    summary.append(
        "- 导入表独立核验：KERNEL32.dll idx26 = %s，Hint=0x%X；OriginalFirstThunk=0x%X，FirstThunk=0x%X；IAT 槽 VA=0x%X（与预期一致）。"
        % (idx26_name, idx26_hint, oft, ft, iat_va)
    )
    summary.append(
        "- IMAGE_IMPORT_BY_NAME：RVA=0x%X，字节=%s，名称=%s，Hint=0x%X。"
        % (ibn_rva, ibn_bytes.hex(), ibn_name, ibn_hint)
    )
    summary.append(
        "- IAT 文件映射：RVA=0x%X -> 文件偏移=0x%X，4 字节=%s，值=0x%X；与预期槽 VA 0x%X 的内容对比=%s。文件内 FirstThunk 初值通常为名称 RVA，此差异不代表调用锚错误。"
        % (
            iat_rva,
            iat_file_off,
            iat_slot_file_bytes.hex(),
            iat_slot_value,
            EXPECTED_IAT_VA,
            "相等" if iat_slot_value == EXPECTED_IAT_VA else "不等",
        )
    )
    summary.append(
        "- .text 裸锚 `%s` 实测命中 %d 处；错锚 +1/+2、末字节改 01、deadbeef 反控均 0 命中；正控 %s（idx=%d，IAT VA=0x%X）命中 %d 处。"
        % (ANCHOR.hex(), len(anchor_hits), pos_name, pos_idx, pos_iat_va, len(pos_hits))
    )
    summary.append("")
    summary.append("## 调用站点与函数边界")
    if not records:
        summary.append("- 无真实命中站点。")
    for r in records:
        summary.append(
            "- 站点%d：call VA=0x%X；函数起点=0x%X（%s）；函数终点=0x%X（%s）；EAX 后续首次访问：%s；E8 直调该函数计数=%d，示例=%s。"
            % (
                r["n"],
                r["call_va"],
                r["fstart_va"],
                r["fdesc"],
                r["fend_va"],
                r["fend_kind"],
                eax_str(r),
                r["xcount"],
                ",".join("0x%X" % a for a in r["xexamples"][:5]) if r["xexamples"] else "无",
            )
        )
    summary.append("")
    summary.append("## 判定")
    summary.append(
        "- **%s**：依据为实测 .text 裸锚命中 %d 处、逐一 detail 反汇编确认 %d 处；%s。"
        % (
            hypothesis,
            len(anchor_hits),
            len(records),
            "H1=唯一真实调用" if hypothesis == "H1" else ("H2=多处真实调用" if hypothesis == "H2" else "H3=无真实调用"),
        )
    )
    summary.append(
        "- 自测：%s（%d/%d 通过）。完整证据见 `_r477/cardA_evidence.txt`。"
        % (status, sum(1 for _n, ok, _d in checks if ok), len(checks))
    )
    summary.append(
        "- 重跑命令：`cd /home/t628/projects/ra2-campaign-forge && python3 _r477/cardA_forensic.py > _r477/cardA_evidence.txt 2>&1`。"
    )
    SUMMARY.write_text("\n".join(summary) + "\n", encoding="utf-8")
    log("SUMMARY_WRITTEN=" + str(SUMMARY))
    log("SUMMARY_LINE_COUNT=" + str(len(summary)))
    log("EVIDENCE_LINE_COUNT=" + str(len(log.lines) + 1))
    return 0 if all_pass else 1


if __name__ == "__main__":
    try:
        rc = main()
    except Exception:
        traceback.print_exc(file=sys.stdout)
        rc = 2
    sys.exit(rc)
