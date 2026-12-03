#!/usr/bin/env python3
"""R295 round8 card A: single-run static evidence collector for dword at 0x889f64."""

import hashlib
import os
import re
import struct
import subprocess
import sys
import traceback
from collections import deque

import pefile

WORKDIR = "/home/t628/projects/ra2-campaign-forge"
PE_PATH = os.path.join(WORKDIR, "ra2bench/gamemd.exe")
CORPUS_PATH = os.path.join(WORKDIR, "_r281_lead/insn.tsv")
OUT_DIR = os.path.join(WORKDIR, "_r295/round8/a")
RESULT_PATH = os.path.join(OUT_DIR, "result_a.txt")
SUMMARY_PATH = os.path.join(OUT_DIR, "SUMMARY_A.md")

EXPECT_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_CORPUS_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE_SIZE = 4825360
EXPECT_CORPUS_LINES = 1392706

TARGET_VA = 0x889F64
FABRICATED_VA = 0x12345678
KNOWN_VA = 0x5D759A
KNOWN_BYTES = "8954246c"

TARGET_RE = re.compile(r"0[xX]0*889f64(?![0-9a-fA-F])", re.IGNORECASE)
FABRICATED_RE = re.compile(r"0[xX]0*12345678(?![0-9a-fA-F])", re.IGNORECASE)


class TeeStdout:
    """Write stdout to both terminal and result_a.txt with LF-only newlines."""

    def __init__(self, stream, path):
        self.stream = stream
        self.file = open(path, "w", encoding="utf-8", newline="\n")

    def write(self, text):
        self.stream.write(text)
        self.file.write(text)
        return len(text)

    def flush(self):
        self.stream.flush()
        self.file.flush()

    def isatty(self):
        return False


def sha256_bytes(data):
    h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()


def sha256_file_chunked(path, chunk_size=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            h.update(chunk)
    return h.hexdigest()


def hex_bytes(data):
    return " ".join(f"{b:02x}" for b in data)


def ascii_render(data):
    out = []
    for b in data:
        if b == 9:
            out.append("\\t")
        elif b == 10:
            out.append("\\n")
        elif 0x20 <= b <= 0x7E:
            out.append(chr(b))
        else:
            out.append(".")
    return "".join(out)


def first_nul_and_printable(data):
    """Return (index, printable_before_index, reason)."""
    for i, b in enumerate(data):
        if b == 0:
            return i, True, "NUL_FOUND"
        allowed = (0x20 <= b <= 0x7E) or b in (9, 10)
        if not allowed:
            return i, False, f"NONPRINTABLE_BYTE_0x{b:02x}_AT_INDEX_{i}"
    return None, False, "NO_NUL_IN_DUMP"


def section_list(pe, image_base):
    sections = []
    for s in pe.sections:
        name = s.Name.decode("latin1", "replace").rstrip("\x00").strip()
        virtual_size = int(getattr(s, "Misc_VirtualSize", 0) or getattr(s, "Misc", 0))
        characteristics = int(s.Characteristics)
        sections.append(
            {
                "name": name or "(unnamed)",
                "va": image_base + int(s.VirtualAddress),
                "virtual_size": virtual_size,
                "raw_size": int(s.SizeOfRawData),
                "raw_ptr": int(s.PointerToRawData),
                "readable": bool(characteristics & 0x40000000),
                "writable": bool(characteristics & 0x80000000),
                "characteristics": characteristics,
            }
        )
    return sections


def va_to_section(sections, va):
    for sec in sections:
        if sec["va"] <= va < sec["va"] + sec["virtual_size"]:
            return sec
    return None


def va_to_file(sections, va):
    sec = va_to_section(sections, va)
    if sec is None:
        return None, None
    delta = va - sec["va"]
    off = sec["raw_ptr"] + delta
    if delta >= sec["raw_size"] or off >= sec["raw_ptr"] + sec["raw_size"]:
        return sec, None  # virtual-only tail (loader zero-fill / BSS)
    return sec, off


def file_to_va(pe, sections, image_base, off):
    headers_size = int(pe.OPTIONAL_HEADER.SizeOfHeaders)
    if off < headers_size:
        return image_base + off, "(headers)"
    for sec in sections:
        if sec["raw_ptr"] <= off < sec["raw_ptr"] + sec["raw_size"]:
            return sec["va"] + (off - sec["raw_ptr"]), sec["name"]
    return None, None


def sec_desc(sec):
    if sec is None:
        return "NONE"
    return (
        f"{sec['name']} va=0x{sec['va']:08x} virtual_size=0x{sec['virtual_size']:x} "
        f"raw_ptr=0x{sec['raw_ptr']:x} raw_size=0x{sec['raw_size']:x} "
        f"readable={sec['readable']} writable={sec['writable']} "
        f"characteristics=0x{sec['characteristics']:08x}"
    )


def classify_operands(operands, mnemonic):
    """Classify how a corpus line references 0x889f64."""
    op = operands.strip().lower()
    if "[" in op:
        return "MEMORY_OPERAND_BRACKETED"
    m = mnemonic.strip().lower()
    if m == "push":
        return "IMMEDIATE_PUSH"
    if m.startswith("mov") and re.match(r"^(e?[a-d]x|e?[sd]i|e?bp|e?sp|r\d+d?)\s*,", op):
        return "IMMEDIATE_TO_REG"
    return "OTHER_IMMEDIATE"


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    sys.stdout = TeeStdout(sys.stdout, RESULT_PATH)

    print("=== R295 ROUND8 CARD A STATIC EVIDENCE ===")
    print("MODE: foreground static only; no gamemd.exe launch, no injection, no invariant writes")
    print("TIMEOUT: external 180s foreground timeout enforced by harness; no background jobs started")
    print("CAPSTONE: not used (corpus TSV + pefile section mapping only)")
    print("RESULT_FILE: " + RESULT_PATH)

    hard_failures = []

    pe_data = open(PE_PATH, "rb").read()
    pe_sha = sha256_bytes(pe_data)
    pe_size = len(pe_data)
    corpus_sha = sha256_file_chunked(CORPUS_PATH)

    print("\n=== STEP 1: INPUT VERIFICATION ===")
    print(
        f"PE_SHA256 expected={EXPECT_PE_SHA} actual={pe_sha} "
        f"{'PASS' if pe_sha == EXPECT_PE_SHA else 'FAIL'}"
    )
    print(
        f"PE_SIZE expected={EXPECT_PE_SIZE} actual={pe_size} "
        f"{'PASS' if pe_size == EXPECT_PE_SIZE else 'FAIL'}"
    )
    print(
        f"CORPUS_SHA256 expected={EXPECT_CORPUS_SHA} actual={corpus_sha} "
        f"{'PASS' if corpus_sha == EXPECT_CORPUS_SHA else 'FAIL'}"
    )
    if pe_sha != EXPECT_PE_SHA:
        hard_failures.append("PE sha256 mismatch")
    if pe_size != EXPECT_PE_SIZE:
        hard_failures.append("PE size mismatch")
    if corpus_sha != EXPECT_CORPUS_SHA:
        hard_failures.append("corpus sha256 mismatch")

    pe = pefile.PE(PE_PATH, fast_load=True)
    image_base = int(pe.OPTIONAL_HEADER.ImageBase)
    sections = section_list(pe, image_base)
    print(f"IMAGE_BASE=0x{image_base:08x} SECTION_COUNT={len(sections)}")
    for sec in sections:
        print(f"SECTION {sec['name']}: {sec_desc(sec)}")

    print("\n=== STEP 2: MAP 0x889f64 AND READ RAW DWORD ===")
    target_sec, target_off = va_to_file(sections, TARGET_VA)
    print(f"TARGET_VA=0x{TARGET_VA:08x} section={sec_desc(target_sec)}")
    print(
        f"TARGET_FILE_OFFSET="
        + (f"0x{target_off:x}" if target_off is not None else "NONE (virtual-only tail / BSS)")
    )
    raw_dword = None
    bss_tail_delta = None
    naive_off = None
    if target_sec is None:
        print("TARGET_STATUS: NOT_IN_ANY_SECTION")
        hard_failures.append("0x889f64 not in any section")
    else:
        delta = TARGET_VA - target_sec["va"]
        naive_off = target_sec["raw_ptr"] + delta
        print(
            f"TARGET_DELTA_IN_SECTION=0x{delta:x} NAIVE_RAW_OFFSET=0x{naive_off:x} "
            f"SECTION_RAW_END=0x{target_sec['raw_ptr'] + target_sec['raw_size']:x}"
        )
        if target_off is None:
            bss_tail_delta = delta - target_sec["raw_size"]
            print(
                f"TARGET_STATUS: VIRTUAL_ONLY_BSS_TAIL bytes_beyond_raw=0x{bss_tail_delta:x} "
                f"({bss_tail_delta} decimal)"
            )
            naive_sec, naive_va = file_to_va(pe, sections, image_base, naive_off)
            print(
                f"NAIVE_OFFSET_WARNING: 0x{naive_off:x} belongs to section "
                f"{naive_sec or 'NONE'} at VA "
                + (f"0x{naive_va:08x}" if isinstance(naive_va, int) else str(naive_va))
                + "; it is NOT the dword at 0x889f64"
            )
            print("RAW_DWORD: NOT_FILE_BACKED; loader zero-fills this range (value 0x00000000 at load)")
            raw_dword = 0
            dword_source = "LOADER_ZERO_FILL"
        else:
            dword_source = "FILE_BACKED_RAW"
            raw_bytes = pe_data[target_off : target_off + 4]
            raw_dword = struct.unpack_from("<I", pe_data, target_off)[0]
            print(f"RAW_DWORD_SOURCE={dword_source} bytes={hex_bytes(raw_bytes)} value=0x{raw_dword:08x}")
            start = max(0, target_off - 16)
            end = min(pe_size, start + 32)
            around = pe_data[start:end]
            print(
                f"AROUND_32 file_off=0x{start:x}..0x{end:x} len={len(around)} "
                f"hex={hex_bytes(around)} ascii={ascii_render(around)}"
            )
    print(f"DWORD_SOURCE={dword_source}")

    print("\n=== STEP 3: MAP DWORD VALUE V ===")
    v_in_section = False
    v_string_ok = False
    v_dump = b""
    v_nul_index = None
    v_printable = False
    v_reason = "V_UNAVAILABLE"
    v_sec = None
    if raw_dword is not None:
        print(f"V=0x{raw_dword:08x} (source={dword_source})")
        v_sec = va_to_section(sections, raw_dword)
        if v_sec is None:
            print("V_SECTION: NOT_IN_ANY_SECTION")
            v_reason = "V_NOT_IN_SECTION"
        else:
            v_in_section = True
            print(f"V_SECTION: {sec_desc(v_sec)}")
            _, v_off = va_to_file(sections, raw_dword)
            if v_off is None:
                print("V_FILE_OFFSET: NONE (virtual range present but no raw bytes)")
                v_reason = "V_NO_RAW_BYTES"
            else:
                v_dump = pe_data[v_off : min(pe_size, v_off + 64)]
                print(f"V_FILE_OFFSET=0x{v_off:x} DUMP_LEN={len(v_dump)}")
                print(f"V_HEX64={hex_bytes(v_dump)}")
                print(f"V_ASCII64={ascii_render(v_dump)}")
                v_nul_index, v_printable, v_reason = first_nul_and_printable(v_dump)
                nul_text = "NONE" if v_nul_index is None else str(v_nul_index)
                print(
                    f"FIRST_NUL_INDEX={nul_text} PRINTABLE_BEFORE_NUL={v_printable} "
                    f"REASON={v_reason}"
                )
                if v_nul_index is not None:
                    prefix = v_dump[:v_nul_index]
                    print(
                        f"STRING_BYTES_BEFORE_NUL len={v_nul_index} "
                        f"hex={hex_bytes(prefix)} ascii={ascii_render(prefix)}"
                    )
                v_string_ok = v_printable and v_nul_index is not None
        print(f"H1_CRITERIA in_section={v_in_section} nul_terminated_ascii={v_string_ok}")
    else:
        print("V=UNAVAILABLE")

    print("\n=== STEP 4: CORPUS SCAN + ALIGNED RAW DWORD SCAN ===")
    pre_deque = deque(maxlen=12)
    hits = []
    corpus_line_count = 0
    known_control = False
    fabricated_refs = 0
    ref_classes = {}

    with open(CORPUS_PATH, "r", encoding="utf-8", errors="replace", newline="") as fh:
        for lineno, raw_line in enumerate(fh, 1):
            corpus_line_count += 1
            raw = raw_line.rstrip("\r\n")
            parts = raw.split("\t", 3)
            if len(parts) < 4:
                continue
            va_s, bytes_s, mnemonic, operands = parts[0], parts[1], parts[2], parts[3]
            if TARGET_RE.search(operands):
                cls = classify_operands(operands, mnemonic)
                ref_classes[cls] = ref_classes.get(cls, 0) + 1
                hits.append(
                    {
                        "line": lineno,
                        "va": va_s,
                        "bytes": bytes_s,
                        "mnemonic": mnemonic,
                        "operands": operands,
                        "class": cls,
                        "pre": list(pre_deque),
                    }
                )
            pre_deque.append(f"L{lineno}: {raw}")
            if FABRICATED_RE.search(operands):
                fabricated_refs += 1
            try:
                norm_bytes = "".join(bytes_s.split()).lower()
                if int(va_s, 16) == KNOWN_VA and norm_bytes == KNOWN_BYTES:
                    known_control = True
            except ValueError:
                pass

    print(
        f"CORPUS_LINE_COUNT actual={corpus_line_count} expected={EXPECT_CORPUS_LINES} "
        f"{'PASS' if corpus_line_count == EXPECT_CORPUS_LINES else 'FAIL'}"
    )
    if corpus_line_count != EXPECT_CORPUS_LINES:
        hard_failures.append("corpus line count mismatch")

    print(f"TARGET_REFERENCE_COUNT={len(hits)}")
    print("TARGET_REFERENCE_CLASSES=" + (", ".join(f"{k}={v}" for k, v in sorted(ref_classes.items())) or "NONE"))
    for hit in hits:
        print(
            f"REF line={hit['line']} VA={hit['va']} bytes={hit['bytes']} "
            f"mnemonic={hit['mnemonic']} operands={hit['operands']} class={hit['class']}"
        )
    if not hits:
        print("REF: NONE")

    target_pattern = struct.pack("<I", TARGET_VA)
    raw_hits = []
    for off in range(0, max(0, pe_size - 3), 4):
        if pe_data[off : off + 4] == target_pattern:
            mapped_va, mapped_sec = file_to_va(pe, sections, image_base, off)
            raw_hits.append((off, mapped_va, mapped_sec))
    print(f"ALIGNED_RAW_DWORD_OCCURRENCE_COUNT={len(raw_hits)}")
    for off, mapped_va, mapped_sec in raw_hits:
        va_text = "NONE" if mapped_va is None else f"0x{mapped_va:08x}"
        print(
            f"RAW_HIT file_off=0x{off:x} mapped_va={va_text} section={mapped_sec or 'NONE'}"
        )
    if not raw_hits:
        print("RAW_HIT: NONE")

    print("\n=== STEP 5: 12-LINE CORPUS WINDOWS AROUND EACH REFERENCE ===")
    if not hits:
        print("NO_CORPUS_REFERENCES; NO_WINDOWS")
    else:
        needed = set()
        for hit in hits:
            line = hit["line"]
            for n in range(max(1, line - 12), min(corpus_line_count, line + 12) + 1):
                needed.add(n)
        post_lines = {}
        with open(CORPUS_PATH, "r", encoding="utf-8", errors="replace", newline="") as fh:
            for lineno, raw_line in enumerate(fh, 1):
                if lineno in needed:
                    post_lines[lineno] = f"L{lineno}: {raw_line.rstrip(chr(10) + chr(13))}"
        for hit in hits:
            line = hit["line"]
            print(
                f"--- WINDOW line={line} VA={hit['va']} bytes={hit['bytes']} "
                f"mnemonic={hit['mnemonic']} operands={hit['operands']} class={hit['class']} ---"
            )
            print("BEFORE_12:")
            for row in hit["pre"]:
                print("  " + row)
            print("HIT:")
            print(
                f"  L{line}: {hit['va']}\t{hit['bytes']}\t{hit['mnemonic']}\t{hit['operands']}"
            )
            print("AFTER_12:")
            for n in range(line + 1, min(corpus_line_count, line + 12) + 1):
                if n in post_lines:
                    print("  " + post_lines[n])

    print("\n=== STEP 6: CONTROLS ===")
    pos1 = known_control
    print(
        f"POS1 known_instruction VA=0x{KNOWN_VA:08x} bytes={KNOWN_BYTES} "
        f"{'PASS' if pos1 else 'FAIL'}"
    )
    pos2 = bool(hits) or (raw_dword is not None and raw_dword != 0)
    print(
        f"POS2 operand_ref_count={len(hits)} raw_dword_nonzero="
        f"{raw_dword is not None and raw_dword != 0} {'PASS' if pos2 else 'FAIL'}"
    )
    fab_sec = va_to_section(sections, FABRICATED_VA)
    neg = fab_sec is None and fabricated_refs == 0
    print(
        f"NEG fabricated_VA=0x{FABRICATED_VA:08x} section={sec_desc(fab_sec)} "
        f"corpus_refs={fabricated_refs} {'PASS' if neg else 'FAIL'}"
    )
    if not pos1:
        hard_failures.append("positive control POS1 failure")
    if not pos2:
        hard_failures.append("positive control POS2 failure")
    if not neg:
        hard_failures.append("negative control failure")

    if hard_failures:
        verdict = "UNRESOLVED"
        exit_code = 1
    elif v_in_section and v_string_ok:
        verdict = "H1"
        exit_code = 0
    else:
        verdict = "H2"
        exit_code = 0

    print("\n=== SUMMARY ===")
    print(f"HARD_FAILURES={hard_failures}")
    print(f"VERDICT={verdict}")
    print(f"TARGET_VA=0x{TARGET_VA:08x} TARGET_FILE_OFFSET=" + (f"0x{target_off:x}" if target_off is not None else "NONE"))
    print(f"TARGET_STATUS=" + ("VIRTUAL_ONLY_BSS_TAIL" if bss_tail_delta is not None else "FILE_BACKED"))
    print(f"DWORD_SOURCE={dword_source} RAW_DWORD=" + (f"0x{raw_dword:08x}" if raw_dword is not None else "UNAVAILABLE"))
    print(f"V_SECTION=" + sec_desc(v_sec))
    print(f"V_IN_SECTION={v_in_section} V_STRING_OK={v_string_ok} NUL_INDEX={v_nul_index} PRINTABLE={v_printable} REASON={v_reason}")
    print(f"CORPUS_REFS={len(hits)} ALIGNED_RAW_HITS={len(raw_hits)}")
    print(f"POS1={pos1} POS2={pos2} NEG={neg}")

    try:
        ps = subprocess.run(
            ["ps", "-eo", "pid=,ppid=,args="],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self_pid = str(os.getpid())
        stale = [
            line
            for line in ps.stdout.splitlines()
            if re.match(r"^\s*\d+\s+\d+\s+(?:/usr/bin/)?(?:python3|python)\s+\S*evidence_a\.py", line)
            and line.split() and line.split()[0] != self_pid
        ]
        children = subprocess.run(
            ["ps", "--ppid", self_pid, "-o", "pid=,args="],
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout.strip()
        # Exclude the short-lived `ps --ppid` helper child itself from the child count.
        children = [
            line for line in children.splitlines() if "/usr/bin/ps --ppid" not in line and "ps --ppid" not in line
        ]
        child_count = len(children)
        print(
            f"ORPHAN_CHECK child_processes={child_count} stale_evidence_python={len(stale)} "
            f"{'PASS' if child_count == 0 and not stale else 'FAIL'}"
        )
        for line in stale:
            print("  STALE: " + line)
    except Exception as exc:
        print(f"ORPHAN_CHECK ERROR {type(exc).__name__}: {exc}")

    with open(SUMMARY_PATH, "w", encoding="utf-8", newline="\n") as sf:
        sf.write("# R295 round8 card A summary\n\n")
        sf.write(f"- Verdict: **{verdict}**\n")
        sf.write("- H1: 0x889f64 holds a section VA whose bytes are a plausible NUL-terminated ASCII string.\n")
        sf.write("- H2: 0x889f64 does not hold such a VA; it is a literal or out-of-section value.\n")
        sf.write(f"- PE sha256: `{pe_sha}` (expected `{EXPECT_PE_SHA}`).\n")
        sf.write(f"- PE size: {pe_size} bytes (expected {EXPECT_PE_SIZE}).\n")
        sf.write(f"- Corpus sha256: `{corpus_sha}` (expected `{EXPECT_CORPUS_SHA}`).\n")
        sf.write(f"- Corpus line count: {corpus_line_count} (expected {EXPECT_CORPUS_LINES}).\n")
        sf.write(
            f"- 0x889f64 maps to section {target_sec['name'] if target_sec else 'NONE'}, "
            f"file offset {('0x%x' % target_off) if target_off is not None else 'NONE'}.\n"
        )
        sf.write(
            f"- Target status: "
            + (
                f"VIRTUAL_ONLY_BSS_TAIL, {bss_tail_delta} bytes beyond SizeOfRawData; "
                f"no file-backed dword (naive offset 0x{naive_off:x} falls in "
                f"{file_to_va(pe, sections, image_base, naive_off)[1] or 'NONE'} raw data)."
                if bss_tail_delta is not None
                else "FILE_BACKED."
            )
            + "\n"
        )
        sf.write(
            f"- Effective load-time dword: 0x00000000 from loader zero-fill; "
            f"source={dword_source}.\n"
        )
        sf.write(f"- V section/range: {sec_desc(v_sec)}.\n")
        sf.write(
            f"- V in section: {v_in_section}; NUL-terminated printable ASCII: {v_string_ok}; "
            f"first NUL index: {v_nul_index}; printable flag: {v_printable}; reason: {v_reason}.\n"
        )
        sf.write(f"- Corpus references to 0x889f64: {len(hits)}; classes: {ref_classes}.\n")
        sf.write(f"- Aligned raw dword occurrences of 0x889f64: {len(raw_hits)}.\n")
        sf.write(f"- Positive controls: POS1={pos1}, POS2={pos2}; negative control NEG={neg}.\n")
        sf.write(f"- Hard failures: {hard_failures}.\n")
        sf.write(f"\nDONE-A {verdict}\n")

    print(f"DONE-A {verdict}")
    sys.stdout.flush()
    sys.exit(exit_code)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("FATAL_EXCEPTION")
        traceback.print_exc()
        print("DONE-A UNRESOLVED")
        sys.stdout.flush()
        sys.exit(1)
