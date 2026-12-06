#!/usr/bin/env python3
# S428-R428-C single-pass static forensics. One run emits all results and EVIDENCE.md.
import hashlib, mmap, os, time
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r428/S428-R428-C"
EVID = os.path.join(OUTDIR, "EVIDENCE.md")
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
TARGETS = [0x65CA70, 0x47AE10]
WRONG = [0x65CA71, 0x47AE11]
ALL_E8_TARGETS = TARGETS + WRONG

t0 = time.time()
os.makedirs(OUTDIR, exist_ok=True)
lines = []
def emit(s=""):
    lines.append(str(s))
    print(s)

# ---------- 0. identity ----------
with open(EXE, "rb") as f:
    sha = hashlib.sha256(f.read()).hexdigest()
emit("=== 0. EXE IDENTITY ===")
emit(f"path={EXE}")
emit(f"size={os.path.getsize(EXE)} bytes")
emit(f"sha256_actual={sha}")
emit(f"sha256_expected={EXPECT_SHA}")
emit(f"sha256_match={'PASS' if sha == EXPECT_SHA else 'FAIL'}")

pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
emit(f"ImageBase=0x{IB:08x}")
emit("=== SECTION TABLE (pefile) ===")
emit("| Name | VA | VirtualSize | RawSize | RawPtr | Characteristics |")
emit("|---|---|---|---|---|---|")
secs = []
for s in pe.sections:
    nm = s.Name.decode("latin-1").rstrip("\x00")
    secs.append(nm)
    emit(f"| {nm} | 0x{s.VirtualAddress:08x} | 0x{s.Misc_VirtualSize:06x} | "
         f"0x{s.SizeOfRawData:06x} | 0x{s.PointerToRawData:08x} | 0x{s.Characteristics:08x} |")
text = next((s for s in pe.sections if s.Name.decode("latin-1").rstrip("\x00") == ".text"), None)
if text is None:
    emit("FATAL: no .text section"); raise SystemExit(1)
TVA = IB + text.VirtualAddress
TRAW = text.PointerToRawData
TSIZE = text.SizeOfRawData
emit(f"TEXT: VA=0x{TVA:08x} rawptr=0x{TRAW:08x} rawsize=0x{TSIZE:x}")

def off_to_va(off):
    for s in pe.sections:
        p, sz = s.PointerToRawData, s.SizeOfRawData
        if p <= off < p + sz:
            return IB + s.VirtualAddress + (off - p), s.Name.decode("latin-1").rstrip("\x00")
    if off < pe.OPTIONAL_HEADER.SizeOfHeaders:
        return IB + off, "HEADER"
    return None, "UNMAPPED"

def va_to_sec(va):
    for s in pe.sections:
        v, sz = IB + s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData)
        if v <= va < v + sz:
            return s.Name.decode("latin-1").rstrip("\x00")
    if IB <= va < IB + pe.OPTIONAL_HEADER.SizeOfHeaders:
        return "HEADER"
    return "UNMAPPED"

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True   # detail only used on hit sites / tiny windows

# ---------- 1. E8 rel32 target scan over .text raw bytes ----------
with open(EXE, "rb") as fh:
    mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
    text_bytes = mm[TRAW:TRAW + TSIZE]
    emit("\n=== 1. E8 rel32 TARGET SCAN (.text raw bytes) ===")
    e8_results = {}
    e8_positions = []
    pos = text_bytes.find(b"\xe8")
    while pos != -1:
        e8_positions.append(pos)
        pos = text_bytes.find(b"\xe8", pos + 1)
    emit(f"E8 opcode byte candidates in .text raw = {len(e8_positions)}")
    for T in ALL_E8_TARGETS:
        want_rel = T - 5  # rel32 = T - (instrVA+5) = T - 5 when instrVA=0; recompute per site
        hits = []
        for i in e8_positions:
            if i + 5 > len(text_bytes):
                continue
            insn_va = TVA + i
            rel = int.from_bytes(text_bytes[i+1:i+5], "little", signed=True)
            target = (insn_va + 5 + rel) & 0xFFFFFFFF
            if target == T:
                raw = text_bytes[i:i+5].hex()
                dis = list(md.disasm(text_bytes[i:i+16], insn_va, count=1))
                if dis:
                    d = dis[0]
                    # capstone imm for rel32 call/jmp is absolute target
                    imm = None
                    for op in d.operands:
                        if op.type == X86_OP_IMM:
                            imm = op.imm
                    chk = f"0x{imm:08x}" if imm is not None else "n/a"
                    disasm = f"{d.mnemonic} {d.op_str}; imm=0x{imm & 0xffffffff:08x}" if imm is not None else f"{d.mnemonic} {d.op_str}"
                else:
                    chk = "DISASM_FAIL"
                    disasm = "DISASM_FAIL"
                hits.append(dict(va=insn_va, off=TRAW+i, raw=raw, rel=rel, target=target,
                                 chk=chk, disasm=disasm))
        e8_results[T] = hits
        emit(f"\n--- E8 target 0x{T:08x}: HITS={len(hits)} ---")
        for h in hits:
            emit(f"  VA=0x{h['va']:08x} off=0x{h['off']:x} raw={h['raw']} "
                 f"rel32={h['rel']} computed_target=0x{h['target']:08x} "
                 f"disasm=[{h['disasm']}] check={h['chk']}")

    # ---------- 2. 4-byte LE value scan over whole file ----------
    emit("\n=== 2. 4-BYTE LITTLE-ENDIAN VALUE SCAN (whole file) ===")
    val_results = {}
    for T in TARGETS:
        needle = T.to_bytes(4, "little")
        hits = []
        off = mm.find(needle)
        while off != -1:
            va, sec = off_to_va(off)
            before = mm[max(0, off-8):off].hex()
            after = mm[off+4:off+8+4].hex()
            e8_field = (off >= 1 and mm[off-1] == 0xE8)
            attempts = []
            classified = "data"
            for k in range(1, 6):
                s_off = off - k
                if s_off < 0:
                    attempts.append(f"k={k}: BEFORE_FILE"); continue
                w = mm[s_off:s_off+20]
                s_va = (va - k) if va is not None else None
                if s_va is None:
                    attempts.append(f"k={k}: NO_VA"); continue
                ds = list(md.disasm(w, s_va, count=1))
                if not ds:
                    attempts.append(f"k={k}: INVALID"); continue
                d = ds[0]
                span_ok = (d.address <= va < d.address + d.size) and (d.address + d.size >= va + 4)
                hit_imm = False; hit_mem = False
                for op in d.operands:
                    if op.type == X86_OP_IMM and (op.imm & 0xffffffff) == T:
                        hit_imm = True
                    if op.type == X86_OP_MEM and (op.mem.disp & 0xffffffff) == T and op.mem.base == 0 and op.mem.index == 0:
                        hit_mem = True
                if span_ok and (hit_imm or hit_mem):
                    mn = d.mnemonic
                    if mn.startswith("mov"):
                        cls = "mov_imm32" if hit_imm else "other(mov_memref)"
                    elif mn.startswith("push"):
                        cls = "push_imm32"
                    elif mn.startswith("lea"):
                        cls = "lea"
                    else:
                        cls = "other"
                    classified = cls
                    attempts.append(f"k={k}: OK {mn} {d.op_str} size={d.size} -> {cls}")
                else:
                    attempts.append(f"k={k}: {d.mnemonic} {d.op_str} size={d.size} (span_ok={span_ok}, imm={hit_imm}, mem={hit_mem})")
            if e8_field and classified == "data":
                classified = "E8_rel32_field"
            hits.append(dict(off=off, va=va, sec=sec, before=before, after=after,
                             e8_field=e8_field, cls=classified, attempts=attempts))
            off = mm.find(needle, off + 1)
        val_results[T] = hits
        emit(f"\n--- VALUE 0x{T:08x} LE={needle.hex()}: HITS={len(hits)} ---")
        for h in hits:
            vas = f"0x{h['va']:08x}" if h['va'] is not None else "None"
            emit(f"  off=0x{h['off']:x} VA={vas} sec={h['sec']} class={h['cls']} e8_field={h['e8_field']}")
            emit(f"    before8={h['before']} after8={h['after']}")
            for a in h['attempts']:
                emit(f"    {a}")
        counts = {}
        for h in hits:
            counts[h['cls']] = counts.get(h['cls'], 0) + 1
        emit(f"  CLASS COUNTS: {counts}")

    # ---------- 3/4. controls and conclusion data ----------
    emit("\n=== 4. CONTROLS ===")
    for T in ALL_E8_TARGETS:
        tag = "positive(correct anchor)" if T in TARGETS else "negative(wrong anchor)"
        emit(f"  E8[{tag}] 0x{T:08x} count={len(e8_results[T])} "
             f"sites={[hex(h['va']) for h in e8_results[T]]}")
    pos_ok = len(e8_results[0x47AE10]) > 0 and len(e8_results[0x65CA70]) == 0
    emit(f"  POSITIVE CONTROL (0x47ae10>0 and 0x65ca70==0): {'PASS' if pos_ok else 'FAIL'}")
    eq65 = len(e8_results[0x65CA70]) == len(e8_results[0x65CA71])
    eq47 = len(e8_results[0x47AE10]) == len(e8_results[0x47AE11])
    emit(f"  WRONG-ANCHOR EQUIVALENCE: 0x65ca70 vs 0x65ca71 -> {'counts_equal' if eq65 else 'NOT equivalent'}; "
         f"0x47ae10 vs 0x47ae11 -> {'counts_equal' if eq47 else 'NOT equivalent'}")
    emit("  (wrong anchors are control only, not evidence of semantics)")

    emit("\n=== 3. HYPOTHESIS CONCLUSION ===")
    e65 = len(e8_results[0x65CA70]); e47 = len(e8_results[0x47AE10])
    v65 = len(val_results[0x65CA70]); v47 = len(val_results[0x47AE10])
    emit(f"  0x65ca70: E8_hits={e65}, LE4_hits={v65}")
    emit(f"  0x47ae10: E8_hits={e47}, LE4_hits={v47}")
    if e65 == 0 and v65 >= 1 and pos_ok:
        verdict = "H1 SUPPORTED (0x65ca70 has zero E8 call sites yet >=1 4-byte value reference); H2 refuted; H3 not needed"
    elif e65 >= 1:
        verdict = "H2 SUPPORTED (0x65ca70 has E8 rel32 call sites)"
    elif v65 == 0 and e65 == 0:
        verdict = "H3 RETAINED (both byte views zero / insufficient)"
    else:
        verdict = "H3 RETAINED (ambiguous)"
    emit(f"  VERDICT: {verdict}")
    emit("  NO SYMBOL/CLASS NAME ASSERTED. Data reference is NOT promoted to function pointer semantics.")

    elapsed = time.time() - t0
    emit(f"\nELAPSED_SEC={elapsed:.2f}")

    # ---------- write EVIDENCE.md ----------
    hdr = [
        "# S428-R428-C EVIDENCE",
        "",
        "- Task: S428-R428-C (hy4 worker, t628 static-only)",
        "- EXE: `ra2bench/gamemd.exe`",
        f"- sha256 expected: `{EXPECT_SHA}`",
        f"- sha256 actual:   `{sha}` ({'PASS' if sha == EXPECT_SHA else 'FAIL'})",
        f"- ImageBase: 0x{IB:08x}; .text VA 0x{TVA:08x} raw 0x{TRAW:x} size 0x{TSIZE:x}",
        f"- E8 opcode byte candidates in .text: {len(e8_positions)}",
        "- Method: single Python pass; coarse scan via bytes.find/mmap; capstone detail=True only on hit sites (<=20-byte windows); no full-section detail disasm.",
        "- Actual rounds: __TO_BE_FILLED_BY_LEAD__",
        "- Elapsed time: __TO_BE_FILLED_BY_LEAD__",
        "- OVERTIME: __TO_BE_FILLED_BY_LEAD__",
        "- Discipline: static-only; no gamemd.exe launch; no runtime inference; no symbol/class guessing.",
        "",
        "## Section table",
        "",
        "| Name | VA | VirtualSize | RawSize | RawPtr | Characteristics |",
        "|---|---|---|---|---|---|",
    ]
    for s in pe.sections:
        nm = s.Name.decode("latin-1").rstrip("\x00")
        hdr.append(f"| {nm} | 0x{s.VirtualAddress:08x} | 0x{s.Misc_VirtualSize:06x} | "
                   f"0x{s.SizeOfRawData:06x} | 0x{s.PointerToRawData:08x} | 0x{s.Characteristics:08x} |")
    hdr += ["", "## 1. E8 rel32 target scan (.text raw bytes)", ""]
    hdr.append("| Target | Hit VA | File off | 5 raw bytes | rel32 | computed target | single-insn disasm |")
    hdr.append("|---|---|---|---|---|---|---|")
    for T in ALL_E8_TARGETS:
        if not e8_results[T]:
            hdr.append(f"| 0x{T:08x} | (none) | - | - | - | - | - |")
        for h in e8_results[T]:
            hdr.append(f"| 0x{T:08x} | 0x{h['va']:08x} | 0x{h['off']:x} | {h['raw']} | {h['rel']} | "
                       f"0x{h['target']:08x} | {h['disasm']} |")
    hdr.append("")
    hdr.append("## 2. 4-byte LE value scan (whole file)")
    hdr.append("")
    hdr.append("| Target | File off | VA | Section | class | E8 field | before8 | after8 |")
    hdr.append("|---|---|---|---|---|---|---|---|")
    for T in TARGETS:
        if not val_results[T]:
            hdr.append(f"| 0x{T:08x} | (none) | - | - | - | - | - | - |")
        for h in val_results[T]:
            vas = f"0x{h['va']:08x}" if h['va'] is not None else "None"
            hdr.append(f"| 0x{T:08x} | 0x{h['off']:x} | {vas} | {h['sec']} | {h['cls']} | "
                       f"{h['e8_field']} | {h['before']} | {h['after']} |")
    hdr.append("")
    hdr.append("### Disassembly attempts (hit-1 .. hit-5)")
    hdr.append("")
    for T in TARGETS:
        hdr.append(f"#### 0x{T:08x}")
        hdr.append("")
        for h in val_results[T]:
            vas = f"0x{h['va']:08x}" if h['va'] is not None else "None"
            hdr.append(f"- off=0x{h['off']:x} VA={vas}")
            for a in h['attempts']:
                hdr.append(f"  - {a}")
        hdr.append("")
    hdr.append("### Class counts")
    hdr.append("")
    for T in TARGETS:
        c = {}
        for h in val_results[T]:
            c[h['cls']] = c.get(h['cls'], 0) + 1
        hdr.append(f"- 0x{T:08x}: {c}")
    hdr.append("")
    hdr.append("Note: an `E8 rel32 field` occurrence encodes rel32==target value; its actual call target is `instrVA+5+value`, NOT the value itself. Listed separately, not counted as a call to the target.")
    hdr.append("")
    hdr.append("## 4. Controls")
    hdr.append("")
    for T in ALL_E8_TARGETS:
        tag = "positive" if T in TARGETS else "negative/wrong-anchor"
        hdr.append(f"- E8[{tag}] 0x{T:08x}: count={len(e8_results[T])} sites={[hex(h['va']) for h in e8_results[T]]}")
    hdr.append(f"- Positive control result: {'PASS' if pos_ok else 'FAIL'}")
    hdr.append(f"- Wrong-anchor equivalence: 0x65ca71 {'EQUAL' if eq65 else 'NOT equal'}; 0x47ae11 {'EQUAL' if eq47 else 'NOT equal'} (control only, not adopted).")
    hdr.append("")
    hdr.append("## 3. Conclusion table")
    hdr.append("")
    hdr.append("| Hypothesis | E8 count 0x65ca70 | E8 count 0x47ae10 | LE4 count 0x65ca70 | LE4 count 0x47ae10 | Status |")
    hdr.append("|---|---|---|---|---|---|")
    hdr.append(f"| H1 (0x65ca70 data-only, never E8 target) | {e65} | {e47} | {v65} | {v47} | "
               f"{'SUPPORTED' if verdict.startswith('H1') else 'not supported'} |")
    hdr.append(f"| H2 (0x65ca70 also E8 call target) | {e65} | {e47} | {v65} | {v47} | "
               f"{'SUPPORTED' if verdict.startswith('H2') else 'refuted' if e65 == 0 else 'undetermined'} |")
    hdr.append(f"| H3 (byte views insufficient / ambiguous) | {e65} | {e47} | {v65} | {v47} | "
               f"{'RETAINED' if verdict.startswith('H3') else 'not needed'} |")
    hdr.append("")
    hdr.append(f"Verdict: {verdict}")
    hdr.append("")
    hdr.append("Still missing: no symbol/class attribution; no runtime confirmation of whether any data reference is consumed as a function pointer; no cross-check of R427 table semantics beyond the byte views above.")
    hdr.append("")
    hdr.append("No symbol name or class name is asserted. Data references are NOT promoted to function-pointer semantics.")
    hdr.append("")
    hdr.append(f"Full raw console log is reproduced below.")
    hdr.append("")
    hdr.append("```text")
    hdr += lines
    hdr.append("```")
    with open(EVID, "w", encoding="utf-8") as fout:
        fout.write("\n".join(hdr) + "\n")
    emit(f"EVIDENCE_WRITTEN={EVID}")
    mm.close()
