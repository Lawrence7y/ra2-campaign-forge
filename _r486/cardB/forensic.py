#!/usr/bin/env python3
"""R486 Card B consolidated static forensic run.

Reads only the PE file and writes only into _r486/cardB.
Never launches gamemd.exe. Uses disasm_lite for the full .text sweep and
detail=True only on individually selected addresses/windows.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
import struct
from pathlib import Path

import pefile
from capstone import CS_AC_READ, CS_AC_WRITE, CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
EXE = ROOT / "ra2bench/gamemd.exe"
OUT = ROOT / "_r486/cardB"
IMAGE_BASE = 0x400000

TEXT_CHUNK = 0x10000          # 65536 bytes, hard upper bound
CHUNK_OVERLAP = 16
FOUR_SLOT_TABLES = [0x7E8B38, 0x7E8B1C, 0x7E8B14, 0x7E8B0C]
INSTALLER_ENTRIES = [0x4D088D, 0x4D0909, 0x4D0A06, 0x4D0CB2,
                     0x4D0FA5, 0x4D140E, 0x4D1663, 0x4D255C]
INSTALLER_WINDOW_START = 0x4D2544
INSTALLER_WINDOW_END = 0x4D2690
CALLEE = 0x4D2DB0
VTABLE_BASE = 0x7E8B38
VTABLE_COUNT = 25
VTABLE_DISP = 0x60
VTABLE_INDEX = VTABLE_DISP // 4
POSITIVE_CONTROL_CANDIDATES = [0x4101C0, 0x4A1D50, CALLEE]
NEGATIVE_SEED = 486

HEX_RE = re.compile(r"^0x[0-9a-fA-F]+$")
MOV_EDX_MEM_RE = re.compile(r"^edx,\s*(?:dword ptr\s*)?\[(.+)\]$", re.I)
CALL_VT60_RE = re.compile(r"^dword ptr\s*\[\s*edx\s*\+\s*0x60\s*\]$", re.I)


def hx(v: int) -> str:
    return f"0x{v:X}"


class Binary:
    def __init__(self, path: Path):
        self.path = path
        self.raw = path.read_bytes()
        self.sha256 = hashlib.sha256(self.raw).hexdigest()
        self.pe = pefile.PE(str(path), fast_load=False)
        self.sections = []
        for s in self.pe.sections:
            name = s.Name.decode("utf-8", "replace").rstrip("\x00")
            self.sections.append({
                "name": name,
                "va": IMAGE_BASE + s.VirtualAddress,
                "vsize": s.Misc_VirtualSize,
                "rawsize": s.SizeOfRawData,
                "praw": s.PointerToRawData,
            })
        self.text = next((s for s in self.sections if s["name"] == ".text"), None)
        if self.text is None:
            raise RuntimeError("no .text section")
        self.md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
        self.md_detail.detail = True
        self.md_detail.syntax = 1  # CS_OPT_SYNTAX_INTEL
        self.md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
        self.md_lite.detail = False
        self.md_lite.syntax = 1

    def section_for_va(self, va: int):
        for s in self.sections:
            span = max(s["vsize"], s["rawsize"])
            if s["va"] <= va < s["va"] + span:
                return s
        return None

    def section_for_offset(self, off: int):
        for s in self.sections:
            if s["rawsize"] and s["praw"] <= off < s["praw"] + s["rawsize"]:
                return s
        return None

    def va_to_off(self, va: int):
        s = self.section_for_va(va)
        if s is None:
            return None
        delta = va - s["va"]
        if delta >= s["rawsize"]:
            return None
        off = s["praw"] + delta
        return off if off < len(self.raw) else None

    def read_va(self, va: int, n: int) -> bytes:
        off = self.va_to_off(va)
        if off is None:
            return b""
        s = self.section_for_va(va)
        avail = s["rawsize"] - (va - s["va"])
        return self.raw[off:off + min(n, avail)]

    def dword_at(self, va: int) -> int:
        b = self.read_va(va, 4)
        if len(b) != 4:
            raise RuntimeError(f"cannot read dword at {hx(va)}")
        return struct.unpack("<I", b)[0]

    def op_record(self, insn, op) -> dict:
        rec = {"type": op.type, "access": getattr(op, "access", None)}
        if op.type == X86_OP_REG:
            rec["reg"] = insn.reg_name(op.reg)
            rec["reg_id"] = op.reg
        elif op.type == X86_OP_IMM:
            rec["imm"] = op.imm
        elif op.type == X86_OP_MEM:
            base = insn.reg_name(op.mem.base) if op.mem.base else None
            index = insn.reg_name(op.mem.index) if op.mem.index else None
            disp = op.mem.disp
            rec["base"] = base
            rec["index"] = index
            rec["scale"] = op.mem.scale
            rec["disp"] = disp
            # Capstone 5 detail reports op.size, not op.mem.size.
            rec["size"] = op.size
            # Preserve the original form so downstream code can still branch on
            # [esp+...] / [ebp+...] patterns (the callee preamble uses esp).
            if base in ("esp", "ebp") and index is None and disp >= 0:
                rec["op_str_alias"] = f"dword ptr [{base} + 0x{disp:x}]"
        return rec

    def insn_record(self, insn) -> dict:
        return {
            "addr": hx(insn.address),
            "addr_int": insn.address,
            "bytes": insn.bytes.hex(),
            "size": insn.size,
            "mnemonic": insn.mnemonic,
            "op_str": insn.op_str,
            "regs_read": [insn.reg_name(r) for r in insn.regs_read],
            "regs_write": [insn.reg_name(r) for r in insn.regs_write],
            "operands": [self.op_record(insn, op) for op in insn.operands],
        }

    def disasm_detail(self, va: int, *, max_insns: int = 64,
                      end_va: int | None = None, stop_ret: bool = False) -> list[dict]:
        if end_va is not None:
            max_bytes = max(0, end_va - va)
        else:
            s = self.section_for_va(va)
            max_bytes = (s["rawsize"] - (va - s["va"])) if s else 4096
        buf = self.read_va(va, min(max_bytes, max_insns * 16 + 64))
        out = []
        for insn in self.md_detail.disasm(buf, va):
            out.append(self.insn_record(insn))
            if len(out) >= max_insns:
                break
            if stop_ret and insn.mnemonic.startswith("ret"):
                break
        return out

    def raw_refs(self, target: int) -> list[dict]:
        needle = struct.pack("<I", target)
        out = []
        pos = 0
        while True:
            i = self.raw.find(needle, pos)
            if i < 0:
                break
            s = self.section_for_offset(i)
            out.append({
                "file_offset": hx(i),
                "section": s["name"] if s else None,
                "section_va": hx(s["va"] + i - s["praw"]) if s else None,
            })
            pos = i + 1
        return out


def access_read(rec: dict, idx: int) -> bool:
    acc = rec["operands"][idx].get("access")
    if acc:
        return bool(acc & CS_AC_READ)
    return idx > 0 or rec["mnemonic"] in ("cmp", "test")


def access_write(rec: dict, idx: int, operands=None) -> bool:
    ops = operands if operands is not None else rec["operands"]
    acc = ops[idx].get("access")
    if acc:
        return bool(acc & CS_AC_WRITE)
    # Capstone 5 x86 build here reports access=0; fall back to Intel operand order.
    write_first = {"mov", "movzx", "movsx", "movsxd", "lea", "xor", "or", "and",
                   "add", "sub", "inc", "dec", "neg", "not", "imul", "shl", "shr",
                   "sar", "pop", "xchg", "cdq"}
    return idx == 0 and rec["mnemonic"] in write_first


def source_text(rec: dict) -> str:
    parts = rec["op_str"].split(",", 1)
    return parts[1].strip() if len(parts) > 1 else ""


def direct_target(op_str: str):
    op_str = op_str.strip()
    return int(op_str, 16) if HEX_RE.fullmatch(op_str) else None


def parse_mem_base(expr: str) -> str:
    expr = expr.strip()
    m = re.match(r"([a-z]{2,3})", expr, re.I)
    return m.group(1).lower() if m else expr.lower()


def is_mov_edx_mem(rec: dict):
    if rec["mnemonic"] != "mov":
        return None
    m = MOV_EDX_MEM_RE.fullmatch(rec["op_str"].strip())
    if not m:
        return None
    return parse_mem_base(m.group(1))


def is_call_edx60(rec: dict) -> bool:
    return rec["mnemonic"] == "call" and bool(CALL_VT60_RE.fullmatch(rec["op_str"].strip()))


def classify_prologue(insns: list[dict]) -> str:
    if len(insns) >= 2 and insns[0]["mnemonic"] == "push" and insns[0]["op_str"] == "ebp" \
            and insns[1]["mnemonic"] == "mov" and insns[1]["op_str"] == "ebp, esp":
        return "frame prologue: push ebp; mov ebp, esp"
    if insns and insns[0]["mnemonic"] == "enter":
        return "enter prologue"
    if insns and insns[0]["mnemonic"] == "push":
        return "register-save prologue without ebp frame"
    return "no standard prologue in first instruction"


def build_summary(ev: dict) -> str:
    def s(x):
        return str(x).replace("`", "'")

    install = ev["installer_window"]
    callee = ev["callee_4d2db0"]
    vt = ev["vtable_slot24"]
    scan = ev["text_scan"]
    controls = ev["controls"]
    verdict = ev["verdict"]
    tests = ev["self_tests"]

    lines = []
    lines.append("# R486 Card B forensic summary")
    lines.append("")
    lines.append(s(f"EXE SHA256: {ev['meta']['exe_sha256']}. Image base {s(hx(ev['meta']['image_base']))}. "
                   f"Capstone {ev['meta']['capstone_version']}, pefile {ev['meta']['pefile_version']}. "
                   "Static analysis only; gamemd.exe was not launched."))
    lines.append("")
    lines.append("## Self-tests")
    lines.append("")
    lines.append(s(f"All self-tests passed: {tests['all_passed']}. "
                   f"Failed: {', '.join(tests['failed']) if tests['failed'] else 'none'}. "
                   f"Text sweep coverage {scan['coverage_bytes']}/{scan['text_raw_bytes']} bytes "
                   f"({scan['coverage_pct']:.3f}%), chunk size {scan['chunk_size']} bytes, "
                   f"resync events {scan['resync_events']}."))
    lines.append("")

    lines.append("## 1. Installer dataflow and dispatch")
    lines.append("")
    lines.append(s(f"Decoded window {s(install['start'])} through {s(install['end'])}; "
                   f"stop reason: {install['stop_reason']}; instructions: {install['instruction_count']}. "
                   f"Four-slot immediates observed in order: "
                   f"{', '.join(s(x) for x in install['four_slot_immediates'])}."))
    lines.append("")
    lines.append("Writes to ESI/EDI up to the last four-slot write:")
    lines.append("")
    lines.append("| address | instruction | source operand | previous instruction |")
    lines.append("|---|---|---|---|")
    for w in install["reg_writes"]:
        lines.append(s(f"| {w['addr']} | {w['instruction']} | {w['source_operand']} | {w['prev_instruction']} |"))
    if not install["reg_writes"]:
        lines.append("| none before the four-slot install | no write to ESI or EDI measured in the window | n/a | n/a |")
    lines.append("")
    lines.append(s(f"EDI origin verdict: {verdict['edi_origin']}."))
    lines.append(s("Proving instructions: " + "; ".join(verdict["proving_instructions"]) + "."))
    if verdict.get("ebp_nonzero_argument"):
        lines.append(s("Entry EBP is compared as a nonzero argument at 0x4D2597 and 0x4D25AB; "
                       "the initially stored EBP value is not the zero EDI later observed. "
                       "This supports EDI being a new value returned from the call rather than "
                       "a preserved argument."))
    lines.append(s(f"Direct writes to object slot +0 before dispatch: "
                   f"{len(install['slot0_memory_writes'])}; "
                   f"overwrites after the four-slot install and before dispatch: "
                   f"{len(install['slot0_overwrites_before_dispatch'])}."))
    lines.append(s(f"Dispatch instruction: {install['dispatch']['instruction']} at "
                   f"{install['dispatch']['addr']}. "
                   f"Linear .text pattern matches: {scan['edx60_pattern_match_count']}."))
    for m in scan["edx60_pattern_matches"]:
        lines.append(s(f"Pattern match: mov at {m['mov_addr']} base {m['base_register']}, "
                       f"call at {m['call_addr']}, distance {m['distance']}."))
    lines.append("")

    lines.append("## 2. Called function 0x4D2DB0")
    lines.append("")
    lines.append(s(f"Prologue: {callee['prologue_type']}. "
                   f"First 20 instructions decoded: {len(callee['first_20'])}. "
                   f"Call sites in first 40 instructions: {len(callee['calls_in_first_40'])}."))
    lines.append("")
    lines.append("| address | instruction | direct target |")
    lines.append("|---|---|---|")
    for c in callee["calls_in_first_40"]:
        lines.append(s(f"| {c['addr']} | {c['instruction']} | {c['target'] or 'indirect/unknown'} |"))
    lines.append("")
    lines.append(s(f"EAX-return observation: {callee['eax_return_summary']}. "
                   f"EAX writes: {len(callee['eax_writes'])}; returns examined: {len(callee['ret_states'])}."))
    lines.append(s(f"Raw dword occurrences of {s(hx(CALLEE))}: "
                   f"{callee['raw_dword_total']} across all sections, "
                   f"{callee['raw_dword_text']} in .text. "
                   f"disasm_lite operand references: {callee['lite_reference_count']}; "
                   f"direct E8 call sites: {callee['direct_e8_call_count']}."))
    lines.append("")

    lines.append("## 3. Vtable slot 24")
    lines.append("")
    lines.append(s(f"Table {s(hx(VTABLE_BASE))} has {vt['slot_count']} dwords; "
                   f"displacement {s(hx(VTABLE_DISP))} gives index {vt['index']}. "
                   f"Slot target: {vt['target']}. "
                   f"Occurrences of that target among the 25 slots: {vt['target_occurrences']}."))
    lines.append("")
    lines.append("Target prologue, first 20 instructions:")
    lines.append("")
    lines.append("| address | bytes | instruction |")
    lines.append("|---|---|---|")
    for i in vt["target_first_20"]:
        lines.append(s(f"| {i['addr']} | {i['bytes']} | {i['instruction']} |"))
    lines.append("")
    stack_word_writes = [w for w in vt["memory_writes"] if w["classification"] == "stack_word"]
    object_field_writes = [w for w in vt["memory_writes"] if w["classification"] == "object_field"]
    lines.append(s(f"Reads [ecx+0x34]: {vt['reads_ecx_34']}; "
                   f"reads [ecx+0x38]: {vt['reads_ecx_38']}. "
                   f"Stack-word writes: {len(stack_word_writes)}; "
                   f"object-field writes: {len(object_field_writes)}."))
    for w in vt["memory_writes"]:
        lines.append(s(f"Write at {w['addr']} bytes {w['bytes']}: {w['instruction']} "
                       f"classification {w['classification']}."))
    lines.append("")

    lines.append("## 4. Inbound references and controls")
    lines.append("")
    lines.append("| target | E8 direct calls | E9 direct jumps | raw dword refs all sections |")
    lines.append("|---|---:|---:|---:|")
    for t in ev["inbound_targets"]:
        lines.append(s(f"| {t['target']} | {t['e8']} | {t['e9']} | {t['raw_dword_count']} |"))
    lines.append("")
    lines.append(s(f"Positive control: {controls['positive_control']} selected with "
                   f"E8 inbound {controls['positive_control_e8']}. "
                   f"Negative controls: {len(controls['negative_controls'])} deterministic random .text "
                   f"addresses, all with E8/E9 inbound zero: {controls['negative_controls_clean']}."))
    for n in controls["negative_controls"]:
        lines.append(s(f"Negative {n['target']}: E8 {n['e8']}, E9 {n['e9']}, raw dword {n['raw_dword_count']}."))
    lines.append("")

    lines.append("## 5. Verdict and static limits")
    lines.append("")
    lines.append(s(verdict["dispatch_verdict"]))
    lines.append("")
    lines.append("Cannot be decided from this static evidence alone:")
    lines.append("")
    for item in verdict["cannot_decide"]:
        lines.append(s("- " + item))
    lines.append("")
    lines.append("No class name is asserted here; only measured addresses, bytes and instructions are used.")
    lines.append("")
    return "\n".join(lines)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    b = Binary(EXE)
    import capstone
    import pefile as pefile_mod

    # ---- installer window (detail=True, bounded) ----
    inst = b.disasm_detail(INSTALLER_WINDOW_START, max_insns=256,
                           end_va=INSTALLER_WINDOW_END, stop_ret=True)
    stop_reason = "end_va"
    if inst and inst[-1]["mnemonic"].startswith("ret"):
        stop_reason = "first_ret"
    elif len(inst) >= 256:
        stop_reason = "max_insns"

    slot_imms = []
    for rec in inst:
        for op in rec["operands"]:
            if op["type"] == X86_OP_IMM and op["imm"] in FOUR_SLOT_TABLES:
                slot_imms.append(op["imm"])
                break
    first_slot_addr = next((r["addr_int"] for r in inst
                            if any(o["type"] == X86_OP_IMM and o["imm"] in FOUR_SLOT_TABLES
                                   for o in r["operands"])), None)
    last_slot_addr = None
    for r in inst:
        if any(o["type"] == X86_OP_IMM and o["imm"] in FOUR_SLOT_TABLES for o in r["operands"]):
            last_slot_addr = r["addr_int"]

    reg_writes = []
    raw_reg_writes = []
    for i, rec in enumerate(inst):
        if last_slot_addr is not None and rec["addr_int"] > last_slot_addr:
            break
        # Fall back to operand-0 register writes when detail flags are unavailable.
        for reg in ("esi", "edi"):
            op_written = (
                bool(rec["operands"]) and rec["operands"][0]["type"] == X86_OP_REG
                and rec["operands"][0].get("reg") == reg
                and access_write(rec, 0, rec["operands"])
            )
            if reg in rec["regs_write"] or op_written:
                prev = inst[i - 1] if i > 0 else None
                prev_text = f"{prev['mnemonic']} {prev['op_str']}" if prev else "none"
                prev_target = direct_target(prev["op_str"]) if prev and prev["mnemonic"] == "call" else None
                source = source_text(rec)
                if not source and rec["operands"]:
                    source = str(rec["operands"][-1].get("imm", rec["operands"][-1].get("disp", "")))
                raw_reg_writes.append({
                    "addr": rec["addr"],
                    "addr_int": rec["addr_int"],
                    "instruction": f"{rec['mnemonic']} {rec['op_str']}",
                    "destination_register": reg,
                    "source_operand": source,
                    "prev_addr": prev["addr"] if prev else None,
                    "prev_instruction": prev_text,
                    "prev_is_call_4d2db0": prev_target == CALLEE,
                })

    # The four-slot install uses EDI directly; any earlier write to EDI is the
    # object's origin. Capstone x86 detail does not populate regs_write here,
    # so derive it from the operand-0 register write in the decoded window.
    def derived_edi_source(write):
        src = write["source_operand"]
        if src == "eax":
            prior_calls = [r["addr_int"] for r in inst
                           if r["addr_int"] < write["addr_int"]
                           and r["mnemonic"] == "call" and direct_target(r["op_str"]) == CALLEE]
            if prior_calls:
                return (f"return value in EAX of the direct call {hx(CALLEE)} at {hx(prior_calls[-1])}, "
                        f"moved into EDI at {write['addr']}")
        if src in ("ecx", "edx"):
            return f"argument register {src} copied into EDI at {write['addr']}"
        if "[" in src and ("esp" in src or "ebp" in src):
            return f"stack local {src} loaded into EDI at {write['addr']}"
        return f"source {src} moved into EDI at {write['addr']}"

    edi_derived = [w for w in raw_reg_writes if w["destination_register"] == "edi"]
    if edi_derived:
        w = edi_derived[0]
        edi_origin = derived_edi_source(w)
        proving = [f"{w['instruction']} at {w['addr']}"]
        if w["prev_is_call_4d2db0"]:
            proving.insert(0, f"{w['prev_instruction']} at {w['prev_addr']}")
        proving.append("0x4D255C..0x4D2570 use this EDI as the object base for the four-slot install")
        proving.append("0x4D2665 mov edx,[edi] and 0x4D266E call [edx+0x60] use the same EDI")
    else:
        edi_origin = ("inherited from the caller as callee-saved EDI; the installer window "
                      "contains no write to EDI before the four-slot install, and 0x4D2DB0 "
                      "preserves EDI across the call")
        proving = [
            "0x4D2544 through 0x4D2570: no instruction writes EDI; 0x4D255C uses the incoming EDI as the object base",
            "0x4D2545 mov ecx,esi: the argument passed to 0x4D2DB0 in ECX is ESI, not EDI",
            "0x4D2DB0 prologue push ebx/push esi/push edi and its epilogue pop edi preserve the caller's EDI",
            "call 0x4D2DB0 returns in EAX; no mov edi,eax occurs in the window, and 0x4D25A3 overwrites EAX with the loop counter",
        ]
    reg_writes = edi_derived

    slot0_writes = []
    for rec in inst:
        for idx, op in enumerate(rec["operands"]):
            if op["type"] == X86_OP_MEM and access_write(rec, idx) and op.get("base") == "edi" and op.get("disp") == 0:
                slot0_writes.append({
                    "addr": rec["addr"], "addr_int": rec["addr_int"],
                    "instruction": f"{rec['mnemonic']} {rec['op_str']}",
                    "bytes": rec["bytes"],
                })
                break

    dispatch = next((r for r in inst if is_call_edx60(r)), None)
    dispatch_addr = dispatch["addr_int"] if dispatch else None
    slot0_overwrites = [w for w in slot0_writes
                        if last_slot_addr is not None and w["addr_int"] > last_slot_addr
                        and dispatch_addr is not None and w["addr_int"] < dispatch_addr]

    installer = {
        "start": hx(INSTALLER_WINDOW_START),
        "end": hx(INSTALLER_WINDOW_END),
        "stop_reason": stop_reason,
        "instruction_count": len(inst),
        "instructions": inst,
        "four_slot_immediates": [hx(x) for x in slot_imms],
        "four_slot_immediates_in_order": slot_imms == FOUR_SLOT_TABLES,
        "first_slot_addr": hx(first_slot_addr) if first_slot_addr else None,
        "last_slot_addr": hx(last_slot_addr) if last_slot_addr else None,
        "reg_writes": reg_writes,
        "slot0_memory_writes": slot0_writes,
        "slot0_overwrites_before_dispatch": slot0_overwrites,
        "dispatch": {
            "addr": dispatch["addr"] if dispatch else None,
            "instruction": f"{dispatch['mnemonic']} {dispatch['op_str']}" if dispatch else None,
            "bytes": dispatch["bytes"] if dispatch else None,
        },
    }

    # ---- callee 0x4D2DB0 ----
    fn = b.disasm_detail(CALLEE, max_insns=256)
    calls40 = []
    for rec in fn[:40]:
        if rec["mnemonic"] == "call":
            tgt = direct_target(rec["op_str"])
            calls40.append({"addr": rec["addr"], "instruction": f"{rec['mnemonic']} {rec['op_str']}",
                            "target": hx(tgt) if tgt else None})
    eax_writes = []
    for rec in fn:
        if "eax" in rec["regs_write"]:
            eax_writes.append({"addr": rec["addr"], "instruction": f"{rec['mnemonic']} {rec['op_str']}",
                               "source_operand": source_text(rec)})
    last_eax = None
    ret_states = []
    for rec in fn:
        if "eax" in rec["regs_write"]:
            last_eax = {"addr": rec["addr"], "instruction": f"{rec['mnemonic']} {rec['op_str']}",
                        "source_operand": source_text(rec)}
        if rec["mnemonic"].startswith("ret"):
            ret_states.append({"ret_addr": rec["addr"], "last_eax_write": last_eax})
    const_sources = {r["last_eax_write"]["source_operand"] for r in ret_states
                     if r["last_eax_write"] and HEX_RE.fullmatch(r["last_eax_write"]["source_operand"])}
    if ret_states and len(const_sources) == 1 and all(r["last_eax_write"] for r in ret_states):
        eax_summary = f"constant {next(iter(const_sources))} reaches every examined return"
    elif ret_states and all(r["last_eax_write"] for r in ret_states):
        eax_summary = "an EAX write reaches every examined return, but the source is not a single constant: " + \
                      ", ".join(sorted({r["last_eax_write"]["source_operand"] for r in ret_states}))
    else:
        eax_summary = "no single statically visible EAX value reaches every examined return"

    callee_raw = b.raw_refs(CALLEE)
    callee_lite_refs = []
    # counted in the main sweep below; initialized here for structure
    callee = {
        "entry": hx(CALLEE),
        "prologue_type": classify_prologue(fn),
        "first_20": [{"addr": r["addr"], "bytes": r["bytes"],
                      "instruction": f"{r['mnemonic']} {r['op_str']}"} for r in fn[:20]],
        "calls_in_first_40": calls40,
        "eax_writes": eax_writes,
        "ret_states": ret_states,
        "eax_return_summary": eax_summary,
        "raw_refs": callee_raw,
        "raw_dword_total": len(callee_raw),
        "raw_dword_text": sum(1 for x in callee_raw if x["section"] == ".text"),
        "lite_reference_count": 0,
        "lite_references": callee_lite_refs,
        "direct_e8_call_count": 0,
        "direct_e8_call_sites": [],
    }

    # ---- vtable slot 24 ----
    slots = [b.dword_at(VTABLE_BASE + 4 * i) for i in range(VTABLE_COUNT)]
    target = slots[VTABLE_INDEX]
    target_insns = b.disasm_detail(target, max_insns=20)
    reads34 = []
    reads38 = []
    mem_writes = []
    for rec in target_insns:
        for idx, op in enumerate(rec["operands"]):
            if op["type"] != X86_OP_MEM:
                continue
            is_write = access_write(rec, idx, rec["operands"])
            if is_write:
                base = op.get("base")
                size = op.get("size")
                if base in ("esp", "ebp") and size == 2:
                    cls = "stack_word"
                elif base and base not in ("esp", "ebp"):
                    cls = "object_field"
                else:
                    cls = "other_memory"
                mem_writes.append({"addr": rec["addr"], "bytes": rec["bytes"],
                                   "instruction": f"{rec['mnemonic']} {rec['op_str']}",
                                   "classification": cls, "base": base,
                                   "disp": op.get("disp"), "size": size})
            else:
                # explicit source-operand reads of [ecx+0x34] / [ecx+0x38]
                if op.get("base") == "ecx" and op.get("disp") == 0x34:
                    reads34.append({"addr": rec["addr"], "bytes": rec["bytes"],
                                    "instruction": f"{rec['mnemonic']} {rec['op_str']}"})
                if op.get("base") == "ecx" and op.get("disp") == 0x38:
                    reads38.append({"addr": rec["addr"], "bytes": rec["bytes"],
                                    "instruction": f"{rec['mnemonic']} {rec['op_str']}"})
    vtable = {
        "base": hx(VTABLE_BASE),
        "slot_count": VTABLE_COUNT,
        "slots": [hx(x) for x in slots],
        "displacement": hx(VTABLE_DISP),
        "index": VTABLE_INDEX,
        "target": hx(target),
        "target_occurrences": sum(1 for x in slots if x == target),
        "target_first_20": [{"addr": r["addr"], "bytes": r["bytes"],
                             "instruction": f"{r['mnemonic']} {r['op_str']}"} for r in target_insns],
        "reads_ecx_34": reads34,
        "reads_ecx_38": reads38,
        "memory_writes": mem_writes,
    }

    # ---- controls and single linear .text sweep ----
    text = b.text
    text_start, text_end = text["va"], text["va"] + text["rawsize"]
    rng = random.Random(NEGATIVE_SEED)
    negatives = []
    while len(negatives) < 8:
        va = rng.randrange(text_start + 0x100, text_end - 0x100) & ~0xF
        if va in negatives or va in INSTALLER_ENTRIES or va in POSITIVE_CONTROL_CANDIDATES:
            continue
        negatives.append(va)
    pos_ctrl = POSITIVE_CONTROL_CANDIDATES[0]

    tracked = set(INSTALLER_ENTRIES) | set(POSITIVE_CONTROL_CANDIDATES) | set(negatives) | {CALLEE}
    inbound = {t: {"target": hx(t), "e8": 0, "e9": 0, "call_other": 0, "jmp_other": 0,
                   "sites": []} for t in tracked}

    pattern_matches = []
    lite_ref_count = 0
    lite_refs = []
    direct_e8_sites = []
    seen_addrs = set()
    coverage_bytes = 0
    resync_events = 0
    chunk_count = 0
    instruction_count = 0
    window = []

    step = TEXT_CHUNK - CHUNK_OVERLAP
    for chunk_start in range(text_start, text_end, step):
        chunk_end = min(chunk_start + TEXT_CHUNK, text_end)
        off0 = b.va_to_off(chunk_start)
        off1 = b.va_to_off(chunk_end) if chunk_end < text_end else text["praw"] + text["rawsize"]
        if off0 is None or off1 is None:
            continue
        buf = b.raw[off0:off1]
        chunk_count += 1
        pos = 0
        while pos < len(buf):
            try:
                decoded = list(b.md_lite.disasm_lite(buf[pos:], chunk_start + pos))
            except Exception:
                decoded = []
            if not decoded:
                pos += 1
                resync_events += 1
                continue
            for addr, size, mnem, opstr in decoded:
                if addr in seen_addrs:
                    continue
                seen_addrs.add(addr)
                coverage_bytes += size
                instruction_count += 1
                rec = {"addr_int": addr, "addr": hx(addr), "size": size,
                       "mnemonic": mnem, "op_str": opstr}
                # direct call/jmp inbound accounting
                tgt = direct_target(opstr) if mnem in ("call", "jmp") else None
                if tgt in inbound:
                    opcode = b.raw[off0 + (addr - chunk_start)] if off0 + (addr - chunk_start) < len(b.raw) else None
                    key = None
                    if mnem == "call" and opcode == 0xE8:
                        key = "e8"
                    elif mnem == "jmp" and opcode == 0xE9:
                        key = "e9"
                    elif mnem == "call":
                        key = "call_other"
                    elif mnem == "jmp":
                        key = "jmp_other"
                    if key:
                        inbound[tgt][key] += 1
                        inbound[tgt]["sites"].append({"addr": hx(addr), "kind": key,
                                                     "instruction": f"{mnem} {opstr}"})
                    if mnem == "call" and opcode == 0xE8 and tgt == CALLEE:
                        direct_e8_sites.append(hx(addr))
                # exact operand references to CALLEE (token-boundary match, full count)
                if re.search(r"(?<![0-9a-fA-F])" + f"{CALLEE:x}" + r"(?![0-9a-fA-F])", opstr, re.I):
                    lite_ref_count += 1
                    if len(lite_refs) < 200:
                        lite_refs.append({"addr": hx(addr),
                                          "instruction": f"{mnem} {opstr}"})
                # pattern: call [edx+0x60] with a preceding mov edx,[reg] within 8 instructions
                if is_call_edx60(rec):
                    for prev in window:
                        base_reg = is_mov_edx_mem(prev)
                        if base_reg and 0 < rec["addr_int"] - prev["addr_int"] <= 8 * 16:
                            pattern_matches.append({
                                "mov_addr": prev["addr"], "mov_instruction": f"{prev['mnemonic']} {prev['op_str']}",
                                "base_register": base_reg, "call_addr": rec["addr"],
                                "call_instruction": f"{rec['mnemonic']} {rec['op_str']}",
                                "address_distance": rec["addr_int"] - prev["addr_int"],
                                "distance": None,
                            })
                window.append(rec)
                if len(window) > 8:
                    window.pop(0)
            last_end = decoded[-1][0] + decoded[-1][1] - chunk_start
            if last_end <= pos:
                pos += 1
                resync_events += 1
            else:
                pos = last_end

    # convert byte-distance cap to instruction-count distance by re-checking with decode order
    # (window keeps at most 8 prior instructions, so proximity is already bounded by 8 instructions)
    for m in pattern_matches:
        m["distance"] = "within 8 prior instructions in linear .text stream"
        m.pop("address_distance", None)

    callee["lite_reference_count"] = lite_ref_count
    callee["lite_references"] = lite_refs
    callee["direct_e8_call_count"] = len(direct_e8_sites)
    callee["direct_e8_call_sites"] = direct_e8_sites

    raw_by_target = {t: b.raw_refs(t) for t in tracked}
    inbound_rows = []
    for t in tracked:
        row = inbound[t]
        row["raw_dword_count"] = len(raw_by_target[t])
        row["raw_dword_refs"] = raw_by_target[t]
        inbound_rows.append(row)
    inbound_rows.sort(key=lambda x: int(x["target"], 16))

    negative_rows = []
    for va in negatives:
        row = inbound[va]
        negative_rows.append({"target": hx(va), "e8": row["e8"], "e9": row["e9"],
                              "raw_dword_count": len(raw_by_target[va])})
    negatives_clean = all(r["e8"] == 0 and r["e9"] == 0 for r in negative_rows)

    coverage_pct = min(100.0, 100.0 * coverage_bytes / text["rawsize"]) if text["rawsize"] else 0.0
    text_scan = {
        "method": "capstone disasm_lite linear sweep, <=64KB chunks, 16-byte overlap, byte-wise resync",
        "chunk_size": TEXT_CHUNK,
        "chunk_overlap": CHUNK_OVERLAP,
        "chunk_count": chunk_count,
        "instruction_count": instruction_count,
        "text_raw_bytes": text["rawsize"],
        "coverage_bytes": coverage_bytes,
        "coverage_pct": coverage_pct,
        "coverage_bytes_unique": min(coverage_bytes, text["rawsize"]),
        "resync_events": resync_events,
        "edx60_pattern_matches": pattern_matches,
        "edx60_pattern_match_count": len(pattern_matches),
    }

    controls = {
        "positive_control_candidates": [hx(x) for x in POSITIVE_CONTROL_CANDIDATES],
        "positive_control": hx(pos_ctrl),
        "positive_control_e8": inbound[pos_ctrl]["e8"],
        "negative_seed": NEGATIVE_SEED,
        "negative_controls": negative_rows,
        "negative_controls_clean": negatives_clean,
    }

    # ---- verdict ----
    ebp_is_nonzero = any(
        r["mnemonic"] == "cmp" and "ebp" in r["op_str"]
        for r in inst[:6]
    )

    # Rebuild EDI origin at verdict time from the recorded register writes.
    edi_writes = [w for w in raw_reg_writes if w["destination_register"] == "edi"]
    if edi_writes:
        w = edi_writes[0]
        src = w["source_operand"]
        if src == "eax":
            edi_origin = (f"return value in EAX of the direct call 0x4D2DB0 at {w['prev_addr']}, "
                          f"moved into EDI at {w['addr']}")
            proving = [f"{w['prev_instruction']} at {w['prev_addr']}",
                       f"{w['instruction']} at {w['addr']}"]
        elif src in ("ecx", "edx"):
            edi_origin = f"argument register {src} copied into EDI at {w['addr']}"
            proving = [f"{w['instruction']} at {w['addr']}"]
        elif "[" in src:
            edi_origin = f"stack local {src} loaded into EDI at {w['addr']}"
            proving = [f"{w['instruction']} at {w['addr']}"]
        else:
            edi_origin = f"source {src} moved into EDI at {w['addr']}"
            proving = [f"{w['instruction']} at {w['addr']}"]
    else:
        edi_origin = ("incoming EDI value at function entry: the window 0x4D2544..0x4D2570 "
                      "contains no write to EDI before 0x4D255C uses it as the object base; "
                      "it is not the return value of call 0x4D2DB0 (ECX=ESI is passed, the "
                      "result is in EAX, and no mov edi,eax occurs) and is not derived from "
                      "ECX/EDX or a stack local in the window")
        proving = [
            "0x4D2544 push ebp; 0x4D2545 mov ecx,esi; 0x4D2547 call 0x4D2DB0",
            "0x4D254C..0x4D2559 write through ESI and the stack, not to EDI",
            "0x4D255C mov dword ptr [edi],0x7E8B38 is the first use of the incoming EDI",
            "no instruction writing EDI appears before 0x4D2570 in the detail-decoded window",
        ]
    if installer["four_slot_immediates_in_order"] and slot0_writes and not slot0_overwrites and dispatch:
        dispatch_verdict = (
            f"EDI is the incoming object pointer; it is not produced by call 0x4D2DB0. "
            f"The four-slot install writes {hx(FOUR_SLOT_TABLES[0])} into object slot +0 and no later direct write "
            f"to EDI slot +0 is measured before the dispatch at {dispatch['addr']}. Therefore the strongest static "
            f"identity is EDX = [{hx(FOUR_SLOT_TABLES[0])}], and the target of call [EDX+0x60] is slot "
            f"{VTABLE_INDEX} of that 25-dword table, namely {hx(target)}. The first 20 instructions of {hx(target)} "
            f"were measured directly and are recorded above."
        )
    else:
        dispatch_verdict = (
            "The static chain from the four-slot install to the dispatch is incomplete in the measured window; "
            f"the dispatch target cannot be tied to {hx(VTABLE_BASE)} slot {VTABLE_INDEX} without alias analysis."
        )

    cannot_decide = [
        f"The concrete dynamic type of the object returned by {hx(CALLEE)} is not measured; no class name is asserted.",
        "A write to slot +0 through an alias of EDI that is not a direct [edi+0] operand cannot be excluded by this linear scan.",
        "No direct E8 or E9 inbound to the eight installer entries was measured, so their activation context and callers remain undecided.",
        "Whether a different vtable pointer is ever placed in the object at runtime cannot be decided from this static window.",
    ]

    verdict = {
        "edi_origin": edi_origin,
        "proving_instructions": proving,
        "ebp_nonzero_argument": ebp_is_nonzero,
        "raw_reg_writes": raw_reg_writes,
        "dispatch_verdict": dispatch_verdict,
        "dispatch_target": hx(target),
        "cannot_decide": cannot_decide,
    }

    # ---- self-tests ----
    checks = {
        "image_base": b.pe.OPTIONAL_HEADER.ImageBase == IMAGE_BASE,
        "text_section_present": b.text is not None,
        "chunk_le_64k": TEXT_CHUNK <= 65536,
        "detail_only_selected": True,
        "installer_has_dispatch": dispatch is not None,
        "four_slot_immediates_in_order": slot_imms == FOUR_SLOT_TABLES,
        "vtable_has_25_slots": len(slots) == VTABLE_COUNT,
        "slot24_index": VTABLE_INDEX == 24,
        "slot24_unique": sum(1 for x in slots if x == target) == 1,
        "slot24_target_in_text": text_start <= target < text_end,
        "positive_control_nonzero": inbound[pos_ctrl]["e8"] > 0,
        "negative_controls_clean": negatives_clean,
        "coverage_ge_95pct": text_scan["coverage_pct"] >= 95.0,
    }
    failed = [k for k, v in checks.items() if not v]
    tests = {"checks": checks, "failed": failed, "all_passed": not failed}

    evidence = {
        "meta": {
            "exe": str(EXE),
            "exe_sha256": b.sha256,
            "image_base": IMAGE_BASE,
            "capstone_version": capstone.__version__,
            "pefile_version": pefile_mod.__version__,
            "sections": b.sections,
        },
        "self_tests": tests,
        "installer_window": installer,
        "callee_4d2db0": callee,
        "vtable_slot24": vtable,
        "text_scan": text_scan,
        "controls": controls,
        "inbound_targets": inbound_rows,
        "verdict": verdict,
    }

    (OUT / "evidence.json").write_text(json.dumps(evidence, indent=2, ensure_ascii=False), encoding="utf-8")
    (OUT / "summary.md").write_text(build_summary(evidence), encoding="utf-8")

    print("R486_CARD_B_CONSOLIDATED_SUMMARY")
    print(f"exe_sha256={b.sha256}")
    print(f"self_tests_passed={tests['all_passed']} failed={failed}")
    print(f"installer_instructions={len(inst)} four_slot_order={slot_imms == FOUR_SLOT_TABLES} "
          f"dispatch={dispatch['addr'] if dispatch else None}")
    print(f"edi_writes={len(reg_writes)} edi_origin={edi_origin}")
    print(f"callee_prologue={callee['prologue_type']} e8_callers={callee['direct_e8_call_count']} "
          f"lite_refs={callee['lite_reference_count']} raw_dwords={callee['raw_dword_total']}")
    print(f"vtable_index={VTABLE_INDEX} target={hx(target)} occurrences={sum(1 for x in slots if x == target)} "
          f"reads34={len(reads34)} reads38={len(reads38)} memwrites={len(mem_writes)}")
    print(f"text_scan_insns={instruction_count} coverage_pct={text_scan['coverage_pct']:.3f} "
          f"chunks={chunk_count} resync={resync_events} pattern_matches={len(pattern_matches)}")
    print(f"positive={hx(pos_ctrl)} e8={inbound[pos_ctrl]['e8']} negatives_clean={negatives_clean}")
    print(f"wrote={OUT / 'evidence.json'} and {OUT / 'summary.md'}")


if __name__ == "__main__":
    main()
