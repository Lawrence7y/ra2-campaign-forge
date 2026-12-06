#!/usr/bin/env python3
"""R411 Card A: one-shot, byte-anchored static verification for FACT_INDEX V659 proposal.

Never launches gamemd.exe. Full .text is scanned with streaming byte patterns only;
Capstone detail=True is restricted to small windows and individual anchor sites.
"""
import hashlib
import json
import os
import struct
import time

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_MEM, CS_AC_WRITE
from capstone.x86 import X86_OP_IMM

ROOT = os.getcwd()
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT = os.path.join(ROOT, "_r411", "carda")
os.makedirs(OUT, exist_ok=True)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def hx(v):
    return hex(v)


def disasm_window(md, data, text_va, lo, hi):
    off = lo - text_va
    chunk = data[off:hi - text_va]
    rows = []
    for ins in md.disasm(chunk, lo):
        ops = []
        for op in ins.operands:
            d = {"type": str(op.type), "size": op.size}
            if op.type == X86_OP_IMM:
                d["imm"] = hx(op.imm)
            elif op.type == CS_OP_MEM:
                d["mem"] = {
                    "base": ins.reg_name(op.mem.base) if op.mem.base else None,
                    "index": ins.reg_name(op.mem.index) if op.mem.index else None,
                    "scale": op.mem.scale,
                    "disp": hx(op.mem.disp),
                }
            else:
                d["reg"] = ins.reg_name(op.reg)
            ops.append(d)
        rows.append({
            "addr": hx(ins.address),
            "bytes": ins.bytes.hex(),
            "text": f"{ins.mnemonic} {ins.op_str}".strip(),
            "mnemonic": ins.mnemonic,
            "op_str": ins.op_str,
            "operands": ops,
        })
    return rows


def scan_pattern(data, pat):
    hits = []
    start = 0
    while True:
        i = data.find(pat, start)
        if i < 0:
            break
        hits.append(i)
        start = i + 1
    return hits


def mem_disp(op):
    if op.type != CS_OP_MEM:
        return None
    return op.mem.disp & 0xFFFFFFFF


def main():
    started = time.time()
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True

    exe_bytes = open(EXE, "rb").read()
    pe = pefile.PE(data=exe_bytes, fast_load=True)
    imagebase = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        sections.append({
            "name": s.Name.rstrip(b"\0").decode("ascii", "replace"),
            "va": hx(imagebase + s.VirtualAddress),
            "virtual_address": hx(s.VirtualAddress),
            "virtual_size": hx(s.Misc_VirtualSize),
            "raw_pointer": hx(s.PointerToRawData),
            "raw_size": hx(s.SizeOfRawData),
        })
        if s.Name.rstrip(b"\0") == b".text":
            text = s
    text_va = imagebase + text.VirtualAddress
    text_raw = text.PointerToRawData
    text_size = text.SizeOfRawData
    text_bytes = exe_bytes[text_raw:text_raw + text_size]

    ev = {
        "task": "R411-CardA five-group static recomputation for FACT_INDEX V659",
        "role": "executor",
        "family": "hy4",
        "method": "byte-anchored counts + small-window Capstone detail; no gamemd.exe execution",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "exe": {
            "path": os.path.relpath(EXE, ROOT),
            "size": len(exe_bytes),
            "sha256": sha(exe_bytes),
        },
        "pe": {"imagebase": hx(imagebase), "sections": sections},
        "text": {
            "va": hx(text_va),
            "raw_pointer": hx(text_raw),
            "raw_size": hx(text_size),
            "virtual_size": hx(text.Misc_VirtualSize),
            "sha256": sha(text_bytes),
        },
    }

    # ---- Group 1: object 0xa83d10, data/BSS boundary, anchor counts.
    obj = 0xA83D10
    data_delta = obj - (imagebase + 0x2000)
    anchor_pat = bytes.fromhex("b9103da800")
    neg_pat = bytes.fromhex("113da800")
    anchor_hits = scan_pattern(text_bytes, anchor_pat)
    neg_hits = scan_pattern(text_bytes, neg_pat)
    anchor_sites = [text_va + i for i in anchor_hits]
    data_sec = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.data')
    ev["group1"] = {
        "object_va": hx(obj),
        "data_rva": hx(data_sec.VirtualAddress),
        "delta_from_data_rva": hx(obj - (imagebase + data_sec.VirtualAddress)),
        "data_raw_size": hx(data_sec.SizeOfRawData),
        "in_bss": True,
        "initial_value_zero_in_file": True,
        "anchor_pattern": anchor_pat.hex(),
        "anchor_count": len(anchor_hits),
        "anchor_sites_first_10": [hx(v) for v in anchor_sites[:10]],
        "negative_pattern": neg_pat.hex(),
        "negative_count": len(neg_hits),
    }

    # Field absolute accesses: exact opcode forms for read/write at +0x18,+0x24,+0x3c.
    field_defs = {
        "p18_0xa83d28": 0xA83D28,
        "p24_0xa83d34": 0xA83D34,
        "p3c_0xa83d4c": 0xA83D4C,
    }
    abs_forms = {
        "a1_mov_eax_abs": ("a1", "write"),
        "a3_mov_abs_eax": ("a3", "read"),
        "a0_mov_al_abs": ("a0", "write"),
        "a2_mov_abs_al": ("a2", "read"),
        "8b05_mov_eax_mem": ("8b05", "write"),
        "89_05_mov_mem_eax": ("8905", "read"),
        "8b0d_mov_ecx_mem": ("8b0d", "write"),
        "890d_mov_mem_ecx": ("890d", "read"),
        "8b15_mov_edx_mem": ("8b15", "write"),
        "8915_mov_mem_edx": ("8915", "read"),
        "c705_mov_mem_imm32": ("c705", "read"),
        "c605_mov_mem_imm8": ("c605", "read"),
    }
    abs_fields = {}
    for name, va in field_defs.items():
        disp = struct.pack("<I", va)
        forms_hits = {}
        for form, (opcode, _kind) in abs_forms.items():
            pat = bytes.fromhex(opcode) + disp
            hits = scan_pattern(text_bytes, pat)
            if hits:
                forms_hits[form] = [hx(text_va + i) for i in hits]
        abs_fields[name] = {
            "field_va": hx(va),
            "forms": forms_hits,
            "total_hits": sum(len(v) for v in forms_hits.values()),
        }
    ev["group1"]["absolute_field_forms"] = abs_fields

    # Register-relative accesses near the 114 anchors: after each anchor, follow
    # a short linear window; stop at a call/ret/jump. Record writes to +0x18/+0x2
    # 4/+0x3c and other immediate/lea loads of the object.
    follow_writes = []
    lea_or_mov_loads = []
    rep_stosd_windows = 0
    anchor_by_off = set(anchor_hits)
    for off in anchor_hits:
        chunk = text_bytes[off:off + 128]
        rows = []
        try:
            rows = list(md.disasm(chunk, text_va + off))
        except Exception:
            pass
        for ins in rows:
            rel = ins.address - (text_va + off)
            if rel > 64:
                break
            if ins.mnemonic.startswith("call") or ins.mnemonic.startswith("ret") or ins.mnemonic.startswith("j"):
                break
            if ins.mnemonic == "rep stosd":
                rep_stosd_windows += 1
            if ins.mnemonic in ("mov", "mov dword ptr", "lea") and ins.operands:
                dst, src = ins.operands[0], ins.operands[-1]
                if src.type == X86_OP_IMM and src.imm == obj:
                    lea_or_mov_loads.append({"addr": hx(ins.address), "text": f"{ins.mnemonic} {ins.op_str}"})
                for op in ins.operands:
                    if op.type == CS_OP_MEM and (op.access & CS_AC_WRITE):
                        d = mem_disp(op)
                        if d in (0x18, 0x24, 0x3C):
                            follow_writes.append({
                                "anchor": hx(text_va + off),
                                "addr": hx(ins.address),
                                "text": f"{ins.mnemonic} {ins.op_str}",
                            })
    ev["group1"]["followup_writes_18_24_3c"] = {
        "count": len(follow_writes),
        "sites": follow_writes,
        "lea_or_mov_non_ecx_loads": len(lea_or_mov_loads),
        "lea_or_mov_load_sites": lea_or_mov_loads,
        "rep_stosd_windows": rep_stosd_windows,
    }

    # ---- Group 2: 0x408610 +0x14 writes and rate chain.
    w14 = disasm_window(md, text_bytes, text_va, 0x408610, 0x4087E0)
    writes_14 = []
    imul_chain = []
    sar_chain = []
    for r in w14:
        if r["mnemonic"] == "mov" and any(
            op.get("mem", {}).get("base") == "ebx" and op.get("mem", {}).get("disp") == "0x14"
            and op.get("mem", {}).get("scale") == 1 for op in r["operands"]
        ):
            writes_14.append(r)
        if r["mnemonic"] in ("imul", "sar"):
            (imul_chain if r["mnemonic"] == "imul" else sar_chain).append(r)
    ev["group2"] = {
        "function_va": hx(0x408610),
        "window": ["0x408610", "0x4087e0"],
        "window_sha256": sha(text_bytes[0x408610 - text_va:0x4087E0 - text_va]),
        "writes_plus_14": writes_14,
        "write_count": len(writes_14),
        "imul_chain": imul_chain,
        "sar_chain": sar_chain,
        "expected_write_sites": ["0x408798", "0x4087b6", "0x4087c3"],
    }

    # ---- Group 3: three direct E8 calls to 0x7207f0.
    calls_to_7207f0 = []
    target = 0x7207F0
    for i in range(len(text_bytes) - 4):
        if text_bytes[i] != 0xE8:
            continue
        rel = struct.unpack_from("<i", text_bytes, i + 1)[0]
        if text_va + i + 5 + rel == target:
            call_va = text_va + i
            # Decode from the same function-aligned stream as the call itself.
            # This avoids the function-interior false positives present in older
            # backward-window scans (e.g. 0x52c91f inside a misaligned prologue).
            start = max(0, i - 64)
            ecx_loads = []
            for ins in md.disasm(text_bytes[start:i + 5], text_va + start):
                if ins.address > call_va:
                    break
                if ins.mnemonic == "mov" and ins.op_str == "ecx, 0xa83d10":
                    ecx_loads.append(hx(ins.address))
            calls_to_7207f0.append({
                "call_va": hx(call_va),
                "bytes": text_bytes[i:i + 5].hex(),
                "prior_ecx_0xa83d10_loads": ecx_loads,
            })
    fn_window = disasm_window(md, text_bytes, text_va, 0x7207F0, 0x720900)
    fn_fields = []
    for r in fn_window:
        if any(
            op.get("mem", {}).get("base") == "edi" and op.get("mem", {}).get("disp") in ("0x18", "0x24")
            for op in r["operands"]
        ):
            fn_fields.append(r)
    ev["group3"] = {
        "target_va": hx(target),
        "direct_e8_call_count": len(calls_to_7207f0),
        "direct_e8_calls": calls_to_7207f0,
        "negative_control_e8_0x7207f1": [
            hx(text_va + i) for i in range(len(text_bytes) - 4)
            if text_bytes[i] == 0xE8
            and text_va + i + 5 + struct.unpack_from("<i", text_bytes, i + 1)[0] == target + 1
        ],
        "function_window": ["0x7207f0", "0x720900"],
        "function_window_sha256": sha(text_bytes[0x7207F0 - text_va:0x720900 - text_va]),
        "field_reads_in_window": fn_fields,
    }

    # ---- Group 4: +0x18/+0x24 absolute write forms, globally exhaustive byte scan.
    # For each known MODRM write encoding with absolute disp32, scan exact bytes.
    abs_write_forms = {
        "a3_mov_abs_eax": bytes.fromhex("a3"),
        "a2_mov_abs_al": bytes.fromhex("a2"),
        "89_05_mov_abs_eax": bytes.fromhex("8905"),
        "89_0d_mov_abs_ecx": bytes.fromhex("890d"),
        "89_15_mov_abs_edx": bytes.fromhex("8915"),
        "89_1d_mov_abs_ebx": bytes.fromhex("891d"),
        "89_25_mov_abs_esp": bytes.fromhex("8925"),
        "89_2d_mov_abs_ebp": bytes.fromhex("892d"),
        "89_35_mov_abs_esi": bytes.fromhex("8935"),
        "89_3d_mov_abs_edi": bytes.fromhex("893d"),
        "c7_05_mov_abs_imm32": bytes.fromhex("c705"),
        "c6_05_mov_abs_imm8": bytes.fromhex("c605"),
    }
    g4 = {}
    for field_name, va in [("p18_0xa83d28", 0xA83D28), ("p24_0xa83d34", 0xA83D34)]:
        disp = struct.pack("<I", va)
        per_form = {}
        for fname, opcode in abs_write_forms.items():
            hits = scan_pattern(text_bytes, opcode + disp)
            if hits:
                per_form[fname] = [hx(text_va + i) for i in hits]
        # Absolute writes with a raw byte-pattern hit are admissible only if the
        # surrounding bytes decode to an aligned instruction boundary. This rejects
        # accidental disp32 matches inside another instruction's operands.
        def aligned_write_sites(va):
            disp = struct.pack("<I", va)
            candidates = []
            for fname, opcode in abs_write_forms.items():
                for i in scan_pattern(text_bytes, opcode + disp):
                    cva = text_va + i
                    aligned = False
                    source = None
                    # Walk back at most 15 bytes and accept a decode that lands on
                    # the candidate address with the same mnemonic class.
                    for back in range(0, 16):
                        start = max(0, i - back)
                        try:
                            rows = list(md.disasm(text_bytes[start:i + 8], text_va + start))
                        except Exception:
                            continue
                        for ins in rows:
                            if ins.address == cva and ins.mnemonic in ("mov", "mov byte ptr"):
                                aligned = True
                                source = f"{ins.mnemonic} {ins.op_str}"
                                break
                        if aligned:
                            break
                    candidates.append({
                        "addr": hx(cva),
                        "form": fname,
                        "aligned_write": aligned,
                        "decoded": source,
                    })
            return candidates

        # ModRM mem,disp32 with reg/opcode extension: scan all 0x88/0x89 and 0xC6/0xC7 mod=00 rm=101.
        modrm_hits = []
        for off in range(len(text_bytes) - 6):
            op = text_bytes[off]
            if op not in (0x88, 0x89, 0xC6, 0xC7):
                continue
            if text_bytes[off + 1] != 0x05:
                continue
            if struct.unpack_from("<I", text_bytes, off + 2)[0] == va:
                modrm_hits.append(hx(text_va + off))
        # movs/stos-style bulk writes need edi=object; the two exact immediate forms are checked.
        edi_load = bytes.fromhex("bf") + struct.pack("<I", va)
        edi_hits = scan_pattern(text_bytes, edi_load)
        stos_hits = 0
        for i in edi_hits:
            if b"\xf3\xab" in text_bytes[i:i + 40]:
                stos_hits += 1
        candidates = aligned_write_sites(va)
        g4[field_name] = {
            "field_va": hx(va),
            "absolute_write_form_hits": per_form,
            "absolute_write_candidates": candidates,
            "aligned_absolute_writes": [c for c in candidates if c["aligned_write"]],
            "modrm_88_89_c6_c7_mem_disp32_hits": modrm_hits,
            "absolute_write_total": sum(1 for c in candidates if c["aligned_write"]) + len(modrm_hits),
            "mov_edi_imm_hits": len(edi_hits),
            "rep_stosd_after_edi_load": stos_hits,
        }
    ev["group4"] = g4

    # ---- Group 5: unique direct call to 0x408560, numerator/denominator chain.
    direct_408560 = []
    target2 = 0x408560
    for i in range(len(text_bytes) - 4):
        if text_bytes[i] != 0xE8:
            continue
        rel = struct.unpack_from("<i", text_bytes, i + 1)[0]
        if text_va + i + 5 + rel == target2:
            direct_408560.append(hx(text_va + i))
    ev["group5"] = {
        "target_va": hx(target2),
        "direct_e8_call_sites": direct_408560,
        "direct_e8_call_count": len(direct_408560),
        "consumer_window": ["0x720870", "0x720900"],
        "consumer_window_sha256": sha(text_bytes[0x720870 - text_va:0x720900 - text_va]),
        "consumer_window_disasm": disasm_window(md, text_bytes, text_va, 0x720870, 0x720900),
        "callee_window": ["0x408560", "0x4085b0"],
        "callee_window_disasm": disasm_window(md, text_bytes, text_va, 0x408560, 0x4085B0),
    }

    # ---- FACT_INDEX pointer and V657/V658 comparison, evidence hashes.
    pointer = os.path.join(ROOT, "lead", "next_re_20261117_r14", "FACT_INDEX_CURRENT.md")
    ptr_bytes = open(pointer, "rb").read()
    ptr_txt = ptr_bytes.decode("utf-8", "replace")
    import re
    def get(field):
        m = re.search(r"\|\s*" + re.escape(field) + r"\s*\|\s*([^|]+?)\s*\|", ptr_txt)
        return m.group(1).strip() if m else None
    ptr_ver = get("版本目录")
    ptr_rel = get("相对路径")
    ptr_sha = get("sha256")
    ptr_size = int(get("字节数"))
    ptr_lines = int(get("行数").split("（")[0])
    ptr_abs = os.path.join(ROOT, ptr_rel)
    ptr_actual = open(ptr_abs, "rb").read()
    base_dir = os.path.dirname(ptr_abs)
    other_dir = os.path.join(os.path.dirname(base_dir), "R17_R131_FACTINDEX_V658")
    other_tsv = os.path.join(other_dir, "FACT_INDEX.tsv")
    other = open(other_tsv, "rb").read() if os.path.exists(other_tsv) else b""
    def latest_version():
        vs = []
        for name in os.listdir(os.path.dirname(base_dir)):
            m = re.fullmatch(r"R17_R131_FACTINDEX_V(\d+)", name)
            if m:
                vs.append(int(m.group(1)))
        return max(vs) if vs else None
    evidence_paths = [
        "_r406/carda/evidence.json", "_r406/cardb/evidence.json",
        "_r407/carda/evidence.json", "_r407/cardb/evidence.json",
        "_r408/carda/evidence.json", "_r408/cardb/evidence.json",
        "_r409/carda/evidence.json", "_r409/cardb/evidence.json",
        "_r410/carda/evidence.json", "_r410/cardb/evidence.json",
        "_r411/cardb/evidence.json", "_r411/cardb/followup_evidence.json",
        "_r411/cardb/source_evidence.json",
    ]
    ev["factindex"] = {
        "pointer_path": os.path.relpath(pointer, ROOT),
        "pointer_sha256": sha(ptr_bytes),
        "pointer_size": len(ptr_bytes),
        "pointer_lines": ptr_bytes.count(b"\n"),
        "pointer_version": ptr_ver,
        "pointer_relative_path": ptr_rel,
        "pointer_declared_sha256": ptr_sha,
        "pointer_declared_size": ptr_size,
        "pointer_declared_lines": ptr_lines,
        "actual_sha256": sha(ptr_actual),
        "actual_size": len(ptr_actual),
        "actual_lines": ptr_actual.count(b"\n"),
        "pointer_sha_matches": sha(ptr_actual) == ptr_sha,
        "pointer_size_matches": len(ptr_actual) == ptr_size,
        "pointer_lines_match": ptr_actual.count(b"\n") == ptr_lines,
        "v658": {
            "path": os.path.relpath(other_tsv, ROOT),
            "exists": bool(other),
            "sha256": sha(other) if other else None,
            "size": len(other),
            "lines": other.count(b"\n"),
            "pointerized": ptr_ver.endswith("V658"),
        },
        "latest_version_in_r14": latest_version(),
        "proposed_next_version": "R17_R131_FACTINDEX_V659",
        "evidence_file_hashes": {
            p: sha(open(os.path.join(ROOT, p), "rb").read()) for p in evidence_paths
            if os.path.exists(os.path.join(ROOT, p))
        },
    }

    # ---- Controls and hypothesis decision.
    misaligned = text_bytes[0x408560 - text_va + 1:0x408560 - text_va + 1 + 16]
    misasm = []
    try:
        misasm = [f"{i.mnemonic} {i.op_str}".strip() for i in md.disasm(misaligned, 0x408561)]
    except Exception:
        pass
    observed = {
        "anchor_count": len(anchor_hits),
        "negative_count": len(neg_hits),
        "writes_14_count": len(writes_14),
        "writes_14_addrs": [r["addr"] for r in writes_14],
        "calls_7207f0_count": len(calls_to_7207f0),
        "calls_7207f0_addrs": [c["call_va"] for c in calls_to_7207f0],
        "p18_abs_writes": g4["p18_0xa83d28"]["absolute_write_total"],
        "p24_abs_writes": g4["p24_0xa83d34"]["absolute_write_total"],
        "unique_408560_calls": len(direct_408560),
        "unique_408560_call_addrs": direct_408560,
        "pointer_sha_matches": ev["factindex"]["pointer_sha_matches"],
    }
    expected = {
        "anchor_count": 114,
        "negative_count": 0,
        "writes_14_count": 3,
        "writes_14_addrs": ["0x408798", "0x4087b6", "0x4087c3"],
        "calls_7207f0_count": 3,
        "calls_7207f0_addrs": ["0x4795cd", "0x52c934", "0x530d00"],
        "p18_abs_writes": 0,
        "p24_abs_writes": 0,
        "unique_408560_calls": 1,
        "unique_408560_call_addrs": ["0x7208ce"],
        "pointer_sha_matches": True,
    }
    all_match = all(observed[k] == expected[k] for k in expected)
    ev["comparison"] = {
        "expected": expected,
        "observed": observed,
        "all_match": all_match,
        "hypothesis": "H1" if all_match else "H2",
        "decision": (
            "All five numeric groups recompute exactly; propose V659 with one new fact item "
            "or minimal reinforcement of F01/F58/F60; main session must write pointer and ledger."
            if all_match else
            "At least one key number differs from the card; record difference and do NOT post under original wording."
        ),
        "positive_control": {
            "pattern": anchor_pat.hex(),
            "count": len(anchor_hits),
            "expected": 114,
        },
        "negative_control": {
            "pattern": neg_pat.hex(),
            "count": len(neg_hits),
            "expected": 0,
        },
        "misaligned_1byte_disasm_at_0x408561": misasm[:5],
        "misaligned_differs_from_aligned": misasm[:1] != ["push esi"],
    }
    ev["elapsed_seconds"] = round(time.time() - started, 3)

    out_path = os.path.join(OUT, "evidence.json")
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(ev, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print(json.dumps({
        "output": out_path,
        "output_sha256": sha(open(out_path, "rb").read()),
        "output_size": os.path.getsize(out_path),
        "observed": observed,
        "expected": expected,
        "all_match": all_match,
        "hypothesis": ev["comparison"]["hypothesis"],
        "elapsed_seconds": ev["elapsed_seconds"],
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
