#!/usr/bin/env python3
"""R410 Card A: single-shot static forensics for 0xa83d10 fields.

OOM-safe: only disasm_lite over full .text; detail=True only on few exact byte sites.
All raw-byte scans are O(n) via a single pass; no nested find loops.
"""
import hashlib, json, os, re, struct
from collections import Counter, defaultdict
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_REG_INVALID
from capstone import CS_AC_WRITE

EXE = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "ra2bench", "gamemd.exe"))
OUT = os.path.dirname(os.path.abspath(__file__))
ANCHOR = bytes.fromhex("103da800")
NEG = bytes.fromhex("113da800")
TARGETS = {"p18_0xa83d28": 0xA83D28, "p24_0xa83d34": 0xA83D34, "p3c_0xa83d4c": 0xA83D4C}
REGS = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
WRITEB = {b"\x89\x15", b"\x89\x1d", b"\x89\x05", b"\x89\x0d", b"\xC7\x05", b"\xA3", b"\xC6\x05", b"\x88\x15"}
READB = {b"\xA1", b"\x8B\x0D", b"\x8B\x15", b"\x8B\x05", b"\x8B\x1D", b"\x8A\x15"}

def sha(b): return hashlib.sha256(b).hexdigest()

def classify_abs_detail(text, base, target):
    """For every disp32 occurrence of target, align-decode locally with detail=True
    and classify the covering instruction's absolute MEM access. detail only on hits."""
    md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
    p = struct.pack("<I", target)
    sites, pos = [], 0
    while True:
        i = text.find(p, pos)
        if i < 0: break
        sites.append(base + i); pos = i + 1
    writes, reads, decoded, failed = [], [], 0, 0
    for va in sites:
        off = va - base
        found = False
        for back in range(1, 10):
            s = off - back
            if s < 0: break
            seq = list(md.disasm(text[s:min(s+32, len(text))], base+s))
            idx = next((j for j, x in enumerate(seq) if x.address <= va < x.address + x.size), None)
            if idx is None: continue
            x = seq[idx]
            role = None
            for op in x.operands:
                if op.type != X86_OP_MEM: continue
                if op.mem.base == X86_REG_INVALID and (op.mem.disp & 0xFFFFFFFF) == target:
                    role = "write" if (op.access & CS_AC_WRITE) else "read"
            if role:
                item = {"addr": hex(va), "bytes": x.bytes.hex(),
                        "insn": "%s %s" % (x.mnemonic, x.op_str), "insn_addr": hex(x.address)}
                (writes if role == "write" else reads).append(item)
                decoded += 1
            found = True; break
        if not found: failed += 1
    return {"writes": writes, "reads": reads, "sites": len(sites),
            "decoded": decoded, "failed": failed}

def decode_site(text, base, site, backs=24):
    off = site - base
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    for back in range(1, backs + 1):
        s = off - back
        if s < 0: break
        seq = list(md.disasm(text[s:min(s+160, len(text))], base+s))
        idx = next((i for i, x in enumerate(seq) if x.address == site), None)
        if idx is not None:
            x = seq[idx]
            return {"addr": hex(site), "bytes": x.bytes.hex(), "mnemonic": x.mnemonic,
                    "op_str": x.op_str, "insn": "%s %s" % (x.mnemonic, x.op_str),
                    "backoff": back,
                    "context": [{"addr": hex(y.address), "bytes": y.bytes.hex(),
                                "insn": "%s %s" % (y.mnemonic, y.op_str)}
                               for y in seq[max(0, idx-8):idx+9]]}
    return None

def main():
    R = {"card": "R410-CardA"}
    exe = open(EXE, "rb").read()
    R.update(exe_path=EXE, exe_size=len(exe), exe_sha256=sha(exe))
    pe = pefile.PE(data=exe, fast_load=True)
    s = next(x for x in pe.sections if x.Name.rstrip(b"\0") == b".text")
    base = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
    text = exe[s.PointerToRawData: s.PointerToRawData + min(s.Misc_VirtualSize, s.SizeOfRawData)]
    R["pe"] = {"imagebase": hex(pe.OPTIONAL_HEADER.ImageBase), "text_va": hex(s.VirtualAddress),
               "text_vsize": hex(s.Misc_VirtualSize), "text_rawoff": hex(s.PointerToRawData),
               "text_rawsize": hex(s.SizeOfRawData), "linear_base": hex(base), "scanned_bytes": len(text)}
    R["text_sha256"] = sha(text)

    # --- single O(n) byte pass for all pattern counts/sites -----------------
    anchor_cnt = neg_cnt = lea_cnt = 0
    reg_imm = Counter()
    tpat = {k: struct.pack("<I", v) for k, v in TARGETS.items()}
    raw_tgt = Counter()
    abs_items = {k: {"read": [], "write": []} for k in TARGETS}
    anchor_sites = []
    fw_cand = []  # candidate addresses for mov [reg+0x18/0x24], reg writes
    n = len(text)
    for i in range(n - 5):
        b = text[i:i+5]
        if b[:4] == ANCHOR or b[1:] == ANCHOR:
            if b[1:] == ANCHOR:  # 5-byte opcode prefix
                op = b[0]
                if op == 0xB9: reg_imm["ecx"] += 1
                elif 0xB8 <= op <= 0xBF: reg_imm[REGS[op-0xB8]] += 1
                elif op == 0x8D:
                    if (text[i+1] & 0xC7) == 0x05: lea_cnt += 1
                anchor_cnt += 1
                anchor_sites.append(base + i)
            if b[:4] == NEG: neg_cnt += 1
        if b[1:5] in tpat.values() or b[0:4] in tpat.values():
            for k, p in tpat.items():
                if b[1:5] == p or b[0:4] == p:
                    raw_tgt[k] += 1
                    pre2 = text[i:i+2]
                    op0 = text[i]
                    role = None
                    if pre2 in WRITEB and text[i:i+2] != b"\xa1\x00" and pre2 != b"\xa1":
                        role = "write"
                    elif pre2 in READB:
                        role = "read"
                    elif op0 == 0xA3:
                        role = "write"
                    elif op0 == 0xA1:
                        role = "read"
                    if role:
                        abs_items[k][role].append((base+i, pre2.hex()+p.hex()))
        if text[i] in (0x89, 0x8B) and text[i+1] in range(0x40, 0x80) and text[i+2] in (0x18, 0x24):
            fw_cand.append(base + i)
    lea_raw = sum(text.count(b"\x8d" + bytes([0x05 | (r << 3)]) + ANCHOR) for r in range(8))
    R["raw_controls"] = {"anchor": anchor_cnt, "negctrl_11_3d_a8_00": neg_cnt,
                         "lea_reg_mem": lea_cnt, "lea_reg_mem_raw6": lea_raw,
                         "mov_reg_imm": dict(reg_imm),
                         "target_disp32_raw": dict(raw_tgt)}
    R["anchor_sites_count"] = len(anchor_sites)

    # precise absolute access classification (detail=True only on target-hit sites)
    abs_precise = {k: classify_abs_detail(text, base, v) for k, v in TARGETS.items()}
    R["absolute_access_precise"] = abs_precise
    R["absolute_access_summary"] = {k: {"sites": v["sites"], "read": len(v["reads"]),
                                        "write": len(v["writes"]), "decoded": v["decoded"],
                                        "failed": v["failed"]} for k, v in abs_precise.items()}

    # lineal lite sweep (measure desync)
    md0 = Cs(CS_ARCH_X86, CS_MODE_32)
    nins = lite_anchor = 0
    for a, sz, mn, op in md0.disasm_lite(text, base):
        nins += 1
        if ANCHOR in text[a-base:a-base+sz]: lite_anchor += 1
    R["lineal_lite"] = {"decoded": nins, "anchor_hits": lite_anchor,
                        "desync": lite_anchor != anchor_cnt}

    # classify anchors
    md1 = Cs(CS_ARCH_X86, CS_MODE_32); md1.detail = True
    kinds = Counter(); adetails = []
    for v in anchor_sites:
        d = decode_site(text, base, v)
        if not d: kinds["decode_fail"] += 1; adetails.append({"addr":hex(v),"cls":"decode_fail"}); continue
        bb = bytes.fromhex(d["bytes"])
        if bb[0] == 0xB9: c = "mov_ecx_imm"
        elif bb[0] == 0x8D and (bb[1] & 0xC7) == 0x05: c = "lea_reg"
        elif 0xB8 <= bb[0] <= 0xBF and bb[0] != 0xB9: c = "mov_other_reg_imm"
        else: c = "other"
        d["cls"] = c; kinds[c] += 1; adetails.append(d)
    R["anchor_kinds"] = dict(kinds)
    R["anchor_decode_failures"] = [d for d in adetails if d.get("cls") == "decode_fail"]
    R["mov_ecx_examples"] = [{"addr":d["addr"],"bytes":d["bytes"],"insn":d["insn"]} for d in adetails if d.get("cls")=="mov_ecx_imm"][:8]

    # calls following mov ecx,obj (constructor-style initialization candidates)
    call_targets = Counter(); call_sites = defaultdict(list)
    for d in adetails:
        if d.get("cls") != "mov_ecx_imm": continue
        la = int(d["addr"],16); off = la-base
        c = next(md1.disasm(text[off:off+16], la), None)
        if not c: continue
        c2 = next(md1.disasm(text[off+c.size:off+c.size+16], la+c.size), None)
        if c2 and c2.mnemonic in ("call", "jmp") and c2.op_str.startswith("0x"):
            tgt = c2.op_str
            call_targets[tgt] += 1
            call_sites[tgt].append({"mov_ecx":d["addr"],"next":c2.bytes.hex(),"next_addr":hex(c2.address)})
    R["call_after_mov_ecx"] = {"targets":dict(call_targets),
                               "top_sites":{k:v[:6] for k,v in sorted(call_sites.items(), key=lambda x:-len(x[1]))[:8]}}

    # field writes detail=True only on candidates
    fw = []
    for v in fw_cand:
        off = v - base
        ins = next(md1.disasm(text[off:off+8], v), None)
        if not ins: continue
        for op in ins.operands:
            if op.type != X86_OP_MEM or not (op.access & CS_AC_WRITE): continue
            if op.mem.base == X86_REG_INVALID: continue
            if op.mem.disp in (0x18, 0x24):
                fw.append({"addr":hex(v),"bytes":ins.bytes.hex(),"insn":"%s %s"%(ins.mnemonic,ins.op_str),
                           "reg":ins.reg_name(op.mem.base),"disp":hex(op.mem.disp)})
                break
    R["register_field_writes"] = fw
    R["register_field_writes_count"] = len(fw)

    # lea/mov non-ecx loads and followups
    loads = [d for d in adetails if d.get("cls") in ("lea_reg","mov_other_reg_imm")]
    lf = []
    for d in loads:
        la = int(d["addr"],16); bb = bytes.fromhex(d["bytes"])
        reg = REGS[(bb[1]>>3)&7] if d["cls"]=="lea_reg" else REGS[bb[0]-0xB8]
        near = [w for w in fw if la < int(w["addr"],16) <= la+32 and w["reg"]==reg]
        lf.append({"load":{"addr":d["addr"],"bytes":d["bytes"],"insn":d["insn"]},"reg":reg,"writes":near})
    R["lea_mov_followups"] = lf

    # ecx windows
    ecxw = []
    for d in adetails:
        if d.get("cls") == "mov_ecx_imm":
            la = int(d["addr"],16)
            near = [w for w in fw if la < int(w["addr"],16) <= la+64 and w["reg"]=="ecx"]
            if near: ecxw.append({"load":d["addr"],"writes":near})
    R["ecx_field_windows"] = ecxw

    # H3: edi=obj + rep stosd
    edi_loads = [d for d in adetails if d.get("bytes","").startswith("bf") and d.get("mnemonic")=="mov"]
    h3 = []
    for d in edi_loads:
        off = int(d["addr"],16)-base
        h3.append({"addr":d["addr"],"rep_stosd": b"\xf3\xab" in text[off:off+32]})
    R["h3"] = {"edi_loads":len(edi_loads),"positive":sum(1 for x in h3 if x["rep_stosd"])}

    # p3c context
    ctx = decode_site(text, base, 0x68ACE9, backs=32)
    R["p3c_write_context"] = ctx["context"] if ctx else []

    # decide
    w18 = abs_precise["p18_0xa83d28"]["writes"]
    w24 = abs_precise["p24_0xa83d34"]["writes"]
    w3c = abs_precise["p3c_0xa83d4c"]["writes"]
    regh = [x for x in lf if x["writes"]]
    h3p = R["h3"]["positive"]
    if w18 or w24 or regh or ecxw: hyp = "H1"
    elif h3p: hyp = "H3"
    elif not w18 and not w24 and not regh and not ecxw and not h3p and kinds.get("mov_ecx_imm",0)>=100: hyp = "H2"
    else: hyp = "H4"
    R["hypothesis"] = hyp
    R["decision_inputs"] = {"abs_w18":len(w18),"abs_w24":len(w24),"abs_w3c":len(w3c),
                            "reg_follow_writes":len(regh),"ecx_windows":len(ecxw),"h3_positive":h3p,
                            "mov_ecx_imm":kinds.get("mov_ecx_imm",0),"reg_field_writes_total":len(fw)}

    # compact volatile evidence before dump (keep counts + capped samples)
    R["absolute_access_precise"] = {k:{"sites":v["sites"],"decoded":v["decoded"],"failed":v["failed"],
        "write_count":len(v["writes"]),"writes":v["writes"][:10],
        "read_count":len(v["reads"]),"reads":v["reads"][:10]} for k,v in abs_precise.items()}
    R["register_field_writes"] = fw[:20]
    with open(os.path.join(OUT,"evidence.json"),"w",encoding="utf-8") as f: json.dump(R,f,indent=2,ensure_ascii=False)
    with open(os.path.join(OUT,"facts.md"),"w",encoding="utf-8") as f:
        f.write("# R410 Card A 实测事实\n\n")
        for k in ("pe","raw_controls","lineal_lite","anchor_kinds","decision_inputs","h3","call_after_mov_ecx","absolute_access_summary"):
            f.write("## %s\n\n```json\n%s\n```\n\n"%(k,json.dumps(R[k],indent=2,ensure_ascii=False)))
        f.write("## 绝对写项（精确 detail 分类）\n\n```json\n%s\n```\n\n"%(json.dumps({k:v["writes"] for k,v in abs_precise.items()},indent=2)))
        f.write("## 绝对读项计数与样例\n\n```json\n%s\n```\n\n"%(json.dumps({k:{"count":len(v["reads"]),"sample":v["reads"][:5]} for k,v in abs_precise.items()},indent=2)))
        f.write("## 寄存器字段写（全部）\n\n```json\n%s\n```\n\n"%(json.dumps(fw,indent=2)))
        f.write("## lea/mov 非ecx 加载与后续写\n\n```json\n%s\n```\n\n"%(json.dumps(lf,indent=2)))
        f.write("## 0x68ACE9 前后 8 条\n\n```json\n%s\n```\n\n"%(json.dumps(R["p3c_write_context"],indent=2)))
        f.write("## 判定\n\n**%s**\n"%hyp)
    with open(os.path.join(OUT,"commands.log"),"w",encoding="utf-8") as f:
        f.write("python3 trace_fields.py  # single-shot: pefile + O(n) byte patterns + lite sweep + detail=True on sites\n")
        f.write("hypothesis=%s\n"%hyp)
        f.write("exe_sha256=%s\ntext_sha256=%s\n"%(R["exe_sha256"],R["text_sha256"]))
        f.write("decision_inputs=%s\n"%json.dumps(R["decision_inputs"]))
        f.write("exit=0\n")
    print(json.dumps({"hypothesis":hyp,"exe_sha256":R["exe_sha256"],"text_sha256":R["text_sha256"],
                      "decision_inputs":R["decision_inputs"],"raw_controls":R["raw_controls"],
                      "anchor_kinds":R["anchor_kinds"],"lineal":R["lineal_lite"],
                      "register_field_writes_count":len(fw),"p3c_context":R["p3c_write_context"]},indent=2))

if __name__=="__main__": main()
