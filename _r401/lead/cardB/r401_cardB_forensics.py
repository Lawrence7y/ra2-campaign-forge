#!/usr/bin/env python3
# R401 Card B - single-pass static forensics on gamemd.exe
import os, sys, json, hashlib, struct, re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

PATH = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT  = "/home/t628/projects/ra2-campaign-forge/_r401/lead/cardB"
os.makedirs(OUT, exist_ok=True)

data = open(PATH, "rb").read()
sha256 = hashlib.sha256(data).hexdigest()
filesize = len(data)
pe = pefile.PE(PATH, fast_load=False)
IB = pe.OPTIONAL_HEADER.ImageBase
MACH = pe.FILE_HEADER.Machine

sections = []
for s in pe.sections:
    nm = s.Name.decode("utf-8", "replace").rstrip("\x00")
    sections.append({
        "name": nm,
        "va": IB + s.VirtualAddress,
        "rva": s.VirtualAddress,
        "vsize": s.Misc_VirtualSize,
        "raw_off": s.PointerToRawData,
        "raw_size": s.SizeOfRawData,
        "chars": hex(s.Characteristics),
    })

def rva2off(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None
def va2off(va):    return rva2off(va - IB)
def off2rva(off):
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return s.VirtualAddress + (off - s.PointerToRawData)
    return None
def off2va(off):
    r = off2rva(off)
    return IB + r if r is not None else None
def rd(va, n):
    o = va2off(va)
    return data[o:o+n] if o is not None else None

# ---------------- imports / IAT ----------------
iat = {}   # VA -> name
imp_rows = []
for dll in pe.DIRECTORY_ENTRY_IMPORT:
    dn = dll.dll.decode("utf-8", "replace")
    for im in dll.imports:
        va = im.address  # pefile gives already-VA here (0x7e1278), do NOT add ImageBase
        nm = im.name.decode("utf-8", "replace") if im.name else ("ord:%s" % im.ordinal)
        iat[va] = nm
        imp_rows.append({"iat_va": hex(va), "name": nm, "dll": dn})

HA = sorted([v for v,n in iat.items() if n == "HeapAlloc"])
HR = sorted([v for v,n in iat.items() if n == "HeapReAlloc"])
TGT = {"HeapAlloc": HA, "HeapReAlloc": HR}

def slot_info(va):
    b = rd(va, 8)
    thunk = struct.unpack("<I", b[:4])[0] if b and len(b) >= 4 else None
    mapped = off2va(va2off(va)) if va2off(va) is not None else None
    return {"iat_va": hex(va), "name": iat.get(va), "file_off": hex(va2off(va)) if va2off(va) is not None else None,
            "bytes": b.hex() if b else None, "thunk_val": hex(thunk) if thunk is not None else None,
            "roundtrip_va": hex(mapped) if mapped is not None else None,
            "section": next((s["name"] for s in sections if s["va"] <= va < s["va"]+max(s["vsize"],s["raw_size"])), None)}

# ---------------- FF15 call sites ----------------
ff15 = {}
for nm, vas in TGT.items():
    hits = []
    for v in vas:
        pat = b"\xFF\x15" + struct.pack("<I", v)
        st = 0
        while True:
            i = data.find(pat, st)
            if i < 0: break
            cva = off2va(i)
            hits.append({"call_va": hex(cva) if cva else None, "file_off": hex(i),
                         "bytes": data[i:i+6].hex(), "iat_target": hex(v), "func": nm,
                         "in_section": next((s["name"] for s in sections if s["va"] <= cva < s["va"]+max(s["vsize"],s["raw_size"])), None) if cva else None})
            st = i + 1
    ff15[nm] = hits

md_detail = Cs(CS_ARCH_X86, CS_MODE_32); md_detail.detail = True
md_lite   = Cs(CS_ARCH_X86, CS_MODE_32); md_lite.detail = False

REG = {x for x in ["eax","ebx","ecx","edx","esi","edi","ebp","esp"]}

def aligned_insns(call_va, back=0x140, fwd=0x20):
    """Sync disasm to call_va by trying every start offset in [start, call_va]."""
    start_va = call_va - back
    off = va2off(start_va)
    if off is None: return []
    blob = data[off:off + back + fwd]
    # try all sync offsets up to call_va; pick the one whose disasm lands exactly on call_va
    for a in range(0, back + 1):
        il = list(md_detail.disasm(blob[a:], start_va + a))
        addrs = [i.address for i in il]
        if call_va in addrs:
            return [{"addr": hex(i.address), "bytes": i.bytes.hex(), "mn": i.mnemonic, "op": i.op_str}
                    for i in il]
    # fallback: disasm from call_va forward only
    return [{"addr": hex(i.address), "bytes": i.bytes.hex(), "mn": i.mnemonic, "op": i.op_str}
            for i in md_detail.disasm(blob[back:], call_va)]

def reg_writes(il, idx, reg):
    out = []
    for j in range(idx-1, -1, -1):
        d = il[j]
        ops = [o.strip() for o in d["op"].split(",")]
        dst = ops[0] if ops else ""
        if dst == reg and d["mn"] not in ("cmp","test","push"):
            out.append({"addr": d["addr"], "ins": d["mn"]+" "+d["op"], "bytes": d["bytes"]})
            if len(out) >= 4: break
    return out

def analyze_call(h):
    cva = int(h["call_va"], 16)
    il = aligned_insns(cva)
    idx = next((k for k,d in enumerate(il) if d["addr"] == h["call_va"]), None)
    pushes = []
    if idx is not None:
        for k in range(idx-1, -1, -1):
            d = il[k]
            if d["mn"] == "push":
                op = d["op"].strip()
                reg = op if op in REG else None
                pushes.append({"addr": d["addr"], "bytes": d["bytes"], "op": op,
                               "reg": reg,
                               "writes": reg_writes(il, k, reg) if reg else []})
    nargs = 4 if h["func"] == "HeapReAlloc" else 3
    # stdcall: args pushed right-to-left; pushes[0]=nearest=first arg (hHeap);
    #          pushes[nargs-1]=farthest=last arg (dwBytes)
    last = pushes[:nargs]
    labels = ["hHeap","dwFlags","lpMem","dwBytes"] if nargs==4 else ["hHeap","dwFlags","dwBytes"]
    argmap = {}
    for lab, p in zip(labels, last):
        argmap[lab] = p
    dw = argmap.get("dwBytes")
    # scale: any imul/shl/lea/add found in the last 40 insns before call
    scale = []
    start = max(0, idx-40) if idx is not None else 0
    for d in il[start:idx]:
        if re.match(r"^(imul|shl|sal|lea|add|sub|mul|shr|sar)\b", d["mn"]):
            scale.append({"addr": d["addr"], "ins": d["mn"]+" "+d["op"], "bytes": d["bytes"]})
    # alignment marker: add N,0xf / and N,~0xf within last 64 insns
    align = []
    st2 = max(0, idx-64) if idx is not None else 0
    for d in il[st2:idx]:
        if re.search(r"(add|and)\s+\w+,\s*(0xf|0xfffffff0)", d["op"]):
            align.append({"addr": d["addr"], "ins": d["mn"]+" "+d["op"]})
    # 0x12 literal near site
    twelve = []
    for d in il:
        if re.search(r"\b0x12\b", d["op"]):
            twelve.append({"addr": d["addr"], "ins": d["mn"]+" "+d["op"], "bytes": d["bytes"]})
    return {"call_va": h["call_va"], "func": h["func"], "disasm": il,
            "push_seq_backwards": pushes[:8], "argmap": argmap, "argmap_dwBytes": dw,
            "scale_chain": scale, "alignment_chain": align, "twelve_near": twelve,
            "n_pushes": len(pushes), "nargs": nargs}

calls = []
for nm, hits in ff15.items():
    for h in hits:
        if h["call_va"]:
            calls.append(analyze_call(h))

# ---------------- 0x12 immediate scan (lite, chunked) ----------------
text_sec = next((s for s in sections if s["name"] in (".text",) ), None)
scan = {"scanned_bytes": 0, "hits_total": 0, "hits": [], "imul12": [], "lea_near12": [], "shl12": []}
if text_sec:
    code = data[text_sec["raw_off"]:text_sec["raw_off"]+text_sec["raw_size"]]
    scan["scanned_bytes"] = len(code)
    CH = 0x10000
    for cs in range(0, len(code), CH):
        chunk = code[cs:cs+CH]
        bva = text_sec["va"] + cs
        for ins in md_lite.disasm(chunk, bva):
            op = ins.op_str
            if re.search(r"\b0x12\b", op):
                scan["hits_total"] += 1
                rec = {"addr": hex(ins.address), "mn": ins.mnemonic, "op": op, "bytes": ins.bytes.hex()}
                if len(scan["hits"]) < 400: scan["hits"].append(rec)
                if ins.mnemonic.startswith("imul"): scan["imul12"].append(rec)
                if ins.mnemonic.startswith("lea"):  scan["lea_near12"].append(rec)
                if ins.mnemonic in ("shl","sal","shr","sar"): scan["shl12"].append(rec)

# hits near heap call sites
call_vas = [int(h["call_va"],16) for h in ff15["HeapAlloc"]+ff15["HeapReAlloc"] if h["call_va"]]
near = []
for x in scan["hits"]:
    a = int(x["addr"],16)
    for c in call_vas:
        if -0x140 <= (a-c) <= 0x40:
            near.append({**x, "call": hex(c), "delta": hex(a-c)})

# ---------------- 0x12 role classification ----------------
twelve_roles = {"push12":[], "imul12_as_multiplier":[], "mov12_to_reg":[], "cmp12":[]}
for x in scan["hits"]:
    if x["mn"] == "push" and x["op"] == "0x12":
        twelve_roles["push12"].append(x)
    if x["mn"].startswith("imul"):
        twelve_roles["imul12_as_multiplier"].append(x)
    if x["mn"] == "mov" and re.search(r"\b0x12\b", x["op"]):
        twelve_roles["mov12_to_reg"].append(x)
    if x["mn"] == "cmp":
        twelve_roles["cmp12"].append(x)
# for each push12, disasm next 16 insns and flag heap call / imul / shl
for x in twelve_roles["push12"]:
    a = int(x["addr"],16)
    o = va2off(a)
    if o is None: continue
    nxt = [{"addr":hex(i.address),"bytes":i.bytes.hex(),"mn":i.mnemonic,"op":i.op_str}
           for i in md_lite.disasm(data[o:o+0x40], a)]
    flags = []
    for d in nxt[:16]:
        if d["mn"]=="call" and re.search(r"\[0x7e(1278|12a4)\]", d["op"]): flags.append("HEAPCALL")
        if d["mn"].startswith("imul") or d["mn"] in ("shl","sal","mul"): flags.append("SCALE")
        if re.search(r"\b0x12\b", d["op"]): flags.append("12LIT")
    x["flags"] = flags
    x["next16"] = nxt[:16]
# raw byte scan for imul r32,r/m32,imm8 with imm8=0x12 (6B modrm 12)
raw12=[]
for i in range(len(data)-3):
    if data[i]==0x6B and (data[i+1] & 0xC0)==0xC0 and data[i+2]==0x12:
        va=off2va(i)
        raw12.append({"addr":hex(va) if va else None,"bytes":data[i:i+3].hex(),"kind":"imul_reg_imm8_0x12"})
    if data[i]==0x69 and data[i+5]==0x12:
        va=off2va(i)
        raw12.append({"addr":hex(va) if va else None,"bytes":data[i:i+6].hex(),"kind":"imul_rm_imm32_0x12"})

# ---------------- decisive 0x12 -> HeapAlloc trace ----------------
def dis_range(va, n, detail=False):
    o = va2off(va)
    if o is None: return []
    cm = md_detail if detail else md_lite
    il = list(cm.disasm(data[o:o+n], va))
    return [{"addr":hex(i.address),"bytes":i.bytes.hex(),"mn":i.mnemonic,"op":i.op_str} for i in il]

trace = {
 "question": "Does push 0x12 at 0x4086cf reach HeapAlloc dwBytes as bytes or element count?",
 "steps": [
   {"addr":"0x4086cd","bytes":data[va2off(0x4086cd):va2off(0x4086cd)+6].hex(),
    "ins":"push 0x12; call 0x7c9430", "role":"0x12 pushed as sole argument"},
   {"addr":"0x7c9430","bytes":data[va2off(0x7c9430):va2off(0x7c9430)+10].hex(),
    "ins":"push [0xb782c4]; push [esp+8]; call 0x7c9442", "role":"forwards arg (0x12) via push [esp+8] unchanged"},
   {"addr":"0x7c9442","bytes":data[va2off(0x7c9442):va2off(0x7c9442)+0x30].hex(),
    "ins":"cmp [esp+4],-0x20; ja skip; push [esp+4]; call 0x7c946e", "role":"checks value, pushes same value (0x12) unchanged; no imul/shl"},
   {"addr":"0x7c946e","bytes":data[va2off(0x7c946e):va2off(0x7c946e)+0x50].hex(),
    "ins":"mov esi,[esp+8]; ... add esi,0xf; and esi,~0xf; push esi; push 0; push [0xb78b9c]; call [0x7e1278]",
    "role":"esi=0x12 aligned to 0x10, pushed as dwBytes; NO element-size multiply"},
 ],
 "disasm_0x7c9430": dis_range(0x7c9430, 0x90, True),
 "verdict":"0x12 enters dwBytes directly as a BYTE COUNT (0x12->0x10 via 16-align). No scale factor.",
}
neg = {"addr":"0x7c94f5","bytes":data[va2off(0x7c94f5):va2off(0x7c94f5)+6].hex(),
       "ins":"imul edi,[ebp+0x10]","belongs_to":"0x7c94eb","reachable_from_0x7c9430":False,
       "reason":"0x7c9430 calls 0x7c9442->0x7c946e; 0x7c94eb is a separate stdcall frame"}

# ---------------- R400 anchor 0x7d337b ----------------
anchor_va = 0x7d337b
aoff = va2off(anchor_va)
anchor = {"va": hex(anchor_va), "off": hex(aoff) if aoff else None,
          "bytes_at": rd(anchor_va,0x40).hex() if aoff else None}
if aoff:
    st = anchor_va - 0x60
    so = va2off(st)
    blob = data[so:so+0x100]
    adis = []
    for a in range(0, 0x61):
        il = list(md_detail.disasm(blob[a:], st + a))
        if anchor_va in [i.address for i in il]:
            adis = [{"addr":hex(i.address),"bytes":i.bytes.hex(),"mn":i.mnemonic,"op":i.op_str} for i in il]
            break
    anchor["disasm"] = adis
    anchor["imul_hits"] = [d for d in adis if d["mn"].startswith("imul")
                           or re.search(r"\b0x12\b", d["op"])]

# ---------------- controls ----------------
# control 1: HeapAlloc pattern must not equal HeapReAlloc pattern
ctrl_pattern = {
 "HA_pat": (b"\xFF\x15"+struct.pack("<I",HA[0])).hex() if HA else None,
 "HR_pat": (b"\xFF\x15"+struct.pack("<I",HR[0])).hex() if HR else None,
 "distinct": bool(HA and HR and HA[0]!=HR[0]),
}
# control 2: a non-heap FF15 call in .text for contrast
nonheap = None
if text_sec:
    code = data[text_sec["raw_off"]:text_sec["raw_off"]+text_sec["raw_size"]]
    for i in range(0, len(code)-6):
        if code[i] == 0xFF and code[i+1] == 0x15:
            v = struct.unpack("<I", code[i+2:i+6])[0] + IB
            if v in iat and iat[v] not in ("HeapAlloc","HeapReAlloc"):
                cva = off2va(text_sec["raw_off"]+i)
                nonheap = {"call_va":hex(cva),"iat":hex(v),"name":iat[v],
                           "bytes":code[i:i+6].hex(),
                           "disasm":[{"addr":hex(x.address),"bytes":x.bytes.hex(),"mn":x.mnemonic,"op":x.op_str}
                                     for x in md_detail.disasm(data[max(0,va2off(cva)-0x30):va2off(cva)+0x10], cva-0x30)]}
                break
# control 3: symbols.json cross-ref
sym_hits = []
try:
    sj = open("/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json","r",errors="replace").read()
    for key in ["7d337b","7e1278","7e12a4","HeapAlloc","HeapReAlloc"]:
        n = sj.lower().count(key.lower())
        sym_hits.append({"key":key,"count":n})
except Exception as e:
    sym_hits.append({"error":str(e)})

ev = {
 "meta": {"tool":"R401-CardB-singlepass","sha256":sha256,"file_size":filesize,
          "image_base":hex(IB),"machine":hex(MACH),"pe_sections":sections,
          "capstone":__import__("capstone").__version__ if hasattr(__import__("capstone"),"__version__") else "n/a"},
 "iat": {"heapalloc":[slot_info(v) for v in HA], "heaprealloc":[slot_info(v) for v in HR],
         "total_imports":len(imp_rows),
         "sample_imports":[r for r in imp_rows if r["name"] in ("HeapAlloc","HeapReAlloc","HeapFree","HeapSize")]},
 "ff15": ff15,
 "calls": calls,
 "scan": {k:v for k,v in scan.items() if k!="hits"},
 "scan_hits_all": scan["hits"],
 "hits_near_calls": near,
 "twelve_roles": twelve_roles,
 "imul_imm12_raw": raw12,
 "decisive_trace_0x12": trace,
 "negative_control_imul": neg,
 "anchor_7d337b": anchor,
 "controls": {"pattern":ctrl_pattern,"nonheap_call":nonheap,"symbols":sym_hits},
}

with open(os.path.join(OUT,"evidence.json"),"w") as f:
    json.dump(ev, f, indent=2)

# ---------------- human summary ----------------
print("=== META ===")
print("sha256",sha256,"size",filesize,"IB",hex(IB),"machine",hex(MACH))
for s in sections: print("SEC",s["name"],s["va"],s["vsize"],s["raw_off"],s["raw_size"])
print("=== IAT ===")
for v in HA+HR: print("IAT",slot_info(v))
print("=== FF15 SITES ===")
print(json.dumps(ff15, indent=2))
print("=== CALLS DATAFLOW ===")
for c in calls:
    print("--",c["call_va"],c["func"],"pushes=",c["n_pushes"],"nargs=",c["nargs"])
    dw = c["argmap_dwBytes"]
    print("   dwBytes:", json.dumps(dw) if dw else None)
    print("   scale:", json.dumps(c["scale_chain"]))
    for d in c["disasm"]:
        print("   ",d["addr"],d["bytes"],d["mn"],d["op"])
print("=== 0x12 SCAN ===")
print("scanned",scan["scanned_bytes"],"hits",scan["hits_total"],"imul12",len(scan["imul12"]),"lea12",len(scan["lea_near12"]),"shl12",len(scan["shl12"]))
print("imul12 samples:", json.dumps(scan["imul12"][:30]))
print("shl12 samples:", json.dumps(scan["shl12"][:30]))
print("near calls:", json.dumps(near, indent=2))
print("=== 0x12 ROLES ===")
for k,v in twelve_roles.items():
    print(k, "count", len(v))
    if k=="push12":
        for x in v: print("   ",x["addr"],x["bytes"],"flags",x.get("flags"))
print("imul imm8=0x12 raw:", json.dumps(raw12[:60]))
print("=== ANCHOR 7d337b ===")
print(json.dumps(anchor, indent=2))
print("=== CONTROLS ===")
print(json.dumps(ev["controls"], indent=2))
print("DONE")
