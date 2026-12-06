#!/usr/bin/env python3
# R305 lead independent recompute. Streams TSV once; small PE reads only.
import hashlib, os, sys, re, json

TSV = "_r281_lead/insn.tsv"
PE  = "ra2bench/gamemd.exe"
OUT = "_r305/lead/lead_recompute.json"
IMAGE_BASE = 0x400000

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()

def parse_va(s):
    return int(s, 16)

# PE: parse section table by pefile-free minimal parser
def load_pe():
    data = open(PE, "rb").read()
    e_lfanew = int.from_bytes(data[0x3c:0x40], "little")
    assert data[e_lfanew:e_lfanew+4] == b"PE\0\0"
    coff = e_lfanew + 4
    nsec = int.from_bytes(data[coff+2:coff+4], "little")
    optsz = int.from_bytes(data[coff+16:coff+18], "little")
    opt = coff + 20
    sections = []
    for i in range(nsec):
        o = opt + optsz + i*40
        name = data[o:o+8].rstrip(b"\0").decode("latin1")
        vsize = int.from_bytes(data[o+8:o+12], "little")
        vaddr = int.from_bytes(data[o+12:o+16], "little")
        rawsz = int.from_bytes(data[o+16:o+20], "little")
        rawptr = int.from_bytes(data[o+20:o+24], "little")
        sections.append((name, vaddr, vsize, rawptr, rawsz))
    return data, sections

def va_bytes(data, sections, va, n):
    rva = va - IMAGE_BASE
    for name, vaddr, vsize, rawptr, rawsz in sections:
        if vaddr <= rva < vaddr + max(vsize, rawsz):
            off = rawptr + (rva - vaddr)
            return data[off:off+n].hex()
    return None

def main():
    checks = []
    def ck(name, cond, detail=""):
        checks.append((name, bool(cond), detail))

    ts_hash = sha(TSV); pe_hash = sha(PE)
    ck("corpus_tsv_sha", ts_hash == "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e", ts_hash)
    ck("corpus_pe_sha",  pe_hash == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476", pe_hash)

    data, sections = load_pe()
    ck("pe_7cf767_ret", va_bytes(data,sections,0x7cf767,1) == "c3", va_bytes(data,sections,0x7cf767,1))
    ck("pe_7cf768_mov", va_bytes(data,sections,0x7cf768,4) == "8b442404", va_bytes(data,sections,0x7cf768,4))
    ck("pe_7cfbdb_3bd8", va_bytes(data,sections,0x7cfbdb,2) == "3bd8", va_bytes(data,sections,0x7cfbdb,2))
    ck("pe_7cfbdd_750e", va_bytes(data,sections,0x7cfbdd,2) == "750e", va_bytes(data,sections,0x7cfbdd,2))
    ck("pe_7cfbdf_call", va_bytes(data,sections,0x7cfbdf,5) == "e838020000", va_bytes(data,sections,0x7cfbdf,5))

    # stream TSV once
    rows = []
    rowcount = 0
    calls = {0x7cf768: [], 0x7cf769: [], 0x7d0f45: [], 0x7d0f46: [], 0x7cfe1c: [], 0x7cfe1d: []}
    immed_768 = []
    interval = []
    indirect = []
    with open(TSV, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            rowcount += 1
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 4: continue
            va = parse_va(parts[0]); raw = parts[1]; mn = parts[2]; op = parts[3]
            row = (va, raw, mn, op)
            if mn == "call" and op.startswith("0x"):
                try: target = int(op,16)
                except ValueError: target = None
                if target in calls: calls[target].append(va)
            if re.search(r"0x7cf768\b", op):
                immed_768.append(row)
            if 0x7cf900 <= va <= 0x7cfc20:
                interval.append(row)
            if mn in ("call","jmp") and not op.startswith("0x"):
                indirect.append(row)

    ck("tsv_rows", rowcount == 1392706, str(rowcount))
    ck("calls_7cf768_zero", len(calls[0x7cf768]) == 0, str(calls[0x7cf768][:5]))
    ck("calls_7d0f45_three", sorted(calls[0x7d0f45]) == sorted([0x7c9745,0x7daaba,0x7daae2]), str(sorted(calls[0x7d0f45])))
    ck("calls_7cfe1c_one", calls[0x7cfe1c] == [0x7cfbdf], str(calls[0x7cfe1c]))
    ck("fake_769_zero", len(calls[0x7cf769]) == 0)
    ck("fake_46_zero", len(calls[0x7d0f46]) == 0)
    ck("fake_1d_zero", len(calls[0x7cfe1d]) == 0)
    ck("immediate_768_census_done", True, str(len(immed_768)))

    # interval checks
    def find(pred):
        return [r for r in interval if pred(r)]
    ck("cmp_ebx_eax_at_gate", any(r[0]==0x7cfbdb and r[1]=="3bd8" for r in interval))
    ck("jne_at_gate", any(r[0]==0x7cfbdd and r[1]=="750e" for r in interval))
    ck("call_at_7cfbdf", any(r[0]==0x7cfbdf and r[1]=="e838020000" for r in interval))
    cmp8 = [r for r in interval if r[0] in (0x7cfbb4,0x7cfbd0)]
    ck("cmp8_both_present", len(cmp8)==2, str([(hex(r[0]),r[1],r[2],r[3]) for r in cmp8]))
    # ebx writes in interval
    ebx_writes = [r for r in interval if re.search(r"(^|[^a-z])ebx([^a-z]|$)", r[3]) and r[2] in ("mov","lea","pop","xchg","add","sub","inc","dec")]
    before_gate = [r for r in ebx_writes if r[0] < 0x7cfbdb]
    ck("ebx_write_before_gate", len(before_gate)>0, str([(hex(r[0]),r[1],r[2],r[3]) for r in before_gate[-5:]]))

    result = {
        "checks": checks,
        "pass": sum(1 for _,c,_ in checks if c),
        "total": len(checks),
        "rowcount": rowcount,
        "immediate_768_sites": [(hex(r[0]),r[1],r[2],r[3]) for r in immed_768],
        "calls": {hex(k):[hex(x) for x in v] for k,v in calls.items()},
        "cmp8": [(hex(r[0]),r[1],r[2],r[3]) for r in cmp8],
        "ebx_writes_last5": [(hex(r[0]),r[1],r[2],r[3]) for r in before_gate[-5:]],
        "interval_count": len(interval),
        "indirect_count": len(indirect),
        "corpus": {"tsv": ts_hash, "pe": pe_hash},
    }
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT,"w") as f: json.dump(result,f,indent=2)
    print(json.dumps(result, indent=2))
    print(f"\nLEAD_RECOMPUTE {result['pass']}/{result['total']} PASS")

if __name__ == "__main__":
    main()
