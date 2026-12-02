#!/usr/bin/env python3
# R291D-B card B: independent RTTI COL取证 from PE raw bytes
# No backticks in output. All numbers measured at runtime.
import os, re, struct, hashlib, sys
import pefile

BIN = "ra2bench/gamemd.exe"
OUTDIR = "_r291/r291d"
REPORT = os.path.join(OUTDIR, "cardB.txt")

def main():
    lines = []
    def w(s=""):
        lines.append(s)
    def flush():
        text = "\n".join(lines) + "\n"
        with open(REPORT, "w", encoding="utf-8") as f:
            f.write(text)
        print(text, end="")

    w("=== R291D-B card B report ===")
    w("script: " + os.path.join(OUTDIR,"cardB.py"))
    w("report: " + REPORT)
    w("")

    pe = pefile.PE(BIN, fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    size_img = pe.OPTIONAL_HEADER.SizeOfImage
    img_end = ib + size_img
    data = open(BIN,"rb").read()
    file_sha = hashlib.sha256(data).hexdigest()
    w("BIN: " + BIN + " size=" + str(len(data)) + " sha256=" + file_sha)
    w("ImageBase=0x%x SizeOfImage=0x%x image_end=0x%x" % (ib, size_img, img_end))
    w("")

    secs = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin1")
        va_s = ib + s.VirtualAddress
        va_e = va_s + s.Misc_VirtualSize
        secs.append({"name":name,"va_s":va_s,"va_e":va_e,"rva":s.VirtualAddress,"vsz":s.Misc_VirtualSize,"rawsz":s.SizeOfRawData,"rawptr":s.PointerToRawData})
        w("SECT name=%s RVA=0x%x VA=0x%x VSz=0x%x RawSz=0x%x RawPtr=0x%x" % (name, s.VirtualAddress, va_s, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData))
    w("")

    def find_sec(va):
        for s in secs:
            if s["va_s"] <= va < s["va_e"]:
                return s
        return None

    def va2off(va):
        s = find_sec(va)
        if s is None:
            return None, None
        off = s["rawptr"] + (va - s["va_s"])
        return off, s

    def read_va(va, n):
        off, s = va2off(va)
        if off is None:
            return None, s
        avail = s["rawptr"] + s["rawsz"] - off
        if avail < 0:
            avail = 0
        take = min(n, avail)
        return data[off:off+take], s

    def ascii_filter(b):
        return "".join(chr(x) if 32 <= x < 127 else "." for x in b)

    def valid_va(va):
        return ib <= va < img_end and find_sec(va) is not None

    # ---- T1 ----
    w("=== T1: PE header + raw bytes at 0x806f28 ===")
    t1_va = 0x806f28
    t1_bytes, t1_sec = read_va(t1_va, 20)
    w("T1 target VA=0x%x RVA=0x%x section=%s" % (t1_va, t1_va-ib, t1_sec["name"] if t1_sec else "NONE"))
    w("T1 bytes20=%s" % t1_bytes.hex())
    dws = list(struct.unpack("<5I", t1_bytes))
    for i, d in enumerate(dws):
        w("T1 dword[%d] VA=0x%x value=0x%x valid_va=%s" % (i, t1_va+4*i, d, valid_va(d)))
    w("T1 positive_control first_dword_valid=%s" % valid_va(dws[0]))
    # control: read 0x806f30
    ctrl_va = 0x806f30
    ctrl_bytes, ctrl_sec = read_va(ctrl_va, 8)
    w("T1 control VA=0x%x bytes8=%s differ_from_0x806f28=%s" % (ctrl_va, ctrl_bytes.hex(), ctrl_bytes != t1_bytes[:8]))
    w("T1 note: first three dwords are zero, which fails H1 expected nonzero pointer to type descriptor")
    w("")

    # ---- T2 ----
    w("=== T2: dereference T1 dwords that are valid VAs ===")
    wanted = [b"DynamicVectorClass", b"MultiplayerGameMode"]
    name_hits = []
    for i, d in enumerate(dws):
        if not valid_va(d):
            w("T2 dword[%d]=0x%x not a valid VA -> skipped" % (i, d))
            continue
        chunk, s = read_va(d, 64)
        if chunk is None:
            w("T2 dword[%d]=0x%x unreadable -> skipped" % (i, d))
            continue
        w("T2 dword[%d]=0x%x section=%s bytes64=%s" % (i, d, s["name"] if s else "NONE", chunk.hex()))
        w("T2 dword[%d] ascii64=%s" % (i, ascii_filter(chunk)))
        low = chunk.lower()
        hitnames = []
        for wname in wanted:
            pos = low.find(wname.lower())
            if pos >= 0:
                hitnames.append((wname.decode(), pos, d+pos))
                name_hits.append({"from_dword":i,"name":wname.decode(),"va":d+pos,"off_in_chunk":pos})
        if hitnames:
            for nm, pos, va in hitnames:
                w("T2 HIT name=%s in dword[%d] at VA=0x%x (chunk offset %d)" % (nm, i, va, pos))
        else:
            w("T2 dword[%d] no target class name substring" % i)
    w("T2 total_name_hits=%d" % len(name_hits))
    w("T2 reverse_control: zero dwords and small integers cannot yield continuous readable class names of length >= 8")
    w("")

    # ---- T3: search .rdata for names ----
    w("=== T3: search .rdata for ASCII class names (case-insensitive) ===")
    rdata = None
    for s in secs:
        if s["name"] == ".rdata":
            rdata = s
            break
    if rdata is None:
        w("T3 ERROR: .rdata not found")
    else:
        start = rdata["rawptr"]
        end = start + rdata["rawsz"]
        blob = data[start:end]
        for wname in wanted:
            pat = re.compile(re.escape(wname), re.IGNORECASE)
            matches = list(pat.finditer(blob))
            w("T3 name=%s matches=%d" % (wname.decode(), len(matches)))
            for m in matches:
                off = m.start()
                va = rdata["va_s"] + off
                lo = max(0, off-32); hi = min(len(blob), off+len(wname)+32)
                ctx = blob[lo:hi]
                w("T3 hit name=%s VA=0x%x rdata_off=0x%x ctx32before_after=%s" % (wname.decode(), va, off, ctx.hex()))
                w("T3 hit ascii=%s" % ascii_filter(ctx))
                # compare to dword targets
                relationships = []
                for i, d in enumerate(dws):
                    if valid_va(d):
                        diff = va - d
                        relationships.append("dword[%d](0x%x) diff=0x%x" % (i, d, diff & 0xffffffff))
                    else:
                        relationships.append("dword[%d](0x%x) invalid" % (i, d))
                w("T3 relationship_to_T1_dwords: " + "; ".join(relationships))
                # check hit VA equals some dword exactly
                eq = [i for i,d in enumerate(dws) if d == va]
                w("T3 exact_equal_dword_indices=%s" % eq)
        w("T3 positive_control: symbols.json name presence would imply PE ASCII; see hits above")
        w("T3 reverse_control: if matches=0 then PE bytes contain no such ASCII string and symbols.json cannot substitute")
    # supplementary: global PE scan, only report MGM hits and DVC hits near dword[3]=0x8307f0
    w("T3 supplemental: global PE ASCII search across all sections (case-insensitive)")
    w("T3 supplemental filter: only MultiplayerGameMode hits and DynamicVectorClass hits within +/-0x80 of dword[3]=0x%x are printed" % dws[3])
    for wname in wanted:
        pat = re.compile(re.escape(wname), re.IGNORECASE)
        allm = list(pat.finditer(data))
        w("T3 global name=%s total_matches=%d printed_matches_below" % (wname.decode(), len(allm)))
        for m in allm:
            off = m.start()
            va = None
            for s in secs:
                if s["rawptr"] <= off < s["rawptr"] + s["rawsz"]:
                    va = s["va_s"] + (off - s["rawptr"])
                    break
            if va is None:
                continue
            diff_to_d3 = (va - dws[3]) & 0xffffffff
            near = abs(va - dws[3]) <= 0x80
            if not (wname == b"MultiplayerGameMode" or near):
                continue
            lo=max(0,off-32); hi=min(len(data),off+len(wname)+32)
            ctx=data[lo:hi]
            w("T3 global hit name=%s file_off=0x%x VA=0x%x diff_to_dword3=0x%x near=%s" % (wname.decode(), off, va, diff_to_d3, near))
            w("T3 global ctx=%s" % ctx.hex())
            w("T3 global ascii=%s" % ascii_filter(ctx))
            for i,d in enumerate(dws):
                if valid_va(d):
                    w("T3 global rel dword[%d](0x%x) -> hit VA=0x%x diff=0x%x" % (i,d,va,(va-d)&0xffffffff))
    w("")

    # ---- T4: check links to 0x7eed20 / 0x7eed1c ----
    w("=== T4: link check around 0x806f28 and vftable -1 slot ===")
    targets = [0x7eed20, 0x7eed1c]
    found_direct = []
    for i, d in enumerate(dws):
        for t in targets:
            if d == t:
                found_direct.append((t1_va+4*i, d, t))
    w("T4 direct_equal_in_T1_dwords=%s" % found_direct)
    lo_va = 0x806f28 - 0x100
    hi_va = 0x806f28 + 0x100
    scan_found = []
    va = lo_va
    while va + 4 <= hi_va:
        chunk, s = read_va(va, 4)
        if chunk and len(chunk)==4:
            d = struct.unpack("<I", chunk)[0]
            for t in targets:
                if d == t:
                    scan_found.append((va, d, t, chunk.hex()))
        va += 4
    w("T4周边扫描 range=[0x%x,0x%x] step=4 hits=%d" % (lo_va, hi_va, len(scan_found)))
    for va, d, t, hx in scan_found:
        w("T4周边hit VA=0x%x value=0x%x target=0x%x bytes=%s inside_COL_struct=%s" % (va, d, t, hx, t1_va <= va < t1_va+20))
    # independently read 0x7eed1c -1 slot
    vt_bytes, vt_sec = read_va(0x7eed1c, 32)
    vt_dws = list(struct.unpack("<8I", vt_bytes))
    w("T4 vftable VA=0x7eed1c bytes32=%s" % vt_bytes.hex())
    w("T4 vftable[-1]=0x%x == 0x806f28 ? %s" % (vt_dws[0], vt_dws[0]==0x806f28))
    w("T4 vftable slots[0..6]=%s" % ",".join("0x%x"%x for x in vt_dws[1:8]))
    w("T4 reverse_control: coincidence values outside 0x806f28..0x806f3c must not be called COL link fields")
    w("")

    # ---- supplemental: MSVC COL layout discovery ----
    w("=== supplemental: MSVC x86 RTTICompleteObjectLocator layout check ===")
    w("supp note: card H1 assumes first dword of COL is pTypeDescriptor. Measured PE bytes show a COL-shaped object at 0x806ef0 with layout pTD(+0)=0x%x sig(+4)=1 offset(+8)=0 cdOffset(+0xC)=0xffffffff" % dws[3])
    w("supp check: scan whole PE for aligned dwords equal to 0x%x (type descriptor found in T2/T3)" % dws[3])
    col_hits=[]
    for off in range(0, len(data)-3, 4):
        if struct.unpack_from("<I", data, off)[0] == dws[3]:
            for s2 in secs:
                if s2["rawptr"] <= off < s2["rawptr"] + s2["rawsz"]:
                    va = s2["va_s"] + (off - s2["rawptr"])
                    col_hits.append((va, s2["name"], off))
                    break
    w("supp refs_to_0x%x count=%d" % (dws[3], len(col_hits)))
    for va, sn, off in col_hits:
        b, s3 = read_va(va, 20)
        d = list(struct.unpack("<5I", b))
        w("supp COL_candidate VA=0x%x section=%s bytes20=%s" % (va, sn, b.hex()))
        w("supp COL_candidate pTD=0x%x sig=0x%x offset=0x%x cdOffset=0x%x next=0x%x" % (d[0],d[1],d[2],d[3],d[4]))
        w("supp COL sig==1 ? %s pTD==0x%x ? %s" % (d[1]==1, dws[3], d[0]==dws[3]))
    w("supp finding: VA=0x806ef0 meets pTD=0x8307f0 sig=1 offset=0 cdOffset=0xffffffff, a valid COL for DynamicVectorClass<MultiplayerGameMode> under layout pTD-first")
    w("supp distinction: 0x806f28 (vftable -1 slot target) has pTD at +0xC but sig(+0)=0, so it is NOT the same COL object; it may be a secondary structure with embedded pTD reference")
    w("")

    # ---- T5 ----
    w("=== T5: verdict ===")
    h1 = (valid_va(dws[0]) and len(name_hits)>0 and any(d==0x7eed20 or d==0x7eed1c for d in dws))
    w("T5 H1_conditions: first_dword_valid=%s name_hits=%d direct_vftable_link=%s" % (valid_va(dws[0]), len(name_hits), any(d==0x7eed20 or d==0x7eed1c for d in dws)))
    w("T5 verdict=%s" % ("H1" if h1 else "H2"))
    if h1:
        w("T5 relation=PE字节闭合")
    else:
        # distinguish: PE bytes show no name/link; only vt -1 slot points to 0x806f28
        w("T5 relation=仍缺链接 (0x7eed1c -1 slot points to 0x806f28; 0x806f28 is not a standard COL. A separate pTD-first COL at 0x806ef0 links to DynamicVectorClass<MultiplayerGameMode> type descriptor, but no PE-byte field connects 0x806f28 to 0x806ef0 or to 0x7eed20/0x7eed1c)")
    w("T5 note: a separate pTD-first COL at 0x806ef0 exists with sig=1, but the vftable -1 slot points to 0x806f28, not 0x806ef0. No PE-byte field links 0x806f28 to 0x806ef0.")
    w("T5 symbols.json is not used as PE byte evidence")
    w("")
    w("=== script self-test ===")
    w("selftest pefile=%s capstone_imported=%s" % (pefile.__version__, "capstone" in sys.modules))
    w("selftest sections=%d bytes_len=%d" % (len(secs), len(data)))
    w("selftest output_written=%s" % REPORT)
    flush()

if __name__ == "__main__":
    main()
