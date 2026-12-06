#!/usr/bin/env python3
# R448 static forensics: indirect pointer slots & upstream writers.
# ONE pass, no full-detail disasm of .text, no dynamic execution.
import os, struct, hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

PATH = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
SLOTS = [0x7E11EC, 0x7E11F4, 0x7E11E8]
B78   = [0xB78B94, 0xB78B98]
FAKE_VAL = 0xDEADBEEF
FAKE_ADDR = 0x12345000

def sname(s):
    return s.Name.decode('utf-8', 'replace').rstrip('\x00')

def sec_of_va(pe, va):
    ib = pe.OPTIONAL_HEADER.ImageBase
    for s in pe.sections:
        lo = ib + s.VirtualAddress
        hi = lo + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if lo <= va < hi:
            return s
    return None

def sec_name_of_off(pe, off):
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return sname(s), s
    return "HEADER/OTHER", None

def main():
    print("=== 0. FILE / PE ===")
    if not os.path.isfile(PATH):
        print("ERROR: gamemd.exe missing at " + PATH); return
    raw = open(PATH, 'rb').read()
    print("file=" + PATH)
    print("size=%d bytes, SHA256=%s" % (len(raw), hashlib.sha256(raw).hexdigest()))
    pe = pefile.PE(PATH, fast_load=False)
    ib = pe.OPTIONAL_HEADER.ImageBase
    print("Machine=0x%04X ImageBase=0x%08X NumberOfSections=%d" %
          (pe.FILE_HEADER.Machine, ib, pe.FILE_HEADER.NumberOfSections))
    print("sections (name, VA, VSize, RawSize, RawPtr, flags):")
    for s in pe.sections:
        print("  %-8s VA=0x%08X VSize=0x%08X RawSize=0x%08X RawPtr=0x%08X flags=0x%08X" %
              (sname(s), s.VirtualAddress, s.Misc_VirtualSize,
               s.SizeOfRawData, s.PointerToRawData, s.Characteristics))
    ts = next((s for s in pe.sections if sname(s) == '.text'), None)
    if ts is None:
        print("ERROR: no .text section"); return
    tlo = ib + ts.VirtualAddress
    thi = tlo + ts.Misc_VirtualSize
    print(".text valid VA range = [0x%08X, 0x%08X) size=0x%X" % (tlo, thi, ts.Misc_VirtualSize))
    print(".text file range = [0x%X, 0x%X)" %
          (ts.PointerToRawData, ts.PointerToRawData + ts.SizeOfRawData))

    print("\n=== 1. SLOT u32 VALUES ===")
    vals = {}
    for va in SLOTS:
        s = sec_of_va(pe, va)
        if s is None:
            print("VA 0x%X: NO SECTION" % va); continue
        off = s.PointerToRawData + (va - (ib + s.VirtualAddress))
        if off + 4 > len(raw):
            print("VA 0x%X: fileoff 0x%X OUT OF FILE" % (va, off)); continue
        v = struct.unpack_from('<I', raw, off)[0]
        vals[va] = v
        print("VA 0x%X sect=%s fileoff=0x%X u32=0x%08X in_.text=%s" %
              (va, sname(s), off, v, 'YES' if tlo <= v < thi else 'NO'))

    print("\n=== 2. BYTE PATTERN COUNT (whole file, little-endian u32) ===")
    step3_hits = []
    for v in list(vals.values()) + [FAKE_VAL]:
        pat = struct.pack('<I', v)
        cnt = raw.count(pat)
        ctrl = "  <== FAKE CONTROL (expect 0)" if v == FAKE_VAL else ""
        print("u32=0x%08X pattern=%s full_file_count=%d%s" %
              (v, pat.hex(), cnt, ctrl))
        shown = 0; it = 0; start = 0
        while shown < 20 and it < 300000:
            i = raw.find(pat, start)
            if i < 0: break
            it += 1; start = i + 1
            sn, so = sec_name_of_off(pe, i)
            if v != FAKE_VAL and so is not None and (sname(so) == '.rdata' or (so.Characteristics & 0x80000000)):
                print("    data_hit off=0x%X sect=%s" % (i, sn))
                step3_hits.append((i, sn, v))
                shown += 1
        if shown == 0:
            print("    data_section_hits_listed=0")

    print("\n=== 3. LITE DISASM SCAN (.text, disasm_lite only) ===")
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    code = raw[ts.PointerToRawData:ts.PointerToRawData + ts.SizeOfRawData]
    sh = ["0x%x" % v for v in SLOTS]
    bh = ["0x%x" % v for v in B78]
    slot_hits = []; b78_hits = []; b78_all_refs = []
    insn_count = 0
    for (addr, size, mnem, opstr) in md.disasm_lite(code, tlo):
        insn_count += 1
        txt = ("%s %s" % (mnem, opstr)).strip()
        lw = txt.lower()
        if any(h in lw for h in sh) and len(slot_hits) < 60:
            bb = code[addr - tlo:addr - tlo + size].hex()
            slot_hits.append((addr, bb, txt))
        if any(h in lw for h in bh):
            b78_all_refs.append((addr, mnem, opstr, txt))
            op1 = opstr.split(',')[0].strip().lower()
            if (mnem.lower().startswith('mov') or mnem.lower().startswith('lea')) and any(h in op1 for h in bh):
                bb = code[addr - tlo:addr - tlo + size].hex()
                b78_hits.append((addr, bb, txt))
    print(".text disasm_lite instruction_count=%d" % insn_count)
    print("slot direct-ref instructions listed=%d (cap 60)" % len(slot_hits))
    for a, bb, tx in slot_hits:
        print("  0x%X bytes=%s :: %s" % (a, bb, tx))
    print("B78B any-ref count=%d" % len(b78_all_refs))
    for a, m, o, tx in b78_all_refs[:40]:
        print("  0x%X :: %s" % (a, tx))
    print("B78B MOV/LEA write-target count=%d" % len(b78_hits))
    for a, bb, tx in b78_hits:
        print("  0x%X bytes=%s :: %s" % (a, bb, tx))

    print("\n=== 4. DETAIL VERIFY (hit addresses only) ===")
    md2 = Cs(CS_ARCH_X86, CS_MODE_32); md2.detail = True
    detail_map = {}
    addrs = sorted(set([a for a, _, _ in slot_hits] + [a for a, _, _ in b78_hits]))
    for a in addrs:
        off = a - tlo
        chunk = code[off:off + 24]
        first = None
        lines = []
        for j, ins in enumerate(md2.disasm(chunk, a)):
            iboff = off + (ins.address - a)
            bb = code[iboff:iboff + ins.size].hex()
            lines.append("0x%X bytes=%s :: %s %s" % (ins.address, bb, ins.mnemonic, ins.op_str))
            if j == 0:
                first = (ins.mnemonic, ins.op_str)
        print("  --- detail @0x%X ---" % a)
        for ln in lines[:3]:
            print("    " + ln)
        if first:
            detail_map[a] = (first[0] in ('call', 'jmp', 'lcall', 'ljmp') and '[' in first[1])

    print("  --- step3 data-offset detail (mapped into .text raw if applicable) ---")
    for off, sn, v in step3_hits[:20]:
        if ts.PointerToRawData <= off < ts.PointerToRawData + ts.SizeOfRawData:
            va = tlo + (off - ts.PointerToRawData)
            ins = next(md2.disasm(code[off - ts.PointerToRawData:off - ts.PointerToRawData + 8], va), None)
            print("  data_off=0x%X sect=%s mapped_VA=0x%X detail=%s" %
                  (off, sn, va, (ins.mnemonic + ' ' + ins.op_str) if ins else 'NONE'))
        else:
            print("  data_off=0x%X sect=%s (non-.text, no code disasm)" % (off, sn))

    print("  --- FAKE ADDR CONTROL 0x%X ---" % FAKE_ADDR)
    fake_ins = list(md2.disasm(b'\x90\xc3', FAKE_ADDR))
    print("  fake_addr_in_text=%s synthetic_insn=%s -> NOT A HIT" %
          (tlo <= FAKE_ADDR < thi, [i.mnemonic for i in fake_ins]))

    print("\n=== 5. JUDGEMENT ===")
    intext_vals = [v for v in vals.values() if tlo <= v < thi]
    ind_hits = [a for a, isind in detail_map.items() if isind]
    if intext_vals and ind_hits:
        q1 = "H1 支持"
    elif (not intext_vals) or (not slot_hits):
        q1 = "H2 否定"
    else:
        q1 = "H3 静态不可判定"
    print("Q1 slot_vals_in_text=%s indirect_call_jmp_hits=%s direct_refs=%d" %
          ([hex(v) for v in intext_vals], [hex(a) for a in ind_hits], len(slot_hits)))
    print("Q1 verdict: %s -- %s" % (q1,
          "slot holds .text VA and code does indirect call/jmp via [slot]" if q1.startswith('H1') else
          ("value is data/zero or no indirect reference" if q1.startswith('H2') else "insufficient static evidence")))
    q2 = "H1 支持" if b78_hits else "H2 否定(只读边界常量)"
    print("Q2 B78B_write_instructions=%d any_refs=%d" % (len(b78_hits), len(b78_all_refs)))
    print("Q2 verdict: %s -- %s" % (q2,
          "MOV/LEA writer targeting B78B slot found" if b78_hits else
          "no code writer found across .text => read-only boundary constants"))
    print("controls: FAKE_VAL_0x%X_count=%d FAKE_ADDR_0x%X_in_text=%s" %
          (FAKE_VAL, raw.count(struct.pack('<I', FAKE_VAL)), FAKE_ADDR, tlo <= FAKE_ADDR < thi))

if __name__ == '__main__':
    main()
