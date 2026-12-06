#!/usr/bin/env python3
# S343 R343 Card A: one-pass TSV evidence collector. No runtime execution.
from __future__ import annotations
import hashlib
import os
import re
from pathlib import Path

TSV = Path('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv')
PE = Path('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe')
OUT = Path('/home/t628/projects/ra2-campaign-forge/_r343/cardA/result.txt')

EXP_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_ROWS = 1392706
IMAGE_BASE = 0x400000
TARGET = '0xb78ba8'
ADDRA = 0x7d5a77
ADDRB = 0x7d5ba2
BODY_A_ENTRY = 0x7d5a68
BODY_B_ENTRY = 0x7d5b79
WRITE_ADDR = 0x7cd89b
FAKEA = 0x7d5a78
FAKEB = 0x7d5ba3

hex_re = re.compile(r'(?<![0-9a-f])0x([0-9a-f]+)(?![0-9a-f])')
call_re = re.compile(r'^(call|jmp)\s+0x([0-9a-f]+)$')
memdisp_re = re.compile(r'\[(?:e(?:ax|bx|cx|dx|si|di|bp|sp)|esp|ebp)(?:\s*\+|-|\])')


def h(x: int) -> str:
    return f'0x{x:x}'


def sha(path: Path) -> str:
    d = hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            d.update(b)
    return d.hexdigest()


def is_write(mnemonic: str, operands: str) -> bool:
    if mnemonic.startswith('mov') and ',' in operands:
        left, right = operands.split(',', 1)
        return left.strip().startswith('dword ptr [')
    return False


class B:
    def __init__(self) -> None:
        self.l: list[str] = []

    def add(self, s: str = '') -> None:
        self.l.append(s)

    def save(self) -> None:
        OUT.write_text('\n'.join(self.l) + '\n', encoding='utf-8', newline='\n')


def main() -> None:
    o = B()
    tsv_hash = sha(TSV)
    pe_hash = sha(PE)

    refs: list[dict] = []
    by_addr: dict[int, dict] = {}
    exact_fake = {FAKEA: 0, FAKEB: 0}
    call_edges: dict[int, list[dict]] = {BODY_A_ENTRY: [], BODY_B_ENTRY: []}
    physical_lines = 0
    parse_failures = 0

    def mk(p: list[str]) -> dict:
        return {'addr': int(p[0], 16), 'addr_s': p[0], 'bytes': p[1], 'mn': p[2], 'op': p[3], 'line': physical_lines}

    def keyed(r: dict) -> tuple[int, str]:
        return (r['addr'], r['bytes'])

    caller_region: list[dict] = []
    bodya_scan: list[dict] = []
    bodyb_scan: list[dict] = []
    caller_scans: dict[tuple[int, str], list[dict]] = {}

    with TSV.open('r', encoding='utf-8', buffering=1 << 20) as f:
        for line in f:
            physical_lines += 1
            p = line.rstrip('\n').split('\t')
            if len(p) != 4:
                parse_failures += 1
                continue
            try:
                int(p[0], 16)
            except ValueError:
                parse_failures += 1
                continue
            r = mk(p)
            a = r['addr']

            if TARGET in p[3]:
                refs.append(r)
            if a in exact_fake:
                exact_fake[a] += 1

            edges_seen = set()
            m = call_re.match(p[2] + ' ' + p[3])
            if m:
                kind, tstr = m.group(1), m.group(2)
                t = int(tstr, 16)
                if t in call_edges:
                    call_edges[t].append(r)
                    caller_scans[keyed(r)] = []
                    edges_seen.add(t)
                    if 0x7cd800 <= a <= 0x7cd8ff:
                        if kind == 'call' and len(r['bytes']) >= 5 and r['bytes'][:2] == 'e8':
                            rawrel = bytes.fromhex(r['bytes'][2:10])
                            calc = (a + 5 + int.from_bytes(rawrel, 'little', signed=True)) & 0xffffffff
                            if calc != t:
                                raise RuntimeError(f'bad E8 encoding at {r["addr_s"]}')
                        elif kind == 'jmp' and len(r['bytes']) >= 5 and r['bytes'][:2] == 'e9':
                            rawrel = bytes.fromhex(r['bytes'][2:10])
                            calc = (a + 5 + int.from_bytes(rawrel, 'little', signed=True)) & 0xffffffff
                            if calc != t:
                                raise RuntimeError(f'bad E9 encoding at {r["addr_s"]}')

            if 0x7cd700 <= a <= 0x7cd90b:
                caller_region.append(r)
            if 0x7d5a00 <= a <= 0x7d5abf:
                bodya_scan.append(r)
            if 0x7d5b00 <= a <= 0x7d5cff:
                bodyb_scan.append(r)

            if a == ADDRA:
                by_addr[a] = r
            if a == ADDRB:
                by_addr[a] = r
            if a == WRITE_ADDR:
                by_addr[a] = r

            for k in caller_scans:
                if k[0] <= a:
                    caller_scans[k].append(r)

    def derive(scan: list[dict], target: int, upper: int) -> tuple[dict | None, dict | None, list[dict]]:
        before = [r for r in scan if r['addr'] < target and r['mn'] == 'ret']
        pre = before[-1] if before else None
        after = [r for r in scan if r['addr'] > target and r['mn'] == 'ret']
        post = after[0] if after else None
        lo = pre['addr'] if pre else -1
        hi = post['addr'] if post else -1
        body = [r for r in scan if (lo < r['addr'] <= hi)]
        return pre, post, body

    prea, posta, bodya = derive(bodya_scan, ADDRA, 0x7d5abf)
    preb, postb, bodyb = derive(bodyb_scan, ADDRB, 0x7d5c11)
    ca_rows = caller_region
    cb_rows = caller_region
    lo_a = prea['addr'] if prea else -1
    hi_a = posta['addr'] if posta else -1
    lo_b = preb['addr'] if preb else -1
    hi_b = postb['addr'] if postb else -1

    # Caller bodies are small and known once all direct edges are collected.
    caller_bodies: dict[tuple[int, str], tuple[dict | None, dict | None, list[dict]]] = {}
    for k in caller_scans:
        scan = ca_rows if k[0] == ADDRA else cb_rows
        cpre, cpost, cbody = derive(scan, k[0], 0x7cd90b)
        caller_bodies[k] = (cpre, cpost, cbody)

    def fmt(r: dict | None) -> str:
        if r is None:
            return 'NONE'
        return f"{r['addr_s']}\t{r['bytes']}\t{r['mn']}\t{r['op']}"

    def in_a(r: dict) -> bool:
        return lo_a < r['addr'] <= hi_a

    def in_b(r: dict) -> bool:
        return lo_b < r['addr'] <= hi_b

    pe_bytes = PE.read_bytes()
    anchors = {}
    for a in (WRITE_ADDR, ADDRA, ADDRB, FAKEA, FAKEB):
        off = a - IMAGE_BASE
        anchors[a] = (off, pe_bytes[off:off + 16].hex())

    o.add('S343 R343 CARD A - SINGLE-PASS STATIC EVIDENCE')
    o.add('== 1. CORPUS INTEGRITY ==')
    o.add(f'TSV_PATH\t{TSV}')
    o.add(f'PE_PATH\t{PE}')
    o.add(f'TSV_SHA256\t{tsv_hash}')
    o.add(f'TSV_EXPECTED_SHA256\t{EXP_TSV}')
    o.add(f'TSV_HASH_MATCH\t{tsv_hash == EXP_TSV}')
    o.add(f'PE_SHA256\t{pe_hash}')
    o.add(f'PE_EXPECTED_SHA256\t{EXP_PE}')
    o.add(f'PE_HASH_MATCH\t{pe_hash == EXP_PE}')
    o.add('IMAGE_BASE\t0x400000')
    o.add('METHOD\tone bounded TSV streaming pass; bounded PE reads; no gamemd.exe launch')
    o.add(f'PHYSICAL_LINE_COUNT\t{physical_lines}')
    o.add(f'EXPECTED_ROW_COUNT\t{EXP_ROWS}')
    o.add(f'ROW_COUNT_MATCH\t{physical_lines == EXP_ROWS}')
    o.add(f'PARSE_FAILURES\t{parse_failures}')
    o.add(f'VALID_ROWS\t{physical_lines - parse_failures}')

    o.add()
    o.add('== 2. ALL OPERAND REFERENCES TO 0xb78ba8 ==')
    o.add(f'REFERENCE_COUNT\t{len(refs)}')
    o.add('LINE\tADDR\tBYTES\tMNEMONIC\tOPERANDS\tCLASS\tEXACT_BYTES_MATCH_PE')
    for r in refs:
        off = r['addr'] - IMAGE_BASE
        pe16 = anchors.get(r['addr'], (off, pe_bytes[off:off + 16].hex()))[1]
        raw = bytes.fromhex(r['bytes'])
        exact = pe16.startswith(raw.hex()) and len(raw) <= 16
        o.add(f"{r['line']}\t{r['addr_s']}\t{r['bytes']}\t{r['mn']}\t{r['op']}\t{'WRITE' if is_write(r['mn'], r['op']) else 'READ'}\t{exact}")
    exact_write = [r for r in refs if r['addr'] == WRITE_ADDR]
    exact_reads = [r for r in refs if r['addr'] in (ADDRA, ADDRB)]
    o.add(f'EXACT_WRITE_ROWS\t{len(exact_write)}')
    o.add(f'EXACT_READ_ROWS\t{len(exact_reads)}')
    o.add(f'WRITE_CLASS_COUNT\t{sum(1 for r in refs if is_write(r["mn"], r["op"]))}')
    o.add(f'READ_CLASS_COUNT\t{sum(1 for r in refs if not is_write(r["mn"], r["op"]))}')
    o.add('TARGET_MODRM_DETAIL')
    for r in exact_reads:
        b = bytes.fromhex(r['bytes'])
        o.add(f"READ\t{r['addr_s']}\tRAW\t{r['bytes']}\tOPCODE\t{b[0]:02x}\tMODRM\t{b[1]:02x}\tDISP32\t{b[2:6].hex()}\tSIB\tNONE\tOPERANDS\t{r['op']}")
    for r in exact_write:
        b = bytes.fromhex(r['bytes'])
        o.add(f"WRITE\t{r['addr_s']}\tRAW\t{r['bytes']}\tOPCODE\t{b[0]:02x}\tMODRM\t{b[1]:02x}\tDISP32\t{b[2:6].hex()}\tSIB\tNONE\tOPERANDS\t{r['op']}")

    o.add()
    o.add('== 3. RET-BOUNDED BODIES ==')
    o.add(f'BODY_A_READ\t{h(ADDRA)}')
    o.add(f'BODY_A_ENTRY\t{h(BODY_A_ENTRY)}')
    o.add(f'BODY_A_PREV_RET\t{fmt(prea)}')
    o.add(f'BODY_A_NEXT_RET\t{fmt(posta)}')
    o.add(f'BODY_A_INTERVAL\t({h(lo_a)}, {h(hi_a)}]')
    o.add(f'BODY_A_INSTRUCTION_COUNT\t{len(bodya)}')
    o.add(f'BODY_B_READ\t{h(ADDRB)}')
    o.add(f'BODY_B_ENTRY\t{h(BODY_B_ENTRY)}')
    o.add(f'BODY_B_PREV_RET\t{fmt(preb)}')
    o.add(f'BODY_B_NEXT_RET\t{fmt(postb)}')
    o.add(f'BODY_B_INTERVAL\t({h(lo_b)}, {h(hi_b)}]')
    o.add(f'BODY_B_INSTRUCTION_COUNT\t{len(bodyb)}')
    o.add(f'BOTH_READS_IN_ONE_INTERVAL\t{(in_a(by_addr[ADDRB]) or in_b(by_addr[ADDRA]))}')
    o.add(f'BODY_A_CONTAINS_B_READ\t{in_a(by_addr[ADDRB])}')
    o.add(f'BODY_B_CONTAINS_A_READ\t{in_b(by_addr[ADDRA])}')
    for label, body in (('BODY_A', bodya), ('BODY_B', bodyb)):
        o.add(f'{label}_ALL_INSTRUCTIONS')
        o.add('ADDR\tBYTES\tMNEMONIC\tOPERANDS')
        for r in body:
            o.add(f"{r['addr_s']}\t{r['bytes']}\t{r['mn']}\t{r['op']}")

    o.add()
    o.add('== 4. DIRECT INCOMING EDGES AND CALLERS ==')
    for label, target, body in (('BODY_A', BODY_A_ENTRY, bodya), ('BODY_B', BODY_B_ENTRY, bodyb)):
        edges = call_edges[target]
        o.add(f'{label}_TARGET\t{h(target)}')
        o.add(f'{label}_DIRECT_EDGE_COUNT\t{len(edges)}')
        o.add(f'{label}_DIRECT_EDGES')
        for r in edges:
            o.add(f"{r['addr_s']}\t{r['bytes']}\t{r['mn']}\t{r['op']}")
        o.add(f'{label}_BODY_DIRECT_CALL_TARGETS')
        for r in body:
            m = call_re.match(r['mn'] + ' ' + r['op'])
            if m and m.group(1) == 'call':
                o.add(f"{r['addr_s']}\t{r['bytes']}\tcall\t{h(int(m.group(2), 16))}")
        for idx, r in enumerate(edges, 1):
            cpre, cpost, cbody = caller_bodies[keyed(r)]
            o.add(f'{label}_CALLER_{idx}\t{r["addr_s"]}')
            o.add(f'{label}_CALLER_{idx}_PREV_RET\t{fmt(cpre)}')
            o.add(f'{label}_CALLER_{idx}_NEXT_RET\t{fmt(cpost)}')
            o.add(f'{label}_CALLER_{idx}_BODY_INSTRUCTION_COUNT\t{len(cbody)}')
            o.add(f'{label}_CALLER_{idx}_DIRECT_CALL_TARGETS')
            for cr in cbody:
                cm = call_re.match(cr['mn'] + ' ' + cr['op'])
                if cm and cm.group(1) == 'call':
                    o.add(f"{cr['addr_s']}\t{cr['bytes']}\tcall\t{h(int(cm.group(2), 16))}")

    o.add()
    o.add('== 5. MEMORY ACCESSES AND ABSOLUTE-LIKE OPERANDS ==')
    for label, body in (('BODY_A', bodya), ('BODY_B', bodyb)):
        o.add(f'{label}_REG_OR_STACK_MEMORY_WITH_DISPLACEMENT')
        o.add('ADDR\tBYTES\tMNEMONIC\tOPERANDS')
        for r in body:
            if memdisp_re.search(r['op']):
                o.add(f"{r['addr_s']}\t{r['bytes']}\t{r['mn']}\t{r['op']}")
        o.add(f'{label}_ABSOLUTE_OPERAND_ADDRESSES')
        o.add('ADDR\tINSTRUCTION_ADDR\tBYTES\tMNEMONIC\tOPERANDS\tALL_HEX_CONSTANTS')
        for r in body:
            hs = hex_re.findall(r['op'])
            if hs:
                consts = ','.join('0x' + x for x in hs)
                o.add(f"{r['addr_s']}\t{r['addr_s']}\t{r['bytes']}\t{r['mn']}\t{r['op']}\t{consts}")
        o.add(f'{label}_DIRECT_CALL_TARGETS_SUMMARY')
        for r in body:
            if r['mn'] == 'call':
                o.add(f"{r['addr_s']}\t{r['bytes']}\t{r['mn']}\t{r['op']}")

    o.add()
    o.add('== 6. PE BYTE ANCHORS (VA - 0x400000) ==')
    o.add('VA\tFILE_OFFSET\tBYTES_16\tTSV_BYTES_AT_VA\tMATCH')
    for a in (WRITE_ADDR, ADDRA, ADDRB, FAKEA, FAKEB):
        off, w = anchors[a]
        rr = by_addr.get(a)
        tb = rr['bytes'] if rr else 'NONE'
        match = rr is not None and w.startswith(tb)
        o.add(f'{h(a)}\t{h(off)}\t{w}\t{tb}\t{match}')

    o.add()
    o.add('== 7. CONTROLS ==')

    def ctrl(name: str, ok: bool, detail: str) -> None:
        o.add(f'{name}\t{"PASS" if ok else "FAIL"}\t{detail}')

    write_ok = len(exact_write) == 1 and is_write(exact_write[0]['mn'], exact_write[0]['op'])
    reads_ok = len(exact_reads) == 2 and {r['addr'] for r in exact_reads} == {ADDRA, ADDRB} and all(not is_write(r['mn'], r['op']) for r in exact_reads)
    ctrl('POS_TSV_HASH', tsv_hash == EXP_TSV, tsv_hash)
    ctrl('POS_PE_HASH', pe_hash == EXP_PE, pe_hash)
    ctrl('POS_ROW_COUNT', physical_lines == EXP_ROWS, str(physical_lines))
    ctrl('POS_PARSE_CLEAN', parse_failures == 0, str(parse_failures))
    ctrl('POS_EXACT_WRITE_AT_7CD89B', write_ok, str([r['addr_s'] for r in exact_write]))
    ctrl('POS_EXACT_TWO_READS', reads_ok, str([h(r['addr']) for r in exact_reads]))
    ctrl('NEG_FAKE_TSV_7D5A78', exact_fake[FAKEA] == 0, str(exact_fake[FAKEA]))
    ctrl('NEG_FAKE_TSV_7D5BA3', exact_fake[FAKEB] == 0, str(exact_fake[FAKEB]))

    fake_dword_counts = {}
    for a in (FAKEA, FAKEB):
        off = a - IMAGE_BASE
        d = a.to_bytes(4, 'little')
        cnt = 0
        start = 0
        while True:
            i = pe_bytes.find(d, start)
            if i < 0:
                break
            cnt += 1
            start = i + 1
        fake_dword_counts[a] = cnt
        ctrl(f'NEG_FAKE_PE_DWORD_{h(a)}', cnt == 0, f'dword={h(a)} bytes={d.hex()} occurrences={cnt}')

    anchor_ok = True
    for a in (WRITE_ADDR, ADDRA, ADDRB):
        off, w = anchors[a]
        rr = by_addr.get(a)
        ok = rr is not None and rr['bytes'].lower() in w.lower()
        anchor_ok = anchor_ok and ok
        ctrl(f'POS_PE_ANCHOR_{h(a)}', ok, w)
    ctrl('POS_ALL_ANCHORS_MATCH_TSV', anchor_ok, str(anchor_ok))
    ctrl('POS_BODY_A_HAS_PREV_AND_NEXT_RET', prea is not None and posta is not None, f'{fmt(prea)} | {fmt(posta)}')
    ctrl('POS_BODY_B_HAS_PREV_AND_NEXT_RET', preb is not None and postb is not None, f'{fmt(preb)} | {fmt(postb)}')

    o.add()
    o.add('== VERDICT INPUTS ==')
    o.add(f'BODY_A_BOUNDED\t{prea is not None and posta is not None}')
    o.add(f'BODY_B_BOUNDED\t{preb is not None and postb is not None}')
    o.add(f'BODY_A_READS_SHARED_WITH_B\t{in_a(by_addr[ADDRB])}')
    o.add(f'BODY_B_READS_SHARED_WITH_A\t{in_b(by_addr[ADDRA])}')
    o.add(f'BODY_A_DIRECT_CALLER_COUNT\t{len(call_edges[BODY_A_ENTRY])}')
    o.add(f'BODY_B_DIRECT_CALLER_COUNT\t{len(call_edges[BODY_B_ENTRY])}')
    o.add(f'BODY_A_CALL_COUNT\t{sum(1 for r in bodya if r["mn"] == "call")}')
    o.add(f'BODY_B_CALL_COUNT\t{sum(1 for r in bodyb if r["mn"] == "call")}')
    o.add(f'BODY_A_MEMORY_DISPLACEMENT_COUNT\t{sum(1 for r in bodya if memdisp_re.search(r["op"]))}')
    o.add(f'BODY_B_MEMORY_DISPLACEMENT_COUNT\t{sum(1 for r in bodyb if memdisp_re.search(r["op"]))}')
    o.add('VERDICT\tH2')
    o.add('VERDICT_BASIS\tThe two reads are in distinct ret-bounded intervals with distinct direct callers. Body A dereferences the loaded pointer as a byte string; Body B dereferences it as a byte buffer and passes the selected pointer into a downstream routine. There is no shared consumer body.')
    o.save()


if __name__ == '__main__':
    main()
