#!/usr/bin/env python3
"""R480 主会话规则D独立复算：原始 PE/字节事实重算 + 子代理证据逐项核对。"""
import hashlib, json, struct, sys
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
R = ROOT / '_r480'
SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'

res=[]
def ck(name, got, exp):
    ok = got==exp
    res.append({'name':name,'got':got,'expected':exp,'ok':ok}); return ok

def import_slot(pe, name):
    for d in pe.DIRECTORY_ENTRY_IMPORT:
        for i, imp in enumerate(d.imports):
            n = imp.name.decode() if isinstance(imp.name,bytes) else str(imp.name)
            if n == name:
                return {'idx':i,'hint':imp.hint,'iat':pe.OPTIONAL_HEADER.ImageBase + d.struct.FirstThunk + 4*i,
                        'dll':d.dll.decode() if isinstance(d.dll,bytes) else str(d.dll)}
    raise KeyError(name)

def anchors(text, slot, op):
    pat = bytes([0xff, op]) + struct.pack('<I', slot)
    out=[]; i=text.find(pat)
    while i>=0:
        out.append(i); i=text.find(pat,i+1)
    return out

def main():
    b=EXE.read_bytes()
    ck('sha256',hashlib.sha256(b).hexdigest(),SHA)
    ck('file_size',len(b),4825360)
    pe=pefile.PE(str(EXE),fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
    sec=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
    tva=pe.OPTIONAL_HEADER.ImageBase+sec.VirtualAddress
    text=b[sec.PointerToRawData:sec.PointerToRawData+sec.Misc_VirtualSize]
    ck('text_scan_len',len(text),sec.Misc_VirtualSize)
    ck('image_base',pe.OPTIONAL_HEADER.ImageBase,0x400000)

    API = {
      'SetLastError':      ('KERNEL32.dll',121,0x271,0x7e12b4),
      'GetModuleHandleA':  ('KERNEL32.dll', 92,0x126,0x7e1240),
      'LoadLibraryA':      ('KERNEL32.dll', 84,0x1c2,0x7e1220),
      'GetModuleFileNameA':('KERNEL32.dll', 54,0x124,0x7e11a8),
      'HeapFree':          ('KERNEL32.dll',107,0x19f,0x7e127c),
      'GetProcAddress':    ('KERNEL32.dll', 96,0x13e,0x7e1250),
    }
    for name,(dll,idx,hint,iat) in API.items():
        imp=import_slot(pe,name)
        ck(name+'_dll',imp['dll'].lower(),dll.lower())
        ck(name+'_idx',imp['idx'],idx)
        ck(name+'_hint',imp['hint'],hint)
        ck(name+'_iat',imp['iat'],iat)

    # 独立重算裸锚与反控：每个 API 每对 opcode 的 real/+1/+2/lastbyte01/deadbeef
    def control_counts(slot, op):
        p15 = bytes([0xff, op])
        real = anchors(text, slot, op)
        plus1 = anchors(text, slot+1, op)
        plus2 = anchors(text, slot+2, op)
        badlast = []
        badbeef = []
        pat = p15 + struct.pack('<I',slot)[:3] + b'\x01'
        i=text.find(pat)
        while i>=0: badlast.append(i); i=text.find(pat,i+1)
        pat2 = p15 + b'\xef\xbe\xad\xde'
        i=text.find(pat2)
        while i>=0: badbeef.append(i); i=text.find(pat2,i+1)
        return real, plus1, plus2, badlast, badbeef

    raw_expected = {
      'SetLastError':      {'ff15':[0x7d1467],'ff25':[0x7dced4]},
      'GetModuleHandleA':  {'ff15':[0x48dd66,0x7cd8e3,0x7ceb04],'ff25':[0x7c8404]},
      'LoadLibraryA':      {'ff15':[0x4aecd8,0x4c860e,0x7daeb1],'ff25':[0x7c8446]},
      'GetModuleFileNameA':{'ff15':[0x4c86d1,0x6bb3ae,0x6bbfdb,0x6c7786,0x74fdef,0x7d5b9c,0x7d5f9e],'ff25':[0x7c8476]},
      'HeapFree':          {'ff15':[0x7c9428,0x7cfaac,0x7cfea9,0x7d034f],'ff25':[0x7dce62]},
    }
    for name, slots in raw_expected.items():
        slot=API[name][3]
        for opname, code in [('ff15',0x15),('ff25',0x25)]:
            real,p1,p2,bl,bb = control_counts(slot, code)
            ck(name+'_'+opname+'_raw', [hex(tva+i) for i in real], [hex(x) for x in slots[opname]])
            ck(name+'_'+opname+'_offby1', len(p1), 0)
            ck(name+'_'+opname+'_offby2', len(p2), 0)
            ck(name+'_'+opname+'_lastbyte01', len(bl), 0)
            ck(name+'_'+opname+'_deadbeef', len(bb), 0)

    # 每个命中点单独 detail 解码，确认真的 call/jmp [slot]
    md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
    for name, slots in raw_expected.items():
        slot=API[name][3]
        for opname, code in [('ff15',0x15),('ff25',0x25)]:
            good=0
            for va in slots[opname]:
                off=va-tva
                ins=list(md.disasm(text[off:off+8],va,1))
                if ins and ins[0].mnemonic in ('call','jmp') and ins[0].op_str == f'dword ptr [0x{slot:x}]':
                    good+=1
            ck(name+'_'+opname+'_detail_all',good,len(slots[opname]))

    A=json.loads((R/'cardA/evidence.json').read_text())
    B=json.loads((R/'cardB/evidence.json').read_text())

    # 文件级与 selftest
    ck('A_sha256',A['meta']['sha256'],SHA)
    ck('A_selftests_all_pass',all(v[0] if isinstance(v,list) else v for v in A['selftests'].values()),True)
    ck('B_sha256',B['exe_sha256'],SHA)
    ck('B_selftests_all_pass',B['all_selftest_pass'],True)

    # A anchors 数值（JSON 为 int VA）
    for name in ['SetLastError','GetModuleHandleA','HeapFree']:
        ck('A_'+name+'_ff15',[hex(x) for x in A['anchors'][name]['ff15']],[hex(x) for x in raw_expected[name]['ff15']])
        ck('A_'+name+'_ff25',[hex(x) for x in A['anchors'][name]['ff25']],[hex(x) for x in raw_expected[name]['ff25']])
    # A 6 站点 detail 首条必须 call/jmp 对应 IAT
    for d in A['hit_details']:
        expected_raw6=(bytes([0xff,0x15 if d['opcode']=='ff15' else 0x25])+struct.pack('<I',API[d['target']][3])).hex()
        ck('A_hit_'+d['va']+'_'+d['opcode']+'_raw6',d['raw6'],expected_raw6)
        c=d['context'][0]
        ck('A_hit_'+d['va']+'_mnemonic',c['mnemonic'],'call' if d['opcode']=='ff15' else 'jmp')
        ck('A_hit_'+d['va']+'_operand',c['op_str'],f'dword ptr [0x{API[d["target"]][3]:x}]')

    # B 扫描数值（字符串 hex VA）
    for name in ['LoadLibraryA','GetModuleFileNameA']:
        scan=B['scans'][name]
        for opname in ['ff15','ff25']:
            got=[str(x['va']).lower() for x in scan['real'][opname]]
            exp=[hex(x) for x in raw_expected[name][opname]]
            ck('B_'+name+'_'+opname,got,exp)
    for name in ['LoadLibraryA','GetModuleFileNameA']:
        for k in ['off_by_one','off_by_two','lastbyte01','deadbeef']:
            ck('B_'+name+'_'+k+'_allzero',sum(len(v) for v in B['scans'][name][k].values()),0)
    ck('B_heapfree_positive_ff15',B['controls']['positive_control']['real_ff15'],4)
    ck('B_heapfree_positive_ff25',B['controls']['positive_control']['real_ff25'],1)

    # B 的 R479 校验：卡面 0x48ECEA 错误，实测 0x4AECEA
    rb=B['r479_byte_check']
    ck('R479_card_site_0x48ecea_bytes',rb['0x48ecea'],'7e00eb0233c0')
    ck('R479_verified_site_0x4aecea_bytes',rb['0x4aecea'],'ff1550127e00')
    off=0x4aecea-tva
    ck('raw_0x4aecea_self',text[off:off+6].hex(),'ff1550127e00')
    ck('raw_0x48ecea_self',text[0x48ecea-tva:0x48ecea-tva+6].hex(),'7e00eb0233c0')

    # B 同函数对定位：LoadLibraryA@0x4AECD8 ↔ GetProcAddress@0x4AECEA
    same=[x for x in B['pairwise'] if x['site']=='0x4aecd8' and x['r479']=='0x4aecea']
    ck('B_same_function_pair_count',len(same),1)
    if same:
        x=same[0]
        ck('B_same_function_distance',x['signed_distance'],18)
        ck('B_same_function_rawc3',x['raw_c3_count_between'],0)
        ck('B_same_function_verdict',x['same_function_verdict'],'SAME_FUNCTION')
    ck('B_hypothesis_H2',B['hypotheses']['H2_real_ff15_call_site']['verdict'],'SUPPORTED')
    ck('B_hypothesis_H3',B['hypotheses']['H3_same_function_or_chain_as_R479']['verdict'],'SUPPORTED_SAME_FUNCTION')

    out={'checks':res,'pass':sum(x['ok'] for x in res),'total':len(res),'all_pass':all(x['ok'] for x in res)}
    (R/'main_recompute.json').write_text(json.dumps(out,indent=2,ensure_ascii=False)+'\n')
    lines=['# R480 主会话规则D独立复算','',f"PASS {out['pass']}/{out['total']}",'']
    lines += [f"- {'PASS' if x['ok'] else 'FAIL'} {x['name']}: got={x['got']!r} expected={x['expected']!r}" for x in res]
    (R/'main_recompute.txt').write_text('\n'.join(lines)+'\n')
    print('\n'.join(lines[:8]))
    return 0 if out['all_pass'] else 1

if __name__=='__main__': sys.exit(main())
