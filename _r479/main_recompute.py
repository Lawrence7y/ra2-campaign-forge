#!/usr/bin/env python3
"""R479 主会话规则D独立复算：不信任子代理脚本结论，按原始 PE/字节事实重算核心数字。"""
import hashlib, json, struct, sys
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
r479 = ROOT / '_r479'

def check(results, name, got, expected):
    ok = got == expected
    results.append({'name': name, 'got': got, 'expected': expected, 'ok': ok})
    return ok

def va2off(pe, va):
    base = pe.OPTIONAL_HEADER.ImageBase
    for s in pe.sections:
        if s.VirtualAddress <= va-base < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + va-base-s.VirtualAddress
    raise ValueError(hex(va))

def import_slot(pe, dll, name):
    target = dll.encode().lower()
    for d in pe.DIRECTORY_ENTRY_IMPORT:
        dn = d.dll.decode() if isinstance(d.dll, bytes) else str(d.dll)
        if dn.lower() == target.decode().lower():
            for i, imp in enumerate(d.imports):
                n = imp.name.decode() if isinstance(imp.name, bytes) else str(imp.name)
                if n.lower() == name.lower():
                    return {'idx': i, 'hint': imp.hint, 'iat': pe.OPTIONAL_HEADER.ImageBase + d.struct.FirstThunk + 4*i,
                            'oft': pe.OPTIONAL_HEADER.ImageBase + d.struct.OriginalFirstThunk + 4*i}
    raise KeyError(name)

def count_anchor(blob, slot):
    a = b'\xff\x15' + struct.pack('<I', slot)
    return blob.count(a)

def main():
    res=[]
    b = EXE.read_bytes()
    check(res,'sha256',hashlib.sha256(b).hexdigest(),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
    check(res,'file_size',len(b),4825360)
    pe=pefile.PE(str(EXE),fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
    tsec=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
    tva=pe.OPTIONAL_HEADER.ImageBase+tsec.VirtualAddress
    text=b[tsec.PointerToRawData:tsec.PointerToRawData+tsec.SizeOfRawData]
    check(res,'text_size',len(text),tsec.SizeOfRawData)
    api={'GetLastError':('KERNEL32.dll',0x7e1200,71),'GetProcAddress':('KERNEL32.dll',0x7e1250,4),
         'HeapFree':('KERNEL32.dll',0x7e127c,4),'WaitForSingleObject':('KERNEL32.dll',0x7e11dc,20),
         'GetCurrentProcessId':('KERNEL32.dll',0x7e12e8,0)}
    for name,(dll,iat,expect) in api.items():
        imp=import_slot(pe,dll,name)
        check(res,name+'_iat',imp['iat'],iat)
        check(res,name+'_anchor_count',count_anchor(text,iat),expect)
        check(res,name+'_offby1',count_anchor(text,iat+1),0)
        check(res,name+'_offby2',count_anchor(text,iat+2),0)
        bad=b'\xff\x15'+struct.pack('<I',iat)[:3]+b'\x01'
        check(res,name+'_lastbyte01',text.count(bad),0)
        check(res,name+'_deadbeef',text.count(b'\xff\x15\xef\xbe\xad\xde'),0)
    # raw .text addresses for each anchor, recomputed independently
    def anchor_addrs(slot):
        a=b'\xff\x15'+struct.pack('<I',slot); out=[]; i=text.find(a)
        while i>=0:
            out.append(tva+i); i=text.find(a,i+1)
        return out
    a=json.loads((r479/'cardA/evidence.json').read_text())
    bj=json.loads((r479/'cardB/evidence.json').read_text())
    for name in ['GetLastError','GetProcAddress','HeapFree']:
        got=anchor_addrs(api[name][1])
        listed=[int(x,16) if isinstance(x,str) else int(x) for x in a['sites'][name]] if False else None
        # card A site records store address under varying key; extract len only here
        check(res,'A_'+name+'_sites_len',len(a['sites'][name]),len(got))
    check(res,'A_GetLastError_sites',len(a['sites']['GetLastError']),71)
    check(res,'A_GetProcAddress_sites',len(a['sites']['GetProcAddress']),4)
    check(res,'A_selftests',a['selftest_all_pass'],True)
    check(res,'B_raw_WaitForSingleObject',[int(x,16) if isinstance(x,str) else int(x) for x in bj['raw_anchors']['WaitForSingleObject']],anchor_addrs(0x7e11dc))
    check(res,'B_raw_GetCurrentProcessId',bj['raw_anchors']['GetCurrentProcessId'],anchor_addrs(0x7e12e8))
    check(res,'B_selftests',bj['all_selftests_pass'],True)
    check(res,'B_final_tailcall_site_count',len(bj.get('tailcall_sites',[])),3)
    check(res,'B_final_cross_compare_count',len(bj.get('cross_compare',[])),184)
    check(res,'B_lite_raw_match_WaitForSingleObject',[int(x,16) if isinstance(x,str) else int(x) for x in bj['lite_sites']['WaitForSingleObject']],anchor_addrs(0x7e11dc))
    # single-address detail decode all real ff15 anchors (A two APIs + B WaitForSingleObject)
    md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
    for slot,expect in [(0x7e1200,71),(0x7e1250,4),(0x7e11dc,20)]:
        good=0; bad=[]
        for va in anchor_addrs(slot):
            ins=list(md.disasm(text[va-tva:va-tva+8],va,1))
            if len(ins)==1 and ins[0].mnemonic=='call' and ins[0].op_str==f'dword ptr [0x{slot:x}]': good+=1
            else: bad.append(hex(va))
        check(res,hex(slot)+'_detail_call',good,expect)
        check(res,hex(slot)+'_detail_bad',bad,[])
    # GetCurrentProcessId ff25 tail calls claimed by B
    tail=[]
    a25=b'\xff\x25'+struct.pack('<I',0x7e12e8)
    i=text.find(a25)
    while i>=0:
        va=tva+i; ins=list(md.disasm(text[i:i+8],va,1))
        if len(ins)==1 and ins[0].mnemonic=='jmp' and ins[0].op_str=='dword ptr [0x7e12e8]': tail.append(va)
        i=text.find(a25,i+1)
    check(res,'GetCurrentProcessId_ff25_tailcalls',tail,[0x7d5719,0x7dcf22])
    # A error-code comparisons spot checks (independent detail scan after each call)
    md2=Cs(CS_ARCH_X86,CS_MODE_32); md2.detail=False
    cmp_map={0x49f5e1:0xb7,0x4a817c:0x15,0x6bbe6a:0xb7,0x6bbf66:0xb7,0x7749ec:0x3e4,0x774aea:0x3e5,
             0x774c1e:0x3e4,0x774c9a:0x3e5,0x7750c0:0x3e5,0x775213:0x3e5,0x7753e2:0x3e5,
             0x7cc37a:0x7a,0x7cc59a:0x7a,0x7daf64:0x7a}
    verified={}
    for va,want in cmp_map.items():
        off=va-tva
        ins=list(md2.disasm(text[off:off+24],va,4))
        found=None
        for x in ins[1:]:
            if x.mnemonic=='cmp' and x.op_str.startswith('eax, 0x'):
                found=int(x.op_str.split('0x')[1],16); break
        verified[hex(va)]=found
        check(res,'cmp_'+hex(va),found,want)
    # A dynamic resolution call eax after GetProcAddress: 0x6bc391/0x7ceb14
    for va in [0x6bc391,0x7ceb14]:
        ins=list(md2.disasm(text[va-tva:va-tva+40],va,8))
        check(res,'call_eax_after_'+hex(va),any(x.mnemonic=='call' and x.op_str=='eax' for x in ins[1:]),True)
    out={'checks':res,'pass':sum(x['ok'] for x in res),'total':len(res),
         'all_pass':all(x['ok'] for x in res)}
    (r479/'main_recompute.json').write_text(json.dumps(out,indent=2,ensure_ascii=False)+'\n')
    lines=['# R479 主会话规则D复算','',f"PASS {out['pass']}/{out['total']}",'']
    lines+= [f"- {'PASS' if x['ok'] else 'FAIL'} {x['name']}: got={x['got']!r} expected={x['expected']!r}" for x in res]
    (r479/'main_recompute.txt').write_text('\n'.join(lines)+'\n')
    print('\n'.join(lines[:8]))
    return 0 if out['all_pass'] else 1

if __name__=='__main__': sys.exit(main())
