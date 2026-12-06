# -*- coding: utf-8 -*-
"""判定 [0x7e14a4] 是否 IAT 槽（解析 PE 导入表边界），并列出 .detour 段头。"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
import pefile
pe=pefile.PE('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe',fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
                                       pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT']])
for e in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]):
    print('IMPORT dll=%s IAT=[0x%x,0x%x) ILT=[0x%x,0x%x)'%(e.dll.decode(),
        min(t.address for t in e.imports), max(t.address for t in e.imports)+4,
        getattr(e,'struct').OriginalFirstThunk+pe.OPTIONAL_HEADER.ImageBase,
        getattr(e,'struct').OriginalFirstThunk+pe.OPTIONAL_HEADER.ImageBase+4*len(e.imports)))
print('--- 0x7e14a4 in IAT of any dll? (checked above)')
print('--- .detour section:')
for s in P.SECS:
    print('   %-8s lo=0x%x hi_file=0x%x vsize=0x%x'%(s['name'],s['lo'],s['hi_file'],s['vsize']))
print('--- 0x7e14a4 raw dword=0x%08x ; neighbours 0x7e1480..0x7e14c8'%struct.unpack_from('<I',P.RAW,P.r2o(0x7e14a4))[0])
for v in range(0x7e1480,0x7e14c8,4):
    print('   0x%x = 0x%08x'%(v,struct.unpack_from('<I',P.RAW,P.r2o(v))[0]))
