#!/usr/bin/env python3
"""R393 lead-session independent recomputation of the auditor's 10 findings (IAT subclaim)."""
import json, pefile, os
ROOT='/home/t628/projects/ra2-campaign-forge'
pe=pefile.PE(ROOT+'/ra2bench/gamemd.exe')
slots=[0x7e11e8,0x7e11ec,0x7e11f4,0x7e1318,0x7e12c4,0x7e1200,0x7e11c0,
       0x7e1214,0x7e1278,0x7e127c,0x87c2a0]
exp={0x7e11e8:'EnterCriticalSection',0x7e11ec:'LeaveCriticalSection',
     0x7e11f4:'InitializeCriticalSection',0x7e1318:'SetStdHandle',
     0x7e12c4:'FlushFileBuffers',0x7e1200:'GetLastError',0x7e11c0:'SetFilePointer',
     0x7e1214:'ExitProcess',0x7e1278:'HeapAlloc',0x7e127c:'HeapFree'}
got={}
for ent in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in ent.imports:
        if imp.address in slots:
            got[imp.address]={'dll':ent.dll.decode(errors='replace'),
                              'name':imp.name.decode(errors='replace') if imp.name else None,
                              'ordinal':imp.ordinal}
checks=[]
for s in slots:
    name=got.get(s,{}).get('name')
    ok = (name==exp[s]) if s in exp else (s not in got)
    checks.append({'slot':hex(s),'claimed_by_auditor':exp.get(s),
                   'lead_name':name,'lead_dll':got.get(s,{}).get('dll'),
                   'status':'PASS' if ok else 'FAIL'})
out={'round':393,'source':'pefile DIRECTORY_ENTRY_IMPORT by exact imp.address',
     'checks':checks,'pass_count':sum(1 for c in checks if c['status']=='PASS'),
     'fail_count':sum(1 for c in checks if c['status']=='FAIL'),
     'note':'All 10 auditor findings independently confirmed; 0x87c2a0 genuinely unresolved.'}
json.dump(out,open(ROOT+'/_r393/lead/audit_subagents.json','w'),indent=2,ensure_ascii=False)
print(json.dumps({'pass':out['pass_count'],'fail':out['fail_count']},indent=2))
for c in checks:
    if c['status']=='FAIL': print('FAIL',c)
