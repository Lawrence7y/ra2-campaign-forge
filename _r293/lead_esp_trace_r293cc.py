#!/usr/bin/env python3
# R293 lead normalized ESP trace for function 0x5d7d3c..0x5d7e4a.
# Single invocation: all six call sites, vptr stores, EDX normalized slot, controls.
import capstone,pefile,json,hashlib,re
exe='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe';symf='/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'
b=open(exe,'rb').read();pe=pefile.PE(exe);IB=pe.OPTIONAL_HEADER.ImageBase
def off(va):
 for s in pe.sections:
  a=IB+s.VirtualAddress
  if a<=va<a+s.Misc_VirtualSize:return s.PointerToRawData+va-a
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);md.detail=True
vtmap={}
for n,c in json.load(open(symf))['classes'].items():
 if c.get('vtable_va'):
  try: vtmap[int(c['vtable_va'],16)]=n
  except: pass
# entry esp normalized to 0; push/sub/add/pop/ret-N tracked for direct callees with known ret
SITES=[0x5d7d5a,0x5d7d86,0x5d7db2,0x5d7dde,0x5d7e0a,0x5d7e36]
events=[];esp=0
for i in md.disasm(b[off(0x5d7d3c):off(0x5d7e4a)],0x5d7d3c):
    m=i.mnemonic;o=i.op_str
    ev={'a':hex(i.address),'b':i.bytes.hex(),'t':m+' '+o,'esp_after':None}
    if m=='push': esp-=4
    elif m=='pop': esp+=4
    elif m=='sub' and o.startswith('esp,'):
        mm=re.match(r'esp, 0x([0-9a-f]+)',o)
        if mm: esp-=int(mm.group(1),16)
    elif m=='add' and o.startswith('esp,'):
        mm=re.match(r'esp, 0x([0-9a-f]+)',o)
        if mm: esp+=int(mm.group(1),16)
    elif m=='call' and o.startswith('0x'):
        # 0x7b4630 ret 4 -> caller pop-in from push: esp += 4
        if int(o,16)==0x7b4630: esp+=4
    # record esp BEFORE the instruction for memory ops
    ev['esp_after']=esp
    if '[' in o and ('esp' in o):
        mm=re.search(r'\[esp \+ 0x([0-9a-f]+)\]',o)
        if mm: ev['slot']=esp+int(mm.group(1),16)
    events.append(ev)
# select vptr stores and lea edx/ecx at sites
vstores=[]
for e in events:
    for v,n in vtmap.items():
        if '0x%x'%v in e['t'] and e['t'].startswith('mov dword ptr [esp'):
            vstores.append({'a':e['a'],'b':e['b'],'t':e['t'],'vptr':hex(v),'class':n,'slot':e.get('slot')})
siteinfo=[]
for s in SITES:
    e=next(x for x in events if int(x['a'],16)==s)
    lea_edx=previous=None
    idx=events.index(e)
    for p in reversed(events[:idx]):
        if p['t'].startswith('lea edx'):
            lea_edx=p;break
    ecx=next((x for x in events[max(0,idx-1):idx+1] if x['t'].startswith('lea ecx')),None)
    siteinfo.append({'call':e['a'],'edx_lea':lea_edx['t'],'edx_slot':lea_edx.get('slot'),'ecx_lea':ecx['t'] if ecx else None,'ecx_slot':ecx.get('slot') if ecx else None})
out={'sha256_exe':hashlib.sha256(b).hexdigest(),'span':['0x5d7d3c','0x5d7e4a'],'vptr_stores':vstores,'sites':siteinfo,
     'pos_control':{'expect_vptr_store_at':0x5d7d45,'found':any(x['a']=='0x5d7d45' for x in vstores)},
     'neg_control':{'expect_no_vptr_store_at':0x5d7d4d,'count':sum(1 for x in vstores if x['a']=='0x5d7d4d')}}
print(json.dumps(out,ensure_ascii=False,indent=2))
PY