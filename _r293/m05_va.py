# R293 m05: build VA->file offset map from PE sections, cache json; resolve string literals helper
import pefile,json,sys
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True)
img=pe.OPTIONAL_HEADER.ImageBase
print('ImageBase %x'%img)
secs=[]
for s in pe.sections:
    va=img+s.VirtualAddress; vs=s.Misc_VirtualSize; raw=s.PointerToRawData; rs=s.SizeOfRawData
    nm=s.Name.rstrip(b'\x00').decode()
    secs.append(dict(name=nm,va=va,vs=vs,raw=raw,rs=rs))
    print('%-8s va=%08x vs=%06x raw=%06x rs=%06x'%(nm,va,vs,raw,rs))
json.dump(dict(img=img,secs=secs),open('_r293/sections.json','w'))
data=open('ra2bench/gamemd.exe','rb').read()
def va2off(va):
    for s in secs:
        if s['va']<=va<s['va']+s['vs']:
            d=va-s['va']
            if d<s['rs']: return s['raw']+d
    return None
def cstr(va,maxlen=200):
    o=va2off(va)
    if o is None: return None
    e=data.find(b'\x00',o,o+maxlen)
    if e<0: return None
    b=data[o:e]
    if len(b)<3: return None
    try: s=b.decode('latin-1')
    except: return None
    if sum(1 for c in s if 32<=ord(c)<127)/len(s) < 0.9: return None
    return s
json.dump(dict(secs=secs,img=img),open('_r293/sections.json','w'))
# validate on known string addr from R292 notes: 0x831288 -> netdlg2.cpp, 0x831460 -> GUI:HostNoMap
for a in (0x831288,0x831460,0x83d620):
    print('%x -> %r'%(a,cstr(a)))
