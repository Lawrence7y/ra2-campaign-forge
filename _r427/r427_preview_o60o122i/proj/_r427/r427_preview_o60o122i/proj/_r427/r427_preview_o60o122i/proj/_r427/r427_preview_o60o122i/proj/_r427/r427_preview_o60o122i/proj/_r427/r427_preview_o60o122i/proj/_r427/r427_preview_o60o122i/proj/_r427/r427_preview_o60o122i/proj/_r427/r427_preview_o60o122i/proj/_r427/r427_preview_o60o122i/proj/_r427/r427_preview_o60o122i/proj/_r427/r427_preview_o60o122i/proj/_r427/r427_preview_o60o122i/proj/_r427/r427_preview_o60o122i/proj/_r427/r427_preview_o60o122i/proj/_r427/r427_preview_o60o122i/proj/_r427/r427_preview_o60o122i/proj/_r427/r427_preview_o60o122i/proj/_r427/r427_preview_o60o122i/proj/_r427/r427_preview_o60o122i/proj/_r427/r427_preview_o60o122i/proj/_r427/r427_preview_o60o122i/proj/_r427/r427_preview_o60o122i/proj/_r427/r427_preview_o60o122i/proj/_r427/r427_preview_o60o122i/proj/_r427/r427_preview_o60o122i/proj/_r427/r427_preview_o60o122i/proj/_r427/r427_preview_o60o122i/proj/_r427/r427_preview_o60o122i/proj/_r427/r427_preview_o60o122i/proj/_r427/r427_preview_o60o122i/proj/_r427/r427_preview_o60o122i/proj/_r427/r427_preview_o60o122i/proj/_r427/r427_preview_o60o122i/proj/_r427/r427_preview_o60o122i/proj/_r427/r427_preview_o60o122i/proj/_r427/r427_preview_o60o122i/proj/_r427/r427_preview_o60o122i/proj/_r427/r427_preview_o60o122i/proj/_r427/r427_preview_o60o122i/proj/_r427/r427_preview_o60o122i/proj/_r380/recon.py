import hashlib, struct, json, sys
import pefile
P='ra2bench/gamemd.exe'
d=open(P,'rb').read()
print('SHA256', hashlib.sha256(d).hexdigest())
print('FILESIZE', hex(len(d)))
pe=pefile.PE(P)
print('IMAGEBASE', hex(pe.OPTIONAL_HEADER.ImageBase), 'EP', hex(pe.OPTIONAL_HEADER.ImageBase+pe.OPTIONAL_HEADER.AddressOfEntryPoint))
secs=[]
for s in pe.sections:
    nm=s.Name.decode('latin1').rstrip('\x00')
    va=pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress
    vs=pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress+s.Misc_VirtualSize
    raw=s.PointerToRawData; rs=s.SizeOfRawData
    secs.append((nm,va,vs,raw,rs))
    print('SEC',nm,hex(va),hex(vs),'raw',hex(raw),hex(rs))
def off(va):
    for nm,v0,v1,raw,rs in secs:
        if v0<=va<v1:
            o=raw+(va-v0)
            if va-v0<rs:
                return o
            return None
    return None
def rd(va,n):
    o=off(va)
    return d[o:o+n] if o is not None else b''
def dump(va,n):
    b=rd(va,n)
    if not b:
        print(hex(va),'NO RAW BYTES (BSS or unmapped)'); return
    print(hex(va),b.hex())
print('=== table region 0x815d80..0x815e20 as dwords ===')
for va in range(0x815d80,0x815e20,4):
    print(hex(va), rd(va,4).hex(), hex(struct.unpack('<I',rd(va,4))[0]) if len(rd(va,4))==4 else '?')
print('=== data table bytes around 0x7cbdb8 caller family (code) ===')
for va in [0x7cbdb8,0x7cbdaf,0x7cbdc4,0x7cbdd3,0x7cbe1c,0x7cbe3e,0x7cbe54,0x7cbe81,0x7cbe92,0x7cbed3,0x7cbee9,0x7cda56]:
    print(hex(va),'raw32',rd(va,32).hex())
print('=== BSS check ===')
for va in [0xb78bac,0xb78bb0,0xb78238,0xb78268,0xb78280,0xb78250,0x87c2a8,0x87c368]:
    print(hex(va),'off',off(va),'raw',rd(va,16).hex())
# symbols exact hits
try:
    sj=json.load(open('out/reverse/symbols.json'))
    blob=json.dumps(sj)
    targets=['7cbdb8','815da4','815da8','815dbc','815dc0','815dd4','b78bac','b78bb0','7cbed3','7cda56']
    print('=== symbols.json token hits (string form) ===')
    for t in targets:
        print(t, blob.lower().count(t))
except Exception as e:
    print('symbols err',e)
