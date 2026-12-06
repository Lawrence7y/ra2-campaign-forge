import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r228_r17')
import lib_r228 as L

blob = L.bytes_at(L.TEXT_VA0, L.TEXT_VA1 - L.TEXT_VA0)
base = L.TEXT_VA0
print('text %08x..%08x len=%d' % (base, L.TEXT_VA1, len(blob)))

TGTS = [0x7d7374,0x7c9b72,0x7d7577,0x7d745b,0x7d7491,0x7d7020,0x7d6f86,
        0x7d6cf0,0x7cd790,0x7d468c,0x7d46b9,0x7d1311,0x7cda90,0x7d6d2a,0x7ce06e]
sites = {t: [] for t in TGTS}
i=0; n=len(blob); cnt=0
while True:
    j = blob.find(b'\xe8', i)
    if j < 0 or j+5 > n: break
    rel = int.from_bytes(blob[j+1:j+5],'little',signed=True)
    tgt = base+j+5+rel
    cnt+=1
    if tgt in sites: sites[tgt].append(base+j)
    i = j+1
print('total E8=%d' % cnt)
for t in TGTS:
    print('%08x E8 count=%d %s' % (t, len(sites[t]), ' '.join('%x'%s for s in sites[t][:14])))

# FF15 call sites to [0xb78564]
pat = bytes([0xff,0x15]) + (0xb78564).to_bytes(4,'little')
i=0; hits=[]
while True:
    j = blob.find(pat, i)
    if j<0: break
    hits.append(base+j); i=j+1
print('ff15 [0xb78564] sites = %d %s' % (len(hits), ' '.join('%x'%h for h in hits)))

# global abs refs for the 4 slots (raw occurrence scan, count only)
for g in (0xb78544,0xb78560,0xb7855c,0xb78564,0x7e130c,0x87c79c,0x87c590,0x87c59a):
    p = g.to_bytes(4,'little')
    i=0; h=[]
    while True:
        j=blob.find(p,i)
        if j<0: break
        h.append(base+j); i=j+1
    print('abs %08x occ=%d %s' % (g, len(h), ' '.join('%x'%x for x in h[:12])))

# IAT slot resolution per R227 convention: static dword = hint/name RVA
def iat_name(slot):
    d = L.dword(slot)
    if d is None: return 'NO-SLOT', None
    if d & 0x80000000: return 'ORDINAL(0x%08x)' % d, None
    if d == 0: return 'NULL', None
    va = L.IMAGEBASE + d
    hint = L.u16(va)
    nm = L.cstr(va+2, 64)
    return 'hint=%d name=%s' % (hint, nm), va
for slot in (0x7e130c,0x7e1184,0x7e1308,0x7e1304,0x7e11f0):
    print('%08x -> %s' % (slot, iat_name(slot)[0]))
print('IAT static dword 0xb78564 =', hex(L.dword(0xb78564)) if L.dword(0xb78564) is not None else 'BSS')
