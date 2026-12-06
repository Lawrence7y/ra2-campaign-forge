import json,struct,collections,sys
IMG='ra2bench/gamemd.exe'
b=open(IMG,'rb').read()
TEXT_VA=0x401000; TEXT_RAW=0x1000; TEXT_LEN=0x3df38d
text=b[TEXT_RAW:TEXT_RAW+TEXT_LEN]
d=json.load(open('out/reverse/symbols.json')); cl=d['classes']
targets={int(c['vtable_va'],16):k for k,c in cl.items() if c.get('vtable_va')}
print('targets',len(targets))

hits=[]  # (va_of_imm32, vt, cls)
for i in range(0,len(text)-3):
    v=struct.unpack_from('<I',text,i)[0]
    if v in targets: hits.append((TEXT_VA+i,v,targets[v]))
print('total imm32-aligned? hits(all byte offsets)',len(hits))

def classify(pos):  # pos = byte offset in text of the imm32
    # look back up to 3 bytes
    candidates=[]
    # mov dword [esi], imm32 : C7 06
    if pos>=2 and text[pos-2]==0xC7 and text[pos-1]==0x06: candidates.append('C7 06 mov [esi],imm32')
    # mov dword [reg], imm32 : C7 00..C7 07 (modrm mod=00 rm=0..7 except 4/5)
    if pos>=2 and text[pos-2]==0xC7 and text[pos-1]<=0x07 and text[pos-1] not in (0x04,0x05):
        candidates.append('C7 /0 [%s]'%['eax','ecx','edx','ebx','-','-','esi','edi'][text[pos-1]])
    # mov dword [reg+disp8], imm32: C7 40..C7 7F
    if pos>=3 and text[pos-3]==0xC7 and 0x40<=text[pos-2]<=0x7F:
        candidates.append('C7 /0 [reg+disp8]')
    if pos>=2 and 0xB8<=text[pos-1]<=0xBF: candidates.append('B8+r mov reg,imm32')
    if pos>=2 and text[pos-1]==0x68: candidates.append('68 push imm32')
    return candidates

cat=collections.Counter()
store_sites=[]
for va,v,cls in hits:
    pos=va-TEXT_VA
    c=classify(pos)
    key=c[0] if c else ('OTHER:%02x'%text[pos-1])
    cat[key.split(' ')[0]]+=1
    if c and c[0].startswith('C7'): store_sites.append((va,v,cls,c[0]))
print('classification:',dict(cat))
print('C7 store sites:',len(store_sites))
bys=collections.Counter(x[3] for x in store_sites)
print('store site kinds:',dict(bys))
# distinct classes with a C7 06 mov [esi],imm32 site
esi_sites=[x for x in store_sites if x[3]=='C7 06 mov [esi],imm32']
print('C7 06 (mov [esi],imm32) sites:',len(esi_sites),'distinct classes',len(set(x[2] for x in esi_sites)))
print('sample esi sites:',[(hex(a),hex(v),c) for a,v,c,_ in esi_sites[:10]])
# negative control: same classification for 4795 random imm32 not equal to any vtable
import random
random.seed(7)
nc=collections.Counter()
for _ in range(4000):
    pos=random.randrange(2,len(text)-4)
    c=classify(pos)
    nc[(c[0] if c else 'OTHER').split(' ')[0]]+=1
print('NC random positions classification:',dict(nc))
