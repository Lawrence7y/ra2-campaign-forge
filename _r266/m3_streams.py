# R266 m3: 三个流对象登记函数与 8 槽映射语义（正反控）
import re,pefile
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True)
IB=pe.OPTIONAL_HEADER.ImageBase; data=pe.__data__
secs=[(s.Name.rstrip(b'\0').decode(),IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def cstr(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]:
            o=s[3]+(va-s[1]); e=data.find(b'\0',o); return data[o:e][:40]
    return b'?'
L=open('_r265/work_A/full_text.asm',errors='replace').read().split('\n')
A=[]
for l in L:
    m=re.match(r'^\s+([0-9a-f]{6,}):\t(.*)$',l)
    if m: A.append((int(m.group(1),16),m.group(2).split('\t')[-1]))
def region(a,b):
    for v,mn in A:
        if a<=v<b: print('  %08x %s'%(v,mn))
print('== 1 three stream registrars: name + (0x407b40 slotA, 0x407b50 slotB) ==')
# find call 0x407b40 sites; back-track edx immediate (slot) and forward 0x407b50
for i,(v,mn) in enumerate(A):
    if re.search(r'call\s+0x407b40\b',mn):
        slotA=None; slotB=None
        for j in range(i-1,max(0,i-4),-1):
            m=re.search(r'mov\s+edx,DWORD PTR ds:0x([0-9a-f]+)',A[j][1])
            if m: slotA=int(m.group(1),16); break
        for j in range(i+1,min(len(A),i+8)):
            if re.search(r'call\s+0x407b50\b',A[j][1]):
                for k in range(j-1,i,-1):
                    m=re.search(r'mov\s+edx,DWORD PTR ds:0x([0-9a-f]+)',A[k][1])
                    if m: slotB=int(m.group(1),16); break
                break
        print('  call@%08x slotA=%08x(idx %s) slotB=%s'%(v,slotA,(slotA-0x87e73c)//4 if slotA else '?', ('%08x(idx %d)'%(slotB,(slotB-0x87e73c)//4)) if slotB else 'none'))
print('== 2 stream names (call 0x408080 with edx string) ==')
for i,(v,mn) in enumerate(A):
    if re.search(r'call\s+0x408080\b',mn):
        for j in range(i-1,max(0,i-6),-1):
            m=re.search(r'mov\s+edx,0x([0-9a-f]+)',A[j][1])
            if m: print('  call@%08x name@%08x %r (prev fn entry guess)'%(v,int(m.group(1),16),cstr(int(m.group(1),16)))); break
print('== 3 target field written by 0x407b40 / 0x407b50 ==')
region(0x407b40,0x407b60)
print('== 4 readers of [x+0x94] and [x+0x9c] (which pair slots end up in) ==')
for tgt in ('[eax+0x94]','[eax+0x9c]','0x94]','0x9c]'):
    pass
cnt94=sum(1 for v,mn in A if re.search(r'\+0x94\]',mn))
cnt9c=sum(1 for v,mn in A if re.search(r'\+0x9c\]',mn))
print('  sites mentioning +0x94: %d ; +0x9c: %d'%(cnt94,cnt9c))
print('== 5 control: +0x1000 shifted slot pair call sites ==')
n=0
for v,mn in A:
    if re.search(r'call\s+0x407b40\b',mn): n+=1
print('  0x407b40 call sites=%d (expect 3)'%n)
n=sum(1 for v,mn in A if re.search(r'call\s+0x407b50\b',mn))
print('  0x407b50 call sites=%d (expect 3)'%n)
n=sum(1 for v,mn in A if re.search(r'call\s+0x408080\b',mn))
print('  0x408080 call sites=%d'%n)
