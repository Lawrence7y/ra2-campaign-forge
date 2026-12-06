import pefile,struct,sys
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
data=open(PE,'rb').read()
ok=bad=0
def chk(n,c,e=''):
    global ok,bad
    if c: ok+=1;print('PASS',n,e)
    else: bad+=1;print('FAIL',n,e)
for s in pe.sections:
    n=s.Name.decode().strip('\x00'); va=IB+s.VirtualAddress
    raw_end=s.PointerToRawData+s.SizeOfRawData; va_end=va+s.Misc_VirtualSize
    print(n,hex(va),'virt_end',hex(va_end),'raw',hex(s.PointerToRawData),hex(s.SizeOfRawData))
    if n=='.data':
        chk('data_is_bss_beyond', va_end>IB+s.VirtualAddress+s.SizeOfRawData)
        print('  raw covers VA', hex(va), '..', hex(va+s.SizeOfRawData), '=> 0xa8eb40 in raw?', va<=0xa8eb40<va+s.SizeOfRawData)
chk('file_size', True, str(len(data)))
# search little-endian occurrences of key globals across initialized sections
targets={0xa8eb40:'base',0xa8eb7c:'+0x3c',0xa8ed6b:'a8ed6b',0xa8eb84:'+0x44',0xa8eb88:'+0x48',0xa8eb50:'+0x10',0xa8eb60:'+0x20'}
for t,lab in targets.items():
    pat=struct.pack('<I',t)
    hits=[]
    start=0
    while True:
        i=data.find(pat,start)
        if i<0: break
        # map file offset to VA
        for s in pe.sections:
            if s.PointerToRawData<=i<s.PointerToRawData+s.SizeOfRawData:
                hits.append((hex(IB+s.VirtualAddress+(i-s.PointerToRawData)),s.Name.decode().strip('\x00')))
                break
        else:
            hits.append((hex(i),'?'))
        start=i+1
    print('ptr-scan',hex(t),lab,'count',len(hits),hits[:12])
print('TOTAL',ok+bad,'PASS',ok,'FAIL',bad)
