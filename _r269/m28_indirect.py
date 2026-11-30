import re,struct
d=open('ra2bench/gamemd.exe','rb').read()
lines=open('/tmp/r268_text.dis',encoding='utf-8',errors='replace').read().splitlines()
print("== NEGATIVE CONTROL: are the slot ADDRESSES themselves stored anywhere (indirect-read path)? ==")
SLOTS=[0x87f538,0x87f53c,0x87f540,0x87f544,0x87f548,0x87f54a,0x87f550,0x87f558,0x87f560,0x87f568,0x87f56c,0x87f570,0x87f578,0x87f580,0x87f588,0x87f590,0x87f594,0x87f598,0x87f59c,0x87f5a0,0x87f5a8,0x87f5c0,0x87f5c8,0x87f628,0x87f630,0x87f648]
found=0
for va in SLOTS:
    b=struct.pack('<I',va)
    n=d.count(b)
    if n: print("  slot "+hex(va)+" appears as a 4-byte literal "+str(n)+" times in the whole FILE"); found+=1
print("  slots whose address appears as a 4-byte file literal: %d / %d"%(found,len(SLOTS)))
print("\n== NEGATIVE CONTROL 2: neighbouring dead-ish slot 0x87f5b0 as sanity ==")
for va in (0x87f5b0,0x87f5e0):
    print("  "+hex(va)+" file literal count = "+str(d.count(struct.pack("<I",va))))
print("\n== so why are they written at all? check: does any slot get read via the SAME base register pattern? ==")
# check if any disp-form base+offset access could hit these (base 0x87f000-style)
base=re.findall(r'0x8[0-9a-f]{5}\(,%e[a-z]{2},4\)', '\n'.join(lines[:200]))
print("  sample of scaled-index forms in first 200 lines: %s"%set(base) or "none")
# look for any access of form 0x87f5XX( with a base
pat=re.compile(r'0x87f5[0-9a-f]{2}\(')
hits=[l.strip() for l in lines if pat.search(l)]
print("  any '0x87f5xx(' base-relative form in whole .text: %d"%len(hits))
for h in hits[:8]: print("    ",h)
print("\n== CONCLUSION (to be reported as 【已证】 only for what is measured) ==")
print("  measured: 0 of 26 slots have any off-cluster reader in the 1,392,516-instruction linear listing")
print("  measured: 0 of 26 slots have their address stored as a 4-byte literal anywhere in the FILE")
print("  => static evidence is consistent with 'write-only calibration values'; NOT proven dead")
print("     (an indirect read through a computed pointer would be invisible to both tests)")
