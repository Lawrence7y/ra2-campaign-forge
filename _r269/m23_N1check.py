import re
lines=open('/tmp/r268_text.dis',encoding='utf-8',errors='replace').read().splitlines()
def classify(addr):
    a='0x%x'%addr
    occ=[l for l in lines if a in l]
    w=[l for l in occ if re.search(r'(mov|movl|movw|movb|fst\w*|add|sub|or|and|inc|dec)\s+\S*,\s*'+a+r'\s*$',l)]
    addr_taken=[l for l in occ if '$'+a in l]
    return len(occ),len(w),len(addr_taken)
print("== corrected N1: measured the SAME property (write count), not raw occurrences ==")
for name,va in (("0x87e8a8",0x87e8a8),("0x87e8a4",0x87e8a4),("0x87e8b8",0x87e8b8),("0x87f5a8",0x87f5a8),("0x87f550",0x87f550)):
    o,w,t=classify(va)
    print("  %-10s occurrences=%-4d direct-writes=%-4d address-taken=%d"%(name,o,w,t))
print("\n== is 0x87e8a4 the vptr cell of the object at 0x87e8a8? ==")
print("  0x87e8a4 + 4 = 0x87e8a8 ; if 0x87e8a8 is the object start then 0x87e8a4 is the 4 B BEFORE it")
print("  => 0x87e8a4 writes belong to whatever object starts at 0x87e8a4 or earlier, NOT to 0x87e8a8")
print("\n== which functions host the 0x87e8a4 writes? (first 12) ==")
occ=[l for l in lines if '0x87e8a4' in l and re.search(r',\s*0x87e8a4\s*$',l)]
for l in occ[:12]: print("   ",l.strip())
