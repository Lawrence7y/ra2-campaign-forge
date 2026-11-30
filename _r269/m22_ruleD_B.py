import re,struct
d=open('ra2bench/gamemd.exe','rb').read()
lines=open('/tmp/r268_text.dis',encoding='utf-8',errors='replace').read().splitlines()
print("== Rule D: independent recompute of card B's five claims ==")
# 1) 0x87e8a8 site count and forms
mov=[l for l in lines if '$0x87e8a8,%ecx' in l]
other=[l for l in lines if '0x87e8a8' in l and '$0x87e8a8,%ecx' not in l]
print("B1 mov-to-ecx sites = %d"%len(mov))
print("B1 other occurrences of 0x87e8a8 = %d  %s"%(len(other),other[:4]))
# b) writes: destination operand = 0x87e8a8
w=[l for l in lines if re.search(r'^\s*[0-9a-f]+:\s+(mov|movl|movw|movb|fst|fstp|fstpl|add|sub|or|and)\b.*,0x87e8a8$',l)]
print("B2 direct-write (dest==0x87e8a8) = %d"%len(w))
disp=[l for l in lines if '0x87e8a8(' in l or '0x87e8ac(' in l]
print("B3 displacement-form 0x87e8a8( / 0x87e8ac( = %d"%len(disp))
# 2) 0x420120 / 0x420130
c120=[l for l in lines if re.search(r'call\s+0x420120\s*$',l)]
j130=[l for l in lines if re.search(r'jmp\s+0x420130\s*$',l)]
c130=[l for l in lines if re.search(r'call\s+0x420130\s*$',l)]
print("B4 call 0x420120 = %d ; jmp 0x420130 = %d ; call 0x420130 = %d"%(len(c120),len(j130),len(c130)))
# 3) 0x7c978a call sites and predecessor shape
idx={}
for i,l in enumerate(lines):
    m=re.match(r'^\s*([0-9a-f]+):',l)
    if m: idx[int(m.group(1),16)]=i
calls=[l for l in lines if re.search(r'call\s+0x7c978a\s*$',l)]
print("B5 call 0x7c978a = %d"%len(calls))
pushimm=0
for l in calls:
    va=int(re.match(r'^\s*([0-9a-f]+):',l).group(1),16)
    prev=lines[idx[va]-1]
    if re.search(r'push\s+\$0x[0-9a-f]+\s*$',prev): pushimm+=1
print("B6 preceded by push $imm = %d (%.3f of %d)"%(pushimm,pushimm/len(calls),len(calls)))
# 4) 0x87e8b8 bytes
def raw(va): return d[va-0x812000+0x412000:va-0x812000+0x412000+32]
print("B7 0x87e8b8 first 32B = "+raw(0x87e8b8).hex())
print("B8 0x87e8a8 first 12B = "+d[0x87e8a8-0x812000+0x412000:0x87e8a8-0x812000+0x412000+12].hex())
# 5) 0x7edf50 vptr write sites
vp=[l for l in lines if re.search(r'movl\s+\$0x7edf50,',l)]
print("B9 movl $0x7edf50, sites = %d -> %s"%(len(vp),[re.match(r'^\s*([0-9a-f]+):',l).group(1) for l in vp]))
# 6) N1 negative control 0x87e8a4
print("\n== N1 negative control recompute ==")
m4=[l for l in lines if '0x87e8a4' in l]
print("  0x87e8a4 occurrences = %d"%len(m4))
forms={}
for l in m4:
    m=re.search(r'(mov|movl|fst\w*|push|fld\w*|fmul\w*|fdiv\w*|add|sub|call|jmp|lea|test|cmp|inc|dec|or|and)\s',l)
    k=m.group(1) if m else '?'
    forms[k]=forms.get(k,0)+1
print("  form histogram: %s"%forms)
