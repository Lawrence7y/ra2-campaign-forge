import re,sys
lines=open('_r265/work_A/full_text.asm').readlines()
def dump(lo,hi,title):
    print('\n===== %s %08x..%08x ====='%(title,lo,hi))
    for ln in lines:
        m=re.match(r'^\s*([0-9a-fA-F]+):',ln)
        if m and lo<=int(m.group(1),16)<hi: print(ln.rstrip())
for lo,hi,t in [(0x401000,0x4010a0,'0x401000 ctor'),(0x407100,0x4072c0,'0x4071xx buffer family'),(0x4072c0,0x407500,'0x4072c0..0x407500 list family'),(0x403ed0,0x404300,'0x403ed0 init + head refs'),(0x404300,0x404700,'0x4043xx refs'),(0x404df0,0x4052d0,'0x404d..0x4052 refs'),(0x405780,0x405890,'0x4057.. refs'),(0x405b00,0x406180,'0x405b..0x4061 refs'),(0x406300,0x406900,'0x4063..0x4069 refs')]:
    dump(lo,hi,t)
# function boundary list for 0x403000-0x408000: after ret -> next instruction (approx)
print('\n===== RET-BOUNDARY CANDIDATES in 0x403000..0x408000 =====')
prev=None
for ln in lines:
    m=re.match(r'^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2} )+)\s*(.*)$',ln)
    if not m: continue
    va=int(m.group(1),16); txt=m.group(3).strip(); mnem=txt.split(None,1)[0] if txt else ''
    if mnem.startswith('ret') and 0x403000<=va<0x408000:
        print('%08x %s'%(va,txt))
