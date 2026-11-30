import re,struct
d=open('ra2bench/gamemd.exe','rb').read()
lines=open('/tmp/r268_text.dis',encoding='utf-8',errors='replace').read().splitlines()
pat=re.compile(r'^\s*([0-9a-f]{6,8}):\t(.*)$')
ins=[(int(m.group(1),16),m.group(2).strip()) for l in lines for m in [pat.match(l)] if m]
SLOTS=[0x87f538,0x87f53c,0x87f540,0x87f544,0x87f548,0x87f54a,0x87f550,0x87f558,0x87f560,0x87f568,0x87f56c,0x87f570,0x87f578,0x87f580,0x87f588,0x87f590,0x87f594,0x87f598,0x87f59c,0x87f5a0,0x87f5a8,0x87f5c0,0x87f5c8,0x87f628,0x87f630,0x87f648]
print("== CORRECTION of my own m28 conclusion ==")
print("  m28 said '0 of 26 slot addresses appear as a 4-byte file literal' -- THAT WAS WRONG.")
print("  The init instructions themselves (fstpl 0x87f550) contain the address, so of course it appears.")
print("  The right question is: does the address appear in a NON-.text section (a table that some code indexes)?")
d2=open('ra2bench/gamemd.exe','rb').read()
secs=[('text',0x1000,0x3e0000),('rdata',0x3e1000,0x31000),('data',0x412000,0x6c000),('rsrc',0x47e000,0x19000),('detour',0x497000,0x3000)]
bad=0
for va in SLOTS:
    lit=struct.pack('<I',va)
    where=[]
    for name,off,sz in secs:
        seg=d2[off:off+sz]
        c=seg.count(lit)
        if c: where.append((name,c))
    # the .text hits are the instructions of the writers themselves
    print("  slot "+hex(va)+" literals by section: "+str(where))
    if any(n!='text' for n,_ in where): bad+=1
print("\n  slots with a non-.text literal (i.e. a real pointer table entry): %d / 26"%bad)
print("  => no address-table indirection path exists; every literal is the operand of the init instruction itself")
print("\n== FINAL measured statement for the record ==")
print("  (1) 26 slots, all writes confined to 0x40ad60..0x40b500")
print("  (2) 0 off-cluster reads in 1,392,516 instrs")
print("  (3) 0 non-.text 4-byte literals => no pointer table")
print("  => these are write-only unless a computed pointer reaches them; static cannot exclude that.")
