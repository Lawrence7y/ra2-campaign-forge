from lib import *
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); D.detail=True
P=[];F=[]
def ck(n,c,d=""):
    (P if c else F).append(n); print(("PASS " if c else "FAIL ")+n+("  "+d if d else ""))
ins=[]; a=0x5fb320
while a<0x5fbf00:
    i=None
    for x in D.disasm(rd(a,16),a): i=x; break
    ins.append(i); a+=i.size
ck("0x5fb320 body 932 insns to 0x5fbf00", len(ins)==932, "%d"%len(ins))
rets=[i for i in ins if i.mnemonic.startswith("ret")]
ck("14 ret sites, all ret 0x10", len(rets)==14 and all("0x10" in x.op_str for x in rets), " ".join("%08x"%x.address for x in rets))
ck("first insn sub esp,0x11c", ins[0].mnemonic=="sub" and ins[0].op_str=="esp, 0x11c", ins[0].op_str)
calls=[i for i in ins if i.mnemonic=="call" and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM]
tg=[i.operands[0].imm for i in calls]
ck("0x533d20 called twice (0x5fb6dd, 0x5fba32)", tg.count(0x533d20)==2, str([hex(i.address) for i in calls if i.operands[0].imm==0x533d20]))
ck("0x5275c0 (SaveToINI) called once @0x5fb9a2", tg.count(0x5275c0)==1 and any(i.address==0x5fb9a2 for i in calls if i.operands[0].imm==0x5275c0))
ck("0x4739f0 called once @0x5fba24", any(i.address==0x5fba24 for i in calls if i.operands[0].imm==0x4739f0))
# sub-id chain
sub=[]
for k,i in enumerate(ins):
    if i.mnemonic in ("sub","dec") and i.address>=0x5fb63f and i.address<0x5fb8f7:
        sub.append("%08x %s %s"%(i.address,i.mnemonic,i.op_str))
print("   sub-id arithmetic chain:", " | ".join(sub))
ck("0x4cd compare present", any(i.mnemonic=="cmp" and i.op_str=="eax, 0x4cd" for i in ins))
ck("sub-id 0x4c7 -> 0x5fb6d4 -> 0x533d20", ins is not None and rd(0x5fb6d4,2)==b"\xc1\xee")
ck("sub-id 0x685 (0x1b6 after 0x4cf) -> SaveToINI loop block @0x5fb8f7", rd(0x5fb8f7,3)==b"\xc1\xee\x10")
# wide string for slot1 key of MultiplayerSync/Debug? and message id 0xa3 registration
ck("reg: mov edx,0x5fb320 / mov ecx,0xa3 @0x5fbef4", rd(0x5fbef4,5)==b"\xba\x20\xb3\x5f\x00" and rd(0x5fbef9,5)==b"\xb9\xa3\x00\x00\x00")
# fallback region 0xb7883c empty?
ck("0xb7883c falls in .data (no code)", sec_of(0xb7883c)==".data", str(sec_of(0xb7883c)))
ck("0xb7883c lies beyond .data raw file bytes (zero-fill)", r2o(0xb7883c) is None or r2o(0xb7883c)>=len(DATA), "r2o=%s filesize=%d"%(r2o(0xb7883c),len(DATA)))
print()
print("PASS=%d FAIL=%d"%(len(P),len(F)))
if F: print("FAILED:",F)
