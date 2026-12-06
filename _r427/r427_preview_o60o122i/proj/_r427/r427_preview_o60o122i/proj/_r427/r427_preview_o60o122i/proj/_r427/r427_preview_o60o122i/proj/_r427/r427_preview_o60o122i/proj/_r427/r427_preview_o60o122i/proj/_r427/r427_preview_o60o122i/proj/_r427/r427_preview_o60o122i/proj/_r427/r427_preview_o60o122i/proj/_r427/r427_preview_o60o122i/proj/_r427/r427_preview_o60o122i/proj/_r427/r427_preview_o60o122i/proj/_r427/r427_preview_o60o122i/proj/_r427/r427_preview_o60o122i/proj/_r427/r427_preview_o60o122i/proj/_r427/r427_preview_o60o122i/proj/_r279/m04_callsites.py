# R279 main: 4 direct call sites of 0x6d04f0 -> what argument is passed; plus slot53 0x6d02b0 identity
import n_util as U
res=[]
def chk(n,c,d=""):
    res.append((n,c)); print(("PASS " if c else "FAIL ")+n+(" | "+d if d else ""))
print("== A. 4 E8 call sites of 0x6d04f0: 14 instructions before/after ==")
for s in (0x52eb1f,0x561113,0x67e69f,0x684c88):
    print(f"\n--- site {s:#x} ---")
    for a,b,m,o in U.txt(s-0x28, 0x48):
        mark = " <<<CALL" if a==s else ""
        print(f"  {a:#08x} {b:<20s} {m} {o}{mark}")
print("\n== B. slot53 impl 0x6d02b0 ==")
ins=U.txt(0x6d02b0,0x120)
for a,b,m,o in ins:
    print(f"  {a:#08x} {b:<20s} {m} {o}")
    if m in ('ret','jmp') and a>0x6d02b0: break
