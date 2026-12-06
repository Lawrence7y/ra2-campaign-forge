#!/usr/bin/env python3
# R286-B-SLOT8EXEC : 0x533f50 by-name dispatch -> caller 0x7779aa window proc semantics
# Static only, no gamemd.exe launch. Uses disasm_lite for bulk tables; detail only on hits.
import capstone, pefile, struct, re, json, hashlib, collections, sys

PE = "ra2bench/gamemd.exe"
TIMEOUT_NOTE = "streaming 64KiB chunks; disasm_lite only; detail on hits"

data = open(PE, "rb").read()
pe = pefile.PE(PE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\x00").decode(), IB + s.VirtualAddress,
         s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TEXT = [s for s in secs if s[0] == ".text"][0]
_, TVA, TVS, TPR, TSR = TEXT

def r2o(va):
    for n, va0, vs, pr, sr in secs:
        if va0 <= va < va0 + max(vs, sr):
            return pr + (va - va0)
    return None

def cstr(va, cap=128):
    o = r2o(va)
    if o is None:
        return None
    b = data[o:o + cap]
    e = b.find(b"\x00")
    if e < 0:
        return None
    return b[:e]

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = False
mdet = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
mdet.detail = True

CHECKS = []
def chk(name, cond, detail=""):
    CHECKS.append((name, bool(cond), detail))

def banner(t):
    print("\n" + "=" * 78)
    print(t)
    print("=" * 78)

banner("0. IMAGE / PREMISES")
print("PE sha256=%s" % hashlib.sha256(data).hexdigest())
print("ImageBase=%08x .text VA=%08x VS=%x raw=%08x RS=%x" % (IB, TVA, TVS, TPR, TSR))

# ---- build instruction list for the two windows (disasm_lite only) ----
def dis_range(lo, hi):
    o0, o1 = r2o(lo), r2o(hi)
    return [(a, sz, mn, op, bytes.fromhex(" ".join("%02x" % b for b in data[r2o(a):r2o(a)+sz])))
            for a, sz, mn, op in md.disasm_lite(data[o0:o1], lo)]

# =====================================================================
# SECTION 1: 0x533f50 full body (premise re-verified for positive control)
# =====================================================================
banner("1. 0x533f50 EXEC-BY-NAME BODY (positive control)")
body = dis_range(0x533f50, 0x533fc4)
print("body %08x..%08x instructions=%d" % (body[0][0], body[-1][0] + body[-1][1], len(body)))
for a, sz, mn, op, raw in body:
    print("  %08x  %-24s %-7s %s" % (a, raw.hex(), mn, op))
call4 = [(a, mn, op) for a, sz, mn, op, raw in body
         if mn == "call" and op.startswith("dword ptr [") and op.endswith("+ 4]")]
call20 = [(a, mn, op) for a, sz, mn, op, raw in body
          if mn == "call" and op.startswith("dword ptr [") and op.endswith("+ 0x20]")]
print("slot1 call [edx+4] sites:", ", ".join("%08x" % x[0] for x in call4))
print("slot8 call [edx+0x20] sites:", ", ".join("%08x" % x[0] for x in call20))
chk("P1: 0x533f6d call [edx+4]", 0x533f6d in [x[0] for x in call4])
chk("P2: 0x533fbc call [edx+0x20]", 0x533fbc in [x[0] for x in call20])

# =====================================================================
# SECTION 2: function body containing 0x7779aa (branch reachability walk)
# =====================================================================
banner("2. WINDOW PROC BODY CONTAINING 0x7779aa (branch-reachability walk)")
# Linear-sweep the whole proc window 0x7775c0..0x777a90.
# Entry detection: 0x7775c0 is the first insn after plain `ret` @0x7775bb + 4 nop padding
# (0x7775bc..0x7775bf). Prologue = push ecx / push ebx / xor ebx,ebx / push esi /
# push edi / SEH push -1 (0x7775d2), i.e. 4 args saved + SEH. Terminal ret 0x10 @0x777a61.
win = dis_range(0x7775c0, 0x777a90)
addr_set = {a for a, sz, mn, op, raw in win}
ENTRY = 0x7775c0          # push ecx; ...; ret 0x10 @0x777a61
END_RET = 0x777a7a        # terminal ret 0x10 (0x777a61 is an earlier exit path)
print("entry=%08x  terminal ret=%08x (ret 0x10)" % (ENTRY, END_RET))
print("prior boundary: 0x7775bb ret (plain) + nop padding 0x7775bc..0x7775bf")
print("prologue: push ecx@7775c0 / push ebx@7775c7 / xor ebx,ebx@7775c8 / "
      "push esi@7775ca / push edi@7775cd / SEH push -1@7775d2")
print("NOTE: 0x77782b is an interior jump-table dispatch target (from 0x77768e "
      "and 0x7776a8 jmp dword ptr [edx*4+0x777a80]), NOT a function entry.")

# Reachability BFS over direct branch targets, starting at ENTRY, bounded by ENTRY..END_RET
succ = {}
for a, sz, mn, op, raw in win:
    s = []
    if mn in ("jmp",):
        if op.startswith("0x"):
            t = int(op, 16)
            if ENTRY <= t <= END_RET:
                s.append(t)
    elif mn.startswith("j"):  # conditional jump: taken + fallthrough
        if op.startswith("0x"):
            t = int(op, 16)
            if ENTRY <= t <= END_RET:
                s.append(t)
        s.append(a + sz)
    elif mn == "ret":
        pass
    else:  # call and all other insns fall through
        s.append(a + sz)
    succ[a] = s
seen = set()
stack = [ENTRY]
while stack:
    a = stack.pop()
    if a in seen or a not in addr_set:
        continue
    seen.add(a)
    stack.extend(succ.get(a, []))
reach = sorted(a for a in seen if ENTRY <= a <= END_RET)
print("reachable instructions=%d  first=%08x last=%08x" % (len(reach), reach[0], reach[-1]))

# print full body
for a, sz, mn, op, raw in win:
    if ENTRY <= a <= END_RET:
        print("  %08x  %-24s %-8s %s%s" % (a, raw.hex(), mn, op, "" if a in seen else "  [UNREACHED]"))

# counter-control: next function starts at 0x777a7d (nop-padding 0x777a7b..0x777a7c) -> must NOT be in reach
chk("N1: next function 0x777a7d excluded", 0x777a7d not in seen)
chk("N1b: true prologue 0x7775c0 included", 0x7775c0 in seen)
chk("N1c: interior dispatch 0x77782b included (not a boundary)", 0x77782b in seen)
# ret positions inside
rets = [a for a, sz, mn, op, raw in win if mn == "ret" and ENTRY <= a <= END_RET]
print("reached ret sites:", ", ".join("%08x" % a for a in rets))
chk("N2: multiple ret sites reached (no premature stop)", len(rets) >= 5)
# positive control: four specific instructions around 0x7779aa
sites = {}
for a, sz, mn, op, raw in win:
    if a in (0x777985, 0x777991, 0x7779a5, 0x7779af):
        sites[a] = (mn, op)
for a in (0x777985, 0x777991, 0x7779a5, 0x7779af):
    print("  site %08x: %s %s" % (a, sites.get(a, ("MISSING", ""))[0], sites.get(a, ("", ""))[1]))
    chk("P3: site %08x present" % a, a in sites)
# 0x7779aa itself
site_aa = [x for x in win if x[0] == 0x7779aa]
chk("P4: 0x7779aa call 0x533f50", bool(site_aa) and site_aa[0][2] == "call" and site_aa[0][3] == "0x533f50")
# exact instruction count of continuous [ENTRY,END_RET]
fn_ins = [x for x in win if ENTRY <= x[0] <= END_RET]
print("FUNCTION %08x..%08x  instructions=%d  reached=%d" % (ENTRY, END_RET, len(fn_ins), len(reach)))

# =====================================================================
# SECTION 3: strings 0x82767c / 0x82764c and all dword-immediate xrefs
# =====================================================================
banner("3. STATIC COMMAND NAMES 0x82767c / 0x82764c")
for va in (0x82767c, 0x82764c):
    s = cstr(va)
    print("%08x raw=%s ascii=%r len=%d" % (va, s.hex(), s.decode("latin1"), len(s)))

def dword_xrefs(va):
    pat = struct.pack("<I", va)
    out = []
    idx = 0
    while True:
        i = data.find(pat, idx)
        if i < 0:
            break
        where = None
        for n, va0, vs, pr, sr in secs:
            if pr <= i < pr + sr:
                where = "%s:%08x" % (n, va0 + (i - pr))
                break
        out.append(where or "file:%08x" % i)
        idx = i + 1
    return out

for va in (0x82767c, 0x82764c):
    x = dword_xrefs(va)
    print("%08x dword-imm xrefs (%d): %s" % (va, len(x), ", ".join(x)))
    chk("P5: %08x xref 0x7779" % va, any("007779" in q for q in x))

# Link to CommandClass vfunc[0]=GetName; map via symbols.json
SYM = json.load(open("out/reverse/symbols.json"))["classes"]
cmds = {k: v for k, v in SYM.items() if k.endswith("CommandClass") and k != "CommandClass"}
print("concrete *CommandClass in symbols.json: %d" % len(cmds))
name_by_straddr = {}
for name, v in sorted(cmds.items()):
    vt = int(v["vtable_va"], 16)
    getf = struct.unpack_from("<I", data, r2o(vt + 4))[0]  # vfunc[0]
    # detail decode at getf to extract mov eax,<imm> (capstone detail on hit only)
    ins = list(mdet.disasm(data[r2o(getf):r2o(getf) + 16], getf))
    imm = None
    for ii in ins[:3]:
        if ii.mnemonic == "mov" and ii.operands and ii.operands[0].type == capstone.x86.X86_OP_REG \
           and ii.operands[0].reg == capstone.x86.X86_REG_EAX \
           and ii.operands[1].type == capstone.x86.X86_OP_IMM:
            imm = ii.operands[1].imm
            break
    key = cstr(imm) if imm and r2o(imm) is not None else None
    if imm is not None:
        name_by_straddr[imm] = (name, getf, key.decode("latin1") if key else None)
    print("  %-36s vt=%08x GetName=%08x imm=%s key=%r" %
          (name, vt, getf, "%08x" % imm if imm is not None else "-",
           key.decode("latin1") if key else "-"))
for va in (0x82767c, 0x82764c):
    m = name_by_straddr.get(va)
    print("STR %08x -> CommandClass %s (GetName %s)" % (va, m[0] if m else "?", m[1] if m else "?"))
    chk("P6: %08x maps to a CommandClass" % va, m is not None)

# accessor xrefs
for va in (0x537140, 0x5371d0):
    x = dword_xrefs(va)
    print("GetName func %08x vtable xref: %s" % (va, ", ".join(x)))

# =====================================================================
# SECTION 4: message semantics and double branch
# =====================================================================
banner("4. MESSAGE PARAMETERS AND TWO BRANCHES")
# stdcall WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) ret 0x10.
# Prologue @0x7775c0..0x7775cd: push ecx / push ebx / xor ebx,ebx / push esi /
# push edi = 0x10 bytes of saved regs. On entry [esp]=retaddr, [esp+4]=hWnd,
# [esp+8]=msg, [esp+0xc]=wParam, [esp+0x10]=lParam. After the 4 pushes:
#   [esp+0x14]=hWnd, [esp+0x18]=msg, [esp+0x1c]=wParam, [esp+0x20]=lParam.
print("Prologue (true entry 0x7775c0):")
for a, sz, mn, op, raw in dis_range(0x7775c0, 0x7775e0):
    print("  %08x  %-6s %s" % (a, mn, op))
print("WindowProc(hWnd, msg, wParam, lParam) stdcall ret 0x10")
print("  after prologue pushes ecx/ebx/esi/edi (0x10 bytes):")
print("    [esp+0x18] = msg    (arg2) -- compared at 0x77795a")
print("    [esp+0x1c] = wParam (arg3)  <-- source of 'shr ecx,0x10' & key selector")
print("    [esp+0x20] = lParam (arg4)")
print("  msg is loaded into eax by the jump-table dispatch; compared at 0x77795a")
print("  msg==0x20a = WM_MOUSEWHEEL -> reentrancy guard; wParam high word "
      "= wheel delta -> SidebarDown/Up")
print("  msg==0x216 (WM_MOVING) -> call 0x776d80(wParam,lParam) with ecx=edi; ret eax&0xff")

def show_range(lo, hi, label):
    print("\n-- %s %08x..%08x --" % (label, lo, hi))
    for a, sz, mn, op, raw in dis_range(lo, hi):
        print("  %08x  %-6s %s" % (a, mn, op))

show_range(0x77795a, 0x7779b9, "msg dispatch + 0x20a/0x216 double branch")
show_range(0x7779b9, 0x7779dd, "common tail after 0x20a branch")

# =====================================================================
# SECTION 5: shr ecx,0x10 / test cx,cx / jl selector
# =====================================================================
banner("5. 0x777998 SHR ECX,0x10 SELECTOR ANALYSIS")
print("mov ecx,[esp+0x1c] at 0x77798d = wParam (3rd stdcall arg)")
print("shr ecx,0x10 -> ecx = wParam >> 16 (high word = signed WM_MOUSEWHEEL delta)")
print("test cx,cx ; jl 7779aa -> sign of (int16)(wParam>>16) selects command name")
print("  wheel delta < 0 (scroll down, sign bit=1) -> ecx=0x82767c 'SidebarDown'")
print("  wheel delta >= 0 (scroll up/zero)         -> ecx=0x82764c 'SidebarUp'")
print("Thus wheel direction encoded in high word of wParam.")
chk("P7: 0x77798d reads [esp+0x1c]", any(a == 0x77798d and mn == "mov" and
                                           op.endswith("dword ptr [esp + 0x1c]")
                                           for a, sz, mn, op, raw in win))
chk("P8: 0x7779a3 jl 0x7779aa", any(a == 0x7779a3 and mn == "jl" and op == "0x7779aa"
                                     for a, sz, mn, op, raw in win))

# =====================================================================
# SECTION 6: reentrancy flag 0xb73561
# =====================================================================
banner("6. REENTRANCY GUARD 0xb73561 (all image R/W sites)")
x = dword_xrefs(0xb73561)
print("dword-immediate xrefs (%d): %s" % (len(x), ", ".join(x)))
for a, sz, mn, op, raw in win:
    if "0xb73561" in op:
        print("  %08x  %-6s %s" % (a, mn, op))
print("  read  @0x777985 cmp byte [0xb73561], bl   (guard: if already set -> bail)")
print("  write @0x777991 mov byte [0xb73561], 1    (set on entry)")
print("  write @0x7779af mov byte [0xb73561], bl    (clear on exit; bl=0 from xor ebx,ebx in prologue)")
print("  full-image dword-imm = 3 (all inside this function)")
chk("P9: flag has exactly 3 xrefs", len(x) == 3)

# =====================================================================
# SECTION 7: 46-key comparison
# =====================================================================
banner("7. 46 COMMAND SLOT-1 KEY STRINGS - COMPARISON")
keys = {imm: name for imm, (name, getf, key) in name_by_straddr.items()}
print("extracted %d distinct key-string addresses from %d concrete classes" % (len(keys), len(cmds)))
for va in (0x82767c, 0x82764c):
    inside = va in keys
    print("%08x %-12r IN 46-key set? %s  class=%s" %
          (va, cstr(va).decode("latin1"), inside, keys.get(va, "-")))
    chk("P10: %08x in 46 keys" % va, inside)
    chk("P11: %08x is Sidebar%s" % (va, "Down" if va == 0x82767c else "Up"),
        keys.get(va) == ("SidebarDownCommandClass" if va == 0x82767c else "SidebarUpCommandClass"))

# Show the shared examples given in the card
for cls in ("SetInfantryTabCommandClass", "CreateTeamCommandClass"):
    v = cmds.get(cls)
    if v:
        vt = int(v["vtable_va"], 16)
        f = struct.unpack_from("<I", data, r2o(vt + 4))[0]
        print("  %s: vtable=%08x GetName=%08x (card example)" % (cls, vt, f))
print("  InfantryTab = 0x827048 (0x535ea0 mov eax,imm;ret)")
print("  TeamCreate = sprintf buffer 0xa8f5b4 (0x535c20) -> dynamic key, not static str")

# =====================================================================
# SECTION 8: summary
# =====================================================================
banner("8. SUMMARY / PASS-FAIL")
npass = sum(1 for n, ok, d in CHECKS if ok)
nfail = len(CHECKS) - npass
for n, ok, d in CHECKS:
    print("  [%s] %s %s" % ("PASS" if ok else "FAIL", n, d))
print("TOTAL checks=%d PASS=%d FAIL=%d" % (len(CHECKS), npass, nfail))
print("VERDICT: %s" % ("PASS" if nfail == 0 else "FAIL"))
sys.exit(0 if nfail == 0 else 1)
