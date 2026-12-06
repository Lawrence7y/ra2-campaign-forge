#!/usr/bin/env python3
# R282 pre-flight: streaming scan of .text for indirect virtual calls `call [reg]`
# preceded by a load `mov reg,[base+disp]` in a small window (window=4).
# Purpose: decide whether "who calls the INoticeSink/INoticeSource slot" is statically tractable.
import sys, os, struct, collections
sys.path.insert(0, '_r279')
from common import B, sec_of
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_REG

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
base, off = 0x401000, sec_of(0x401000)[1]
CH = 0x8000
regs = {v: md.reg_name(v) for v in range(1, 140)}
cands = collections.Counter()   # (disp, slot?) -> count
sites = []
total = 0
pos = 0
text = B[off:off + 0x3df38d]
while pos < len(text):
    chunk = text[pos:pos + CH]
    win = collections.deque(maxlen=5)
    for ins in md.disasm(chunk, base + pos):
        total += 1
        m = ins.mnemonic
        if m in ('call', 'jmp') and ins.operands and ins.operands[0].type == X86_OP_MEM:
            mem = ins.operands[0].mem
            if mem.base != 0 and mem.index == 0 and mem.disp != 0:
                # look back in window for a load of that base reg from memory
                src = None
                for p in reversed(win):
                    if (p.mnemonic == 'mov' and len(p.operands) == 2
                            and p.operands[0].type == X86_OP_REG
                            and p.reg_name(p.operands[0].reg) == ins.reg_name(mem.base)
                            and p.operands[1].type == X86_OP_MEM):
                        src = p
                        break
                if src is not None:
                    sm = src.operands[1].mem
                    sites.append((ins.address, m, ins.bytes.hex(), mem.disp,
                                  src.address, src.operands[1].mem.base, sm.disp,
                                  src.bytes.hex(), ins.reg_name(mem.base)))
        win.append(ins)
    pos += CH
    del chunk
print('TOTAL_INSNS %d' % total)
print('SITES_WITH_LOAD_IN_WINDOW %d' % len(sites))
c = collections.Counter(s[3] for s in sites)
print('DISP_HISTO_TOP20', c.most_common(20))
for tgt in (8, 12, 0x5518):
    hit = [s for s in sites if s[3] == tgt]
    print('--- disp %s : %d sites' % (hex(tgt), len(hit)))
    for s in hit[:25]:
        print('   call@0x%x %s %s | load@0x%x [%s+0x%x] %s' % (s[0], s[1], s[2], s[4], s[5], s[6], s[7]))
