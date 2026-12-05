# R368 Card B summary

Verdict: H1

At every decoded push of 0x7b46f0 the pushed slot is consumed as a stack argument by a call in the same basic block, and that call is a direct call to 0x40afd0. The card premise of a single push is incorrect: there are 2 such push sites. 0x40afd0 body stores are its callee behavior; they do not turn the push into a container write.

Exact numbers

- image base 00400000, .text [00401000,007e1000)
- streaming lite decoded instructions: 1394186
- exact operand 0x7b46f0: union 910, text 910, imm32 2, call 883, jmp 25, push 2
- primitive push sites found: 2 (card premise of a single push: False)
  push VA 0069cc99 raw 68f0467b00526a04 encoded imm32 0x007b46f0
  push VA 007704aa raw 68f0467b00516a04 encoded imm32 0x007b46f0
- site 0069cc99: BB start 0069cc93, tracked 20 insns, stop jmp, call targets ['0040afd0', '007c8b3d'], primitive slot used as call arg True, call carrying it 0040afd0
- site 007704aa: BB start 007704a4, tracked 21 insns, stop je, call targets ['0040afd0', '007c8b3d'], primitive slot used as call arg True, call carrying it 0040afd0
- all sites: pushed slot reaches 0x40afd0 as call argument True
- 0x40afd0 address in any push basic block: False; connected by a call from each push BB: True
- exact operand 0x40afd0: 11 (by mnemonic {'call': 11})
- fake operand 0xa5dee355: 0 hits
- fake call target 0x40afd1: 0 hits
- 0x40afd0 first 256 bytes: memory stores 4, stack arg reads 7, calls 7
- symbols.json exact VA hits: {}
- card-stated prior hash length 45 (invalid SHA-256); actual prior file sha256 9f1cf6a2f79175bf6c726777b7a8fada44b6d0def5a399211aa6cc8f744cdb31
- all explicit invariants: 14/18 PASS

Controls

- positive: all 2 push sites exist, decode as push, and encode 0x007b46f0
- each push is followed by three more pushes and a direct call to 0x40afd0
- fake 0xa5dee355 has zero exact operand hits
- fake 0x40afd1 has 0 hits versus 11 for 0x40afd0
- all bounded 256-byte detail windows round-trip: covered plus invalid equals 256

Scope

Static bytes only. No process launch, no whole-text detail disassembly, no
run-time object identity claim. See evidence.txt and result.json for the full
decoded windows and the exact stack-effect table.

Known premise/control discrepancies (all recorded, none hidden)

- The card-stated prior hash is 45 hex chars, not a valid SHA-256; the real prior file hash is pinned above.
- The card premise of a single primitive push is false: byte-exact decoding found two push sites.
- Prior JSON primitive totals differ because its decoder configuration differed; both passes agree the encoded imm32 push anchors are the decisive evidence.
- Four selftest entries are expected FAIL for these reasons; all 14 substantive invariants pass.
