# R366 lead correction on Card B helper counts

Card B verdict H1 is accepted. The core reproducible facts independently recomputed by the lead are: 792 exact references to 0x7b46f0 (call 766, jmp 25, push 1), 24 thin E9 thunks, 24 distinct global ecx bases, and 24 push-immediate address sites to those thunks.

The card report says helper 0x7c978a is called 51 times in the common sequence push thunk; call 0x7c978a; pop ecx; ret. Lead recomputation confirms that 51 is a raw per-caller-window occurrence count with overlapping windows. The number of unique calls to 0x7c978a inside the 24 caller windows is 27. A full independent capstone disasm_lite scan of .text finds 16 strict push thunk; call 0x7c978a; pop ecx; ret sequences. 45 such strict sequences exist globally if the pushed value is not restricted to one of the 24 thunk addresses. The 51 figure is therefore not a unique-site count and must not be quoted as such.

The H1 classification still holds because all 24 thunks feed the same helper 0x7c978a through push-immediate argument passing and the byte-exact caller sites are located. Lead recompute: _r366/lead/lead_recompute_cardB.txt 44/44 PASS.
