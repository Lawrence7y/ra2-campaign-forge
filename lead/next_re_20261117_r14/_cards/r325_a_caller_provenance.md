# R325 Card A static caller provenance for global count readers

Task ID: r325_a_caller_provenance
Role: executor
Provider: magpie-anthropic
Model: work/cn:hy4flash-free
Requested framework turns: 80

Question Q1: in the decoded static corpus, do any direct callers of the three strict ret-window owners that read global 0x87cba4 contain a decoded write to the same global, either exact or through a register-indirect address that inherits the owner record base? The three exact reader rows are 0x7d48de, 0x7d4b96 and 0x7d5a32. Decide between H1 (no caller-body decoded write reaches the count slot) and H2 (at least one decoded caller-body write exists and is bounded to the record base).

Required raw corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv. Expected sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e. Expected row count 1392706. Read the TSV once in a streaming pass. Do not use Capstone detail mode on a whole section.

Owner rule: an owner window starts on the row after the nearest preceding decoded ret row and ends at the nearest following decoded ret row in address order. Preserve the prior R324 windows and report their exact starts and ends. Caller rule: find direct call instructions whose immediate target equals an owner window start, or equals an exact instruction address inside that owner window only if the target is the first row of a strict owner. Report each call address, call bytes, call mnemonic, operands, and owner id.

Caller body rule: for every caller, find the nearest preceding decoded ret and nearest following decoded ret, then scan that caller window. Within each caller window report counts and exact rows for (1) exact-token references to 0x87cb98, 0x87cb9c, 0x87cba0 and 0x87cba4, (2) writes whose destination operand is an exact global address, (3) every decoded write to a memory operand of the form [reg plus displacement] or [reg], (4) every decoded mov, lea or arithmetic write that establishes a register from one of the four exact global addresses, and (5) follow-up uses of that established register inside the same caller window. Classify writes conservatively: treat destination operands of mov, movzx, movsx, movsxd, add, sub, adc, sbb, and, or, xor, inc, dec, neg, not, shl, shr, sar, rol, ror, xchg, pop, imul, bts, btr and btc as writes. Treat lea as address-only. Treat calls as may-clobber boundaries for register lifetime but still report decoded instructions.

Control requirements: include one command that computes corpus hash, row count, all owner windows, caller rows, caller-window reference counts, and positive and negative controls. Positive control addresses 0x7d48de, 0x7d4b96 and 0x7d5a32 must appear as exact reader rows in their expected owner windows. Negative control tokens 0x87cb99, 0x87cb9d, 0x87cba1, 0x87cba3 and 0x87cba5 must have zero exact-token operand hits. Add a fake-row guard that fails if any reported row address is not present in the corpus stream.

Deliverables in /home/t628/projects/ra2-campaign-forge/_r325/a/: evidence.py, result.txt and SUMMARY_A.md. The script must be self-contained, deterministic, bounded-memory, and write all three outputs. The summary must state Q1 verdict H1 or H2, exact owner windows, exact caller rows, caller-window counts, all relevant instruction rows with bytes, and the positive and negative control result. Do not infer runtime values. Do not edit gate files, FACT_INDEX, four-piece files or historical artifacts. Do not launch gamemd.exe. All output files must be LF-only and contain zero backtick characters. Finish with one final verification command checking file existence, sha256, line counts, CR count and backtick count, then report the task id, framework turns used and elapsed minutes.
