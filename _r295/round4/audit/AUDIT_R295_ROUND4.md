# R295 Round4 Cross-Family Audit (deepseek family, read-only)

Scope: recompute every claim of card A and card B from the PE and the corpus. No writes to invariant files.

Inputs: PE ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; corpus _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e lines 1392706.

## Claim verdicts

| claim | verdict | measured |
|---|---|---|
| A1 | PASS | hashes match, 1392706 lines, six files exist, zero CR bytes in all six |
| A2 | PASS | 6 corpus-wide E8 calls to 0x5d7590 at 0x005d7d5a 0x005d7d86 0x005d7db2 0x005d7dde 0x005d7e0a 0x005d7e36 |
| A3 | PASS | label-range pushes 0x00830c00 0x00830bf4 0x00830bec 0x00830be4 0x00830bd8 0x00830bcc; 0x830bf0 is byte 4 of the Siege run at 0x830bec, string value e; one further push 0x5d5b20 sits in the wide window but outside all six triple windows |
| A4 | PASS | vtable immediates 0x007eeebc 0x007eeeb0 0x007eeea4 0x007eee98 0x007eee8c 0x007eee80; slot0 and slot1 six distinct each; every window holds three distinct dwords |
| B1 | PASS | literal deltas 0xc 0x8 0x8 0xc 0xc; vtable deltas 0xc 0xc 0xc 0xc 0xc; card A and card B sequences identical |
| B2 | PASS | window counts 6/6/6, triples identical across corpus, card A and card B |
| B3 | REFUTED | cardB.txt ends DONE, cardA.txt does not: its last line is STDOUT_SHA256 and it carries no DONE token anywhere. Both texts do carry a verdict and both summaries are nonempty LF only. |
| C1 | PASS (strict) | 0x12345670 corpus rows 0; 0x12345678 PE bytes 0, operand refs 0; 0x7eeec0 operand refs corpus-wide 0, at the six store VAs 0 |

## Notes

- A1: PE sha256, corpus sha256 and the 1392706 line count all reproduce. All six deliverables are ASCII or UTF-8 with zero CR bytes and a trailing LF.
- A2: the six call VAs are the only E8 edges to 0x5d7590 in the whole corpus, and all six fall inside 0x5d7ce0..0x5d7e49. No indirect call or jmp to 0x5d7590 exists in the window.
- A3: push literals in the label range descend 0x830c00, 0x830bf4, 0x830bec, 0x830be4, 0x830bd8, 0x830bcc and each is the first byte of a NUL terminated string. 0x830bf0 decodes to the single character e and its run start is 0x830bec, so it is an interior byte of Siege and is not one of the six pushed literals. The wide window 0x5d7ce0..0x5d7e49 also contains one unrelated push 0x5d5b20 at 0x5d7d0d, which lies outside all six 12-row triple windows and outside the label range; both cards scope their push count to the label range, so this does not affect their numbers but the window is not push-free.
- A4: the six vtable immediates match exactly; slot0 and slot1 sequences match exactly and are six distinct each; every vtable window holds three pairwise distinct dwords, so the alias question is answerable from the data.
- B1: card A table PUSH_LITERAL and MOV_IMM columns and card B B2 and B3 sequences are byte-identical to each other and to the recomputation. Deltas 12, 8, 8, 12, 12 and 12, 12, 12, 12, 12 reproduce.
- B2: 0x7b4630, 0x5d7590, 0x7b46f0 each have exactly six E8 sites inside the window; the VA triples agree across corpus, card A and card B.
- B3: REFUTED on the DONE half of the claim. cardB.txt last line is DONE and SUMMARY_B.md ends DONE. cardA.txt does not: its last line is STDOUT_SHA256 <hash> and the token DONE appears nowhere in cardA.txt or SUMMARY_A.md. The verdict half holds: cardA.txt has VERDICT H2 and SUMMARY_A.md has Verdict: H2; cardB.txt has B7 VERDICT H1 and SUMMARY_B.md has Verdict: H1. Both summaries are nonempty and LF only.
- Footer hash chain: cardA.txt STDOUT_SHA256 recomputes to its declared value 7f480291ebc0675085fa11a33f56ed98ef4cdafcddf36293440f3ff5cb61c00a over all bytes before the footer line. cardB.txt SHA256_SCRIPT equals the current cardB.py sha256 and SHA256_STDOUT recomputes over the file prefix before the SHA256_SCRIPT line.
- C1: see the C1 block. Strict reading checks all corpus references, not only the body window.

## Minimal reproducible commands

Run each line from the repository root.

    sha256sum ra2bench/gamemd.exe _r281_lead/insn.tsv
    wc -l _r281_lead/insn.tsv
    rg -n 'call\t0x5d7590$' _r281_lead/insn.tsv
    rg -c 'call\t0x5d7590$' _r281_lead/insn.tsv
    rg -n 'call\t0x7b4630$' _r281_lead/insn.tsv | awk -F: '$1>665900 && $1<666100'
    rg -n 'call\t0x7b46f0$' _r281_lead/insn.tsv | awk -F: '$1>665900 && $1<666100'
    rg -n 'push\t0x830(c00|bf4|bec|be4|bd8|bcc)$' _r281_lead/insn.tsv
    rg -n 'mov\tdword ptr \[esp \+ 0x[0-9a-f]+\], 0x7eee(bc|b0|a4|98|8c|80)$' _r281_lead/insn.tsv
    rg -c '^12345670\t' _r281_lead/insn.tsv || echo 0
    rg -c '0x7eeec0' _r281_lead/insn.tsv || echo 0
    rg -c 'DONE' _r295/round4/a/cardA.txt _r295/round4/b/cardB.txt
    python3 -c "import pefile,sys;p=pefile.PE('ra2bench/gamemd.exe',fast_load=True);o=p.get_offset_from_rva(0x7eeebc-0x400000);print(p.__data__[o:o+12].hex())"
    python3 _r295/round4/audit/audit.py

Full evidence with corpus line numbers and PE offsets: _r295/round4/audit/audit.txt.

DONE
