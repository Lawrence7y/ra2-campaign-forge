R323W AUDIT: independent read-only cross-check of card W_A and W_B

Role: audit. You have 50 turns; finish in one pass. Do NOT execute or modify the executor scripts. Read only the existing files under _r323/cardW_A/, _r323/cardW_B/ and the raw corpus _r281_lead/insn.tsv. Write one report to _r323/audit_w/AUDIT.md with sha256 of each audited file and one line per claim with verdict AGREE / DISAGREE / UNSUPPORTED plus a concrete pointer (file:line or TSV address) for each non-AGREE. Never launch gamemd.exe. No backtick characters in any file you write.

Verify these claims independently, sampling raw TSV rows with a single streaming command where possible and never opening whole .text with detail:
A1 card W_A reports total indirect call/jmp count 27347, with calls and jmps split summing to that total.
A2 card W_A reports zero sites whose nearest prior write loads raw literal 0x665fe8 or 0x66607d, and zero indirect rows containing those peers, and confirms the 0x556519 rep-prefixed call is included.
A3 card W_A reports zero indirect rows in the strict parent body 0x665647..0x667a26 that bind to either peer by literal or 0x7e4dd8 provenance.
A4 card W_B reports exactly 55 stores of immediate 0x7e4dd8 in the strict body, with 0x665ff9 disp 0x6cc and 0x66608e disp 0x734.
A5 card W_B reports the call-to-slot byte distance distribution and that both target stores 0x665ff9 and 0x66608e have a preceding 0x477be0 call within 12 rows with no intervening different such call. Separately verify from raw TSV that store 0x66713f is preceded by call 0x477db0 at 0x66713a and store 0x667162 is preceded by call 0x477db0 at 0x66715d; report whether W_B missed those two alternate-constructor sites when it searched only 0x477be0.
A6 all six W_A and W_B output files have zero CR bytes and zero backticks, and their reported positive/negative controls PASS.

Return a short final message with task id, actual turns used, verdict counts and output path.
