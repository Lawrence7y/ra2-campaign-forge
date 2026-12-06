# R329 independent audit result

Task ID: r329_audit. Auditor recomputed all facts from corpus and PE anchors with one bounded script; no executor prose trusted, no gamemd.exe launch, no gate/FACT_INDEX edits.

## Recomputed controls

Corpus and PE hashes match expected. Row count 1392706 (match True). Parse failures 0. All six positive exact rows match. All six fake addresses absent. Three negative tokens have zero exact operand-token hits.

Strict ret windows recomputed for all six anchors; unique prev/next ret for each count reader. All 0x50 rows in the two family windows and the three count-reader windows are enumerated in result.txt. No count-versus-0x50 compare exists in any of the three count-reader windows.

Exact roles: 0x7d48e4 mov edx,[esi+0x50] loads field; 0x7d48ed lea ecx,[edx+ecx*4] consumes field as stride base; 0x7d48f0 cmp eax,ecx compares loop cursor to stride end, not field. Field 0x50 source rows: 0x7d4b26 mov edx,[esi+0x50] and 0x7d596b mov edi,[esi+0x50].

Hygiene: all six deliverables exist, zero CR bytes, zero backtick bytes.

## Claim tally

AGREE 6, DISAGREE 0, UNSUPPORTED 0

| Claim | Description | Status | Basis |
| --- | --- | --- | --- |
| A1 | A verdict H2 | AGREE | recomputed=H2 |
| A2 | no count-to-0x50 capacity compare in three reader windows | AGREE | cmp_with_both_total=0 |
| A3 | A deliverables exist and hygienic | AGREE | three A files CR=0 backtick=0 |
| B1 | B verdict H1 | AGREE | sources_at_7d4b26_and_7d596b |
| B2 | field 0x50 source rows 7d4b26 and 7d596b | AGREE | fifty_mov_in_family_windows |
| B3 | B deliverables exist and hygienic | AGREE | three B files CR=0 backtick=0 |

Note on B1 wording: hypothesis names [ecx+0x50], while exact decoded owner-window loads are from [esi+0x50]. Both stores derive their base register from a single object pointer field load with exact rows in the family windows and no literal 0x50-destination store; core provenance claim is supported.
