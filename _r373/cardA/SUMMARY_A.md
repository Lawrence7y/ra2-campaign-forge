# R373 Card A summary

- **Verdict: H3** — static xrefs reach the consumer window from multiple ret-bounded regions with byte-decodable, non-uniform argument shapes. No runtime call order and no vtable claim is made.
- **Harness turn count at script-run time: 36** (1 card read + 30 exploratory/debug Bash + 1 script write + 3 edits + 1 bounded run).

## Strongest exact byte evidence

1. Consumer loop bytes are exact: `0x7CBE56: a1c08bb70085c0`, `0x7CBE6D: 8b0685c07402`, `0x7CBE73: ffd083ee04`, `0x7CBEE4: ffd083c604`.
2. Direct `E8` xrefs into `0x7CBE40..0x7CBEF0`: . Raw rel32 scan and `disasm_lite` agree at every address (8 raw = 0 decoded, 8 disagreements).
3. Forward-loop callers supply static global address ranges: `0x7CBDC4: 68bc5d8100; 68a85d8100; e80a010000`, `0x7CBDD3: 68a45d8100; 6800208100; e8fb000000`, `0x7CBE8B: e843000000`, `0x7CBE9C: e832000000`.
4. Owner `0x7CBE1C` is gated by `393d0482b700` (`cmp [0xB78204],edi`) and uses imported API-result-derived setup `ff15a4117e00` (`GetCurrentProcess`) followed by `ff15b0117e00` (`TerminateProcess`).
5. Upstream owner callers materialize differing flags: `0x7CBDE4: 6a00 6a00`, `0x7CBDF5: 6a00 6a01`, `0x7CBE04: 6a01 6a00`, `0x7CBE13: 6a01 6a01` before `e8...` to `0x7CBE1C`.
6. The loop entries are internal branch targets, not E8 targets: `0x7CBE54: 753c` skips `0x7CBE56`; `0x7CBEDC: 730d` skips `0x7CBEDE`. Indirect registry calls are `0x7CBE73: ffd0` and `0x7CBEE4: ffd0` with dynamic targets.

## Argument-shape answer

- Primary consumer-window callers: .
- Distinct ret-bounded regions covering callers and targets: 2.
- Upstream owner callers use zero/nonzero immediate flags plus stack-derived arguments; the owner compares global `0xB78204`, stores `0xB78200`/`0xB781FC`, and consumes API results. That is process-state-dependent byte-decodable shaping, but static bytes alone cannot determine runtime registry contents or call order.

## Missing evidence

- Not applicable: verdict is H3, not H3. Static evidence cannot resolve dynamic registry-entry values, so no runtime claim is made.

## Invariant status

- FAIL `raw_vs_decoded_callers`: raw=8 decoded=0 disagreements=8
- PASS `classified_shapes_cover_primary`: shapes=0 primary=0
- FAIL `upstream_shape_coverage`: upstream=0 distinct_pushes=0
- FAIL `owner_api_shape`: api_shape_count=0
- PASS `distinct_regions_multiple`: regions=2
- PASS `region_boundaries_cover_queries`: consistent=7/7
- PASS `resync_exact`: score=7/7 shift=0
- PASS `positive_controls`: passed=5/5
- PASS `negative_operands_zero`: neg_operand_hits=0 fake_operand_hits=0
- PASS `offby_one_mapping_rejected`: va=007E038D rejected=True
- PASS `symbol_queries_recorded`: queries=6 targets=0 globals=5
