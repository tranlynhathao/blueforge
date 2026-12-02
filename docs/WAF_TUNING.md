# WAF tuning case studies

## WAF-TUNE-001: free-text transfer memo at paranoia level 2

**Question.** Should the payments edge run OWASP CRS 4.31.0 at paranoia level
(PL) 1 or 2, and what does PL2 cost in false positives?

**Method.** `WAF-001` sends the corpus in `edge/waf/corpus/payments.yaml`
through the real edge: 15 legitimate requests (account reads, transfer
history, and transfers whose memos are written the way Vietnamese users write
them) and controlled attack requests. A legitimate request blocked with `403`
is a false positive; an attack that is not blocked, or blocked without an
audit record, is a miss. Every verdict is tied to the ModSecurity audit record
for the same request ID.

**Results** (all runs are committed under `evidence/runs/`):

| Run | Commit | Configuration | Legitimate blocked | Attacks blocked |
|---|---|---|---|---|
| `20261202T151819Z-verify-local-22c14d` | `4248f61` | PL1, no exclusions | 0 / 15 | 10 / 10 |
| `20261202T151850Z-verify-local-e925ec` | `4248f61` | PL2 via `BF_WAF_PARANOIA=2`, no exclusions | **5 / 15** | 10 / 10 |
| `20261202T152103Z-verify-local-b0449f` | `646496b` | PL2 + exclusion `10010` | 0 / 15 | 11 / 11 |

The five PL2 false positives, from the audit records of the second run:

| Corpus entry | Memo text | Rule(s) | Matched |
|---|---|---|---|
| memo-quoted-title | `Ve xem phim 'Lat Mat 8' & bap nuoc` | 942520 | `' &` |
| memo-heart | `Cam on ban nhieu <3` | 942131 | `nhieu <3` |
| memo-select-word | `Select Coffee - order from union square shop` | 942260 | `Select Coffee - order from` |
| memo-invoice-url | `Thanh toan https://example.com/invoice?id=42` | 931130, 932200 | off-domain URL; `/invoice?` |
| memo-math | `Tien dien: 1=1 phan, nuoc: 2 phan (or 3 neu thang 12)` | 942130, 942390 | `1=1`; `or 3` |

Every match was on `ARGS:json.memo` of `POST /api/v1/transfers`. No other
argument, endpoint or header produced a false positive.

**Decision.** Run PL2 and remove seven PL2 rules **from that one argument on
that one endpoint and method** (rule `10010` in
`edge/waf/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`). Rejected
alternatives:

- *Stay at PL1.* Zero false positives, but PL2 adds detections on every other
  input (query parameters, headers, other endpoints) at no observed cost.
- *Lower the anomaly threshold or disable rules globally* (`SecRuleRemoveById`).
  Removes protection from every input to fix one field.
- *Exclude the whole request body of the endpoint.* Would also blind PL1 rules
  on `from_account`/`to_account` and on the memo.

**What still protects the memo.**

- All PL1 rules still inspect it. The corpus proves this with
  `sqli-tautology-body` (942100 libinjection and others), `sqli-union-in-memo`,
  `xss-event-handler-body` and `rce-in-memo`, all blocked after tuning.
- The API stores the memo with parameterized SQL, rejects memos longer than
  140 characters, and returns it only inside JSON with
  `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none'`.
- Any future consumer that renders the memo as HTML must output-encode it;
  the WAF exclusion makes that requirement more important, not less.

**Scope proof.** The corpus entry `pl2-rule-elsewhere` sends the same text as
a tuned memo (`Cam on ban nhieu <3`) in a **query parameter**. It is blocked
by 942131 after tuning, showing the exclusion does not leak to other inputs.

**Re-evaluation trigger.** Any CRS upgrade, any new free-text field, or a
false-positive report from production traffic re-runs `WAF-001`; an exclusion
without a corpus entry that needs it is removed.

**Limits.** The corpus is 15 hand-written legitimate requests, not production
traffic. It shows that these specific patterns are handled; it does not
estimate a false-positive rate for real users.
