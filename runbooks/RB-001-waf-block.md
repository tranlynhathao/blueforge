# RB-001: WAF blocked a request (DET-WAF-001)

**Trigger.** A ModSecurity audit record with `is_interrupted: true`
(locally: edge container logs; AWS: metric filter `WafBlocked` on the edge log
group). Severity low for a single block; raise to medium if one client IP
produces blocks across several attack categories within 5 minutes.

**Inputs you need.** The request ID (from the alert, or the `X-Request-ID`
header a user reports), the time window.

1. **Find every record for the request ID.**
   - Local: `docker compose logs edge | grep <request_id>` returns the
     `edge.access` line and the audit record; `docker compose logs api | grep
     <request_id>` must return nothing for a blocked request.
   - AWS: CloudWatch Logs Insights on the edge and app log groups,
     `filter @message like "<request_id>"`.
2. **Read the audit record.** Note `messages[].details.ruleId`, `data`
   (matched value and variable, e.g. `ARGS:json.memo`), `uri`, client IP and
   the paranoia-level tag of each rule. The blocking rule is 949110; the rules
   before it are the reasons.
3. **Decide: attack or false positive.**
   - Attack indicators: payload is syntactically an exploit for the rule
     category; same IP hits several categories; scanner user agent (913xxx).
   - False-positive indicators: authenticated customer, real business value in
     the matched field (a memo, a name), only PL2+ rules matched.
4. **If attack:** confirm it never reached the API (no API event for the
   request ID). Check whether the same IP or actor has *allowed* requests in
   the window; those are the ones worth reading. Rate limiting or an IP
   block is a response option, not a default.
5. **If false positive:** add the request (with synthetic data) to the
   legitimate section of `edge/waf/corpus/payments.yaml`, reproduce the block
   with `blueforge verify -c WAF-001`, and follow the process in
   `docs/WAF_TUNING.md`: the narrowest exclusion (one rule, one argument,
   one endpoint), a corpus case proving the exclusion does not apply
   elsewhere, then a full `blueforge verify`.
6. **Close.** Record request ID, decision and the run ID of the verification.

Practised in drill A (`blueforge drill --scenario waf`), evidence
`evidence/runs/20261202T152132Z-drill-waf-63a6f1`.
