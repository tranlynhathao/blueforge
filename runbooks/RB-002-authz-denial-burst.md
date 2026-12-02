# RB-002: Authorization-denial burst (DET-APP-001)

**Trigger.** At least 5 `authz.denied` events from one `actor` within 60 s.
Severity medium: the API already denied each request; the question is
whether the actor is enumerating object IDs (OWASP API1 BOLA) with a stolen
or abused credential.

1. **Scope the actor.** Collect all events for the actor over the last 24 h
   (local: `docker compose logs api | jq -c 'select(.actor=="usr_x")'`; AWS:
   Logs Insights `filter actor = "usr_x"`).
2. **Was anything returned?** Look for `authz.allowed` on resources the actor
   does not own. Any such event means an authorization bug: escalate to high
   and treat as a data exposure. Drill B checks this explicitly
   (`allowed_count: 0`).
3. **Pattern.** Distinct `resource` values and `reason` codes. Many distinct
   IDs with `account_not_found` suggests guessing; repeated `not_owner` on a
   few IDs suggests a client bug with a stale ID (see false positives in the
   rule file).
4. **Contain if hostile.** Revoke the actor's token. Locally this is what
   drill B automates: mark the token revoked in `.secrets/api_tokens`, restart
   the API, verify the token now gets `401` and other actors still get `200`.
   In a real system: revoke the session/refresh token and force re-auth.
5. **Recover.** Restore access only after the account owner is contacted.
   Verify the restored token works.
6. **Close.** Record actor, request IDs, decision, containment time and the
   verification responses.

Practised in drill B (`blueforge drill --scenario authz`), evidence
`evidence/runs/20261202T152133Z-drill-authz-ee6025`.
