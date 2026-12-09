# CORS misconfiguration: origin trust is a one-line decision with account-level consequences

Cross-Origin Resource Sharing is the security model browsers enforce and servers configure, which means every misconfiguration is a decision a developer made in a header -- usually by reflecting whatever the request asked for. The mechanism is narrow: the browser reads `Access-Control-Allow-Origin` (ACAO) and `Access-Control-Allow-Credentials` (ACAC) on the response and decides whether the requesting origin's JavaScript may read that response *including cookies*. Everything interesting in CORS testing follows from that sentence: the credentials flag is what converts a header mistake into a data exposure, and the origin check is where the mistakes live. My thesis after testing this class across enterprise estates: CORS bugs are not exotic -- they are the default outcome of "make the dashboard work" development, and the reason they keep paying is that the exploitable consequence (reading an authenticated user's data from an attacker's page) is one fetch away while the misconfiguration is one header away.

## The reflection pattern: the bug that reads like a feature

The dominant pattern is origin reflection with credentials: the server copies the `Origin` header into ACAO and sets `ACAC: true`. The test is two requests, and the evidence is the response headers verbatim:

```
curl -s -D - -o /dev/null https://target/api/me \
```
 -H "Origin: https://evil.attacker.tld" \
 -H "Cookie: session=..." | grep -i access-control
```
# Access-Control-Allow-Origin: https://evil.attacker.tld
# Access-Control-Allow-Credentials: true
```

With both headers present, a page on the attacker's origin runs `fetch('https://target/api/me', {credentials:'include'})` and reads the response -- the victim's account data, delivered cross-origin with their cookies attached. The severity test that keeps this honest: the endpoint must return sensitive data *and* the request must be credentialed; a reflected ACAO on a public weather endpoint is a configuration smell, not a finding. The variants that matter in the field: reflection on a subdomain (`Origin: https://sub.target.com` accepted) which pairs with any sibling-subdomain takeover or XSS for full exploitation; `null` origin acceptance, where the server honors `Origin: null` -- reachable from a sandboxed iframe (`<iframe sandbox srcdoc>`) -- which makes the exploit self-contained on any page; prefix and suffix matching bugs (`target.com.evil.tld` or `eviltarget.com` passing a `String.includes("target.com")` check); and regex-dot failures (`target.*com` matching `targetxcom`). Each variant has a different exploitation precondition, and the report must name which one it is, because "reflected ACAO" and "null accepted" have different fix conversations.

    # null-origin acceptance: the self-contained exploit path
    curl -s -D - -o /dev/null https://target/api/me -H "Origin: null" \
         -H "Cookie: session=..." | grep -i access-control

## Preflight gating and the bypass family

Preflight is the browser's OPTIONS probe carrying `Access-Control-Request-Method` and `Access-Control-Request-Headers`, and the server's answer gates the real request. Teams incorrectly trust the preflight as a security layer, and it is not: preflight only applies to requests that *would not* be simple anyway, so the bypass family works by making the malicious request "simple". The standard moves: force a simple request by using form or text/plain Content-Type (`Content-Type: text/plain` with a JSON body -- the server that parses bodies regardless of declared type processes it), exploit verbs the server treats identically (some backends accept the state-changing action via GET or via `X-HTTP-Method-Override`), and hit endpoints the preflight allowlist was written for rather than the ones it protects. The second-order meaning: any authorization enforced *only* at the CORS layer is enforced against the browser's politeness, not the attacker's -- the server must enforce its own authentication on the actual request, and when it does, CORS bugs stop being exploitable. The reverse is the real finding: CORS misconfiguration is frequently the visible symptom of an API that has no server-side origin-independent authorization, which is why I always chain a confirmed CORS bug into a demonstrated credentialed read rather than reporting the header alone.

## postMessage and the client-side half of the model

CORS governs fetch and XHR; `window.postMessage` governs the iframe channel, and it fails in the same shape. The test: enumerate `message` event listeners in the page's JavaScript (grep the bundle for `addEventListener("message"`), then check the handler for origin validation. The failure pattern: `window.addEventListener('message', e => { eval(e.data.cmd) })`-style handlers with no `e.origin` check, or a check that is a loose `includes`. The exploit: an attacker page embeds the target in an iframe and posts crafted messages -- token exfiltration, action triggering, DOM injection depending on the handler. The channel is bidirectional, so unlike CORS the handler can also *receive* from the attacker, which makes postMessage bugs more directly weaponizable than a reflected ACAO on a low-sensitivity endpoint. Treat the pair as one review surface: origin trust is one model with two mechanisms, and clients that fix one and ship the other have fixed half the model.

## Cache interactions and the Vary trap

One CORS-specific second-order failure deserves its own section: responses with origin-dependent headers must carry `Vary: Origin`, and most do not. A CDN or shared cache that ignores the directive stores the response with the *first* requester's ACAO value and serves it to every subsequent origin -- so a legitimate first request poisons the cache for the attacker's later read, or conversely the attacker's reflected origin gets cached and served to a victim's own page, breaking it. The testing implication is that CORS behavior differs between direct-to-origin and through-CDN paths; test both, because the header you saw in Repeater is not always the header the browser receives. This is also the finding class where "works in my PoC" and "works for a victim" diverge, and the divergence is itself part of the report. The fix review checklist for the whole class collapses to five lines: no reflection, ever; exact-match allowlist compared with a constant-time equality check; `ACAC: true` only on endpoints whose data justifies credential-bearing cross-origin reads; `Vary: Origin` on every origin-dependent response; and a periodic automated scan that sends `https://evil.attacker.tld`, `null`, `https://target.com.attacker.tld`, and `https://attacker-target.com` at every API route and diffs the emitted ACAO against a strict allowlist -- because the header that ships next sprint is the one nobody re-reviewed.

## What defenders get wrong, and what remains observable

The correct fix is an exact-origin allowlist, never reflection: compare the request Origin against a static list and emit the matched value or none, keep `Vary: Origin` so caches do not serve one origin's headers to another, and never combine `ACAC: true` with anything dynamic. The common mistakes to audit for in code review: wildcard plus credentials (browsers reject it, but only after the developer believes they have enabled CORS), reflection "temporarily" for a staging integration, and allowlists written as regexes. What remains observable when the attack succeeds is almost nothing on the wire -- the exploit is one cross-origin fetch -- so the telemetry lives in server-side access patterns:

| Signal | Telemetry | Meaning | Noise |
|---|---|---|---|
| ACAO reflecting request origin | proxy log, response header diff | reflection present | medium |
| ACAC true on wide path set | header audit, config scan | credentialed exposure class | low |
| Sensitivity-weighted endpoints with reflected ACAO | endpoint inventory + header scan | exploitable subset | none |
| `Origin: null` accepted | proxy log | sandboxed-iframe exploit path | very low |
| CORS probe bursts from one IP | access log, OPTIONS ratio | active testing | medium |

A field note on the audit gap: on a fintech engagement the client's security questionnaire said "CORS: wildcard disallowed", and it was true -- no wildcard anywhere. The reflection bug sat in a *regex* allowlist built from tenant subdomains, unanchored, so `corp.target.com.attacker.tld` matched; the questionnaire was answered honestly and the class shipped anyway. Allowlist validation must be tested with adversarial origins, not confirmed by reading the config, because the config is the thing that is wrong.

**CORS misconfiguration is not a broken policy -- it is the server telling every origin the truth about how little it checks, and the attacker only needs one fetch to hold it to that answer.**

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
