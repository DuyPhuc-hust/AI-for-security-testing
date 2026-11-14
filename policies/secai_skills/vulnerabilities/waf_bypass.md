---
name: waf-bypass
description: Getting a known-good payload past a filtering layer (WAF, input sanitizer, reverse proxy) without changing what it does - a delivery technique, not a weakness of its own
---

# WAF / Filter Bypass

## Attack Surface

- Any request a probe sends that comes back blocked, empty, or substituted in a way the TARGET application itself would not normally do (a generic "blocked" page, a flat 403 regardless of path, a response that looks identical for every value) - a sign a filtering layer sits in front of the application, not the application's own logic.
- Relevant wherever a payload for another weakness (injection, XSS, path traversal, SSRF) is being tried and the first, plainest form of it is refused: the finding under test is still that weakness, not the filter. Bypassing only changes how the SAME payload is phrased so it reaches the code that would prove or refute it.

## Key Vulnerabilities

### Encoding variation
- URL encoding of individual characters (`%27` for `'`), double encoding (`%2527`), overlong UTF-8 forms, mixed-case percent-encoded hex
- HTML-entity encoding of a character a filter only recognises in its literal form
- Unicode homoglyphs or normalisation-equivalent characters a backend decodes or normalises AFTER the filter inspects the raw bytes

### Case and whitespace
- Keyword case variation (`SeLeCt`), since many signature filters match a fixed-case keyword list
- An inline comment splitting a keyword (`SEL/**/ECT`), or a tab/newline/form-feed substituted for the space a filter's pattern expects literally

### Structural variants
- Chunked transfer-encoding, or a body split across several small writes, where the filter inspects only the first chunk or the first few bytes
- A duplicate or alternate parameter/header carrying the same value (see the parameter-pollution skill), where the filter inspects only one canonical name
- A content-type or body shape the filter's parser does not fully understand but the backend still accepts (a filter that only parses `application/json`, against a backend that also accepts form-encoded bodies)

## Testing Methodology

1. Confirm a filtering layer actually sits in front of the target, not the application's own validation: send several CLEARLY harmless requests differing only in characters the suspected filter's signature uses (a lone `'`, a lone `<`) and confirm each is blocked the SAME way regardless of context (every route, every parameter, a static page). Application-level validation usually varies by field; a filter usually does not.
2. Vary ONE dimension at a time (encoding, case, whitespace, framing) against the same underlying payload, comparing each variant's response to both the blocked baseline and a known-safe control of the same shape.
3. Never declare a bypass confirmed merely because a request is no longer blocked: the request must still demonstrate the underlying weakness the payload targets (the SQL boolean differential still has to hold, the reflected tag still has to come back raw, the traversal still has to reach a file outside the base directory). A filter that lets everything through equally is not bypassed - it is absent, a different finding.

## Validation

1. The varied-form payload reaches the backend AND demonstrates the SAME underlying weakness a plain, unencoded form would (the oracle for that weakness - `sql_boolean`, `reflection`, `path_traversal`, etc. - still confirms against the varied form).
2. A harmless control using the SAME encoding/case/framing trick but no actual payload is treated identically to an ordinary, unencoded harmless request (ruling out "the encoding itself, not the payload, changed the response").
3. The plain, unencoded form of the same payload is shown blocked or refused, so the bypass is demonstrably doing something (comparing against a target with no filter at all proves nothing).

## False Positives

- A request that stops being "blocked" only because its CONTENT, not its encoding, became syntactically invalid or semantically inert (an encoding mistake that breaks the payload is not a bypass, it is a broken payload).
- A generic error page served to EVERY malformed request regardless of payload (an MTU/timeout issue, a proxy health check) mistaken for a filter signature match.
- The application's own input validation (not a separate filtering layer) rejecting the value for an unrelated reason (wrong type, exceeds a length limit) - a different weakness, or no weakness, not evidence a filter exists or was bypassed.
