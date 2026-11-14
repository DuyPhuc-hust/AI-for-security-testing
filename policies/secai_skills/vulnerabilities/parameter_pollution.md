---
name: parameter-pollution
description: HTTP Parameter Pollution - sending the same parameter name more than once to exploit a disagreement between a filtering layer, the framework and the application over which occurrence wins
---

# HTTP Parameter Pollution (HPP)

## Attack Surface

- Any request whose parameters (query string, form body, or a header that may legitimately repeat, e.g. multiple `Cookie` or `X-Forwarded-For` values) are read by more than one layer that might not agree on which occurrence is "the" value: a WAF or reverse proxy in front of the app, the web framework's own parameter parser, and the application code itself.
- Most useful where a single value is validated once (e.g. an allow-list check reads the FIRST occurrence) but the business logic that acts on it reads a DIFFERENT occurrence (e.g. the framework hands the LAST occurrence to the handler) - the two disagree about which value is really being used.

## Key Vulnerabilities

### Validation / enforcement mismatch
- A filtering or access-control layer approves based on one occurrence of a parameter (`category=books`) while the backend acts on a second, smuggled occurrence of the SAME name (`category=books&category=../../etc/passwd`, or `role=user&role=admin`) the filter never inspected.
- A signed or server-set value (a price, a discount code, a user id read from a trusted source) accompanied by a second, client-controlled occurrence of the same parameter name that an inconsistent parser prefers.

### Parser-dependent precedence
- Different runtimes commonly pick different occurrences by default (the first, the last, or all of them joined into an array or comma-separated string): a payload crafted for whichever precedence the backend actually uses, once confirmed, can smuggle a value past a layer that assumed a DIFFERENT precedence.

### Cross-layer confusion
- The same technique applied to headers that are allowed to repeat (two `X-Forwarded-For` values, hoping an authorization check reads one while a downstream service trusts the other).

## Testing Methodology

1. Confirm the target's actual precedence first, harmlessly: send the same parameter twice with two distinct, clearly inert values (`?x=AAA&x=BBB`) against a route that reflects or otherwise reveals which one it used, and read which occurrence (first, last, or an array/joined form) shows up.
2. Only once the precedence is known, target a SPECIFIC hypothesis with it: a parameter already suspected (from another finding, or from `boundary_value_accepted`/`mass_assignment`) of reaching a sink without validation, duplicated so the occurrence a gatekeeping layer would check differs from the occurrence the sink actually consumes.
3. Compare the duplicated-parameter request against two controls: the SAME request with only the benign occurrence (should behave as the gatekeeper intends), and the SAME request with only the probing occurrence sent ALONE, undoubled (to confirm duplication itself is doing something beyond what sending that value plainly would already do).

## Validation

1. A request carrying the parameter TWICE produces an effect that a request carrying only the SAFE occurrence does not (the gatekeeper's own check, read from its response or from a safe-path confirmation, shows it only ever saw or approved the benign value).
2. The SAME effect is NOT produced by sending the probing value ALONE, undoubled (ruling out "the value alone already does this, duplication is incidental") - unless the finding is precisely that the backend's own parser drops the benign occurrence and keeps only the last, in which case say so plainly rather than call it pollution.
3. The underlying effect is itself demonstrated by the same oracle discipline any other finding would need (a boundary value genuinely applied, an identity genuinely elevated, a traversal genuinely reaching outside the base directory) - duplication is the delivery mechanism, not the proof.

## False Positives

- A backend that simply errors or 400s on a duplicated parameter (no parser disagreement to exploit).
- A backend whose every layer in front of it (filter, proxy, application) agrees on the same precedence - duplication then changes nothing a single occurrence would not already have changed.
- Two occurrences silently joined into one value (e.g. `x=AAA,BBB`) and then rejected or ignored exactly as a single out-of-range value would be - ordinary input validation, not a parsing disagreement.
