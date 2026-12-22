---
name: deserialization-payloads
description: Concrete insecure-deserialization probes (Python pickle, PyYAML, PHP, Java, Node) and the non-destructive marker approach, anchored to insecure_deserialization and yaml_deserialization oracles
---

# Insecure Deserialization — Payload Arsenal

Confirm with the `insecure_deserialization` / `yaml_deserialization` oracles: they send a serialized object
whose construction has an OBSERVABLE, harmless side effect (a computed marker echoed, or a benign delay) and
confirm only when that effect appears and a plain-data control does not. Never ship a destructive gadget —
a marker or a sleep is the whole proof.

## Key Vulnerabilities

### Recognise the format first (base64/hex blob in a cookie, field, or body)
- Python pickle: often base64 starting `gASV`/`gAN` ; PHP: `O:8:"stdClass"...` ; Java: base64 `rO0AB`
  (hex `aced0005`) ; Node node-serialize: `{"rce":"_$$ND_FUNC$$_..."}` ; Ruby Marshal: `\x04\x08`

### Python pickle (non-destructive marker)
- A pickle whose `__reduce__` runs `os.popen('expr 613 \* 791').read()` or `subprocess` returning `484883`,
  or a benign `time.sleep(5)` — the oracle looks for the computed value / delay, not a shell you keep.

### PyYAML (`yaml.load` without `SafeLoader`)
- `!!python/object/apply:os.system ["sleep 5"]` (delay proof)
- `!!python/object/apply:subprocess.check_output [["echo","secai-marker"]]` (echo proof)

### PHP unserialize
- A crafted object with a `__wakeup`/`__destruct` gadget from a known chain (phpggc-style) whose effect is
  an observable marker, not a file write.

### Node `node-serialize`
- `{"rce":"_$$ND_FUNC$$_function(){return require('child_process').execSync('expr 613 \\* 791').toString()}()"}`

## Testing Methodology

1. Locate the serialized blob and identify the format from its magic bytes/shape (see above). The right
   oracle (`insecure_deserialization` vs `yaml_deserialization`) depends on it.
2. Build the marker-bearing object (computed value or sleep) and send it through `run_oracle`. Confirmation =
   the harmless side effect is observed and the plain-data control shows nothing — twice.
3. If the blob is signed/HMAC'd, deserialization may be gated — note it and move on rather than forging; a
   signed blob you cannot forge is not exploitable and must not be reported as if it were.
4. Keep every gadget non-destructive. The computed marker or the delay IS the finding; a real command shell
   is unnecessary and out of scope for confirmation.

## Validation

The `insecure_deserialization`/`yaml_deserialization` oracles confirm on an observable, harmless side effect of CONSTRUCTION (a computed marker echoed or a benign delay), with a plain-data control showing nothing. Merely sending a serialized blob is not the proof.

## False Positives

- A blob that is HMAC-signed/encrypted and cannot be forged is not exploitable; note it, do not report it.
- A deserializer that rejects the type or raises before constructing the gadget is secure for this input.
- An app echoing your base64 back without deserializing it (it stored it as an opaque string) is not a finding — the side effect, not the round-trip, is the confirmation.
