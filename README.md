# membrane-packs

Portable policy packs for MCP gateways.

Gateways give you a place to enforce policy on agent tool calls. Most ship
with an empty policy slot. This repo fills the slot: named, versioned,
**tested** policy packs, each provided in more than one gateway format.

## Why

An agent with a send-capable API key can do irreversible things in one tool
call. The 2025 postmark-mcp incident (a malicious MCP server that silently
BCC'd every email to an attacker) showed what one missing rule costs. Every
pack here encodes rules like that as enforced policy — server-side, where
chat-side prompt injection cannot reach them.

## Packs

| Pack | What it blocks | Formats |
|---|---|---|
| [email-safety](packs/email-safety/) | BCC args, off-allowlist recipients, recipient blasts, send-rate abuse | Lasso plugin, OPA rego |
| [messaging-blast-radius](packs/messaging-blast-radius/) | bulk SMS blasts, off-allowlist destinations, message-rate abuse | Lasso plugin, OPA rego |

## Tested means tested

Every pack ships golden fixtures (`packs/<pack>/fixtures/fixtures.json`).
The adversarial fixtures MUST block — a pack whose blocked-call fixture
passes through has failed its entire purpose. Run them:

```
python3 tests/test_packs.py
# with the real Lasso base classes:
LASSO_GATEWAY_PATH=/path/to/lasso-security/mcp-gateway python3 tests/test_packs.py
```

Current status: 14/14 fixtures pass against the real Lasso `GuardrailPlugin`
base class (interface read from source, not guessed).

## Honest scope

A policy pack governs the agent path through the gateway it is loaded into.
It cannot stop the same API key being used somewhere else. Pair packs with
least-privilege keys and provider-side controls. This is a seatbelt for the
seat you are sitting in, not a perimeter.

## Format notes

- **Lasso** (`lasso/plugin.py`): drop into the gateway's plugin path;
  guardrail plugins implement `process_request` (returning `None` blocks the
  call). Interface verified against lasso-security/mcp-gateway source.
- **OPA** (`opa/policy.rego`): for gateways with externalized policy (e.g.
  IBM ContextForge + OPA). The enforcement point supplies the input document
  described at the top of each policy file; `deny` is a set of reasons,
  empty = allow.

## Related

- [sendgrid-mcp-secure](https://github.com/Choppaaahh/sendgrid-mcp-secure) —
  the standalone secure server whose semantics became the email-safety pack.

MIT licensed. Issues and pack requests welcome.
