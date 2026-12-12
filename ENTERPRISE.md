# DBShield Enterprise

DBShield's core — SQL guardrail, wire-protocol proxy, MCP server, and local
sandbox checks — is MIT-licensed and free, forever. Enterprise capabilities
require a commercial license issued by RitualDev Lab.

## Feature matrix

| Capability | Core (MIT, free) | Team | Enterprise |
|---|:---:|:---:|:---:|
| SQL guardrail + wire proxy + MCP server | ✓ | ✓ | ✓ |
| Compliance reports (`report`) | — | ✓ | ✓ |
| SIEM forwarding | — | ✓ | ✓ |
| Dashboard server (`dashboard`) | — | — | ✓ |
| SSO (Google/Microsoft/SAML/OIDC) | — | — | ✓ |
| ChatOps approval routing (Slack/Teams) | — | — | ✓ |

## How licensing works

- Keys are **Ed25519-signed and offline-verifiable**: `DBSHIELD-LIC-<payload>.<signature>`.
  Verification uses only the embedded public key — no network call, no phone-home,
  works fully air-gapped.
- Purchase via [ritualdev.in/pricing](https://ritualdev.in/pricing/) (Dodo Payments,
  merchant of record). The signed webhook mints your key automatically and emails it;
  re-fetch anytime at [ritualdev.in/portal](https://ritualdev.in/portal) with your payment ID.
- Activate by setting `DBSHIELD_LICENSE_KEY` or saving the key to
  `~/.dbshield/license.key`, then check with `dbshield license status`.
- Keys are **product-scoped** (`product: "dbshield"` claim): an AgentShield key does
  not unlock DBShield and vice versa, even though one RitualDev signing key issues both.
- Cancellation/expiry revokes automatically at the billing service; the key itself
  expires offline at its signed `expiresAt`.

## Terms

Commercial use of the MIT core remains governed by the MIT license; this document
covers only the gated enterprise capabilities above. Previously contributed code is
not relicensed. Prices: Team $19/seat/mo, Enterprise $49/seat/mo (see pricing page
for current offers). Support/SLA: Enterprise customers get the targets in
`ENTERPRISE_SLA.md`.
