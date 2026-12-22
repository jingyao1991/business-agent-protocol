# Merchant Agent Protocol in 5 minutes

Draft 0.1, zero adopters, simulated payments — but the path below is
real, timed, and verified in CI (`verify.mjs`), so it cannot rot.

Requires Node ≥ 22.6. No `npm install` (SDKs are not published to
npm/PyPI yet — that is adoption blocker #1 in
[docs/reviews/cycle-6.md](../../docs/reviews/cycle-6.md)).

```bash
git clone https://github.com/jingyao1991/merchant-agent-protocol
cd merchant-agent-protocol

# 1. Start a business (reference implementation, Northwind Studio)
PORT=8787 node reference/typescript/src/server.ts &

# 2. Poke at it with the inspector — verified, read-only, no approval
node tools/merchant-agent-protocol.mjs discover http://127.0.0.1:8787
node tools/merchant-agent-protocol.mjs capabilities http://127.0.0.1:8787
node tools/merchant-agent-protocol.mjs dry-run http://127.0.0.1:8787   # exact approval preview

# 3. Transact as a personal agent (~40 lines: agent.mjs)
node examples/quickstart/agent.mjs http://127.0.0.1:8787

# 4. Prove the business conforms
node conformance/validate.mjs http://127.0.0.1:8787 --require L4
```

What you just saw: signed discovery → typed capability → binding
signed quote → approval bound to the exact commitment hash →
idempotent execute → signed receipt, every signature verified locally.

Next steps by role:

- **Agent/platform developer**: SDKs in [sdk/typescript](../../sdk/typescript/)
  and [sdk/python](../../sdk/python/) (`approvalPreview`,
  `formatMoney`, `simulatedPaymentAuthorization` helpers included).
- **Business / vertical SaaS**: hand your coding agent
  [kit/SKILL.md](../../kit/SKILL.md), or describe yourself once with a
  [capability manifest](../../docs/MANIFEST.md) and compile every
  binding (Merchant Agent Protocol, Poppy, A2A, MCP, OpenAPI).
- **Small business**: the hosted [gateway](../../gateway/) prototype —
  onboard once, keep your domain/pricing/terms.
