# Business Agent Protocol (working title)

A first-party protocol businesses can implement so personal agents (like Muse) can integrate directly — discovery, identity, consent, capabilities, actions, payments, and receipts — instead of scraping websites or driving a browser.

Status: design draft v0.1, started 2026-12-19 by Jing + Muse.

## Problem
Today personal agents reach businesses through bespoke connectors or browser automation: fragile, slow, no shared consent model, no verifiable receipts, and businesses get no control over how agents represent them.

## Design goals
1. Discovery: a business publishes one well-known document describing who it is and what agents may do.
2. Identity & trust: cryptographic business identity, agent identity, user consent scoped per action.
3. Capabilities: typed actions (search, quote, book, order, pay, cancel, support) with schemas, prices, and policies.
4. Consent & approval: user approves consequential actions on the agent's surface; approvals are bound to exact action payloads.
5. Receipts & audit: signed receipts for every action, idempotency keys, dispute/rollback semantics.
6. Data minimization: businesses receive only fields needed for the approved action.
7. Graceful fallback: web session continuity when a human must step in.

## Relation to existing work
MCP (tools), A2A (agent-to-agent), OAuth/OIDC (identity/consent), OpenAPI (schemas), Poppy/Personal Agent Protocol experiments inside Muse. This protocol aims to be the business-facing contract layer above those transports.

## Repo layout
- spec/ — normative specification drafts
- examples/ — example business documents and action flows
