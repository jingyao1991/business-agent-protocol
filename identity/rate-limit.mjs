// Shared rate-limit bucket keys + quote-hold weighting (cycle 20,
// KNOWN-ISSUES #14). Zero dependencies, Node >= 18, ESM only.
//
// Two abuse holes this closes, both in the cycle-18 brakes:
//
// 1. IPv6 /64 rotation. Per-IP buckets/caps keyed on the full address
//    are free to defeat on IPv6: a single host typically controls a
//    whole /64 (2^64 addresses, privacy-address rotation included), so
//    rotating the host part minted a fresh bucket per request. Bucket
//    keys are therefore the /64 prefix for IPv6. IPv4 stays exact
//    (addresses are scarce and commonly NAT-shared; widening to a
//    prefix would punish unrelated neighbours). IPv4-mapped IPv6
//    (::ffff:a.b.c.d) buckets as the IPv4 address it is, so the same
//    host cannot get two buckets by spelling. Anything unparseable
//    shares the single "unknown" bucket (fail closed, never a fresh
//    bucket per junk string). Note the trade-off: distinct customers
//    behind one ISP /64 (or one NAT64/CGNAT egress) share a bucket;
//    the signed tier / per-agent caps are the escape hatch, exactly as
//    for shared IPv4 NAT.
//
// 2. Unweighted holds. Cycle-18 hold budgets counted quotes, so one
//    quote holding 20 units / a party of 4 for a long slot / a
//    high-value item consumed the same budget (including the signed
//    reserve) as a single cheap unit. quoteHoldWeight() prices a hold
//    in weighted units from server-computed facts only (catalog
//    quantity, slot duration, catalog price -- never client-claimed
//    values), and every hold budget (per-IP, per-agent, unsigned
//    global sub-budget, global) is spent in those units.
//
// Weight formula (declared as abuse_policy.hold_weighting:"resource"):
//   weight = max(1, resourceUnits, priceUnits)
//   resourceUnits = units                                  (goods)
//                 = ceil(units * durationMinutes / 45)     (slots;
//                   units = party size, 45m = baseline slot, so a
//                   party-of-1 baseline appointment weighs 1)
//   priceUnits    = ceil(amountMinor / 10000)  (one unit per 100.00
//                   of catalog value held; assumes 100 minor units
//                   per major unit, as the examples' money does)
// max(), not sum(): quantity already drives price, so summing would
// double-count one hold; each dimension independently floors the
// weight. A single cheap unit / baseline slot weighs exactly 1, so
// light traffic sees the cycle-18 counts unchanged.
import { isIP } from "node:net";

/** Canonical spelling for bucketing: trim, lowercase, strip zone id,
 *  unwrap IPv4-mapped IPv6. Returns "" for anything not an IP. */
export function normalizeIp(ip) {
  let text = String(ip ?? "").trim().toLowerCase();
  const zone = text.indexOf("%");
  if (zone !== -1) text = text.slice(0, zone);
  if (text.startsWith("::ffff:") && isIP(text.slice(7)) === 4) {
    return text.slice(7);
  }
  return isIP(text) ? text : "";
}

/** Expand a validated IPv6 address to its 8 hextets (numbers). */
function ipv6Hextets(text) {
  let body = text;
  if (body.includes(".")) { // embedded IPv4 tail, e.g. 64:ff9b::1.2.3.4
    const idx = body.lastIndexOf(":");
    const v4 = body.slice(idx + 1).split(".").map(Number);
    body = body.slice(0, idx + 1) +
      ((v4[0] << 8) | v4[1]).toString(16) + ":" +
      ((v4[2] << 8) | v4[3]).toString(16);
  }
  const [head, tail] = body.split("::");
  const headParts = head ? head.split(":") : [];
  const tailParts = tail ? tail.split(":") : [];
  const parts = body.includes("::")
    ? [...headParts, ...Array(8 - headParts.length - tailParts.length).fill("0"), ...tailParts]
    : body.split(":");
  return parts.map((p) => parseInt(p || "0", 16));
}

/**
 * Rate-limit / hold-owner bucket key for a source address: exact IPv4,
 * /64 prefix for IPv6 ("2001:db8:1:2::/64"), "unknown" if unparseable.
 * This is a bucket key only -- never use it where the actual peer
 * address matters (trusted-proxy matching, SSRF checks, logging the
 * peer): those keep the exact address.
 */
export function rateLimitBucketKey(ip) {
  const text = normalizeIp(ip);
  if (!text) return "unknown";
  if (isIP(text) === 4) return text;
  const [a, b, c, d] = ipv6Hextets(text);
  return `${a.toString(16)}:${b.toString(16)}:${c.toString(16)}:${d.toString(16)}::/64`;
}

const positiveFinite = (v) =>
  typeof v === "number" && Number.isFinite(v) && v > 0 ? v : null;

/**
 * Weighted units one live quote hold spends from every hold budget.
 * Inputs are server-computed: `units` = total item quantity or party
 * size, `durationMinutes` = slot length (omit for goods),
 * `amountMinor` = catalog value held (subtotal / service price, minor
 * units). Invalid/absent inputs degrade to the dimensions that are
 * present; the result is always an integer >= 1.
 */
export function quoteHoldWeight({ units = 1, durationMinutes, amountMinor } = {}) {
  const u = positiveFinite(units) ?? 1;
  const duration = positiveFinite(durationMinutes);
  const resourceUnits = duration ? Math.ceil((u * duration) / 45) : Math.ceil(u);
  const amount = positiveFinite(amountMinor);
  const priceUnits = amount ? Math.ceil(amount / 10_000) : 0;
  return Math.max(1, resourceUnits, priceUnits);
}
