#!/usr/bin/env node
// Unit tests for identity/rate-limit.mjs (cycle 20): IPv6 /64 bucket
// keys and resource-weighted quote holds. Server-level behaviour is in
// conformance/cycle20-abuse.mjs.
import assert from "node:assert/strict";
import { normalizeIp, quoteHoldWeight, rateLimitBucketKey } from "./rate-limit.mjs";

let pass = 0;
const check = (name, fn) => { fn(); pass++; console.log(`PASS  ${name}`); };

check("IPv4 buckets exact, neighbours distinct", () => {
  assert.equal(rateLimitBucketKey("198.51.100.7"), "198.51.100.7");
  assert.notEqual(rateLimitBucketKey("198.51.100.7"), rateLimitBucketKey("198.51.100.8"));
});
check("IPv6 host rotation inside one /64 shares a bucket", () => {
  const a = rateLimitBucketKey("2001:db8:1:2::1");
  assert.equal(a, "2001:db8:1:2::/64");
  assert.equal(rateLimitBucketKey("2001:db8:1:2:ffff:ffff:ffff:ffff"), a);
  assert.equal(rateLimitBucketKey("2001:0DB8:0001:0002:1234:5678:9abc:def0"), a);
});
check("different /64, different bucket", () => {
  assert.notEqual(rateLimitBucketKey("2001:db8:1:3::1"),
    rateLimitBucketKey("2001:db8:1:2::1"));
});
check("IPv4-mapped IPv6 buckets as the IPv4 address", () => {
  assert.equal(rateLimitBucketKey("::ffff:198.51.100.7"), "198.51.100.7");
  assert.equal(normalizeIp("::FFFF:198.51.100.7"), "198.51.100.7");
});
check("zone id stripped, loopback /64 bucketed", () => {
  assert.equal(rateLimitBucketKey("fe80::1%eth0"), "fe80:0:0:0::/64");
  assert.equal(rateLimitBucketKey("::1"), "0:0:0:0::/64");
});
check("embedded-IPv4 IPv6 tail expands before prefixing", () => {
  assert.equal(rateLimitBucketKey("64:ff9b::198.51.100.7"), "64:ff9b:0:0::/64");
});
check("junk shares the single unknown bucket (fail closed)", () => {
  for (const junk of ["", "unknown", "not-an-ip", "999.1.1.1", "2001:::1", null, undefined]) {
    assert.equal(rateLimitBucketKey(junk), "unknown", String(junk));
  }
});

check("light hold weighs 1 (cycle-18 counts unchanged)", () => {
  assert.equal(quoteHoldWeight({ units: 1, amountMinor: 4200 }), 1);
  assert.equal(quoteHoldWeight({ units: 1, durationMinutes: 45, amountMinor: 4500 }), 1);
  assert.equal(quoteHoldWeight(), 1);
});
check("quantity weighs linearly", () => {
  assert.equal(quoteHoldWeight({ units: 20, amountMinor: 84_000 }), 20);
  assert.equal(quoteHoldWeight({ units: 4, amountMinor: 16_800 }), 4);
});
check("slot duration x party size weighs against the 45m baseline", () => {
  assert.equal(quoteHoldWeight({ units: 1, durationMinutes: 60, amountMinor: 9000 }), 2);
  assert.equal(quoteHoldWeight({ units: 4, durationMinutes: 45, amountMinor: 18_000 }), 4);
  assert.equal(quoteHoldWeight({ units: 4, durationMinutes: 60, amountMinor: 36_000 }), 6);
  assert.equal(quoteHoldWeight({ units: 1, durationMinutes: 120, amountMinor: 15_000 }), 3);
});
check("price floors the weight at one unit per 100.00 held", () => {
  assert.equal(quoteHoldWeight({ units: 1, amountMinor: 12_800 }), 2);
  assert.equal(quoteHoldWeight({ units: 1, amountMinor: 10_000 }), 1);
  assert.equal(quoteHoldWeight({ units: 1, amountMinor: 10_001 }), 2);
});
check("dimensions floor via max, never double-count via sum", () => {
  // 4 units worth 400.00: quantity 4, price 4 -> 4, not 8.
  assert.equal(quoteHoldWeight({ units: 4, amountMinor: 40_000 }), 4);
});
check("invalid inputs degrade, never below 1", () => {
  assert.equal(quoteHoldWeight({ units: 0, durationMinutes: -5, amountMinor: Number.NaN }), 1);
  assert.equal(quoteHoldWeight({ units: "20", amountMinor: "999999" }), 1);
});

console.log(`\n${pass}/${pass} checks passed — identity rate-limit helper green.`);
