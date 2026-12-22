#!/usr/bin/env node
// Cycle 19: key-status policy must judge from the SIGNED body timestamp,
// never unauthenticated signature.signed_at (KNOWN-ISSUES #5).
// Backdating signed_at must not resurrect a revoked/retired key, and
// valid_from must be enforced. Identity verifier is the shared copy;
// SDK/validator/adversarial copies mirror it (sweep covers them).
import { generateKeyPairSync, sign } from "node:crypto";
import { canonical, verifyDocument } from "../identity/verify.mjs";
let passed=0, failed=0;
const check=(n,ok)=>{console.log(`  ${ok?"PASS":"FAIL"}  ${n}`); ok?passed++:failed++;};
const {privateKey,publicKey}=generateKeyPairSync("ed25519");
const pub=publicKey.export({format:"jwk"}).x;
function signDoc(doc,signed_at){const{signature:_s,...u}=doc;return{...u,signature:{algorithm:"Ed25519",key_id:"k1",value:sign(null,Buffer.from(canonical(u),"utf8"),privateKey).toString("base64url"),signed_at}};}
const entry=(extra)=>[{key_id:"k1",algorithm:"Ed25519",public_key:pub,...extra}];
// Receipt executed AFTER revocation, signed_at backdated before it.
const forged=signDoc({receipt_id:"r1",executed_at:"2026-12-22T00:00:00.000Z"},"2026-12-01T00:00:00.000Z");
check("revoked: backdated signed_at + post-revocation executed_at rejected",
  !verifyDocument(forged,entry({status:"revoked",revoked_at:"2026-12-10T00:00:00.000Z"}),{archival:true}));
const legit=signDoc({receipt_id:"r2",executed_at:"2026-12-05T00:00:00.000Z"},"2026-12-22T00:00:00.000Z");
check("revoked: pre-revocation executed_at accepted despite later signed_at",
  verifyDocument(legit,entry({status:"revoked",revoked_at:"2026-12-10T00:00:00.000Z"}),{archival:true}));
check("retired: post-valid_until occurred_at rejected despite backdated signed_at",
  !verifyDocument(signDoc({event_id:"e1",occurred_at:"2026-12-22T00:00:00.000Z"},"2026-12-01T00:00:00.000Z"),
    entry({status:"retired",valid_until:"2026-12-10T00:00:00.000Z"}),{archival:true}));
check("archival with no body timestamp fails closed under revoked key",
  !verifyDocument(signDoc({receipt_id:"r3"},"2026-12-01T00:00:00.000Z"),
    entry({status:"revoked",revoked_at:"2026-12-10T00:00:00.000Z"}),{archival:true}));
check("valid_from: body timestamp before valid_from rejected (active key)",
  !verifyDocument(signDoc({issued_at:"2026-12-01T00:00:00.000Z"},"2026-12-22T00:00:00.000Z"),
    entry({status:"active",valid_from:"2026-12-10T00:00:00.000Z"})));
check("valid_from: body timestamp after valid_from accepted",
  verifyDocument(signDoc({issued_at:"2026-12-22T00:00:00.000Z"},"2026-12-01T00:00:00.000Z"),
    entry({status:"active",valid_from:"2026-12-10T00:00:00.000Z"})));
console.log(`\nTotal: ${passed} passed, ${failed} failed`);
process.exit(failed?1:0);
