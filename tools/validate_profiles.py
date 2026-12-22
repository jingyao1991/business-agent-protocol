#!/usr/bin/env python3
"""Validate Merchant Agent Protocol vertical-profile examples.

For every profiles/<name>/ directory:
  - capabilities.example.json (array) — each item validated against
    schemas/capability.schema.json, and each must declare <name> in
    vertical_profiles;
  - quote.example.json (if present) — validated against
    schemas/quote.schema.json, its capability_id must be one of the
    profile's capabilities, and its commitment_hash must recompute
    per spec/CANONICALIZATION.md (canonical JSON, sorted keys, no
    whitespace, signature/commitment_hash removed). The example
    signature is illustrative and is not verified.

Cross-schema $refs resolve locally (no network), reusing
tools/validate_schemas.py.

Usage:  python3 tools/validate_profiles.py [--profiles DIR] [--schemas DIR]
Exit:   0 = all pass, 1 = validation failures, 2 = setup error.
Requires: jsonschema (pip install jsonschema).
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validate_schemas import load_json, make_validator  # noqa: E402


def canonical(value):
    """Merchant Agent Protocol canonical JSON subset (spec/CANONICALIZATION.md): keys sorted
    recursively, no whitespace. Signed objects carry integers only."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


# First-vertical completeness (fundamentals brief): service catalog,
# availability, booking create/change/cancel, quote request, handoff.
REQUIRED_CAPABILITIES = {
    "appointments": {
        "appointment.list_services", "appointment.search_availability",
        "appointment.reserve", "appointment.reschedule",
        "appointment.cancel", "appointment.status",
        "appointment.request_quote", "appointment.request_handoff",
    },
}
# Anonymous read capabilities must demand no user data / no approval;
# committing capabilities must require approval + binding quote.
ANONYMOUS = {"appointment.list_services", "appointment.search_availability"}
COMMITTING = {"appointment.reserve", "appointment.reschedule",
              "appointment.cancel", "appointment.request_quote"}


def check(validator, instance, label):
    errors = sorted(validator.iter_errors(instance),
                    key=lambda e: list(e.absolute_path))
    if errors:
        print(f"FAIL {label} ({len(errors)} error(s))")
        for err in errors:
            where = ".".join(str(p) for p in err.absolute_path) or "<root>"
            print(f"     {where}: {err.message}")
        return 1
    print(f"PASS {label}")
    return 0


def main():
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profiles", type=Path, default=root / "profiles")
    parser.add_argument("--schemas", type=Path, default=root / "schemas")
    args = parser.parse_args()

    store = {}
    for path in sorted(args.schemas.glob("*.schema.json")):
        doc = load_json(path)
        if "$id" in doc:
            store[doc["$id"]] = doc
    cap_validator = make_validator(
        load_json(args.schemas / "capability.schema.json"), store)
    quote_validator = make_validator(
        load_json(args.schemas / "quote.schema.json"), store)

    profile_dirs = sorted(p for p in args.profiles.iterdir() if p.is_dir()) \
        if args.profiles.is_dir() else []
    if not profile_dirs:
        print(f"ERROR: no profiles found in {args.profiles}", file=sys.stderr)
        return 2

    failures = total = 0
    for profile in profile_dirs:
        cap_ids = []
        caps_file = profile / "capabilities.example.json"
        if caps_file.is_file():
            caps = load_json(caps_file)
            if not isinstance(caps, list) or not caps:
                print(f"FAIL {profile.name}/capabilities.example.json: "
                      "must be a non-empty array")
                failures += 1
                total += 1
                caps = []
            for cap in caps:
                total += 1
                failures += check(
                    cap_validator, cap,
                    f"{profile.name} capability "
                    f"{cap.get('capability_id', '?')} vs capability.schema.json")
                cap_ids.append(cap.get("capability_id"))
                total += 1
                if profile.name in (cap.get("vertical_profiles") or []):
                    print(f"PASS {profile.name} capability "
                          f"{cap.get('capability_id')} declares "
                          f"vertical_profiles=[{profile.name}]")
                else:
                    print(f"FAIL {profile.name} capability "
                          f"{cap.get('capability_id')} does not declare "
                          f"vertical_profiles=[{profile.name}]")
                    failures += 1

        required = REQUIRED_CAPABILITIES.get(profile.name, set())
        if required:
            total += 1
            missing = sorted(required - set(cap_ids))
            if missing:
                print(f"FAIL {profile.name} missing required capabilities {missing}")
                failures += 1
            else:
                print(f"PASS {profile.name} complete capability set "
                      f"({len(required)} required, brief coverage)")
            caps_by_id = {}
            if caps_file.is_file():
                caps_by_id = {c.get("capability_id"): c
                              for c in load_json(caps_file)
                              if isinstance(c, dict)}
            for cid in sorted(ANONYMOUS & required):
                total += 1
                cap = caps_by_id.get(cid, {})
                if cap.get("approval_requirement") == "none" and not cap.get("data_required"):
                    print(f"PASS {cid} anonymous (no approval, no user data)")
                else:
                    print(f"FAIL {cid} must be approval-free with empty data_required")
                    failures += 1
            for cid in sorted(COMMITTING & required):
                total += 1
                cap = caps_by_id.get(cid, {})
                if (cap.get("approval_requirement") not in (None, "none")
                        and (cap.get("commitment") or {}).get("binding_quote")):
                    print(f"PASS {cid} committing (approval + binding quote)")
                else:
                    print(f"FAIL {cid} must require approval and a binding quote")
                    failures += 1

        quote_file = profile / "quote.example.json"
        if quote_file.is_file():
            quote = load_json(quote_file)
            total += 1
            failures += check(quote_validator, quote,
                              f"{profile.name} quote vs quote.schema.json")
            total += 1
            if quote.get("capability_id") in cap_ids:
                print(f"PASS {profile.name} quote capability_id "
                      f"{quote.get('capability_id')} is a profile capability")
            else:
                print(f"FAIL {profile.name} quote capability_id "
                      f"{quote.get('capability_id')} not in {cap_ids}")
                failures += 1
            total += 1
            unsigned = {k: v for k, v in quote.items()
                        if k not in ("signature", "commitment_hash")}
            digest = hashlib.sha256(
                canonical(unsigned).encode("utf-8")).hexdigest()
            if digest == (quote.get("commitment_hash") or {}).get("value"):
                print(f"PASS {profile.name} quote commitment_hash recomputes "
                      "(spec/CANONICALIZATION.md)")
            else:
                print(f"FAIL {profile.name} quote commitment_hash mismatch: "
                      f"example has "
                      f"{(quote.get('commitment_hash') or {}).get('value')}, "
                      f"recomputed {digest}")
                failures += 1

    print(f"\n{total - failures}/{total} checks passed"
          + ("" if failures == 0 else f", {failures} FAILED"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
