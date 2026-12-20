#!/usr/bin/env python3
"""Validate Business Agent Protocol schemas and examples.

Checks that every schema in schemas/ is a valid JSON Schema draft 2020-12
document, then validates every examples/<name>.example.json against
schemas/<name>.schema.json, resolving cross-schema $refs locally (no network).

Usage:  python3 tools/validate_schemas.py [--schemas DIR] [--examples DIR]
Exit:   0 = all pass, 1 = validation failures, 2 = setup error.
Requires: jsonschema (pip install jsonschema).
"""
import argparse
import json
import sys
from pathlib import Path

try:
    from jsonschema import Draft202012Validator, FormatChecker
except ImportError:
    print("ERROR: jsonschema is not installed. Run: pip install jsonschema",
          file=sys.stderr)
    sys.exit(2)


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def make_validator(schema, store):
    """Build a validator that resolves $refs from the local store.

    Works with both modern jsonschema (>=4.18, `referencing`) and older
    releases (`RefResolver`)."""
    try:
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT202012

        registry = Registry().with_resources(
            (uri, Resource.from_contents(doc, default_specification=DRAFT202012))
            for uri, doc in store.items()
        )
        return Draft202012Validator(
            schema, registry=registry, format_checker=FormatChecker())
    except ImportError:
        from jsonschema import RefResolver

        resolver = RefResolver(base_uri=schema.get("$id", ""),
                               referrer=schema, store=store)
        return Draft202012Validator(
            schema, resolver=resolver, format_checker=FormatChecker())


def main():
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schemas", type=Path, default=root / "schemas")
    parser.add_argument("--examples", type=Path, default=root / "examples")
    args = parser.parse_args()

    schema_files = sorted(args.schemas.glob("*.schema.json"))
    if not schema_files:
        print(f"ERROR: no schemas found in {args.schemas}", file=sys.stderr)
        return 2

    failures = 0
    schemas, store = {}, {}
    for path in schema_files:
        name = path.name[: -len(".schema.json")]
        try:
            doc = load_json(path)
            Draft202012Validator.check_schema(doc)
        except Exception as exc:  # invalid JSON or invalid schema
            print(f"FAIL schema {path.name}: {exc}")
            failures += 1
            continue
        schemas[name] = doc
        if "$id" in doc:
            store[doc["$id"]] = doc
        print(f"PASS schema {path.name}")

    example_files = sorted(args.examples.glob("*.example.json"))
    if not example_files:
        print(f"ERROR: no examples found in {args.examples}", file=sys.stderr)
        return 2

    for path in example_files:
        name = path.name[: -len(".example.json")]
        if name not in schemas:
            print(f"FAIL example {path.name}: no matching schema {name}.schema.json")
            failures += 1
            continue
        try:
            instance = load_json(path)
        except Exception as exc:
            print(f"FAIL example {path.name}: invalid JSON: {exc}")
            failures += 1
            continue
        validator = make_validator(schemas[name], store)
        errors = sorted(validator.iter_errors(instance),
                        key=lambda e: list(e.absolute_path))
        if errors:
            failures += 1
            print(f"FAIL example {path.name} vs {name}.schema.json "
                  f"({len(errors)} error(s))")
            for err in errors:
                where = ".".join(str(p) for p in err.absolute_path) or "<root>"
                print(f"     {where}: {err.message}")
        else:
            print(f"PASS example {path.name} vs {name}.schema.json")

    total = len(schema_files) + len(example_files)
    print(f"\n{total - failures}/{total} checks passed"
          + ("" if failures == 0 else f", {failures} FAILED"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
