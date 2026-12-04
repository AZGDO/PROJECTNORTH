# Behavioral specifications

Every file in this directory is a behavior-first specification with a stable `NT-<AREA>-<NNNN>` identifier. Specs are inputs to implementation, not notes copied from decompiler output.

Required top-level fields:

```toml
id = "NT-AREA-0000"
title = "short behavioral name"
state = "draft" # draft / specified / superseded / rejected
owner = "manager-or-area"
target_versions = ["windows-11-24h2-x64"]
evidence_class = "black-box" # official / target-binary-fact / black-box / decompiler-derived / independent-reference / inference
confidence = "low" # low / medium / high
implementation = ""
tests = []

[behavior]
summary = "externally visible behavior"
preconditions = []
requirements = []
uncertainty = []

[provenance]
notes = "source classification and contamination notes"
```

High-risk undocumented behavior should add validation order, security checks, state transitions, concurrency rules, error paths, quirks, and exact test references before implementation.
