# Work item schema

Every file in `swarm/queue/*.toml` is one work item:

```toml
id = "WI-0001"                     # unique, stable
title = "Short imperative title"
role = "spec"                      # spec | implement | verify | bench | review
area = "ob"                        # compatibility-matrix component id
matrix_ids = ["NT-OB-0001"]         # spec IDs this item advances
priority = 10                      # lower runs first
depends_on = ["WI-0000"]            # must all be done first
status = "todo"                    # todo|ready|in-progress|review|done|blocked|failed

# What the agent must produce.
goal = """
One paragraph: the behavior or artifact to produce, and why.
"""

# How the agent proves it.
acceptance = [
  "cargo test -p north-core",
  "python scripts/validate_repo.py",
  "new spec analysis/specs/NT-OB-0046.toml with evidence_class and provenance",
]

# Files the agent may edit; anything else is out of scope.
scope = ["crates/north-core/src/object.rs", "analysis/specs/"]

# Evidence or tools the agent may consult (paths, URLs, fast-decomp commands).
evidence = []

# Notes added by the orchestrator or agent: status history, blocking reason.
notes = ""
```

## Rules

1. `id` never changes. Re-scope by editing `goal`/`acceptance`, not by deleting.
2. `depends_on` expresses both build order and clean-room separation.
3. `scope` is a hard boundary: an agent that must edit outside it reports back
   instead of editing.
4. `acceptance` commands must be runnable from the repository root on the
   orchestrator machine; if a command needs QEMU it must be marked
   `qemu:` and is allowed to be skipped on hosts without it (recorded as
   skipped, not passed).
5. `matrix_ids` must name a known spec: either listed by a component in
   `analysis/compatibility-matrix.toml` or present as
   `analysis/specs/NT-*.toml` (specs can precede their matrix entry). The
   validator checks this so the queue cannot drift from the real inventory.
