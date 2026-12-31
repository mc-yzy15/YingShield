# Domain docs

This file explains how the engineering skills should consume the repo's domain documentation.

## Read before exploring

- Read `GLOSSARY.md` at the repo root, or read `GLOSSARY-MAP.md` if it exists. The map points to one `GLOSSARY.md` per context. Read each one relevant to the topic.
- Read ADRs in `docs/adr/` that touch the area under work. In multi-context repos, also check `src/<context>/docs/adr/` for context-specific decisions.

If any of these files do not exist, proceed silently. Do not flag their absence or suggest creating them upfront. The `/domain-modeling` skill creates them when terms or decisions are resolved.

## File structure

Single-context repos use one glossary and one ADR directory at the root.

~~~text
/
├── GLOSSARY.md
├── docs/adr/
│   ├── 0001-example-decision.md
│   └── 0002-another-decision.md
└── src/
~~~

Multi-context repos use a root map with per-context glossary and ADR files.

~~~text
/
├── GLOSSARY-MAP.md
├── docs/adr/
└── src/
    ├── context-one/
    │   ├── GLOSSARY.md
    │   └── docs/adr/
    └── context-two/
        ├── GLOSSARY.md
        └── docs/adr/
~~~

## Use the glossary vocabulary

When output names a domain concept, such as in an issue title, refactor proposal, hypothesis, or test name, use the term defined in `GLOSSARY.md`. Avoid synonyms the glossary explicitly rejects.

If the concept is not in the glossary, reconsider whether the project uses that language or note a real gap for `/domain-modeling`.

## Flag ADR conflicts

If output contradicts an existing ADR, surface the conflict explicitly and explain why reopening it may be worthwhile.
