# nix-nftypes

Strict Nix types, an ergonomic DSL, and pure renderers for nftables rulesets, checked against the nftables that nixpkgs packages.

## Model

**Schema**:
The Nix types that model libnftables JSON, from primitive enums up to a complete ruleset, including the shapes `nft` emits on read-back.
_Avoid_: type layer, nft-types layer

**Tag**:
The single attribute name that selects one variant of a statement or expression, such as `match` or `counter`.
_Avoid_: kind (for statements and expressions)

**Expression key**:
The word that selects what an expression such as `meta`, `ct`, or `socket` reads, such as `mark` or `helper`. It also decides how nft reads a value the expression is compared with.
_Avoid_: key (on its own, where a map's or set's key could be meant)

**Key alias**:
An Expression key that nft accepts as a second name for another and lists under that other name, such as `ibriport` for `ibrname`. It has no Field leaf.

**Object kind**:
One of the things a command can add, delete, or list, such as a table, chain, rule, set, flowtable, or counter.
_Avoid_: object type

**Named object**:
An object kind other than a table, chain, or rule, declared by name inside a table and referenced by that name.

**Reference**:
A value inside a rule that names a Named object: `@name` for a set, map, or flowtable, and the bare name for a stateful object. A name that declares or selects an object is not a reference and takes no `@`.

**Selector**:
The fields that pick one existing object for a `delete`, `destroy`, `list`, `flush`, or `reset` command: its family, table, and name or handle, plus only the fields nft reads for that verb.

**Ruleset**:
The ordered commands and listed objects that `nft` loads as one batch. The DSL builds one from commands and table trees.

**Stateful statement**:
A statement that keeps state per packet flow or per element, as nft marks one: an inline counter, quota, limit, ct count, or last. Only a stateful statement can attach to a set's elements or to a meter; a Reference to a named object is not one.
_Avoid_: stateful object (that is a named object)

**Restricted type**:
A statement or expression type narrowed to a chosen set of tags, so a downstream option can reject every other tag.
_Avoid_: subset

**Placement**:
The family, chain type, and hook of a base chain taken together, which the static compatibility tables either allow or forbid.

**Validation**:
Checking a value against a schema type, which fails naming the field that does not fit. It is a step the caller takes explicitly; rendering never does it.
_Avoid_: type-checking (on its own), verification (that names the test runs)

**Symbolic priority**:
A named chain priority such as `filter` or `srcnat`, whose integer value depends on the family, and which nft accepts only at some hooks of some families.

**Known difference**:
A documented place where the schema knowingly differs from the Authority: a parser form it rejects, a parser condition it leaves to `nft`, a read-back asymmetry, or a value the text grammar cannot spell.

## DSL

**DSL**:
The convenience layer that builds the same schema-shaped values with less repetition; it is not a second model.

**Field leaf**:
A pre-built expression for a common protocol or metadata field, such as the TCP destination port or the conntrack state, that nft loads as written in some rule.
_Avoid_: field (on its own), leaf (on its own)

**Refinement**:
A field of an expression that qualifies its key, such as a conntrack direction, an address family, or the flags of a FIB lookup. Most keys take a refinement optionally, but some require one, as every IPsec key requires a direction. A key that nft loads only with a refinement has no Field leaf.

**Variant namespace**:
A statement constructor that is callable for its common form and carries named variants for the others, such as `counter.auto` or `counter.ref`.
_Avoid_: callable attrset

**Table tree**:
A declarative description of one table: its options, its named objects, and its chains with their ordered rules.
_Avoid_: table node, declarative table structure

**Scope**:
The family, table, chain, and name that a body takes from its position in a table tree. Nesting owns scope; an explicit field that disagrees is a scope conflict.

**JSON spelling**:
The name libnftables JSON gives a field whose DSL name differs, such as `rate_unit` for `rateUnit` or `expr` for a rule's `statements`. No DSL body takes it.
_Avoid_: JSON name, alias

**Expansion**:
Turning a table tree into an ordered list of commands: the table, its chains, its named objects, then its rules.

**Raw attrset**:
A hand-written value that the DSL did not build and nothing has validated as a whole; a DSL-built value inside it, such as a statement, was validated when built. A raw attrset among a ruleset's commands is a raw command.

**Escape hatch**:
A lower-level path to a parser form the convenience API does not cover: a generic constructor, such as `expr.payloadRaw`, or a raw attrset.

## Rendering

**Renderer**:
A pure function that cleans a value and turns it into one output form without validating it or calling `nft`. The JSON and imperative-form renderers take only a Ruleset, the block-form renderers a Table tree.
_Avoid_: serializer (that names nftables' own JSON output)

**Compatibility target**:
The output form whose acceptance by the Authority the project claims: JSON. Text is a secondary form with its own, narrower evidence.
_Avoid_: authoritative renderer

**Imperative form**:
nftables text written as top-level commands such as `add table` and `add rule`, for loading with `nft -f`.

**Block form**:
nftables text for the contents of one table, without its wrapper and with rules inside their chains, for a host that supplies the `table { … }` wrapper.
_Avoid_: block output, table-block output

**Cleaning**:
Removing module markers and unset optional fields from a value before rendering while keeping meaningful nulls. Cleaning is not validation.
_Avoid_: normalization

**Nft-safe**:
Of a string: emitted into nftables text, it parses as exactly the one token or quoted string intended. nftables text has no escape syntax, so a value that is not nft-safe is refused, never escaped.
_Avoid_: escaped

**Refusal**:
The error a renderer raises instead of emitting a value that is not nft-safe; it names the refused field.
_Avoid_: rejection (that is what the schema or the parser does)

## Upstream compatibility

**Package set**:
The packages of one nixpkgs revision, whose `nft` binary, patched nftables source, and `lib` a test run uses.
_Avoid_: channel

**Authority**:
What decides whether the model is right: the package set's `nft` binary and patched nftables source, and its `lib` for module validation.
_Avoid_: oracle

**Patched source**:
The nftables release source with every downstream nixpkgs patch applied, which is exactly what the packaged binary was built from.

**Corpus**:
nftables' own statement test cases, taken from the patched source, which the schema must accept.

**Baselined divergence**:
A named category of corpus statements that the schema knowingly rejects, recorded with its reason. The baseline lists every one; a category that no statement matches any more must be pruned.
_Avoid_: named pattern, known gap

**Drift**:
A difference between the Authority and the model, or between the locked and pinned patched source, that no Known difference accounts for yet.

**Pin**:
The stable or unstable nixpkgs revision that a project policy release approves; the policy tests every change with both, and tests proposed pins before releasing them.

**Source watch**:
The daily job that compares each Pin's patched source with the locked one and keeps a Drift issue open while they differ.

**Drift issue**:
The issue the Source watch keeps open for a Pin while its patched source differs from the lock; each Pin has at most one, which carries the latest report.

**Read-back**:
The JSON that `nft` emits when it lists loaded state, which the schema must also accept.
_Avoid_: round trip

**Render equivalence**:
The check that a case loaded through JSON and the same case loaded through each text form, imperative and block, list the same ruleset.
_Avoid_: JSON/text equivalence

## Tests

**Live test**:
A test that runs the package set's real `nft` parser or loads rulesets into a kernel; live tests run as VM tests.

**Probe**:
A build step that runs `nft` or the source tooling and writes a Record without judging the result.

**Record**:
The JSON a Probe writes: each run's exit status and output, which a Suite then asserts on.
_Avoid_: observation

**Suite**:
A set of nix-unit tests in one file. Unit suites (`tests/unit/`) assert on values; integration suites (`tests/integration/`) assert on Records.

**Integration case**:
A named ruleset that the Live tests share. It is unrelated to the integration test kind (`tests/integration/`).

**Named exclusion**:
An Integration case removed from one Live test before it runs, with the reason written in code.
_Avoid_: skip
