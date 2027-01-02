# API reference

The flake exports a system-independent `lib`. Import it as:

```nix
nftlib = inputs.nix-nftypes.lib;
```

## Validation model

There are three distinct operations:

1. **Validation** through `nftlib.validate` and the `nftlib.types` schema.
2. **DSL construction**, which validates assembled table objects, chains, rules,
   statements, expressions, and command-builder bodies when evaluation forces
   them.
3. **Rendering**, which cleans and serializes a value but does not perform a
   complete schema validation pass on arbitrary raw attrsets.

Validate hand-written input explicitly with `validate type value`:

```nix
let
  raw = {
    nftables = [
      { flush = { ruleset = null; }; }
      { add = { table = { family = "inet"; name = "filter"; }; }; }
    ];
  };
in
nftlib.toJson (nftlib.validate nftlib.types.ruleset raw)
```

`validate` takes any schema type and returns the value unchanged: an option the
value leaves unset stays absent. `validate` forces the whole value, so every
check runs before it returns, however deep. A mismatch throws the module
system's error, whose option path starts with `validate`, such as
`validate.nftables."[definition 1-entry 2]".add.chain.policy`. Swapped
arguments, a first argument that is not a schema type, a table tree as the
value, and a module property such as `lib.mkIf` in the value throw a
`nix-nftypes: validate:` error instead; expand a table tree with
`dsl.ruleset [ … ]`.

`dsl.ruleset` takes a list of Table trees, rulesets, raw command attrsets, and
nested lists of these. Nested lists flatten first; Table trees of the same
family and name with no command between them merge before Expansion and validate
as one tree, at the position of the first of them (see
[Declarative table tree](#declarative-table-tree)). A ruleset's commands are
spliced in place, so `dsl.ruleset [ base extra ]` composes two rulesets; raw
command attrsets are deliberately passed through as an escape hatch. A non-list
argument or any other child throws, naming what it got; a builder not yet
called, such as `dsl.flush.ruleset`, throws asking to call it. Only the order of
the commands is checked: a reset that nft would ignore throws (see
[Commands](#commands)). A statement that a builder or match operator made is
validated by it, inside a raw command too.

Table trees derive scope from nesting. Explicit `family` and `name` fields in a
`dsl.table` body must match its positional arguments; `family`, `table`, and
`name` fields on named objects and chains must match the enclosing table and
collection key; `family`, `table`, and `chain` on rules must match their parent
table and chain. Matching fields are accepted. Conflicts raise an error naming
the field, for example `chains.input.rules.0.chain`, in both command and block
rendering. Explicit command builders and raw commands remain available for
independently chosen scope.

Every library error starts `nix-nftypes: <API>: `, naming what the caller
called: a builder such as `dsl.create.ctCount`, a table tree as
`dsl.table inet.t` followed by the field's path, a renderer such as `toText` or
`toTextBlock`, `types.statementOf`, or a helper such as
`compatibility.priorityValue`. A text Refusal is never hard-wrapped: one line
explains it, an `Offending value: <JSON>` line follows when it has a value, and
it ends with `Field: <label>.` ([ADR 0004](adr/0004-refuse-unsafe-text.md)).

## Schema types

`nftlib.types` combines primitive and composable types.

### Main types

| Type             | Shape                                                                                                                                            |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `ruleset`        | `{ nftables = [ ... ]; }` envelope; a reset of a counter, quota, set, map, or rule only as its last entry                                        |
| `command`        | one command wrapper such as `add`, `delete`, or `flush`                                                                                          |
| `expression`     | scalar, list, or tagged expression                                                                                                               |
| `statement`      | one tagged rule statement                                                                                                                        |
| `addObject`      | the 16 add-object tags; no body takes a `handle`                                                                                                 |
| `createObject`   | add-object tags except `rule`                                                                                                                    |
| `deleteObject`   | add-object tags except `ct count`, `ct timeout`, and `ct expectation`; a named object by `name` or `handle`, but a ct helper by `name` only      |
| `destroyObject`  | the same tags as `deleteObject`; a named object by `name`                                                                                        |
| `listObject`     | table, chain, set, map, counter, quota, limit, ct helper, secmark, meter, or ruleset                                                             |
| `readBackObject` | a bare listed object, as `nft -j list` emits: add-object tags plus `metainfo`, `meter`, and the Read-back-only `tunnel`; each keeps its `handle` |
| `flushObject`    | table, chain, set, map, meter, or ruleset                                                                                                        |
| `resetObject`    | counter, quota, rule, set, map, or element                                                                                                       |
| `insertObject`   | a rule                                                                                                                                           |
| `replaceObject`  | a rule with the `handle` of the rule it replaces                                                                                                 |
| `renameObject`   | a chain with its `newname`                                                                                                                       |

Per-variant bodies are grouped under:

- `types.expressionBodies`;
- `types.statementBodies`;
- `types.objectBodies`.

These namespaces hold bodies only, each named `<kind>Body`, such as
`types.objectBodies.setBody` and `types.statementBodies.counterBody`. A body
several tags share is named for what they share (`natBody`), a variant or a
nested part of one tag's body puts its parent first (`payloadRawBody`,
`tunnelVxlanBody`), and the body of one command puts its verb first
(`insertRuleBody`, `deleteSetBody`), and a Selector is `select<Kind>Body`
(`selectSetBody`), as is one that several verbs share, such as
`selectRulesetBody` for `flush ruleset` and `list ruleset`. A statement body includes the statement's
reference forms. Type a tagged object, such as `{ chain = { … }; }`, with its
command's union, such as `types.addObject` or `types.readBackObject`.

`types.statementBodies` holds the body of each statement tag that takes more
than `null`, the same type `types.statement` takes for that tag:
`statementBodies.logBody` accepts `null` as `{ log = null; }` does. `xtBody`
is the exception: `types.statement` rejects `xt`, and only a Read-back rule
takes it ([below](#statements)). `ct helper`,
`ct timeout`, `ct expectation`, `secmark`, and `tunnel` share `objectReferenceBody`,
a Reference: the object's name, such as `"ftp"`, or a map expression that
selects it. Every stateful statement's Reference, a counter's or a synproxy's
included, takes only these two forms, so a number or a boolean fails.
`resetBody` takes only a whole TCP option, the one expression nft's reset
statement strips. `jump` and `goto` take `verdictTargetBody`, the same type as
`types.expressionBodies.verdictTargetBody`. `accept`, `drop`, `continue`,
`return`, and `notrack` take only `null`, so they have no body there; type
their body with `types.nullLiteral`.

`types.expressionBodies` holds two element bodies. nft lists an element's
`counter`, `quota`, `limit`, `ct count`, or `last` statement as a key beside its
`val`, in a set's or map's elements and in a rule's anonymous set alike, but its
JSON parser reads only `val`, `timeout`, `expires`, and `comment`:

- `elemBody` takes those four fields, with a positive `timeout`. Input commands,
  and `types.expression`, take it, so an `add set` whose element carries a
  counter fails `validate`.
- `elemReadBackBody` takes a `timeout` of 0, as nft lists one below a second,
  and adds the five statement keys, each with the statement's
  inline body, never a Reference. `types.readBackObject` takes it for a listed
  set, map, element, or rule, so the Read-back of a set with counters validates.

A schema type can type a NixOS option that several modules define. A rule
across a body's fields, such as a delete Selector's one of `name` and
`handle`, a base chain's `type`, `hook`, and `prio`, or a ruleset's reset as
its last command, holds for the merged value: one module can set a base
chain's placement and another its `policy`, and two modules that give a
Selector a name and a handle fail.

Each submodule takes only an attrset of its fields. Unlike
`lib.types.submodule`, it rejects a module function, a path, and a `_module`
key, so a string in a union with a body, such as the synproxy reference
`"/sp1"`, is a name rather than a module file to import.

Primitive types include `family`, `hook`, `flowtableHook`, `chainType`,
`chainPolicy`, `portNumber`, `prefixLength`, `ifname`, `comment`, `logPrefix`,
`namedReference` (`"@name"`), `nullLiteral` (the JSON `null` of a body such as
`{ counter = null; }`), and the enum-backed types listed in `nftlib.enums`.

An integer field takes only the values that nft loads as written, such as 0 to
4294967295 for a set's `size`; nft keeps the low bits of a wider one. The
[schema coverage](spec-coverage.md#integers-wider-than-nfts-fields) lists the
ranges.

Type names spell their words out, even where the field they type keeps nft's
abbreviation:

| Type                    | Types                                                    | Name in 0.1.0 |
| ----------------------- | -------------------------------------------------------- | ------------- |
| `matchOperator`         | a match statement's `op`                                 | `operator`    |
| `setOperator`           | a set or map statement's `op`                            | `setOp`       |
| `flowOperator`          | a flow statement's `op`                                  | `flowOp`      |
| `ctL3Protocol`          | a ct helper, timeout, or expectation object's `l3proto`  | none          |
| `tcpUdpProtocol`        | a ct helper, timeout, or expectation object's `protocol` | `tcpUdpProto` |
| `tunnelErspanDirection` | an ERSPAN version 2 tunnel's `dir`                       | none          |

A tunnel object's `tunnel` field takes
`types.objectBodies.tunnelEncapsulationBody`, which was `tunnelNestedBody`.
There is no `types.taggedExpression`: use `expression`, or `expressionOf` for
selected tags.

### Restricted tag sets

Use `statementOf` and `expressionOf` when a downstream option should accept
only selected tags:

```nix
matchPrefix = lib.mkOption {
  type = lib.types.listOf (nftlib.types.statementOf [ "match" ]);
  default = [ ];
};

terminalVerdict = lib.mkOption {
  type = nftlib.types.statementOf [
    "accept"
    "drop"
    "jump"
    "goto"
    "return"
    "continue"
  ];
};
```

`expressionOf` covers tagged expressions only. Compose it with scalar types if
the option also accepts scalars:

```nix
type = lib.types.oneOf [
  lib.types.str
  lib.types.int
  (nftlib.types.expressionOf [ "payload" "meta" ])
];
```

An unknown tag, an empty list, or a tag that is not a string fails while
constructing the restricted type, with a `nix-nftypes: types.statementOf:` or
`nix-nftypes: types.expressionOf:` error. A value outside the restricted type
fails with the type's description, which names its tags, such as
`statement (one of: "match")`.

## DSL

### Fields and expressions

Common field leaves live under `dsl.fields`:

```nix
nftlib.dsl.fields.tcp.dport
nftlib.dsl.fields.ip.saddr
nftlib.dsl.fields.ct.state
nftlib.dsl.fields.meta.iifname
nftlib.dsl.fields.rt.mtu
```

Each leaf is an expression nft loads as written in some rule, though the rule
can need a particular table family or hook: `fields.rt.nexthop` loads in an
`ip` or `ip6` table, not in an `inet` one. A key that nft loads only with a
refinement has no leaf; its `expr` constructor builds it:

| Key                                                                                                                 | Refinement nft requires          | Example                                                   |
| ------------------------------------------------------------------------------------------------------------------- | -------------------------------- | --------------------------------------------------------- |
| every FIB result                                                                                                    | `saddr` or `daddr` among `flags` | `expr.fib { result = "oif"; flags = [ "saddr" "iif" ]; }` |
| the conntrack keys `saddr`, `daddr`, `proto-src`, `proto-dst`, `ip saddr`, `ip daddr`, `ip6 saddr`, and `ip6 daddr` | `dir`                            | `expr.ct { key = "saddr"; dir = "original"; }`            |
| every IPsec key                                                                                                     | `dir`                            | `expr.ipsec { key = "reqid"; dir = "in"; }`               |

`expr.fib`, `expr.ct`, and `expr.ipsec` throw, naming the builder, without
their Refinement. `expr.ct` also throws for a direction on a key nft reads none
for: only `l3proto`, `protocol`, `packets`, `bytes`, `avgpkt`, `zone`, and the
keys above take one. The error states the rule as the body's type:

```text
nix-nftypes: dsl.expr.fib: not of type `fib body with saddr or daddr among its flags'.
```

Each key has one name: a leaf, or the constructor that takes its refinement.
`expr.ct`, `expr.rt`, and `expr.osf` build a key with its `dir`, `family`, or
`ttl`. Given a key that has a leaf and no refinement, they throw and point to
the leaf:

```text
nix-nftypes: dsl.expr.ct: `expr.ct` builds a ct expression with a refinement; without one, write the Field leaf `fields.ct.mark`
```

`fields.meta` has no leaf for `ibriport`, `obriport`, or `secpath`, nft's
aliases for `ibrname`, `obrname`, and `ipsec`. `types.metaKey` accepts them,
so `validate` takes them as raw input. Likewise `fields.vlan` has no leaf for
`cfi`, nft's alias for `dei`.

`validate` checks raw input against the same rules. A ct expression has no
`family` field: nft's JSON parser ignores one, and a key such as `ip saddr`
names its family. The text renderer refuses a raw ct `family`.

Every payload field nft's JSON parser loads as written has a leaf, in
camelCase, such as `fields.ip.fragOff` for nft's `ip frag-off`, so there is no
`expr` constructor for a named payload field. A field computed at evaluation
is `fields.${protocol}.${field}`. Two payload forms have their constructors,
because no leaf expresses them: `expr.payloadRaw` reaches any bits under a
header layer, and `expr.payloadTunnel` a field of a tunnel's inner header, as
the `vxlan` and `geneve` fields load only that way. nft also takes `l4proto`
on `ip`, `ip6`, and `gre`, but loads it as other header bits, so it has no
leaf. The other `dsl.expr` builders are:

- header options and extension headers: `expr.tcpOption`, `expr.tcpOptionRaw`,
  `expr.ipOption`, `expr.sctpChunk`, `expr.dccpOption`, which takes the option
  type number, and `expr.exthdr`, for an IPv6 extension header. nft's JSON
  requires an `offset` for a field of `rt0`, which it adds to the field's index:
  `{ name = "rt0"; field = "addr[1]"; offset = 1; }` is `addr[2]`, and
  `offset = 0` the field itself. No other header takes one;
- structure: `expr.concat`, `expr.prefix`, `expr.range`, `expr.set`,
  `expr.setRef`, `expr.map`, and `expr.elem`;
- generated values: `expr.numgen`, `expr.jhash`, and `expr.symhash`;
- the binary operators: `expr.bitAnd`, `expr.bitOr`, `expr.bitXor`,
  `expr.shiftLeft`, and `expr.shiftRight`, as in
  `expr.bitAnd fields.meta.mark 255`.

Every `dsl.expr` builder but `setRef` validates its body when called, against
the body `types.expression` takes for its tag, as the statement builders do
(see [Statements](#statements)). A wrong value, an unknown argument, or a
missing required one throws with an option path that starts with the builder,
such as `dsl.expr.ct.key`; a positional builder whose body is a list, such as
`expr.concat`, names the internal option `value`. A builder that takes one
attrset takes the fields of its body in `types.expressionBodies`, and builders
that build one form of a body take that form only: `expr.payloadRaw`,
`expr.payloadTunnel`, `expr.tcpOption`, and `expr.tcpOptionRaw`. `setRef`
checks its name itself.

`expr.elem` takes `val`, `timeout`, `expires`, and `comment`, the fields of
`types.expressionBodies.elemBody`. An element goes in a set, as a member or in a
map member's pair, or in `setStmt` and `mapStmt`; anywhere else in a match's
right side or a mangle value it throws, since nft aborts or fails on one there.
nft lists an element's `counter`, `quota`, `limit`, `ct count`, or `last` beside
its value, but its JSON parser ignores them, so `expr.elem` rejects them as
unknown options.

`timeout` is how long the element lives, in seconds, and is positive, as nft
takes 0 as unset. `expires` is the time an element listed in a set or map has
left. nft drops `expires` in a statement, so `setStmt`, `mapStmt`, and `meter`
throw for one; give the element a `timeout`, which `mapStmt` takes on its `key`
and not on its `data`. The
[schema coverage](spec-coverage.md#element-lifetimes-nft-drops) describes these
rules, and how to write an element that doesn't expire.

Top-level match helpers include:

- `eq`, `ne`, `lt`, `gt`, `le`, `ge`;
- `inSet`, `notInSet`;
- `hasAnyFlag`, nft's `in` operator, which matches when any of the given flags
  is set: `hasAnyFlag tcp.flags [ "syn" "ack" ]` is `tcp flags syn, ack`. It
  takes a bare bitmask key (`tcp.flags`, named or inner-tunnel, or `ct.state`,
  `ct.status`, `ct.label`, or `ct.event`) and flags on the right. For any other
  key or a masked left side it throws, pointing to
  `ne (expr.bitAnd key flags) 0` (combine several flags with `expr.bitOr`; for
  `ct.label`, pass the flags directly to `hasAnyFlag`, since nft reads `0` as
  bit 0). For a set or set reference it throws and points to a list of flags or
  `inSet`. For a range or prefix it throws and points to `eq`.

Each family has one job. `eq` and `ne` compare with one value, `inSet` and
`notInSet` test membership in a list, a set expression, or a named set's
`"@name"`, and `hasAnyFlag` tests flag bits on a bare bitmask key, though nft
writes both `eq` and `inSet` as `==` and `ne` and `notInSet` as `!=`. So `eq`
with a set throws and points to `inSet`, as `ne` does to `notInSet`, and
`inSet` with one value throws and points to `eq`, as `notInSet` does to `ne`.

`lt`, `gt`, `le`, and `ge` throw for `meta.hour`, or an `expr.bitAnd`, `bitOr`,
or `bitXor` on it, and point to `eq` with a range, and the schema rejects the
raw match. nft converts an hour such as `"08:00"` to UTC and corrects the wrap
past midnight only for a range on bare `meta hour`, so on a host at UTC+1 `meta
hour < "08:00"` leaves out the hour from local midnight. A number counts
seconds of the UTC day, unconverted, and is rejected too. Write the other end
of the day out:

- before 08:00: `eq meta.hour (expr.range "00:00" "07:59:59")`;
- from 20:00 on: `eq meta.hour (expr.range "20:00" "23:59:59")`.

Where nft corrects the wrap, it leaves out the first and the last second of the
range. nft lists an ordering comparison that a ruleset from elsewhere holds, so
a listed rule may hold one.

For a raw `op = "in"` match, the schema accepts a bare bitmask key against
flags, a set or set reference on the right, and a `meta hour` range (which nft
lists with `op = "in"` in Read-back). Any other input `op = "in"` match is
rejected because nft loads an exact comparison, range, or prefix match instead
of `(left & flags) != 0`. A listed rule may also hold an `op = "in"` match whose
left side combines two bitmask keys, such as
`ct state | (ct state & established)`, because nft lists that flag test so. nft
loads the listing itself as an exact comparison.

Together they cover nft's seven match operators. Each validates its match
statement when called, as the statement builders do (see
[Statements](#statements)), so `eq { bogus = 1; } 2` throws naming
`dsl.eq.left`. A caller that computes the operator writes the raw
`{ match = { op; left; right; }; }`, which rule validation checks.

A match's left side is a key, an expression that reads the packet or its
metadata, such as a Field leaf, an operation on one, such as
`expr.bitAnd fields.meta.mark 255`, or a concatenation of them. Its right side
is a value, with no key and no map lookup inside. nft refuses either swapped,
so `eq 22 fields.tcp.dport` throws, asking to swap the sides, and `validate`
rejects the raw match. `mangle key value`
takes a payload, meta, ct, or header-option key, the ones nft changes, so
`mangle 42 fields.meta.mark` throws too.

The comparisons `eq`, `ne`, `lt`, `gt`, `le`, and `ge` throw on a list.
nft reads a list there as one combination of flags, not as a set:
`eq ct.state [ "established" "related" ]` compares the state with both flags
at once and never matches, and `eq tcp.dport [ 22 80 ]` fails to load. Match
any of the values with `inSet`, any of the flags with `hasAnyFlag`, and the
exact combination with `expr.bitOr`, as in
`eq tcp.flags (expr.bitOr "syn" "ack")`.

`inSet` and `notInSet` take a list, a set expression, or a named-set
reference such as `"@trusted"`. A string without `@` throws and points to
`expr.setRef`: nft would match it as one value, such as a hostname.

An anonymous set or map holds at least one element: nft rejects an empty one,
which would match nothing. `inSet`, `notInSet`, `vmap`, `expr.map`, and
`expr.set` throw on an empty list, and `types.expression` rejects
`{ set = [ ]; }`. Leave the rule out when the list is empty, as with
`lib.optional (ports != [ ]) [ (inSet tcp.dport ports) accept ]`. A named set
or map can start without elements.

A string expression takes no `/`, in a match, a set or map element, or a
statement such as `dnat`: nft's JSON parser reads `"10.0.0.0/8"` as a
hostname and rejects it, while text loads it as a prefix. Write a prefix with
`expr.prefix "10.0.0.0" 8`. A `@name` reference keeps a `/` in its name.

Nor is a string expression a range: two numbers or two addresses joined by
`-`, such as `"1000-2000"` or `"10.0.0.1-10.0.0.5"`, load as a range in text,
while nft's JSON parser rejects them as a service or hostname. Write a range
with `expr.range 1000 2000`. A word with a hyphen, such as `"echo-request"` or
the interface `"wg-home"`, stays a string.

`expr.set [ ... ]` creates an anonymous set. `expr.setRef "name"` returns the
reference string `"@name"`, the shape nft lists, for the right side of a
match. The map lookup is `expr.map key data`. Its data is a named map's name,
with or without its `@`, or an anonymous map. A list of key-value pairs
becomes the anonymous map `{ set = [ ... ]; }`, as `inSet` wraps a list in an
anonymous set, because nft rejects a bare list there. `vmap key data` takes
its data the same way, and throws on any other attribute set, such as
`{ eth0 = accept; }`, listing the forms it takes:

```nix
expr.map fields.tcp.dport "ports"
expr.map fields.tcp.dport [ [ 22 1 ] [ 80 2 ] ]
vmap fields.tcp.dport [ [ 22 accept ] [ 80 drop ] ]
```

#### References to named objects

Every builder that references a named object takes the name with or without
its leading `@`, and emits the spelling nft's JSON parser looks up there:

| Position                 | Builders                                                                                                                            | Emitted                                                    |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| a set, map, or flowtable | `expr.setRef`, `expr.map`, `vmap`, `setStmt`, `mapStmt`, `flow`                                                                     | `"@name"`; nft reads a bare name as a hostname or a symbol |
| a stateful object        | the `.ref` of `counter`, `quota`, `limit`, `synproxy`, `ctCount`, `ctHelper`, `ctTimeout`, `ctExpectation`, `secmark`, and `tunnel` | the bare name; nft finds no object named `"@name"`         |

A stateful object's `.ref` also takes a map expression, which selects the
object by key. `inSet` and `notInSet` are the exception: their
right side need not be a set, so they take `"@name"` and throw on a string
without `@`.

A name that declares or selects an object is no Reference, and nft looks up
`"@s"` there as a set literally named `@s`. `add.element`'s and
`create.element`'s `name`, a Selector's `name`, and `meter`'s `name` take the
name with or without its leading `@` and emit the bare name, so
`add.element { …; name = "@s"; }` adds to set `s`. A name that declares an
object throws on a leading `@`, since no Reference could name the object
without ambiguity: the `name` of a set, map, flowtable, or stateful object
in `add` and `create`, and a Table tree's object key, such as `sets."@s"`.
The schema takes a raw name as written.

### Statements

Verdicts are values:

```nix
accept
drop
continue
return
```

`jump target` and `goto target` carry a chain target. A verdict is also the
data of a `vmap`: each pair of an anonymous verdict map, and each element of a
map with `dataType = "verdict"`, takes a verdict value. nft's JSON parser
rejects a verdict written as a string, such as `"accept"`, which text loads as
the verdict, so `vmap` throws on one and points to `dsl.accept`, and the schema
rejects it.

Most statement builders are Variant namespaces: callable for the common form,
with named variants for the others. Examples:

```nix
counter { packets = 0; bytes = 0; }
counter.ref "named_counter"
counter.auto
quota.ref (expr.map fields.tcp.dport "quota_by_port")
ctHelper.ref "ftp"

reject { type = "icmpx"; code = "admin-prohibited"; }
log { prefix = "DROP: "; level = "info"; }
limit { rate = 10; per = "minute"; burst = 5; }
```

`.ref name` references a named object, by its name or by a map expression
that selects one by key; it throws for any other attribute set. The inline
form takes neither: `counter "c"` and `quota (expr.map fields.tcp.dport "q")`
throw and point to `.ref`. A name given
to the statement itself, as in `counter "c"`, throws and points to
`counter.ref "c"`. `ctHelper`,
`ctTimeout`, `ctExpectation`, `secmark`, and `tunnel` have no other form, so
calling one directly throws and points to its `.ref`. `.auto` is the
null-body form, such as `{ counter = null; }`, that `nft -j list --stateless`
prints; `counter`, `synproxy`, and `last` have it. A statement whose fields
are all optional takes `{ }` for its empty form, for example `log { }` or
`masquerade { }`.

`counter` has no `{ }` form. nft parses an inline counter only with both
`packets` and `bytes`, so `counter { }` and a counter with one of them throw.
`counter.auto` is the unseeded counter.

`last` has no `{ }` form either: nft rejects an empty body, so `last { }`
throws. `last { used = …; }` seeds the last-used time, and `last.auto` is the
unseeded form.

Nor has `synproxy`: it takes any of `mss`, `wscale`, and `flags`, as nft lists
them, such as `synproxy { mss = 1460; }`, but nft rejects an empty body, so
`synproxy { }` throws and points to `synproxy.auto`. A synproxy object, in a
Table tree's `synproxies` or `add.synproxy`, takes both `mss` and `wscale`.

The quota statement and the quota object name their threshold differently, as
nft's JSON does:

| Form            | Threshold                | Bytes already used         | Builder                      |
| --------------- | ------------------------ | -------------------------- | ---------------------------- |
| quota statement | `val`, unit in `valUnit` | `used`, unit in `usedUnit` | `quota { val; … }`           |
| quota object    | `bytes`                  | `used`, in bytes           | `quotas.<name>`, `add.quota` |

`valUnit` and `usedUnit` take `enums.byteUnit` and default to bytes. Both
forms take `inv` to match once the quota is exceeded. A quota object given
`val` throws and points to `bytes` (see
[Declarative table tree](#declarative-table-tree)).

`reject` takes `{ type?; code?; }`: `type` is the answer, such as `"icmp"`,
`"icmpv6"`, the family-independent `"icmpx"`, or `"tcp reset"`, and `code` the
ICMP code, which JSON calls `expr`. `reject { }` sends nft's default answer. A
TCP reset carries no ICMP code, so `"tcp reset"` with a `code` throws. nft
ignores a `code` without a `type`, so that throws too.

`log` writes to a netlink `group` or to the kernel log at a `level` with
`flags`, not both: nft rejects a `group` beside a `level` or `flags`, and so
does `log`. `snaplen` and `queueThreshold` need a `group`: nft drops both from
any other log, so `log` throws. A concatenation, `expr.concat`, joins two or
more expressions.

The conntrack statements are `ctHelper.ref`, `ctTimeout.ref`, and
`ctExpectation.ref`, which assign a named ct helper, timeout, or expectation to
the connection, and `ctCount { val; inv?; }` or `ctCount.ref name`, which
matches on the number of connections. `secmark.ref` applies a named secmark and
`tunnel.ref` attaches a named tunnel.

Other top-level constructors include `snat`, `dnat`, `masquerade`, `redirect`,
`queue`, `synproxy`, `flow`, `meter`, `vmap`, `mangle`, `tproxy`, `fwd`, `dup`,
`last`, and `notrack`, which exempts the packet from connection tracking.
`notrack` is a statement, not a verdict: a `vmap` rejects it as data.

In an `inet` table, give `snat`, `dnat`, and `tproxy` a `family`, `"ip"` or
`"ip6"`, with an address: nft fails without one unless an earlier match in the
rule, such as `fields.ip.saddr`, fixes the family, and the DSL leaves that to
nft ([`spec-coverage.md`](spec-coverage.md#2-schema-intentionally-more-permissive)).
`dup` has no such way out: nft refuses it in an `inet` table ("unsupported
family"), whatever the rule matches, so duplicate packets from an `ip`, `ip6`,
or `netdev` table. In a `netdev` table, `dup`'s `addr` is the name of the
interface to send to, and nft takes no `dev`.

`snat`, `dnat`, and `tproxy` take `addr`, `port`, or both: the kernel refuses
an snat or dnat with neither, and nft an empty tproxy, so `snat { }` and
`tproxy { }` throw. A builder's other required fields are those its schema body
requires, such as `limit`'s `rate` and `per`, `fwd`'s `dev`, and `meter`'s
`name`, `key`, and `statement`.

Every statement builder and match operator validates its statement when
called, against the body `types.statement` takes for its tag, as command
builders do. A statement is then checked wherever it goes, in a raw command
passed through `dsl.ruleset` too. A field's error is the module system's,
without the `nix-nftypes:` prefix, and its option path starts with the
builder:

```text
A definition for option `dsl.log.level' is not of type `null or one of "emerg", …'.
The option `dsl.redirect.addr' does not exist.
The option `dsl.limit.per' was accessed but has no value defined.
```

The option path need not name the field as the DSL spells it. A field takes
its JSON key before validation, so a renamed field appears by its JSON
spelling, as in `dsl.quota.val_unit` for `valUnit`. A builder that takes its
body positionally names the body's JSON field, as in `dsl.mangle.key` or
`dsl.eq.left`. Where the body is one tagged expression, it names the tag, as in
`dsl.resetStmt."tcp option"`, and where the body is any other value, the
internal option `value`: a `.ref` given a map expression names its key as
`dsl.counter.ref.value.map.key`.

The builders' own checks carry the prefix. A body that isn't an attribute set
throws, such as
`nix-nftypes: dsl.log: expected an attribute set of fields, got a string`, and
so does a body the schema rejects as a whole, such as
``nix-nftypes: dsl.snat: not of type `snat/dnat body with addr or port'.``.

The statement tags named `set`, `map`, and `reset` would collide with the
`expr.set` and `expr.map` constructors and the `reset.<kind>` command builders,
so their DSL names are `setStmt`, `mapStmt`, and `resetStmt`. `resetStmt expr`
strips the TCP option `expr`, the only expression nft's reset statement takes:
`resetStmt (expr.tcpOption { name = "sack"; })`. It strips the whole option, so
an `expr` with a `field`, a bit range, or one SACK block, such as `sack1`,
throws. Name an option kind that nft has no name for by its number, with an
empty range:
`resetStmt (expr.tcpOptionRaw { base = 123; offset = 0; len = 0; })`. Like
`flow`, `setStmt` and `mapStmt` take the set, map, or flowtable name with or
without its leading `@`.
`setStmt` takes the `element` it adds, and `mapStmt` takes the `key` and `data`
it writes. Their `statements`, a set's or map's `statements`, and `meter`'s
`statement` take only a Stateful statement, an inline `counter`, `quota`,
`limit`, `ctCount`, or `last`, which nft keeps for each element: nft rejects
any other statement there, a `.ref` included. `flow` takes the flowtable alone, because nft's only flow operation
is `add`:

```nix
setStmt { op = "add"; element = fields.ip.saddr; set = "blocked"; }
mapStmt { op = "update"; key = fields.ip.saddr; data = 1; map = "marks"; }
flow "ft"
```

The DSL has no `xt` builder, and `types.statement` rejects an `xt` statement,
which nft's JSON parser refuses as input. nft lists one for a rule an xtables
tool added, so a listed rule in Read-back takes it, and
`types.statementBodies.xtBody` types it
([`spec-coverage.md`](spec-coverage.md#3-read-backinput-asymmetries)).

### Declarative table tree

```nix
nftlib.dsl.table "inet" "filter" {
  comment = "managed by Nix";

  sets.trusted = {
    type = "ipv4_addr";
    elements = [ "192.0.2.1" ];
  };

  chains.input = {
    type = "filter";
    hook = "input";
    prio = 0;
    policy = "drop";
    rules = [
      [ (nftlib.dsl.inSet nftlib.dsl.fields.ip.saddr "@trusted") nftlib.dsl.accept ]
    ];
  };
}
```

Recognized table-body keys are:

- table options: `flags`, `comment`;
- `chains`;
- `sets`, `maps`, `flowtables`, `counters`, `quotas`, `limits`, `ctHelpers`,
  `ctTimeouts`, `ctExpectations`, `ctCounts`, `secmarks`, and `synproxies`.

A set or map takes its elements in its own body, as `sets.<name>.elements`.
To add elements to a set defined elsewhere, put `add.element` in a
`dsl.ruleset` after the set.

An object's key is its bare name: a key that starts with `@`, such as
`sets."@s"`, throws, since a Reference adds the `@`.

A quota object takes its threshold in `bytes`. `val`, the quota statement's
word, throws and points to `bytes`, in a Table tree's `quotas` and in
`add.quota` and `create.quota` alike.

An unknown key throws, listing the keys a Table tree takes, and a kind's
singular name points to its plural, as in ``unsupported key(s): set; a Table
tree takes flags, comment, chains, …; write `sets` for `set` ``.

`dsl.table` marks the tree with `_type = "nix-nftypes.tableTree"`, the nixpkgs
convention for a value's kind. Cleaning strips the marker, so it never reaches
JSON or text. A body's own `_type` throws, since the marker would replace it.

Expansion order is table, chains, named objects, then rules. Among
named objects, stateful objects come first, so a set or map element can name
one: counters, quotas, limits, ct helpers, ct timeouts, ct expectations,
secmarks, synproxies, and ct counts. The other kinds follow alphabetically.
Object and chain names are emitted in sorted order; rule order remains the
source-list order. This covers dependencies made explicit by the table tree;
dependencies hidden in raw nested bodies remain the caller's responsibility.

`dsl.ruleset` merges Table trees of the same family and name before Expansion
and expands the merged tree once, at the position of the first of them, so a
module can add rules to a base chain that a later tree declares. Nested lists
flatten first, and any built command, raw command, or command spliced from
a ruleset is a barrier: only trees between two barriers merge, so commands such
as `flush.table`, `delete.table`, or `add.rule` keep their ordering relative to
trees on either side. Trees of other tables, empty nested lists, and empty
rulesets are not barriers. A ruleset already built by `dsl.ruleset` holds
commands rather than trees, so its tables do not merge with later trees.

When trees of one table merge:

- Chains and each named-object collection union by name, and bodies of the same
  name merge field by field. Base-chain fields split across trees are allowed;
  validation runs on the merged tree.
- A `null` field counts as unset.
- A chain's `rules` concatenate in list order, and a rule's index in an error,
  such as `chains.input.rules.2`, counts in the merged chain.
- Set and map `elements`, and a chain's or flowtable's `dev`, union without
  duplicates in first-seen order; equal values stay as written.
- One set or map element with a different `timeout` or `expires` in two trees
  throws like the conflicts below, as when one tree lists `"10.0.0.1"` and
  another gives it a `timeout` of 60. nft would load one of the two
  lifetimes without an error, so a permanent element could expire. Elements are
  matched as written: `"10.0.0.1"` and a prefix of length 32 for the same
  address count as two. Lifetimes compare as written too, without the set's own
  `timeout`. Two lifetimes that only one tree gives an element are not checked.
- Every other field set to different values throws at the field's path, naming
  both values and both trees by their child position in `dsl.ruleset`. `flags`
  compares regardless of order, repeats, and of string versus one-item list.
  `prio` compares as written, so `"filter"` and `0` conflict.

```text
nix-nftypes: dsl.table inet.fw: chains.input.policy: conflicting values "drop" in dsl.ruleset child 0 and "accept" in child 2.1
```

Merging can change the order in which base chains are added: a table's chains
are added together, in name order. nft runs chains with the same hook and
priority in an order that depends on when each was added, so give them distinct
`prio` values when their order matters.

A table contributed by a single tree expands unchanged.

A rule entry is either a non-empty statement list or an attrset with a non-empty
`statements` list and an optional `comment`. The list order is the rule order,
so an entry's `index` throws, as in ``nix-nftypes: dsl.table inet.t:
chains.input.rules.1.index: a Table tree lists a chain's rules in order, so a
rule takes no `index`; …``. To place a rule, use `add.rule` or `insert.rule`
with its `index`. Any other entry throws, naming its path, such as
`chains.input.rules.0`: write a single statement as a list, `[ dsl.drop ]`, not
as the bare `dsl.drop`.

A chain's `prio` takes an int or a Symbolic priority, such as `"filter"`, in
a table tree's `chains` and in `add.chain` and `create.chain`. The DSL resolves
a symbol with `compatibility.priorityValue` for the chain's family and hook,
and emits the int, because nft's JSON `prio` is an integer only. A bridge
chain's `prio = "filter"` emits `-200` in JSON and `priority -200` in text. A
symbol nft rejects at the hook throws the helper's message at the chain's
`prio`, and a symbol without a `hook` throws too:

```text
nix-nftypes: dsl.table ip.t: chains.input.prio: family 'ip' has no priority 'dstnat' at hook 'input'. Valid priorities: any int, filter, mangle, raw, security, srcnat.
```

A flowtable's `prio` takes an int only: nft resolves a flowtable's symbol as
netdev's at `ingress`, whatever its table's family, and the compatibility
tables cover only chains.

A Table tree adds its objects, so no body in it takes a `handle`: not the
table, a chain, a rule entry, or a named object. Each throws at the handle, as
in `nix-nftypes: dsl.table inet.t: chains.input.handle: nft ignores a handle on
add, create, and rename, …`.

A field's error inside a Table tree is the module system's, and its option
path starts with the tree, which the module system quotes:

```text
A definition for option `"dsl.table inet.fw".chains.input.prio' is not of type `null or integer between -2147483648 and 2147483647 (both inclusive)'.
```

### Naming and argument conventions

Every DSL field name is camelCase, and each field has one spelling. The DSL
renames it where JSON uses hyphens or underscores or runs words together, for
example `queueThreshold` to `queue-threshold`, `gcInterval` to `gc-interval`,
`rateUnit` to `rate_unit`, `typeFlags` to `type_flags`, and `newName` to
`newname`. A field that holds statements, elements, or a key takes the DSL word
for what it holds:

- Named sets and maps take `elements` and `statements` for the JSON `elem` and
  `stmt`.
- `setStmt` takes `element` and `mapStmt` takes `key` for the JSON `elem`, and
  both take `statements` for `stmt`.
- A rule takes `statements` for `expr`, and `meter` takes one `statement` for
  `stmt`.

A field whose JSON key names something other than what it holds also takes the
DSL word: `reject` takes `code` for `expr`, which holds the ICMP code, and a map
takes `dataType` for `map`, which holds the data type of its values, as in
`maps.m = { type = "ifname"; dataType = "verdict"; }`. Other fields keep nft's
word: a chain or flowtable's `dev` takes one device or a list. The same renames
apply to statements, table-tree objects, and command builders, and in each a
JSON spelling throws, pointing to the DSL name:

```text
nix-nftypes: dsl.add.limit: rate_unit: is the JSON spelling; write `rateUnit`
```

A body is an attrset of fields, never a module. A string in a body position,
such as `create.counter "c1"`, throws naming its path, and a string in a name or
reference position, such as `synproxy.ref "/sp1"`, is a name. Module keys such
as `imports` are unknown fields, and `_module` throws.

Only an option definition resolves a module property, such as `lib.mkIf`,
`lib.mkMerge`, `lib.mkDefault`, or `lib.mkBefore`, so none is a value here. A
builder, a Table tree, `dsl.ruleset`, `validate`, and the renderers throw on
one anywhere in their argument, also inside a value that carries a library's
own `_type` marker, and name where it sits. Build the value with
`lib.optional`, `lib.optionalAttrs`, or `//`:

```text
nix-nftypes: dsl.log: prefix: got lib.mkIf, which only the module system resolves; build the value with lib.optional, lib.optionalAttrs, or `//`
```

A builder takes positional arguments only when every argument is required and
there are at most two, as in `eq left right`, `vmap key data`, `expr.map key
data`, `expr.prefix addr len`, and `counter.ref name`. Every other builder takes one attrset.
`dsl.table family name body` is the exception; it mirrors nftables'
`table inet filter { … }` syntax. The rule covers `dsl` builders: the
compatibility helpers look values up in the compatibility tables and take
their three keys positionally, as in
`compatibility.priorityValue family hook priority`.
See [ADR 0009](adr/0009-dsl-naming-and-argument-conventions.md).

### Commands

| API                               | Notes                                                                                |
| --------------------------------- | ------------------------------------------------------------------------------------ |
| `add.<kind>`                      | 16 add-object kinds; `add.rule` adds a standalone rule                               |
| `create.<kind>`                   | 15 object kinds; `rule` is excluded                                                  |
| `delete.<kind>`, `destroy.<kind>` | 13 add-object kinds; not `ctCount`, `ctTimeout`, or `ctExpectation`                  |
| `flush.<kind>`                    | table, chain, set, map, meter, or ruleset; nftables has no `flush flowtable` command |
| `list.<kind>`                     | table, chain, set, map, counter, quota, limit, ctHelper, secmark, meter, or ruleset  |
| `reset.<kind>`                    | counter, quota, set, map, or element                                                 |
| `insert.rule`, `replace.rule`     | rule-only commands                                                                   |
| `rename.chain`                    | chain-only rename                                                                    |

Each `<verb>.<kind>` builder takes one object body. `flush.ruleset { }` flushes
every family, and `flush.ruleset { family = "ip"; }` flushes one; `list.ruleset`
takes the same bodies.

A builder returns one command holding only the fields given, under their JSON
keys, as a table tree's commands do: `add.limit { family = "inet"; table = "t";
name = "l"; rate = 10; per = "second"; }` returns those five fields under
`add.limit`, without a `null` for an unset field. Render a command inside a
ruleset: `toJson (dsl.ruleset [ (dsl.add.limit { … }) ])`.

In one batch, nft runs a `reset` of a counter, quota, set, map, or rule only as
the last command: followed by any other command, it resets nothing, and nft
still exits 0. `types.ruleset` rejects a ruleset with such a reset anywhere
else, and `dsl.ruleset` throws for one, whether a builder or a raw attrset made
it, and for a raw `reset.counters`, `reset.quotas`, or `reset.rules`, which nft
drops the same way. Give each one a ruleset of its own, or put it last.
`reset.element` runs anywhere.

Each namespace offers only the kinds that nft runs as written, measured on
nftables 1.1.6 and 1.1.7:

- nft rejects `list` of a rule, element, flowtable, synproxy, `metainfo`, or ct
  count, and the JSON `reset rule`, so those builders are absent, and
  `types.command` rejects those `list` commands.
- nft mishandles delete and destroy of a ct expectation (it deletes the whole
  table), list of one (it lists the table), and delete, destroy, and list of a
  ct timeout. nftables 1.1.7 aborts on delete and destroy of a ct count. Those
  builders are absent, and `types.command` rejects the commands; see
  [`spec-coverage.md`](spec-coverage.md#commands-nft-mishandles).
- No namespace and no table-tree kind builds a tunnel object. nft's JSON
  parser loads a tunnel's ports wrongly, and nft aborts on delete, destroy,
  and list of one. `types.command` rejects every tunnel command, and
  `types.ruleset` accepts a tunnel only as Read-back.

Command builders validate against the verb's schema body, so a builder throws
when the body lacks a field nft requires for the verb, naming the field:

- A chain sets `type`, `hook`, and `prio` together (a base chain) or none of
  them, in every builder and in a table tree's `chains`. nft loads a chain
  with only some of them as a regular chain whose rules never see packets.
  `policy` and `dev` take a base chain too: nft's JSON loads a regular chain
  without them, and its text rejects one.

- `add.flowtable` and `create.flowtable` require `hook` and `prio`. The hook
  is `ingress`, the only one nft accepts for a flowtable in any family
  (`types.flowtableHook`).
- A body takes `handle` only where nft reads it: in Read-back, in a Selector,
  and in `insert.rule` and `replace.rule`. Every `add.<kind>`,
  `create.<kind>`, and `rename.chain` throws on one, at the handle, and points
  to Read-back, as in `nix-nftypes: dsl.add.table: handle: nft ignores a
handle on add, create, and rename, …`; `validate` rejects one in those
  commands. nft ignores the handle there, so JSON kept it and text dropped it.
- `replace.rule` requires the positive `handle` of the rule it replaces, and
  takes no `index`: nft replaces the rule in place and ignores one.
- `insert.rule` takes at most one of a positive `handle`, which puts the rule
  before the rule with it, and an `index`. nft ignores an index beside a
  handle, and takes handle 0 as none, inserting the rule first.
- On `add rule`, nftables 1.1.6's JSON parser ignores a handle and appends the
  rule, while 1.1.7 and text place the rule after the rule with that handle.
  Place a rule with `index`, or with `insert.rule`, whose `handle` puts it
  before that rule; see
  [`spec-coverage.md`](spec-coverage.md#rule-handles-on-add-rule).
- `add.rule`, `insert.rule`, and `replace.rule` require statements, a
  non-empty `statements` list, as a table tree's rule entries do. Without
  them, the builder throws, naming the command, such as `add.rule`.
- `rename.chain` requires `newName`.

`delete`, `destroy`, `list`, `flush`, and `reset` take a Selector: the fields
nft's JSON parser reads to pick one object, and no other. A table is selected
by `family` and `name`; a chain, set, map, meter, flowtable, or stateful object
by `family`, `table`, and `name`; and elements by `family`, `table`, `name`,
and `elements`. A builder given any other field throws, naming the builder and
the fields it takes:

```nix
dsl.delete.set { family = "inet"; table = "t"; name = "s"; elements = [ "10.0.0.1" ]; }
# error: nix-nftypes: dsl.delete.set: takes a Selector, with only `family`,
# `table`, and `name` or `handle`; got `elements`. To delete elements, use
# dsl.delete.element.
```

nft ignores such a field without an error, so it changes what the command
does: `delete set` with elements deletes the whole set. `types.command` rejects
the same raw fields. Each kind's Selector is a `select<Kind>Body` in
`types.objectBodies`, such as `selectSetBody`.

`delete` of a table, chain, set, map, flowtable, counter, quota, limit,
secmark, or synproxy selects the object by `name` or by `handle`, a positive
integer, and takes exactly one of them. With a name, nft never reads the
handle, so a builder given both throws, as does one given neither:

```nix
dsl.delete.counter { family = "inet"; table = "t"; handle = 4; }
# { delete.counter = { family = "inet"; table = "t"; handle = 4; }; }
dsl.delete.counter { family = "inet"; table = "t"; name = "c"; handle = 4; }
# error: nix-nftypes: dsl.delete.counter: selects by `name` or by `handle`;
# got both, and nft ignores a handle beside a name.
```

Their Selectors are `delete<Kind>Body` in `types.objectBodies`, such as
`deleteSetBody`. Every other Selector but a rule's requires the name: nft's
JSON parser reads a handle in its place only on `delete`, and not for a ct
helper. The handle is positive: nft takes handle 0 as no handle, and a
`delete table` with one deletes every table of the family.

A rule is selected by its `chain` and `handle`, which `delete.rule` and
`destroy.rule` require as a positive integer: nft takes handle 0 as none, and
the kernel then deletes every rule in the chain.

## Renderers

Every renderer cleans its input before rendering it ([Cleaning](#cleaning)),
and names itself in its errors, as in `nix-nftypes: toTextBlock: `.

`toJson`, `toText`, and `toTextPretty` take only a ruleset,
`{ nftables = [ … ]; }`, and throw on anything else. Each entry is one
command, a verb holding one object kind, such as `{ add.table = …; }`, or one
listed object, such as `{ table = …; }`. nft's JSON parser runs only the first
verb or kind of an entry with several and still exits 0, so the renderers and
`dsl.ruleset` throw for one, and for a statement, an empty attrset, or a Table
tree's body without `dsl.table`, naming the entry, as in
``nix-nftypes: toJson: nftables.1: `add` holds chain, table, but nft runs only the first; give each its own command``.
They don't check the kind's name, so a raw command can reach a form the
schema leaves out. A lone command throws, and
so does a `dsl.table` value passed alone or among the `nftables` commands, and
a ruleset nested among them, which nft rejects; each error asks for
`dsl.ruleset`. Build a ruleset with `dsl.ruleset [ … ]`, which takes commands,
Table trees, and rulesets, expands each tree into commands, and splices each
ruleset's commands in place.

These three renderers give a rule without `expr` the empty list: nft's JSON
parser requires the key on a rule even where it ignores it, as for
`destroy.rule`, so a raw rule command may leave it out. nft's text grammar
has no spelling for an added, inserted, replaced, or listed rule with no
statements, so `toText` and `toTextPretty` refuse one, while `toJson` renders
it as the empty rule nft's JSON loads.

### `toJson ruleset`

Returns compact JSON via `builtins.toJSON`. Use the result with `nft -j -f`.

### `toText ruleset` and `toTextPretty ruleset`

Render imperative nftables commands. The compact form minimizes whitespace;
the pretty form uses readable multi-line blocks and puts a blank line where
the commands move to another table. Both are pure Nix.

Every line ends with a newline, the last included, so renders concatenate:
`toText a + toText b` loads as both rulesets. An empty ruleset renders as
`""`.

### `toTextBlock tableTree` and `toTextBlockPretty tableTree`

Render only the contents of one Table tree from `dsl.table`. These functions
omit the outer table declaration, keep the table's `flags` and `comment` as the
first declarations, and place rules inside their chain blocks. A Table tree's
rules take no `index`, so every tree renders in both forms. Passing a full
ruleset or a raw command is an error.

Every declaration ends with a newline, the last included, and a table with no
declarations renders as `""`.

JSON is the Compatibility target: when JSON and text grammar capabilities
differ, JSON wins. See [`text-coverage.md`](text-coverage.md).

### `toNixosTable tableTree`

Returns `{ family; name; content; }` for one Table tree from `dsl.table`, to
define a table of the NixOS nftables module:

```nix
networking.nftables.tables.filter = nftlib.toNixosTable (dsl.table "inet" "filter" { … });
```

`content` is what `toTextBlockPretty` renders. `family` and `name` are the
tree's. A chain's Symbolic priority resolves for the tree's family, so the
table must load in that family: `prio = "dstnat"` in a bridge tree renders
`priority -300`, where an inet table needs -100. The table loads under the
tree's name, whatever the attribute name under `tables` is.

NixOS writes the name bare in `table <family> <name> { … }`, outside the
block form, so `name` gets the check that `toText` makes. A keyword, such as
`counter`, or a string that can't be quoted safely raises a Refusal. Any other
name that nft can't read as an identifier is returned in double quotes, which
nft rejects.

Passing anything but a Table tree is an error, whichever attribute is read.

## Cleaning

Cleaning, which each renderer applies to its input, recursively removes:

- internal module markers such as `_type`;
- unset `null` fields from ordinary multi-key attrsets.

It preserves significant tagged-null forms such as `{ accept = null; }` and
`{ ruleset = null; }`, also when the value carries a `_type` marker.

Cleaning is not validation.

## Reference data

`nftlib.enums.<name>` exposes the same value list used by each enum type.
Examples include `family`, `hook`, `matchOperator`, `metaKey`, `ctKey`,
`rtKey`, `fibResult`, `setFlag`, and `tunnelType`. `flowtableHook` holds the
one hook nft accepts for a flowtable, `ingress`. `byteUnit` holds nft's byte
units, `bytes`, `kbytes`, and `mbytes`, which type a limit's `burst_unit` and a
quota's `val_unit` and `used_unit`; `limitRateUnit`, which types a limit's
`rate_unit`, adds `packets`.

`nftlib.compatibility` holds the static tables and the helpers that look
placements and priorities up in them. It holds only what nft accepts on load;
a convention built on it, such as the chain type a priority suggests, belongs
to the consumer. The families, chain types, and hooks it knows are those of
`enums.family`, `enums.chainType`, and `enums.hook`. The tables are:

- `hooksByFamily`;
- `familiesByChainType`, whose `filter` entry is `enums.family`;
- `hooksByChainType`, whose `filter` entry is `enums.hook`;
- `prioritiesByFamily`, the symbolic priorities nft accepts at each hook of
  each family, indexed by family and hook: `prioritiesByFamily.bridge.input`
  is `{ filter = -200; }`.

`prioritiesByFamily` holds only what nft accepts, as
`std_prio_family_hook_compat` in nftables' `src/rule.c` decides:

| Family        | Symbols                                                                                                                       |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| ip, ip6, inet | `raw`, `mangle`, `filter`, and `security` at every hook; `dstnat` at prerouting and output; `srcnat` at input and postrouting |
| bridge        | `filter` at every hook; `dstnat` at prerouting, `out` at output, and `srcnat` at postrouting                                  |
| arp, netdev   | `filter`                                                                                                                      |

The helpers are:

- `priorityValue family hook priority` converts a symbolic priority to its int
  at the hook, and passes an int through. It resolves a bare symbol only, so
  add an offset with Nix arithmetic:
  `priorityValue "ip" "input" "filter" + 10`.
- `priorityName family hook priority` is the reverse: it maps an int to the
  symbol nft accepts for it at the hook, and otherwise returns the int, as nft
  lists it. `priorityName "ip" "prerouting" (-100)` is `"dstnat"`, but
  `priorityName "ip" "input" (-100)` is `-100`. A symbol passes through.
- `validChainPlacement family chainType hook` checks the static family,
  chain-type, and hook tables. A hook the family lacks is an invalid
  placement: `validChainPlacement "arp" "filter" "forward"` is `false`.

Every helper throws, naming the helper, on a family, chain type, or hook
outside its table, so a typo doesn't read as an invalid placement. The two
priority helpers also throw on a hook the family lacks and on a symbol nft
rejects at the hook, as nft does:

```text
nix-nftypes: compatibility.priorityValue: family 'netdev' has no priority 'mangle' at hook 'ingress'. Valid priorities: any int, filter.
```

These helpers do not inspect kernel versions, loaded modules, devices, or
runtime state. An `inet`/`netdev` ingress chain can still require `dev`, for
example, even when the static triple is valid.
