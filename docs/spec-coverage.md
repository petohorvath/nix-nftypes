# Schema coverage

This document states what `lib/schema/` models, what evidence checks it, and
where it intentionally differs from nftables. It is a current-state reference,
not a history of earlier fixes.

## Compatibility authority

The authorities are the nftables packages in the `nixpkgs` flake input, locked
to the stable NixOS branch. The project policy reruns the checks with its
stable and unstable pins overriding `nixpkgs`.

For each package set, source checks use `pkgs.nftables.src` plus the
derivation's complete downstream patch set. Live checks use that same package
set's `nft` binary. There is no independent Netfilter Git input.

The parser (`src/parser_json.c`) defines accepted JSON input. The serializer
(`src/json.c`) defines read-back shapes. The libnftables JSON manual is useful
reference material but is not complete enough to be the sole authority.

## Modelled surfaces

| Surface                    | Current schema                                                                                                                                                                                                                              |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Commands                   | `add`, `replace`, `create`, `insert`, `delete`, `destroy`, `list`, `reset`, `flush`, `rename`                                                                                                                                               |
| Add objects                | 16 singular object kinds; `tunnel` is excluded because nftables mishandles it                                                                                                                                                               |
| Create objects             | 15 kinds; `rule` is excluded because nftables rejects `create rule`                                                                                                                                                                         |
| Delete and destroy objects | 13 kinds; `ct count`, `ct timeout`, and `ct expectation` are excluded because nftables mishandles them. A set, map, limit, or flowtable needs only its name; `delete` takes a named object's handle in place of its name, but a ct helper's |
| Replace and rename objects | a rule with its `handle`; a chain with its `newname`                                                                                                                                                                                        |
| List objects               | table, chain, set, map, counter, quota, limit, ct helper, secmark, and meter; nftables has no singular `list` of the other kinds, and mishandles a `ct timeout` or `ct expectation`                                                         |
| Listed objects             | bare objects in a ruleset, as `nft -j list` emits: 16 add objects plus `metainfo`, `meter`, and `tunnel`                                                                                                                                    |
| Flush objects              | table, chain, set, map, meter, ruleset                                                                                                                                                                                                      |
| Reset objects              | counter, quota, rule, set, map, element                                                                                                                                                                                                     |
| Statements                 | 37 tagged forms                                                                                                                                                                                                                             |
| Tagged expressions         | 34 tags, plus scalar and bare-list branches in the full `expression` type                                                                                                                                                                   |

The schema also includes parser behavior missing or incomplete in the manual,
including:

- `last`, `flow`, `tproxy`, `reset`, `secmark`, and `tunnel` statements;
- `secmark`, `synproxy`, and `ct count` objects, and tunnel objects as
  Read-back;
- stateful-object references selected by a map (`counter`, `quota`, `limit`,
  `synproxy`, and `ct count` with `name <key> map { … }`);
- inner-header payloads, raw TCP option forms, tunnel payloads, and XFRM/tunnel
  metadata expressions;
- parser-only enum values such as `rt.ipsec`, `fib.check`, and OS fingerprint
  `version`;
- list-or-singleton device fields;
- nullable handles and other serializer fields needed by selected read-back
  cases.

`ct count` objects and `ct count` object references require nftables 1.1.7 or
later; earlier versions reject them, so `ct-count-objects`,
`ct-count-references`, and the `parse-check` entries for `ct count` objects and
references carry `rejectedBefore = "1.1.7"`. The live checks exercise both on
1.1.7, and the corpus check covers their statement shapes.

A map statement with per-element statements (`stmt`, such as
`update @cache { ip saddr counter : 42 }`) loads through JSON from nftables
1.1.7; the JSON parser of 1.1.6 crashes on it. Text loads it on both. The
schema accepts it, as nftables 1.1.7 does (ADR 0010), and the parse check
expects the crash on earlier versions.

## Known differences

“Schema coverage” does not mean byte-for-byte equivalence with every parser
branch. Differences fall into four groups.

### 1. Parser input accepted but schema rejected

The packaged nftables statement corpus currently exercises 1 baselined
category:

| Category       | Schema limitation                              |
| -------------- | ---------------------------------------------- |
| unary negation | match operator `!` is not in the operator enum |

The executable baseline is `knownDivergences` in
[`tests/helpers/corpus-drift.nix`](../tests/helpers/corpus-drift.nix). A
statement matching no known category fails the check, and so does a category
no statement matches any more; prune it from the baseline when its gap is
fixed.

Additional command and selector differences are not statement-corpus shapes:

- nftables has plural `list` selector forms such as `tables`, `chains`, and
  `sets`, plus plural `reset` selector forms; these parser-accepted command
  forms are not modelled;
- a Selector takes `name` or `handle` exactly where the parser reads one:
  `delete` of a table, chain, set, map, flowtable, or stateful object but a
  ct helper takes exactly one of them, and every other Selector but a rule's
  requires the name, as the parser does; with a name, the parser never reads
  the handle, so the schema rejects both. The schema requires the handle to
  be positive, though the parser takes handle 0 as no handle: `delete table`
  with handle 0 deletes every table of the family (nftables 1.1.6). The
  `delete-by-handle` Integration case deletes each kind by handle;
- a Selector rejects every field the parser ignores for its verb, such as a
  set's `elem` on `delete set`, which deletes the whole set instead of the
  elements, a Known difference that the `delete-set-elem-deletes-whole-set`
  live test asserts nft still shows (nftables 1.1.6 and 1.1.7);
- the schema requires a positive `handle` on a rule delete or destroy, though
  the parser takes handle 0: it reads 0 as no handle, and the kernel then
  deletes every rule in the chain, a Known difference that the
  `delete-rule-handle-zero-deletes-every-rule` and
  `destroy-rule-handle-zero-deletes-every-rule` live tests assert nft still
  shows (nftables 1.1.6 and 1.1.7);
- a match's right side and a mangle value take an `elem` only as a set
  member or in a map member's pair, though the parser takes one anywhere:
  as a match's right side, nftables 1.1.6 aborts with
  `BUG: invalid expression type set element` and 1.1.7 rejects it, which
  the `match-right-element-aborts` live test asserts, and as a mangle value
  1.1.7 aborts. A set statement's element and a set's members keep theirs.

Use direct JSON only when one of these parser forms is required, and validate
it with the real packaged parser.

#### Commands nft mishandles

The schema rejects these commands, which nft accepts but runs as something
else, measured on nftables 1.1.6 and 1.1.7 (ADR 0010):

| Command                                    | nft result                                                                                                             |
| ------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------- |
| `delete` or `destroy` of a ct expectation  | deletes the whole table and exits 0                                                                                    |
| `list` of a ct expectation                 | lists the whole table                                                                                                  |
| `delete` of a ct timeout                   | fails with `Invalid argument`                                                                                          |
| `destroy` of a ct timeout                  | fails, reported as unsupported                                                                                         |
| `list` of a ct timeout                     | aborts on an assertion                                                                                                 |
| `delete` or `destroy` of a ct count        | 1.1.7 aborts on an assertion; 1.1.6 has no ct count object                                                             |
| `add` or `create` of a tunnel              | loads the `dport` as the tunnel's `sport` and no `dport`; a missing port, `ttl`, or `tos` loads an uninitialised value |
| `delete`, `destroy`, or `list` of a tunnel | aborts on an assertion                                                                                                 |

For delete, list, and destroy, nft's JSON parser passes the kernel object
number as its command object type, so a ct expectation is taken for a table, a
ct timeout for a chain, and a tunnel for nft's rules type, which evaluation
doesn't expect. nftables 1.1.7's delete evaluation has no `return` after its ct
count case, which reaches its `BUG()`; text input aborts the same way. The
tunnel parser assigns `dport` to the tunnel's `sport` and leaves each field
that the input omits uninitialised.

The cases of `integration-nft-misbehaviour` assert that nft still mishandles
each command, so a fixed nft fails them and the command can return. Add, create,
and Read-back of the ct objects are unaffected. A tunnel validates only as
Read-back, a bare listed object in `types.ruleset`; the DSL builds no tunnel,
and the text renderer refuses one.

#### Chains with part of a placement

A chain body sets `type`, `hook`, and `prio` together, a base chain, or none of
them, a regular chain. nft's JSON parser reads the three as one optional group,
so it loads a chain with only some of them as a regular chain whose rules never
see packets, in nftables 1.1.6 and 1.1.7. The schema rejects such a chain, which
is stricter than the parser (ADR 0010). The parser reads `dev` and `policy`
only in the same group, so it loads a regular chain without them, while nft's
text rejects one ("Operation not supported" for a policy, "No such file or
directory" for devices); the schema takes them on a base chain only. The eight
`chain-*` cases of `integration-nft-misbehaviour`, one for each partial
placement and one each for `dev` and `policy` without one, assert that nft
still loads a regular chain.

#### Handles on `add`, `create`, and `rename`

nft's JSON parser ignores a `handle` on `add` and `create` of every kind but a
rule, and `rename chain` reads only the family, table, name, and new name. The
object loads with the handle the kernel assigns, and text has no spelling for
one, so JSON kept the handle and text dropped it. The schema rejects a handle
in these bodies and in every Table-tree body (ADR 0009, ADR 0010), and the
error points to Read-back, where nft lists the handle. The `add-handle-ignored`
case of `integration-nft-misbehaviour` asserts that nftables 1.1.6 and 1.1.7
still ignore the handle on an added table, chain, set, counter, and flowtable,
and on a created quota. A handle stays in Read-back, in a Selector, and in
`insert rule` and `replace rule`, which nft reads it in.

#### Rule handles on `add rule`

`add rule` takes no `handle`. nftables 1.1.6's JSON parser ignores one and
appends the rule, so the schema rejects the field there (ADR 0010), and
`add.rule` and table-tree rules throw at it. Place a rule with `index`, or
with `insert`. Measured on nftables 1.1.6 and 1.1.7, with rules 2, 3, and 4 in
a chain:

| Command with `handle = 3`     | JSON                                                                      | Text                                     |
| ----------------------------- | ------------------------------------------------------------------------- | ---------------------------------------- |
| `add rule`                    | 1.1.6 ignores the handle and appends the rule; 1.1.7 adds it after rule 3 | after rule 3                             |
| `insert rule`                 | before rule 3                                                             | before rule 3                            |
| `replace rule`                | replaces rule 3                                                           | replaces rule 3                          |
| `delete rule`, `destroy rule` | deletes rule 3                                                            | deletes rule 3                           |
| a listed `rule`               | ignores the handle and appends the rule                                   | no such form: text leaves the handle off |

With a handle no rule has, every command but `destroy` fails with `No such
file or directory`, in JSON and text; `destroy` exits 0, and 1.1.6's JSON
`add rule` and a listed rule append the rule. A listed rule keeps its handle
in the schema, and the text renderer leaves it off, so a Read-back with rules
loads as text what it loads as JSON. The text renderer refuses a handle on `add
rule`, which no text form loads as both versions' JSON does (see the
[text coverage](text-coverage.md#fields-json-input-ignores)). The
`add-rule-handle-ignored-on-json` case of `integration-nft-misbehaviour` asserts
that 1.1.6 still ignores the handle on `add rule`, and that 1.1.7 still adds
the rule after it. CI runs only 1.1.7 (ADR 0010).

#### Element lifetimes nft drops

nft drops these lifetimes of an element without an error, through JSON and text,
in nftables 1.1.6 and 1.1.7 (ADR 0010):

- `expires` on the element of a `set`, `map`, or `meter` statement: nft sends
  the kernel only the element's `timeout`, so the entry takes the set's default
  timeout, or never expires when the set has none. The schema rejects the field
  there, and the error points to `timeout`. An element listed in a set, a map,
  or an `add element` command takes an `expires`.
- `timeout` or `expires` on an element nested in a statement's element, as in
  `{ "&" = [ { elem = …; } 255 ]; }`. The schema rejects both.
- `timeout = 0` on any element: nft takes 0 as unset, so the set's default
  applies. Input commands take a positive `timeout`. nft's JSON has no spelling
  for text's `timeout never`. An element without a `timeout` never expires in a
  set without a default one; in a set with a default, give it a long `timeout`,
  such as ten years.

The schema also rejects a lifetime on a `map` statement's `data`, where nft drops
`expires` and refuses `timeout` ("Data expression timeouts are not supported").
Give the key the `timeout`.

nft lists a lifetime in whole seconds, so one below a second is listed as 0, in
a statement too, and it lists `timeout never` as 18446744073709551. Read-back
accepts both values. The `statement-element-expires-dropped` and
`element-zero-timeout-takes-default` cases of `integration-nft-misbehaviour`
assert that nft still drops them.

#### Integers wider than nft's fields

nft reads an integer into 64 bits, or a C `int`, and assigns it to most fields
without a check, so a larger value loads as its low bits and nft exits 0: a set
`size` of 4294967297 loads as 1. It multiplies an amount by its unit, and
seconds into milliseconds, in the same way. The schema takes only the range
that loads as written, the same in nftables 1.1.6 and 1.1.7 (ADR 0010):

| Field                                                                            | Range                                                       |
| -------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| chain and flowtable `prio`                                                       | -2147483648 to 2147483647                                   |
| set, map, and meter `size`; ct count `val`; limit `burst`; log `snaplen`         | 0 to 4294967295                                             |
| set and map `size` with the `interval` flag and a key that is no concatenation   | 0 to 2147483647                                             |
| `numgen`, `jhash`, and `symhash`: `mod`; `offset` and `seed`                     | 1 to 4294967295; 0 to 4294967295                            |
| raw payload `offset` and `len`; raw TCP option `len`                             | 0 to 4294967295                                             |
| raw TCP option `offset`; log `group` and `queue-threshold`; synproxy `mss`       | 0 to 65535                                                  |
| synproxy `wscale`; ct expectation `size`; DCCP option `type`                     | 0 to 255                                                    |
| `rt0` header `offset`                                                            | 0 to 2, as nft has three `rt0` fields                       |
| ct expectation `timeout`, in milliseconds                                        | 0 to 4294967295                                             |
| set, map, and element `timeout`, and element `expires`, in seconds               | 0 to 18446744073709551; an element's input `timeout` from 1 |
| set and map `gc-interval`, and each value of a ct timeout's `policy`, in seconds | 0 to 4294967                                                |
| quota `val` and `used`, and a byte limit's `rate`                                | 18014398509481983 kbytes, 17592186044415 mbytes             |
| a byte limit's `burst`                                                           | 4294967295 bytes, 4194303 kbytes, 4095 mbytes               |
| tunnel `id`, VXLAN `gbp`, and ERSPAN `index`                                     | 0 to 4294967295                                             |
| ERSPAN `hwid`                                                                    | 0 to 63, the 6 bits the kernel keeps                        |
| GENEVE `class`; `opt-type`                                                       | 0 to 65535; 0 to 255                                        |
| ports of a ct expectation and a tunnel                                           | 0 to 65535                                                  |
| raw TCP option `base`; IPsec `spnum`; tunnel `tos` and `ttl`                     | 0 to 255                                                    |
| prefix `len`                                                                     | 0 to 128                                                    |

nft itself refuses some values within these ranges, such as a payload `len`
above 512, and the kernel others, such as an element `timeout` above
18446744073 seconds; both fail with an error. A ct timeout's seconds are
multiplied by the kernel's tick rate in 32 bits, which wraps above 4294967 at
1000 ticks a second. A kernel with fewer ticks keeps more, so Read-back takes up
to 4294967295 there.

The kernel doubles the `size` of a plain interval key's set in 32 bits, so
2147483653 loads as 5. Read-back takes a larger one, as it does for a ct
timeout.

nft rejects a wide DCCP option `type` and IPsec `spnum` itself unless they
exceed 32 bits, which its JSON parser drops first, and it rejects or crashes on
most `rt0` offsets above 2, while 256 loads as 0.

[`lib/integer-ranges.nix`](../lib/integer-ranges.nix) holds the ranges. An
integer field that isn't listed, such as a handle or a counter's bytes, has 64
bits in nft, which every Nix integer fits. The table covers fields, not integers
written as expressions. The `wide-integers-truncated` case of
`integration-nft-misbehaviour` asserts that nft still truncates a field of each
width, and each product and time.

nft lists some 32-bit fields as signed, so it lists a value above 2147483647 as
a negative number, which the schema rejects in Read-back: a set or meter `size`,
a ct count `val`, the `mod` of `numgen`, `jhash`, and `symhash`, the `offset` of
`numgen`, and a tunnel's `id`, `gbp`, and ERSPAN `index`.

#### Resets before another command

In one batch, nft runs a `reset` of a counter, quota, set, map, or rule only
as the batch's last command, in nftables 1.1.6 and 1.1.7, through JSON and
text. Followed by any other command, another reset included, it resets
nothing, and nft still exits 0; a set or map reset followed by another set or
map reset fails with `No such file or directory` instead. A `reset` of an
element runs anywhere. `types.ruleset` rejects a ruleset with a reset of a
counter, quota, set, map, or rule before its last entry, which is stricter
than the parser (ADR 0010). Give each such reset a ruleset of its own, or put
it last. nft drops the plural `reset` forms `counters`, `quotas`, and `rules`
the same way. The schema does not model them, and `dsl.ruleset` throws
for a raw one before another command. The `reset-runs-only-the-last`,
`reset-before-another-command-resets-nothing`, and
`reset-plural-before-another-command-resets-nothing` cases of
`integration-nft-misbehaviour` assert that nft still drops such a reset.

#### `in` matches that are no flag test

In nftables 1.1.6 and 1.1.7, nft's JSON parser maps `op = "in"` to
`OP_IMPLICIT`, which emits a flag test `(left & flags) != 0` only when the left
side is a bare key whose datatype has `bitmask_type` as its basetype (`tcp
flags`, including inner-tunnel `tcp flags`, `ct state`, `ct status`, `ct
label`, and `ct event`) and the right side is flags. For any other key (such as
`meta mark`, or `comp flags` and `vxlan flags`, whose datatype is
`bitmask_type` itself with `integer_type` as its basetype), a masked left side
(`left & mask`), or a range or prefix on the right, nft loads an exact
comparison, range, or prefix match instead; a set on the right loads a set
lookup (or `==` for a singleton set other than `ct state`).
`types.statementBodies.matchBody` rejects non-flag `op = "in"` matches, while
keeping raw `in` with a set or `"@name"` reference and `meta hour` ranges (which
nft lists with `op = "in"` in Read-back). `dsl.hasAnyFlag` refuses sets too. A
listed rule also accepts a left side that combines two bitmask keys, such as
`ct state | (ct state & established)`, which nft lists with `op = "in"` but
loads as an exact comparison. The `in-match-loads-exact-comparison` case of
`integration-nft-misbehaviour` asserts that nft still loads an exact
comparison, set lookup, or range match for a non-bitmask key, `comp flags`, a
masked left side, a set, a singleton set, and a range.

#### Ordering comparisons on `meta hour`

nft subtracts the host's UTC offset from an hour such as `"08:00"`, modulo one
day, since the kernel compares seconds of the UTC day. In nftables 1.1.6 and
1.1.7 it corrects a wrap past midnight only for a range on bare `meta hour`. So
`meta hour < "08:00"` loads as 00:00 to 07:00 UTC at UTC+1, which is local
01:00 to 08:00, and as 00:00 to 13:00 UTC at UTC-5, which is local 19:00 to
08:00. `nft list` converts the hour back, so the listing shows the hour as
written. `types.statementBodies.matchBody` rejects `<`, `>`, `<=`, and `>=` on
`meta hour` and on an `&`, `|`, or `^` of it, and the DSL's `lt`, `gt`, `le`,
and `ge` throw. A number, which nft loads unconverted as seconds of the UTC
day, is rejected too. `eq` or `ne` of bare `meta hour` with a range is the form
to write, such as `"00:00"-"07:59:59"`; where nft corrects the wrap, `eq`
leaves out the two end seconds. A listed rule accepts the ordering comparison,
because nft lists it. The `ordered-meta-hour-wraps-at-utc-midnight` case of
`integration-nft-misbehaviour` loads the four operators at UTC+1 and UTC-5 and
asserts that nft still doesn't correct the wrap.

#### Statement fields nft ignores

nftables 1.1.6 and 1.1.7 ignore part of each of these statements and report no
error, so the schema rejects them (ADR 0010):

| Statement                                                                                | nft result                                      |
| ---------------------------------------------------------------------------------------- | ----------------------------------------------- |
| `log` with a `snaplen` or `queue-threshold` and no `group`                               | logs to the kernel log without either           |
| `reject` with a code, `expr`, and no `type`                                              | answers with the default code, port-unreachable |
| `reset` of a TCP option with a `field`, or with a `base` and a nonzero `offset` or `len` | strips the whole option                         |
| `reset` of one SACK block, `sack1` to `sack3`                                            | strips the whole `sack` option                  |

A `log` with a `group`, a `reject` code with the type `icmp`, `icmpv6`, or
`icmpx`, and a `reset` of any other option by `name` alone load as written. nft
lists a `reset` of an option kind it has no name for as
`{ base = 123; offset = 0; len = 0; }`, so the schema keeps a `base` whose
`offset` and `len` are both 0. The
`statement-fields-ignored-on-json` case of `integration-nft-misbehaviour`
asserts that nft still ignores each part.

#### Extension header `offset`

nft's JSON parser reads an extension header's `offset` only for a field of
`rt0`, where it adds the number to the field's index, so `addr[1]` with
`offset = 1` loads as `addr[2]`. It ignores the `offset` of every other header
and of an existence check, in nftables 1.1.6 and 1.1.7, and the schema rejects
it there. The `exthdr-offset-ignored` case of `integration-nft-misbehaviour`
asserts that nft still ignores it.

#### NAT `interval` on a concatenation

nft's JSON parser takes the `interval` type flag of an `snat` or `dnat` as
given, and its evaluation sets the flag itself when the data of an address map
holds a range. For an address concatenated with a port, such as
`192.168.2.3 . 80`, nftables 1.1.6 and 1.1.7 keep a given `interval` even where
there is no range. An IPv4 rule then loads with the port as the end of an
address range: it sends traffic to unrelated addresses, and translates no port.
nft lists `dnat to 192.168.2.3:80` loaded so as `dnat to 192.168.2.3-0.0.0.80`.
An IPv6 rule fails to load. The same happens without the `concat` flag on a map
to such pairs, since nft sets `concat` there itself.
`types.statementBodies.natBody` rejects `interval` beside `concat`, and on an
anonymous map to concatenations, ranges or not. Leaving the flag out loads the
ranges too, and Read-back never lists it. The
`nat-interval-concat-loads-port-as-address` case of
`integration-nft-misbehaviour` asserts that nft still loads the port so.

### 2. Schema intentionally more permissive

Some parser conditions depend on large lookup tables or relationships between
fields. The schema checks useful local types but leaves the final condition to
`nft`:

- FIB flags have parser-level mutual-exclusion rules;
- tunnel source and destination fields must form one same-family pair;
- set/map datatypes are strings rather than exhaustive enums;
- `concat` does not enforce its minimum of two operands;
- a field of an `rt0` extension header needs an `offset`, and nft's JSON parser
  fails without one (`Object item not found: offset`), while text loads the
  field;
- `mangle.key` takes the keys nft's parser takes there, `ip option` and
  `sctp chunk` included, though the kernel refuses to change either with
  `Operation not supported`;
- `snat`, `dnat`, and `tproxy` in an `inet` table need an address family for
  an address or an address map, as `family = "ip"`, unless an earlier match in
  the rule, such as `ip saddr` or `meta nfproto ipv4`, fixes it: nft fails
  without one, from JSON and text alike, with
  ``specify `dnat ip' or 'dnat ip6' in inet table to disambiguate``. A port
  alone needs none. The schema would have to follow the protocol context
  through the rule, so it leaves the condition to `nft`;
- `interval` without `concat` on a map named by reference, as `"@m"`, misloads
  (IPv4) or fails (IPv6) when the map's data is a concatenation without a
  range, and is harmless on any other map. The statement doesn't show the map's type, so the schema
  takes it; leave the flag out;
- tunnel `type` and its nested tunnel-parameter body are typed independently,
  so agreement between them remains a parser check;
- some NAT, reject, and object-field combinations are meaningful only in
  specific contexts;
- a secmark object's context must name a security context the kernel's
  SELinux knows, so a secmark object, and any rule that references one, loads
  only on an SELinux kernel. The test VMs' kernels have none, so the reach
  check names the `secmark` statement and the add, create, delete, and list
  secmark commands as Named exclusions. Destroying an absent secmark loads
  anywhere;
- a `dccp option` match needs the kernel's DCCP support, which Linux 6.16
  removed, so a newer kernel refuses the rule with `Operation not
supported`. The reach check names the `dccp option` expression as a Named
  exclusion, and the parse check expects the refusal from Linux 6.16 on;
- `resetObject` accepts `rule`, but nft's JSON path fails `reset rule` with
  `Operation not supported`. The DSL has no builder for it, and the reach
  check names it as a Named exclusion.
- a ruleset may hold several `list` commands, but in one batch they share
  nft's object cache, which nftables 1.1.6 and 1.1.7 fill for one of them.
  Depending on the order, a set or map lists without its elements, as after
  `list chain`, or a `list set` before a `list map` fails with `No such file
or directory`. Give each `list` whose output matters a ruleset of its own;
- a named payload body takes any protocol and field string. The Field leaves
  cover the fields nft loads as written, which leaves out two forms nft's
  parser takes: `l4proto` on `ip`, `ip6`, `gre`, and `gretap`,
  which loads as the header bits at offset 0, so `ip l4proto 6` loads as
  `ip version 0 ip hdrlength 6`, and the `vxlan` and `geneve` fields, which
  load only in the tunnel form. The `payload-l4proto-loads-header-field` case
  of `integration-nft-misbehaviour` asserts that nft still loads `ip l4proto`
  so.

A schema-successful value is therefore not proof that a particular kernel will
accept the resulting ruleset. Live-parser and real-load tests remain necessary.

### 3. Read-back/input asymmetries

`xt` is a Read-back shape: nft lists it for a rule an xtables tool added, but
its JSON parser rejects it as input and instructs callers to use `iptables-nft`.
A listed rule takes it, through `types.statementBodies.xtBody`, while
`types.statement` and every input command reject it. The DSL has no `xt`
builder.

A set or map `comment` is a Read-back shape: nft lists it, but its JSON parser
ignores it on input, in nftables 1.1.6 and 1.1.7. Read-back sets and maps accept
it, input commands, the DSL's builders, and a Table tree reject it, and the text
renderer refuses it in a raw attrset, because text would load it. The `set-comment-ignored-on-json` case of
`integration-nft-misbehaviour` asserts that nft still ignores it.

Element statements are a Read-back shape too: nft lists each element's Stateful
statement as a `counter`, `quota`, `limit`, `ct count`, or `last` key beside its
`val`, but its JSON parser reads only `val`, `timeout`, `expires`, and
`comment`, in nftables 1.1.6 and 1.1.7. JSON input drops the statements, both
those keys and a `stmt` list, while text loads them when the set declares the
same statement. Read-back accepts the listed keys through `elemReadBackBody`,
input commands reject them through `elemBody`, no element takes a `stmt` list,
and the text renderer refuses them. Set-level statements load identically
through JSON and text, and give each element its own instance. The
`element-statements-ignored-on-json` case of `integration-nft-misbehaviour`
asserts that nft still ignores them.

A set's or map's `count` is a Read-back shape: nftables 1.1.7 lists the number
of elements beside a `size`, and its JSON parser never reads one. Read-back
sets and maps accept it, and input commands reject it.

A ct expression's `family` is not a Read-back shape: nft's JSON parser
ignores it on input and its printer never writes it (`json_parse_ct_expr` and
`ct_expr_json`, nftables 1.1.6). nft lists `ct original ip saddr` as the key
`ip saddr` with a direction. The schema has no ct `family`, and the text
renderer refuses one in raw input. In an inet table nft refuses a ct `saddr`
or `daddr` match ("use ip saddr or ip6 saddr instead"); the schema can't see the
table's family, so it leaves that to nft. Write `ip saddr` or `ip6 saddr` there.

A ct helper, timeout, or expectation accepts `l3proto = "inet"`, which nft
lists for one in an inet table that names none. Recent kernels refuse an inet
ct expectation unless its `l3proto` is `ip` or `ip6`.

Handles and metadata emitted by `nft -j list ruleset` are accepted where the
current body model needs them. The top-level ruleset union accepts both command
wrappers and bare listed objects. This does not imply that every possible
serializer output has been observed.

### 4. JSON and text are separate surfaces

A schema value can be valid JSON input while lacking a usable text spelling.
Text support and exclusions are tracked separately in
[`text-coverage.md`](text-coverage.md).

An added, inserted, or replaced rule with no statements is one such value. nft's
JSON parser loads it as an empty rule, so the schema accepts it, while nft's text
grammar has no spelling for it, so the text renderer refuses it.

## Validation boundaries

Nix module validation is strict about declared fields, enum membership, and
primitive types. It is applied when callers run `nftlib.validate` or use
`nftlib.types` in their own options, and when the DSL expands its own
structured nodes.

The renderers do not run arbitrary raw values through `types.ruleset`.
Likewise, raw attrsets inserted into `dsl.ruleset` are escape hatches and are
passed through. See [`api.md`](api.md) for an explicit `validate` example.

## Executable evidence

| Check                                        | What it proves                                                                                                                                                                                                                                                                                | Important limit                                                                                                                                                         |
| -------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `nix-unit`: schema and focused safety suites | Nix-level accepted/rejected values and renderer regressions                                                                                                                                                                                                                                   | hand-written cases cannot discover unknown upstream syntax                                                                                                              |
| `nix-unit`: reach check                      | every statement tag, expression tag, and command/object pair the schema accepts appears in an Integration case whose JSON loads                                                                                                                                                               | each gap is a pending entry naming its open ticket, or a Named exclusion naming its Known difference, in `tests/fixtures/reach.nix`; an entry that a case reaches fails |
| `integration-dsl`                            | every Integration case's JSON passes the package set's `nft -c -j -f`; each negative case, one wrong value such as an unknown enum value or a port of 65536, is rejected by both nft and `types.ruleset`, which accepts the corrected value                                                   | check mode is not a real load; negative cases are samples, not every field                                                                                              |
| `integration-parse-check`                    | every expected JSON value in the DSL parity suite and every Field leaf pass `nft -c -j -f` in a minimal context                                                                                                                                                                               | expected rejections are listed with their ticket or Known difference and must still fail                                                                                |
| `integration-chain-placement`                | a base chain loads at exactly the family, chain type, and hook placements `compatibility.validChainPlacement` accepts, over all 126; a filter chain loads at exactly the priority symbols `compatibility.prioritiesByFamily` lists for its family and hook, at the listed value, over all 175 | placements at priority 0 only, and symbols in filter chains only; an ingress or egress chain gets a dummy device, which `validChainPlacement` doesn't model             |
| `integration-nftables-source-provenance`     | source analysis uses the selected package source and patches                                                                                                                                                                                                                                  | provenance, not semantic coverage                                                                                                                                       |
| `integration-nftables-enum-extraction`       | each extracted parser token table matches the model's list, and holds at least its count at the lock                                                                                                                                                                                          | extractor covers enumerated patterns, not every conditional branch                                                                                                      |
| `integration-nftables-corpus`                | every upstream corpus record parses, and none has an unclassified schema rejection                                                                                                                                                                                                            | 2 categories are explicitly baselined                                                                                                                                   |
| `integration-nftables-roundtrip`             | every command emitted by the real-loaded Integration cases validates as `types.ruleset`; each listing holds an object besides `metainfo`                                                                                                                                                      | sampled serializer coverage                                                                                                                                             |
| `integration-nftables-tooling-selftest`      | injected source/corpus/token defects make the drift checks fail                                                                                                                                                                                                                               | tests the tooling's chosen fault classes                                                                                                                                |

All package-set-dependent checks are instantiated from `nixpkgs` on each Linux
check system. CI runs the checks, including the VM tests, with the locked
input and with the policy's stable and unstable pins; the policy's Pin-bump
tests also run them with proposed pins before their release.

## Updating the schema

For a confirmed parser or serializer change:

1. inspect the exact patched source from the affected nixpkgs input;
2. add a failing focused schema test;
3. update the schema and the matching DSL/text surface when applicable;
4. run the relevant live parser and read-back checks with the locked `nixpkgs`
   and, overriding it, with the policy's unstable pin;
5. remove or narrow any corpus baseline that no longer matches;
6. update this document only with the remaining current differences.
