# Text renderer coverage

`lib/text/` spells schema-shaped values in nftables' native text grammar.
`lib/table.nix` owns table-tree validation and block emission, retaining each
chain's rules throughout preparation. Both are pure Nix; they do not invoke
`nft`.

`lib/text/limit.nix` owns limit clauses for inline statements, named objects,
and positional `create limit` commands, including unit safety and burst defaults.

The JSON renderer is the compatibility target. Text support is tested
separately because JSON and text have different grammars, quoting rules, and
runtime behavior.

## Render modes

| Function            | Form                                                         |
| ------------------- | ------------------------------------------------------------ |
| `toText`            | compact imperative commands                                  |
| `toTextPretty`      | readable imperative commands                                 |
| `toTextBlock`       | compact contents of one table block                          |
| `toTextBlockPretty` | readable contents of one table block                         |
| `toNixosTable`      | `toTextBlockPretty`'s text, with the table's family and name |

Imperative output contains commands such as `add table`, `add chain`, and
`add rule`. The block form takes one Table tree from `dsl.table`, omits the
table wrapper, keeps the table's `flags` and `comment`, and emits named objects
and chains in block syntax, with rules folded into their parent chains and each
set's or map's elements in its definition. A Table tree takes no `handle`, and
its rules take no `index`, since a chain block lists its rules in order and has
no rule position.

Text's `renderTableBlock` is the one entry point for block form and raises
every block-form Refusal. Its `blockFields` classifies each field of the
table, chain, and rule bodies a table tree prepares as rendered, refused,
supplied by the tree's scope, or rejected by the tree before rendering. The
name that `toNixosTable` returns is for the host's wrapper, not part of block
form, so `renderTableName` checks it and raises its Refusal.

## Executable evidence

| Check                                    | Current scope                                                                                                                                                                                         | Failure policy                                                                                                              |
| ---------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `nix-unit`: text parity suite            | expected strings for statements, expressions, objects, and commands                                                                                                                                   | any mismatch fails                                                                                                          |
| `nix-unit`: schema/text drift assertions | every schema statement/expression/object tag has a renderer registration, and block form classifies every table, chain, and rule body field                                                           | missing registration or classification fails                                                                                |
| `nix-unit`: block parity suite           | 40 exact-output, structure, validation, ordering, rejection, and Refusal assertions through the public table interface                                                                                | any mismatch fails                                                                                                          |
| `nix-unit`: NixOS table suite            | `toNixosTable`'s output, Refusals, and rejections                                                                                                                                                     | any mismatch fails                                                                                                          |
| `integration-text-block`                 | 6 table cases in compact and pretty form through `nft -c -f`, including chain/object references and inline/named limits                                                                               | any parse failure fails, as does a missing or unexpected case                                                               |
| `integration-render-equivalence`         | every Integration case loaded through JSON, compact text, pretty text, and, for a case built from a Table tree, block form, each in its own network namespace, then compared using `nft list ruleset` | a load failure or listing difference fails, as do a missing or unexpected case and a named exclusion that no longer differs |
| `integration-parse-check`                | every expected string in the text and block parity suites, and every Field leaf rendered as text, through `nft -c -f` with the state it refers to                                                     | a rejection fails unless it's an expected rejection, which must still fail with its error                                   |
| `integration-nixos-nftables-module`      | a `toNixosTable` value as a table of nixpkgs' own NixOS nftables module, evaluated without `nft`                                                                                                      | a rejected or changed value fails                                                                                           |

Each check uses the `nft` binary of the nixpkgs it evaluates: the locked input
or one of the project policy's stable and unstable pins.

The equivalence suite is strong evidence for its Integration cases. It is not
a universal 1:1 guarantee for every schema value.

## Render equivalence exclusions

`tests/fixtures/render-equivalence.nix` lists every exception, and the suite
asserts each one still holds, so a stale exception fails:

- **Refusals.** None: every Integration case renders in every text form.
- **Per-version expectations.** `ct-count-objects` and
  `ct-count-references` use the `ct count` object from nftables 1.1.7, so
  the suite expects every form to be rejected on an older `nft`.
- **Known differences.**
  - `typeof-verdict-map`, every text form: nft's JSON parser declares a map
    with a typeof key and a `verdict` value with `type`, so its JSON listing
    reads `type ipv4_addr : verdict`, while text lists the `typeof ip saddr`
    it was written with. The maps match the same keys. See
    [typeof declarations](#typeof-declarations).
- **Pending entries.** A form that still loads something other than its JSON,
  until the open ticket under #24 that the entry names fixes it. None today.

A case built with `dsl.ruleset` commands only has no block form, because block
form renders only Table trees.

`last used <time>` lists the time since the rule last matched, and an
element's `expires <time>` lists the time left until it times out. Both change
between a load and its listing, so the probe drops the seconds and milliseconds
of each such time before the comparison: `last used 1d3ms` lists as
`last used 1d~`.

## Coverage limits

### JSON-only names and values

The JSON API can represent strings without relying on the text lexer's keyword
and identifier rules. A JSON-valid object name may therefore lack a safe text
spelling. nft's lexer reads a keyword where a name belongs, such as a map named
`fwd` in `add map ip nat fwd`, and the parse fails, quoted or not. The text
renderer refuses such a name in every position where it writes one bare: a
table, chain, set, map, flowtable, secmark, meter, or stateful object name, a
rule's chain, a `jump` or `goto` target, and a `@name` reference. The keywords
depend on the position, as `lib/text/keywords.nix` and the scanner states of
nftables 1.1.6 and 1.1.7 decide them:

| Position                                                                                               | Refused keywords                                                                               |
| ------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------- |
| a table, chain, set, map, flowtable, secmark, or meter name, a rule's chain, a `jump` or `goto` target | every scanner state's keyword but `last`, which nft's parser takes as a name                   |
| a `@name` set or map reference                                                                         | those, and `ll` and `nh`                                                                       |
| a `flow add @name` reference                                                                           | every scanner state's keyword, `last` included, and `ll` and `nh`                              |
| a counter, quota, or ct helper name                                                                    | the first row's, and the keywords of the object's scanner state, such as a counter's `packets` |
| a limit, synproxy, ct timeout, ct expectation, or ct count name                                        | every scanner state's keyword, `last` included, and those of the object's scanner state        |

The `*-fails-in-text` cases of `integration-nft-misbehaviour` assert that nft
still rejects a keyword as a map name, as a counter name, after `@`, as a
datatype, and `tcp` as a mark to set, so a fixed nft fails them and the refusal
can be lifted.

The name in a `@name` reference must also be one that nft's lexer reads as one
name: a letter, `_`, or `.`, then letters, digits, `/`, `-`, `_`, and `.`. The
lexer ends the name at any other character and reads the rest as nft syntax, so
the renderer refuses it, whether the reference is `"@name"` or
`{ set = "@name"; }`.

A reference to a stateful object in a statement, as in `counter name "c"`, is
quoted, which nft parses whatever the name. The text grammar also reserves
`offload` in the flowtable-name and flowtable-reference positions, so a
flowtable named `offload` loads only through JSON.

The same applies to the datatypes `day` and `hour`, which nft's text reads as
keywords in a `type` clause and fails to parse, while JSON loads them. The text
renderer refuses a set or map declared with one and names the field, such as
`set type`. Declare the type from an expression instead, as in
`type.typeof = dsl.fields.meta.hour`.

Map datatypes have a further limit. The text renderer accepts identifier-shaped
datatypes only, so it rejects a map whose `map` value is an object kind with a
space, such as `"ct count"` or `"ct timeout"`. Define such a map with JSON. A
statement that looks it up (`ct count name meta mark map @m`) and inline map
references still render to text.

nft's JSON loads an added, inserted, replaced, or listed rule with no
statements as an empty rule, while its text grammar rejects `add rule inet fw
input` as a syntax error. The text renderer refuses such a rule and names the
field (`rule expr`). The schema accepts it and the DSL never builds one, so
only raw input reaches the renderer with one. A `delete` or `destroy` rule
needs no statements and renders as before.

A tunnel match (`tunnel id`, `tunnel path`) leaves nft's lexer reading tunnel
keywords for the rest of the input, in nftables 1.1.6 and 1.1.7. A later
command that names a chain `ingress` or `egress` then fails to parse, quoted
or not, so imperative text fails when such a chain has a rule after a tunnel
match. Block form and JSON are unaffected.

### typeof declarations

A typeof set renders as `typeof <expression>`. nft's text grammar declares both
sides of a map with one keyword, so a map renders as follows:

| Key      | Value                                          | Text                          |
| -------- | ---------------------------------------------- | ----------------------------- |
| datatype | datatype                                       | `type ipv4_addr : mark`       |
| typeof   | typeof                                         | `typeof ip saddr : meta mark` |
| typeof   | datatype or object kind                        | `typeof ip saddr : verdict`   |
| datatype | typeof                                         | Refusal                       |
| datatype | `ct helper`, `ct timeout`, or `ct expectation` | Refusal                       |

After a typeof key, nft's text grammar takes a value name only for `verdict`
and object kinds such as `counter` or `ct helper`; another name fails to parse
or loads as a different declaration, so give that value as `{ typeof = …; }`.
nft lists a map of ct helpers, timeouts, or expectations with a datatype key,
as in `type inet_service : ct helper`, but parses one only with a typeof key,
so the text renderer refuses the datatype form and names the field (`map
type`). For `verdict`,
nft's JSON parser drops the typeof and declares the map with `type`, a Known
difference. nft's own JSON listing names a typeof map's value by
datatype (`"map": "mark"`), so text can't spell every Read-back map.

### Fields JSON input ignores

nft's JSON parser ignores these fields, although `nft list` shows them for a
ruleset loaded through text:

- a set or map `comment`;
- an element statement: the `counter`, `quota`, `limit`, `ct count`, or `last`
  key that nft lists beside an element's `val`, or a raw `stmt` list.

The schema accepts the comment and the listed element keys as Read-back
shapes, and input commands reject both. Text would load them while
JSON drops them, so the text renderer refuses them and names the field (`set
comment`, `map comment`, or `element counter`). Set-level statements, such as `counter;`, render as before.

nft's JSON parser ignores a listed rule's `handle` too, while text reads it as
a position: `rule … handle 7` loads after rule 7, or fails with `No such file
or directory` when the chain has no rule 7. So the text renderer leaves the
handle off a listed rule, and a Read-back with rules loads as text what it
loads as JSON.

On `add rule`, text can't load what JSON loads on every supported nft: nftables
1.1.6's JSON parser ignores the handle and appends the rule, while 1.1.7's,
like text, adds the rule after the rule with that handle. The text renderer
refuses the handle and names the field (`add rule handle`). The schema rejects
it, so only raw input reaches the renderer with one (see the
[schema coverage](spec-coverage.md#rule-handles-on-add-rule)). `insert`,
`replace`, `delete`, and `destroy` keep the handle, which JSON and text use
alike.

A ct expression's `family` is ignored too, and nft never lists one. The schema
rejects it, and the text renderer refuses it in raw input and names the field
(`ct family`): text would read it as part of the key. A ct key carries its
family in its name instead, as `ip saddr` does, and both forms write it, as in
`ct original ip saddr 10.0.0.1`.

### Statement spellings

Several statements take a text spelling that differs from their JSON fields
but loads the same rule:

| JSON                                                                  | Text                                                                                                                       |
| --------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| limit with no `rate_unit`, or `packets`                               | `limit rate 10/second`, burst in packets; JSON ignores `burst_unit`                                                        |
| limit with a byte `rate_unit` and no `burst_unit`                     | `burst 5 bytes`                                                                                                            |
| limit `burst = 0`                                                     | no burst: JSON turns a packet burst of 0 into 5, as text does without one                                                  |
| quota with no `val_unit` or `used_unit`, quota object with no `bytes` | `bytes`, and `0 bytes`                                                                                                     |
| log `flags`                                                           | one `flags` clause per group, as in `flags tcp sequence,options flags skuid`                                               |
| reset of a TCP option `{ base = N; offset = 0; len = 0; }`            | `reset tcp option N`                                                                                                       |
| last `used = -1`, `used = N`                                          | `last used never`, `last used Nms`                                                                                         |
| exthdr with no `field`                                                | `exthdr frag`                                                                                                              |
| exthdr `rt0` with an `offset`                                         | `rt0 addr[2]` for `addr[1]` and `offset = 1`                                                                               |
| queue `num` other than a number or range                              | `queue to symhash mod 2`                                                                                                   |
| queue `flags` with no `num`                                           | `queue bypass`                                                                                                             |
| fwd with `family` and `addr`                                          | `fwd ip to 192.0.2.1 device "eth0"`; JSON ignores either alone                                                             |
| snat or dnat with `family` and `port` but no `addr`                   | `snat to :80`: nft's text takes no family there, and JSON loads the table's family, in an inet table for either NAT family |
| NAT `flags` with `netmap`                                             | `snat ip prefix to 10.0.0.0/24`                                                                                            |
| NAT `type_flags` with `concat`                                        | `snat ip addr . port to …`                                                                                                 |
| NAT `type_flags` `prefix` or `interval`                               | nothing: `prefix` only changes nft's listing, and nft derives `interval` from the map's ranges                             |
| a negative integer                                                    | quoted, `"-1"`, the symbol JSON loads                                                                                      |
| a list of flags                                                       | `fin \| psh \| urg`, in parentheses inside an operation, or `fin, psh, urg` as the right side of a match                   |
| the `ct event` flags `mark`, `helper`, and `secmark`                  | quoted, `"mark"`, as they are keywords in text; refused in `add element`, which has no type                                |

The `interval` row has one exception: on a map named by reference whose data is
an `addr . port` concatenation without a range, JSON misloads the flag, as
[spec-coverage.md](spec-coverage.md#2-schema-intentionally-more-permissive)
describes, and text loads the rule without it.

The text renderer refuses the values that nft's text grammar can't spell with
their JSON meaning, and names the field:

- the field of the position, such as `set element`, `match right`, or
  `expression`: a bare list, unless the renderer knows that it combines
  flags. In JSON a list is one value, and nft takes it only for constant
  flags of the types `tcp_flag`, `ct_state`, `ct_status`, `ct_event`, and
  `ct_label`. So the renderer refuses:
  - a list for any other type, where `|` would combine ports or addresses;
  - a list in an `add element` command, which doesn't carry the set's type,
    and one inside an operation in a `set` or `map` statement, unless an
    operand is a key with flags, such as `tcp flags`;
  - an empty list, and one that holds anything but flag names, integers from
    0, and operations on them: a boolean, a range, a key, `*`, a reference,
    or a protocol name such as `tcp`;
  - a list where JSON takes none: a map element's data, the element of a `set`
    or `map` statement, a range end, a shift count, and every operand but the
    second of two.

  Combine flags with `dsl.expr.bitOr`, which renders in all of these. A match
  on a list of several values of another type does render, as
  `tcp dport 22, 80`, and nft rejects it, as it rejects the JSON.

- `nat flags`: `netmap` with a port, with another flag, or on `masquerade`
  and `redirect`. `prefix to` takes no port, and nft's text sets the flags
  written after it in place of `netmap`.
- `nat type_flags`: `concat` without a `family`, or with a port.
- `nat family`: a family other than its ip or ip6 table's on an `snat` or
  `dnat` without an address. nft's JSON parser fails on it ("Operation not
  supported"), while text, which can't write the family, would load.
- `exthdr name`: an existence check of `rt0`, `rt2`, or `srh`; nft's text
  checks only `hbh`, `rt`, `frag`, `dst`, and `mh`.
- `exthdr offset`: on a field of `rt0`, an `offset` that leads to anything but
  `addr[1]` or `addr[2]`, the only `rt0` fields nft's text spells.
- `last used`: a time below -1, which JSON loads as a huge one.
- `log flags`: a value that is no log flag.
- `synproxy wscale` and `synproxy object wscale`: a value above 14, which
  nftables 1.1.7's text rejects ("wscale must be in range 0-14"). nft's JSON
  loads up to 255 as written, and so did 1.1.6's text. The
  `synproxy-wscale-above-14-fails-in-text` case of
  `integration-nft-misbehaviour` asserts both.

The renderer also refuses a synproxy `mss` above 65535, a `wscale` above 255,
and an index above 2 in a routing header's `sid[1]` or `addr[1]`, naming the
field. nft's text keeps the low bits of a wider one: an `mss` of 70000 loads as
4464, and `sid[257]` as `sid[1]`. The schema rejects such an `mss` and `wscale`,
so only a raw attrset holds one. The `wide-address-index-wraps-in-text` case of
`integration-nft-misbehaviour` covers the index.

### Object spellings

Some objects take a text spelling that differs from their JSON fields but
loads the same object:

| JSON                                                      | Text                                                                                                                                                 |
| --------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| counter object with only `packets` or only `bytes`        | `packets 5 bytes 0`: nft's text takes the counts only as a pair, and JSON loads a missing one as 0                                                   |
| synproxy object                                           | `mss 1460; wscale 7; timestamp sack-perm`: nftables 1.1.7 misreads `mss 1460 wscale 7` on one line, loading `wscale` as 0, or as 8 after `timestamp` |
| `create` of a counter, quota, limit, synproxy, or secmark | positional values, as in `create counter inet t c packets 5 bytes 0`: nft's text takes no braces there                                               |
| ct expectation `timeout`                                  | milliseconds, `timeout 60ms`                                                                                                                         |

The positional `create` forms have no comment clause, so the text renderer
refuses a comment on one and names the field, such as `create quota comment`.
Use `add`, which takes the comment in braces. `create secmark` also requires
its context, which JSON's `create` doesn't, so the renderer refuses one
without, naming the field `create secmark context`.

### Tunnel objects

The text renderer refuses a tunnel object in every command and in a listed
ruleset, and names the field `tunnel`. nft's JSON parser writes a tunnel's
`dport` into its `sport`, so text that loads the tunnel as written would load
a different ruleset from its JSON form. The schema accepts a tunnel only as
Read-back (see [`spec-coverage.md`](spec-coverage.md#commands-nft-mishandles)).

### Listing metadata and meters

A listing from `nft -j list` starts with a `metainfo` object, which holds
nft's version and JSON schema version. nft's JSON parser ignores it, so text
drops it, and the text form loads what the JSON form loads. No command takes
a metainfo: nft rejects `list metainfo` in text and JSON, so the text renderer
refuses a command that names one, such as `list metainfo`, and names the field
(`list metainfo`).

The text renderer refuses a listed `meter` object and names the field
`meter`. nft's text has no meter object, and nft's JSON parser rejects a
listed one with `Unknown object passed to add command`, in nftables 1.1.6 and
1.1.7. Neither version lists one: the dynamic set that a `meter` statement
creates lists as a `set`. `flush meter` and `list meter` render as before.

### Rare or kernel-dependent constructs

Expected-string tests cover more syntax than the isolated live-parser suite can
materialize. Less common statements may require kernel modules, device state,
or object support unavailable in an unprivileged network namespace. The parse
check sends each expected string through `nft`, but not every variant is
real-loaded.

### Command state

Commands using handles, indexes, reset/list output, or referenced objects can
be syntactically valid while requiring state that a check-only or empty
namespace does not contain. The parse check loads that state from a
per-pin context in `tests/fixtures/parse-check.nix` before checking the pin.

### Raw input

The text renderer accepts raw attrsets for escape-hatch use, but it is not a
schema validator. Defensive token and string assertions block known injection
classes, yet callers should still validate raw configuration with
`nftlib.validate nftlib.types.ruleset`.

### Quoting and safety

Several text positions have no general escape syntax. The schema and renderer
therefore reject unsafe quoted strings, interface names, bare scalar tokens,
references, unit names, and priorities instead of emitting ambiguous text.
JSON may be able to carry a value that the text path intentionally refuses.

Text quotes every value it knows to be an interface name, so the value loads
as exactly the JSON string. Bare, `010` loaded as `8`, `a|b` as `c`, and
`$lan` took a host `define`. The quoted positions are:

- set and map elements whose declared type or typeof key is `ifname`,
  including the interface-name parts of a concatenation;
- the right side of a match, vmap, or map lookup on an interface name
  (`meta iifname`, `oifname`, `sdifname`, `ibrname`, `obrname`, their aliases
  `ibriport` and `obriport`, and fib `oifname`);
- chain and flowtable devices, the device of a `dup` or `fwd` statement, and the
  `addr` of a `dup` in a `netdev` table, where it names an interface.

Text also quotes the strings of every other expression whose value nft's lexer
would misread, in a match, vmap, or map lookup on the expression, and in the
elements of a set or map whose typeof key is one:

| Expressions                                                                          | Bare text                                                                     |
| ------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------- |
| `meta iifkind`, `meta oifkind`, `ct helper`                                          | loads `010` as `"8"`, and can't parse the kind `bridge`                       |
| `meta iif`, `oif`, `sdif`, `skuid`, `time`, and `hour`, `ct expiration`, fib `oif`   | loads `010` as 8, where JSON loads 10, and can't parse the time `2024-06-01`  |
| `meta ibrhwaddr`, `ether saddr`, `ether daddr`, `arp saddr ether`, `arp daddr ether` | loads `010` as an address ending in `08`, where JSON loads one ending in `10` |
| `meta priority`                                                                      | can't parse `1e5`, which JSON loads                                           |
| `osf name`, `osf version`                                                            | can't parse `Linux:3.0`                                                       |

It does the same for a value to set, as in `ether saddr set "010"`, and for the
elements of a set, and the keys and values of a map, declared with the type
`uid`, `iface_index`, `ether_addr`, or `time`.

These need only the quoted-string rules, so a link kind can hold a `:` and a
helper name a space. Text quotes the strings inside a value too, for an
interface name as well:

- both ends of a range, as in `meta hour "10:00"-"12:00"`;
- the address of a prefix, as in `meta iifname "010"/8`;
- the operands of a binary operation, on either side of a match, and the value
  the operation is compared with, as in `meta skuid & "010" == "020"`;
- the items of a top-level match right-hand list, as in
  `meta iifname "lo", "eth0"` (which nft rejects as non-bitmask, as it rejects
  the JSON).

The string of any other Expression key, payload field, or datatype renders bare,
as in `ct state established`: nft reads `010` as 8 for it from JSON too.

nft's JSON parser reads the protocol names `tcp`, `udp`, `udplite`, `esp`, `ah`,
`icmp`, `icmpv6`, `comp`, `dccp`, and `sctp`, and the word `redirect`, as
numbers, and so does its text when they are bare. Text handles them by
position:

- On the right of a match and in the elements of a set or map, for an expression
  or datatype whose value is no string, and in an operation outside a value to
  set, text writes the word bare, so `ether saddr & tcp` loads 6 as JSON does,
  and nft rejects `meta priority tcp` as it rejects the JSON. Quoted,
  `meta priority "tcp"` loaded as `none`.
- As an interface name, a link kind, a `ct helper`, or an `osf` value, text
  quotes it and loads the string as written. JSON rejects it, or loads the
  number in an anonymous set.
- In a value to set, as in `meta mark set tcp`, nft's text fails to parse the
  word, where JSON loads the number, so the renderer refuses it and names the
  field (`mangle value`). Give the number as an integer.
- As the whole key or data of a statement, as in `add @s { tcp }`, or its first
  operand, text refuses the word the same way (`set elem`).

Any other keyword of nft's lexer is a value only in some positions. Elsewhere it
starts other syntax: `meta mark set skuid` sets the mark to the socket's user,
and the match `ct mark set` turns into an assignment. Text refuses a string that
is a keyword where it would stand bare, unless nft takes the keyword as a value
there, and names the field (`match right`):

| Position                                                                                                              | Keywords that render                                                                                            |
| --------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| the right of a match, and an element of a set or map                                                                  | those of the next row, the protocol names above, `gre`, `igmp`, and `redirect`                                  |
| a value to set (`mangle value`)                                                                                       | `arp`, `destroy`, `dnat`, `ecn`, `ether`, `exists`, `ip`, `ip6`, `last`, `missing`, `reset`, `snat`, and `vlan` |
| the `elem` and `data` of a `set` or `map` statement, the key of a vmap, meter, or map lookup, and the input of a hash | none                                                                                                            |

The last row is for a whole value and the first operand of an operation. A later
operand takes the words of the first row, as in `tcp flags & ecn vmap …`. In a
map lookup inside a value to set or a NAT address, nft's text fails to parse the
protocol names there too.

The keywords are those of every scanner state in `lib/text/keywords.nix`, and
`secpath`, which `meta mark set secpath` reads as `meta ipsec`. Where text
quotes the string, as in `meta iifkind "set"`, a keyword is an ordinary string.
In any other position, such as a NAT address, text refuses the keywords that the
first row leaves out, and nft fails to parse some of that row's.

A keyword that renders can still load where JSON fails: JSON rejects the strings
`exists` and `missing`, and text loads them as 1 and 0, a mark's included.

JSON can load a word that text refuses, such as the service `time` as the port
37, or the flag `offload` in `ct status offload`: give the number as an integer,
or use `toJson`. The `*-loads-as-*-in-text` cases of
`integration-nft-misbehaviour` assert that nft still loads such a word as an
assignment or a selector, and the `keyword-values` Integration case loads words
that render.

A literal element of a `set` or `map` statement, as in `add @s { 010 }`, still
renders bare, because the statement doesn't carry its set's type: a string such
as `010` loads as 8 into a set of type `uid`, where JSON loads 10. Give a number
as an integer.

An interface name needs only the quoted-string rules and the kernel's own name
rules: 1 to 15 bytes, not `.` or `..`, and no `/`, `:`, or whitespace. The
kernel reads bytes as Latin-1, so whitespace includes byte 0xA0, which UTF-8
uses in U+00A0 (no-break space), U+00E0, and other characters. `@name`
references and the catch-all element `*` keep their bare spelling, as in JSON.

Where the renderer can't tell a value's type, as in an `add element` command,
which doesn't carry its set's type, the value keeps the bare-token check, and
a string, also one in a range, prefix, operation, or bare list, must be one
that nft's lexer reads as that string: a name, an IPv4, IPv6, or MAC address,
a `@name` reference, or `*`. The renderer refuses any
other string, because bare, `010` loads as `8`, `0x10` as `16`, `a|b` as `c`,
and `$lan` takes a host `define`. Give a number as an integer, or declare the
elements with the set, whose type lets the renderer quote them. Time strings
such as `1h` and class ids such as `1:2` also lex as one token, but the
renderer refuses them too.

The text renderer checks every value it writes bare, including enum and
closed-set fields such as a chain `policy` or a log `level`: each must be an
integer, or a string that passes the bare-token check. The renderer matches the
few other spellings exactly: a match operator, an indexed header field such as
`sid[1]`, and a two-word key such as `ip saddr`.

An integer field, such as a set `size`, an element `timeout`, a prefix `len`, or
the index in `sid[1]`, takes an integer, or a string of decimal digits without a
leading zero. The renderer refuses any other string and names the field. nft's
text would load a `len` of `"024"` as 20 and a `size` of `"0x10"` as 16, and a
`timeout` of `"10m"` would merge with the `s` written after it and load as 10
milliseconds. nft's JSON parser takes no string in these fields, apart from the
index. The `integer-strings-misread-in-text` case of
`integration-nft-misbehaviour` asserts that nft still reads them so. A chain
or flowtable `prio` takes only an integer.

The bare-token check accepts a string only if nft's lexer reads all of it as one
token: a name or keyword, optionally with a trailing `*`, a number, a time such
as `1h30m`, a class id such as `1:2`, an IPv4, IPv6, or MAC address, or `*`. The
lexer needs no whitespace between tokens, so any other string could load as a
value and further clauses. An operation such as `syn|ack` is an expression,
which `dsl.expr.bitOr` builds.

nft's text also joins some values by `:`, `-`, or `/`. The renderer writes a
space where a value would run into the separator and nft takes one, as in
`ssh - telnet` or `dnat to 2001:db8::1 | ::2 :80`. It refuses the others: a NAT
port or address that holds a `:` nft would read as the one between them, a name
or `@name` reference as a prefix's address, and a reference as a range's low
end.

A single token can still be the wrong word: a payload protocol `counter` and a
field `mark` would load as a counter and a match on the mark. The renderer
therefore takes only the payload protocols, tunnels, extension headers, header
and option fields, match operators, ct directions, `rt` families, and synproxy
flags that nft's text knows (`lib/text/header-fields.nix` lists the fields
beyond the payload table). A match's left side and a mangle's key can't be a
lone word, a set, or a reference, which nft's JSON parser rejects there.

A quoted string, such as a comment, takes byte 0xA0 and other bytes above 0x7F,
which nft loads as written.

A log prefix is the one quoted string that nft's text expands: it replaces
`$name` with the value of a `define`, fails on an undefined name, and has no
escape for `$`, while JSON loads the prefix literally. nft also requires a
prefix of 1 to 127 bytes. `types.logPrefix` and the text renderer therefore
refuse a log prefix containing `$` or outside that length. Give a literal `$`
through a raw JSON attrset.

A bare expression string containing `/`, such as `"198.51.100.7/0"`, is
refused, and the Refusal points to `dsl.expr.prefix`. A `@name` reference is
not: nft reads a name with `/` as one string, so a set named `a/b` renders bare,
as `add set ip t a/b` and `@a/b`. `types.expression`
rejects one too, so the DSL and `validate` catch it before rendering; the
Refusal guards a raw attrset. nft's JSON parser
rejects such a string as a hostname, while text would load it as a prefix, so
a typo could widen a match to every address.

A bare string that text reads as a range, two numbers or two addresses joined
by `-`, such as `"1000-2000"`, is refused the same way, and the Refusal points
to `dsl.expr.range`. nft's JSON parser rejects it as a service or hostname, and
`types.expression` rejects it too. A word with a hyphen, such as
`"echo-request"`, lexes as one name and renders bare.

Each of these Refusals names the field, such as `chain policy`, `match
right`, or `element`.

## Support policy

Use `toJson` when:

- parser compatibility is more important than human-readable output;
- names or values interact with text keywords;
- the construct is listed as a text limitation;
- exact text-path evidence does not exist.

Use `toText*` for cases covered by the parity/live suites or after adding a
focused parser fixture for the required construct.

When extending the renderer:

1. add the expected text to the parity suite;
2. add or update a live-parser case where the environment can support it;
3. add an Integration case, which Render equivalence loads in every form;
4. record any necessary named exclusion with its reason, as a Known
   difference or as a pending entry naming its fix ticket.
