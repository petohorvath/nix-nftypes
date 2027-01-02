/*
  Primitive atoms used by every higher-level renderer.

    identQuote     — render an identifier (table/chain/set name etc.); bare
                     when it matches the unquoted-identifier rule, else
                     double-quoted (asserted-safe). Note nft REJECTS quoted
                     strings in most identifier positions, so the fallback
                     is mostly a load-bearing parse error.
    quoteString    — render a free-form string (a comment); always
                     double-quoted (asserted-safe).
    quoteLogPrefix — render a log prefix; always double-quoted, and
                     asserted to load as written (no `$`, 1-127 bytes).
    quoteIfname    — render an interface name; always double-quoted, and
                     asserted to be a name the kernel could give a device.
    safeToken      — render a word written bare: a string asserted safe to
                     emit as a bare token, unchanged, or an integer.
    safeInteger    — render the value of an integer field: an integer, or a
                     plain decimal string. Every field that holds a number
                     calls it, but a chain or flowtable priority
                     (`priority`).
    addressIndex, synproxyMss, synproxyWscale
                   — render the index in `sid[1]`, or a synproxy's `mss`
                     or `wscale`: an integer that nft's text loads as
                     written.
    wordOf         — render a bare token that must be one of the given
                     words.
    range          — write two rendered ends as a range.
    endsInName     — whether rendered text ends in a name or reference that
                     a `-` or `/` would continue.
    isKeyword      — whether nft's lexer reads a word as a keyword where a
                     value goes, in every scanner state or after `meta`.
    lastWord       — the last word of rendered text.
    safeName       — render an object name in a position (`identifier`, or
                     an object kind such as `counter`): refused when nft's
                     lexer reads it there as a keyword, else as
                     `identQuote` renders it.
    namedReference — assert that a string is `@` and a name that nft's
                     lexer reads as one name, no keyword in its position
                     (`reference` or `flowtableReference`), as a set, map
                     or flowtable reference, and return it. Everything
                     that writes a `@name` reference calls it.
    flags          — render a flag value that the schema accepts as either a
                     bare string or a list (listOrSingleton), each flag a
                     safe bare token. Joined with `, ` by default.
    refuse         — raise a Refusal; every other refusing helper calls it.
    refuseBarePrefix
                   — refuse a bare expression string containing `/`, but
                     a `@name` reference, which text would load as a
                     prefix.
    refuseBareRange
                   — refuse a bare expression string that text would load
                     as a range, such as `1000-2000`.
    refuseJsonIgnored
                   — refuse a field that nft's JSON parser ignores, which
                     text would load (ADR 0010).
    hasSingleColon — whether a word has exactly one `:`.
    refuseKeywordValue
                   — refuse a bare string that nft's text would read as a
                     keyword, such as a selector, instead of a value.
    refuseMisreadNat
                   — refuse a NAT address or port that text would misread
                     across the `:` between them.
    refuseNoTextSpelling
                   — refuse a value whose JSON meaning nft's text grammar
                     can't spell (ADR 0001).
    refuseUnknownWord
                   — refuse a token that nft's text would read as the
                     start of another clause, as `wordOf` does.
    refuseUnidentified
                   — refuse a string of unknown type that nft's lexer
                     would read as something else.
    priority       — render a chain priority value. Schema types prio as
                     an integer; this helper enforces the same on the
                     render side. Symbolic priorities go through
                     `nftlib.compatibility.priorityValue` upstream, and
                     offsets through Nix arithmetic.

  The asserting helpers take a `field` label first (e.g. "table comment",
  "payload protocol"). Each refusal keeps its generic wording and ends
  with `Field: <label>.`, so a failure names the offending field.
*/
{
  fail,
  lib,
  nftSafeIfname,
  nftSafeLogPrefix,
  nftSafeScalar,
  nftSafeString,
}:

let
  integerRanges = import ../integer-ranges.nix;
  keywords = import ./keywords.nix;

  /*
    The keywords nft's lexer reads in place of a name, by the position the
    name takes: an `identifier` (a table, chain, set, map, flowtable,
    secmark, or meter name, or a jump target), a set or map `reference`
    after `@`, a `flowtableReference` after `flow add @`, and each stateful
    object kind's name, which follows the keyword that opens the kind's
    scanner state. The parser takes `last` as an identifier, but not where
    the kind's state is still open after it, nor after `flow add @`.
    Measured with nftables 1.1.6.
  */
  keywordsByPosition =
    let
      identifier = lib.remove "last" keywords.global;
    in
    {
      inherit identifier;
      reference = identifier ++ keywords.at;
      flowtableReference = keywords.global ++ keywords.at;
      counter = identifier ++ keywords.counter;
      quota = identifier ++ keywords.quota;
      "ct helper" = identifier ++ keywords.ct;
      "ct timeout" = keywords.global ++ keywords.ct;
      "ct expectation" = keywords.global ++ keywords.ct;
      "ct count" = keywords.global ++ keywords.ct;
      limit = keywords.global ++ keywords.limit;
      synproxy = keywords.global ++ keywords.synproxy;
    };

  isKeyword = word: builtins.elem word (keywords.global ++ keywords.metaValue);

  # `s`, refused when nft's lexer reads it as a keyword at `position`.
  assertNotKeyword =
    position: field: s:
    if builtins.elem s keywordsByPosition.${position} then
      refuse
        {
          inherit field;
          value = s;
        }
        "refusing to render a name that nft's text lexer reads as the keyword `${s}` in this position, where it fails to parse, quoted or not. Rename the object, or load the ruleset as JSON, which takes any name."
    else
      s;

  # nftables scanner.l's string-token rule, `({letter}|[_.])({letter}|
  # {digit}|[/\-_\.])*`, which a name in a scope (table/chain/set/object
  # name) position must match bare: `nft -c -f -` rejects
  # `add table inet "main"` with `unexpected quoted string`, and loads
  # `add set ip t a/b`, which a `@a/b` reference names.
  isBareIdent = nftSafeScalar.isName;

  /*
    Raise a Refusal. Every Refusal reads the same way: `message`, one line
    that is never hard-wrapped and starts `refusing to render`, then an
    `Offending value: <JSON>` line when `args` has a `value`, then
    `Field: <label>.` for `args.field`.
  */
  refuse =
    args: message:
    fail (
      message
      + lib.optionalString (args ? value) "\nOffending value: ${builtins.toJSON args.value}"
      + "\nField: ${args.field}."
    );

  # SECURITY-CRITICAL: nft has NO string-escape grammar. The lexer ends a
  # quoted token at the next bare `"`, treating any preceding `\` as a
  # literal byte. A string containing `"` therefore terminates early and
  # any trailing content is parsed as further nft commands — at table
  # scope that includes nested `chain` definitions, yielding a real
  # firewall bypass (e.g. `comment "X"; chain bypass { ... }; #"`
  # injects a chain with `policy accept` at priority -10).
  #
  # We cannot "escape" the dangerous characters because nft has no escape
  # syntax to render into. Instead the function asserts the input is
  # already safe (no `"`, no `\`, no control characters incl. NUL/\n) and
  # returns it as-is. The schema's `comment` type uses the same
  # predicate (see lib/nft-safe-string.nix) and catches most violations
  # at eval time; this assert is the defense-in-depth backstop for any
  # caller that bypasses the schema (tests, third-party DSLs, hand-built
  # attrsets).
  assertSafeString =
    field: s:
    if !nftSafeString.isSafe s then
      refuse
        {
          inherit field;
          value = s;
        }
        "refusing to render a string containing a character unsafe for nft's quoted-string syntax (any of: '\"', '\\', control character). nft has no string-escape grammar — these characters either terminate the token early (allowing statement injection) or corrupt the parser."
    else
      s;

  quoteString = field: s: ''"${assertSafeString field s}"'';

  /*
    nft's text expands `$name` inside a quoted log prefix from a `define`
    and has no escape for `$`, so a prefix with `$` either fails to load
    or loads another string; JSON loads it literally. nft also refuses a
    prefix outside 1 to 127 bytes. The schema's `logPrefix` checks the
    same predicate.
  */
  quoteLogPrefix =
    field: s:
    if nftSafeLogPrefix.isSafe s then
      ''"${s}"''
    else
      refuse
        {
          inherit field;
          value = s;
        }
        "refusing to render a log prefix that nft's text would not load as written: it must be a string of 1 to 127 bytes, free of '$' (nft expands `$name` from a `define` there and has no escape for it), '\"', '\\', and control characters. JSON loads a '$' literally.";

  /*
    Quoted, an interface name loads as exactly its string: bare, `010`
    loads as `8` and `a|b` as `c`, and `$lan` takes a host `define`. nft
    expands `$` only in a log prefix, so quoting needs no more than the
    quoted-string rules, which the shared ifname predicate includes.
  */
  quoteIfname =
    field: s:
    if nftSafeIfname.isSafe s then
      ''"${s}"''
    else
      refuse
        {
          inherit field;
          value = s;
        }
        "refusing to render an interface name that is not one: it must be 1 to 15 bytes, not `.` or `..`, and free of '/', ':', whitespace (byte 0xA0 included), '\"', '\\', and control characters. nft has no string-escape grammar, and the kernel rejects such a device name.";

  identQuote = field: s: if isBareIdent s then s else quoteString field s;

  safeName =
    position: field: s:
    identQuote field (assertNotKeyword position field s);

  /*
    SECURITY-CRITICAL: every value the renderer writes bare (payload
    protocol and field, ct key, enum fields such as a chain policy) lands
    in the surrounding nft text as is. Raw attrsets bypass the schema, so
    the renderer is the last line of defence (ADR 0004): what nft's lexer
    doesn't read as part of the token parses as further conditions,
    statements, or commands. The few spellings that aren't one token, such
    as a match operator, are matched exactly by their renderers instead.
    An integer renders with `toString`; anything else must be a string that
    passes the shared `nft-safe-scalar` predicate. An integer field takes
    `safeInteger` instead: `010` and `10m` pass this check, but don't load
    there as they read.
  */
  safeToken =
    field: s:
    if builtins.isInt s then
      toString s
    else if builtins.isString s && nftSafeScalar.isSafe s then
      s
    else
      refuse
        {
          inherit field;
          value = s;
        }
        "refusing to render a bare nft token that nft's lexer doesn't read as one token: a name or keyword, optionally with a trailing `*`, a number, a time, a class id, an IPv4, IPv6 or MAC address, or `*`. The renderer emits the value verbatim into a `tcp <field>` / `meta <key>` / `ct <key>` / `ip option <name>` / similar clause, and the lexer ends a token at the first byte that can't continue it, so the rest would load as further nft syntax: conditions, a verdict or whole commands.";

  /*
    SECURITY-CRITICAL: the value of an integer field. nft's lexer reads a
    leading 0 as octal and `0x` as hexadecimal, so a prefix length `024`
    loads as 20, and a unit written after a time continues it, so a
    timeout `10m` and the `s` after it load as 10 ms. Both are safe bare
    tokens. nft's JSON parser takes no string in these fields, apart from
    the index in `sid[1]`, which is part of a field name.
  */
  safeInteger =
    field: value:
    if builtins.isInt value then
      toString value
    else if builtins.isString value && builtins.match "0|[1-9][0-9]*" value != null then
      value
    else
      refuse
        {
          inherit field value;
        }
        "refusing to render a value that is no plain integer in a field that holds a number. Write an integer, or a string of decimal digits without a leading zero, in the field's own unit. nft's text reads `024` as octal and `0x10` as hexadecimal, and a time such as `10m` would merge with the unit written after it and load as `10ms`.";

  # Whether an integer that `safeInteger` rendered is above `highest`. One
  # given as a string can be too long for a Nix integer.
  isAbove =
    highest: rendered:
    !(lib.hasPrefix "-" rendered)
    && (
      builtins.stringLength rendered > builtins.stringLength (toString highest)
      || lib.toIntBase10 rendered > highest
    );

  # An integer that nft loads as another one above `highest`, in text.
  integerUpTo =
    highest: field: value:
    let
      rendered = safeInteger field value;
    in
    if isAbove highest rendered then
      refuse
        {
          inherit field value;
        }
        "refusing to render an integer that nft would truncate. This field holds at most ${toString highest}; nft keeps only the low bits of a wider value, so it would load as another one."
    else
      rendered;

  # Other fields leave their range to the schema (ADR 0003). A synproxy's
  # `mss` is checked beside its `wscale`, whose range in text is narrower
  # than the schema's.
  synproxyMss = integerUpTo (lib.last integerRanges.fields.synproxyMss);

  synproxyWscale =
    field: value:
    let
      highest = integerRanges.highestTextWscale;
      highestInJson = lib.last integerRanges.fields.synproxyWscale;
      rendered = integerUpTo highestInJson field value;
    in
    if isAbove highest rendered then
      refuseNoTextSpelling field "nft's text takes a `wscale` of 0 to ${toString highest} since nftables 1.1.7; its JSON parser takes 0 to ${toString highestInJson}, so load it with `toJson`."
    else
      rendered;

  # The index in `sid[1]` or `addr[1]`. The schema takes any field name.
  addressIndex =
    field: value:
    let
      rendered = safeInteger field value;
      highest = integerRanges.highestAddressIndex;
    in
    if isAbove highest rendered then
      refuse
        {
          inherit field value;
        }
        "refusing to render an address index that nft doesn't name. A routing header's indexes are 1 to ${toString highest}; nft's text keeps 8 bits of a larger one, so 257 would load as 1, and its JSON parser rejects it."
    else
      rendered;

  refuseUnknownWord =
    field: s:
    refuse
      {
        inherit field;
        value = s;
      }
      "refusing to render a word that nft's text doesn't take in this position. Each word may be one token, but nft's grammar would read this one, or the value after it, as the start of another clause, such as a `counter` or a verdict. nft's JSON parser rejects it.";

  # A bare token that must be one of `words`, the ones nft's text takes in
  # the position.
  wordOf =
    words: field: s:
    if builtins.elem s words then s else builtins.seq (safeToken field s) (refuseUnknownWord field s);

  # The last word of rendered text, which a separator written after it
  # without a space would join.
  lastWord = text: lib.last (lib.splitString " " text);

  # Whether nft's lexer would read `-` or `/` after rendered text as part
  # of the name, or of the `@name` reference, that the text ends in.
  endsInName = text: isBareIdent (lib.removePrefix "@" (lastWord text));

  # `<low>-<high>`, both rendered. Spaces keep a name apart from the `-`,
  # which would continue it: `ssh-telnet` is one name to nft's lexer. A
  # reference is no range's end, and `@s` before `-5` would name `s-5`.
  range =
    field: low: high:
    if lib.hasPrefix "@" (lastWord low) then
      refuseNoTextSpelling field "A reference can't be the end of a range."
    else if endsInName low then
      "${low} - ${high}"
    else
      "${low}-${high}";

  /*
    SECURITY-CRITICAL: the one writer of `@name` references, in statements
    and expressions. A stored reference (`@blocked`) prints as is. Without
    its `@` nft would read the name as something else, so it is refused.
    nft's lexer ends a name at any byte `isBareIdent` excludes and needs no
    whitespace after it, so `@s(mark)1` loads as `@s` and a match on the
    mark. A number or an address is a safe bare token, but no name.
  */
  namedReference =
    position: field: s:
    let
      name = lib.removePrefix "@" s;
    in
    if !(builtins.isString s && lib.hasPrefix "@" s) then
      refuse
        {
          inherit field;
          value = s;
        }
        "refusing to render a named reference without its `@`. A set, map or flowtable reference is stored as `@<name>`, as nft's JSON requires; build it with the DSL, which adds the `@`."
    else if !isBareIdent name then
      refuse
        {
          inherit field;
          value = s;
        }
        "refusing to render a bare nft token after `@` that nft's lexer doesn't read as one name: a letter, `_` or `.`, then letters, digits, `/`, `-`, `_` and `.`. The lexer ends the name at any other character and reads the rest as nft syntax, which could add conditions, a verdict or whole commands. Rename the object, or load the ruleset as JSON, which takes any name."
    else
      "@${assertNotKeyword position field name}";

  /*
    Render a listOrSingleton flag value, each flag through `render`, by
    default `safeToken`; a position that takes only some words passes
    another. The default separator matches `nft list ruleset` output
    (`, `); some flag positions take another, so pass `sep` there.
  */
  flags =
    {
      field,
      sep ? ", ",
      render ? safeToken,
    }:
    v: lib.concatMapStringsSep sep (render field) (lib.toList v);

  # A Read-back field that nft's JSON parser ignores, such as a set
  # comment: text would load it while JSON drops it (ADR 0001, ADR 0010).
  refuseJsonIgnored =
    field:
    refuse
      {
        inherit field;
      }
      "refusing to render a field that nft's JSON parser ignores. Text would load it, while the JSON form of the same ruleset drops it, so the two forms would load different rulesets. Remove the field, or load the ruleset as JSON.";

  /*
    A bare string containing `/`. nft's JSON parser reads `10.0.0.0/8` as
    a hostname and rejects it, but text loads it as a prefix, so a typo
    such as `198.51.100.7/0` would match every address. The schema's
    expression strings reject them too; text refuses them in a raw
    attrset, which bypasses the schema.
  */
  refuseBarePrefix =
    field: s:
    refuse
      {
        inherit field;
        value = s;
      }
      "refusing to render a bare string containing `/` at expression position. nft's text loads it as a prefix, while its JSON parser rejects it as a hostname. Write a prefix as a prefix expression, `{ prefix = { addr = …; len = …; }; }`, which `dsl.expr.prefix` builds.";

  /*
    A bare string that nft's text lexer reads as a range, such as
    `1000-2000` (../range-string.nix). nft's JSON parser reads it as a
    service or hostname and rejects it. The schema's expression strings
    reject them too; text refuses them in a raw attrset.
  */
  refuseBareRange =
    field: s:
    refuse
      {
        inherit field;
        value = s;
      }
      "refusing to render a string that nft's text reads as a range at expression position. nft's JSON parser rejects it as a service or hostname. Write a range as a range expression, `{ range = [ low high ]; }`, which `dsl.expr.range` builds.";

  # A string the renderer can't place: it doesn't know the value's type,
  # and nft's text would read the bare string as something else.
  refuseUnidentified =
    field: s:
    refuse
      {
        inherit field;
        value = s;
      }
      "refusing to render a string that nft's text would misread. The renderer can't tell this value's type here (an `add element` command carries no set type), and nft's lexer reads the bare string as a number, a variable, a range or several tokens, so `010` would load as `8`. Give a number as an integer, or declare the elements in the set or map, whose type lets the renderer quote them.";

  # A bare string that nft's lexer reads as a keyword, where its grammar
  # takes that keyword as no value: `ct mark set` starts an assignment, and
  # the `skuid` of `meta mark set skuid` is a selector.
  refuseKeywordValue =
    field: s:
    refuse
      {
        inherit field;
        value = s;
      }
      "refusing to render a string that nft's text reads as a keyword in this position, not as a value: it could load as a selector, an operator, or a statement of its own, or fail to parse. Give the number it stands for as an integer. JSON loads the string only where the field's type knows it as a name, or as a number for a protocol name such as `tcp`.";

  # Whether a word has exactly one `:`, as a class id or an address with a
  # port has and an IPv6 or MAC address hasn't.
  hasSingleColon = word: builtins.match "[^:]*:[^:]*" word != null;

  # A NAT address or port that would take in the `:` between the two.
  refuseMisreadNat =
    field: s:
    refuse
      {
        inherit field;
        value = s;
      }
      "refusing to render a NAT address or port that nft's text would misread: it separates the two by `:`, so an address or a port that holds a `:` of its own can load as both. nft's JSON parser rejects both. Give the address and the port in their own fields.";

  # A value whose JSON meaning nft's text grammar can't spell: text would
  # fail to load, or load something else (ADR 0001). `detail` says why.
  refuseNoTextSpelling =
    field: detail:
    refuse
      {
        inherit field;
      }
      "refusing to render a value that nft's text has no spelling for with the meaning nft's JSON parser gives it, so the text form would fail to load or load a different ruleset. ${detail}";

  # Chain priority. The schema types `prio` as an integer
  # (chainBody / flowtableBody), so the renderer mirrors that contract
  # and refuses anything else. The earlier "or string" branch was dead
  # — schema rejects strings — and offered a way for raw-attrset
  # callers bypassing the schema to slip a `priority <token>` clause
  # containing a newline + top-level command into the rendered text.
  # Named priorities (`filter`) flow through
  # `compatibility.priorityValue` to an int before reaching this
  # point, and an offset is Nix arithmetic on that int; renderers stay
  # int-only.
  priority =
    field: v:
    if builtins.isInt v then
      toString v
    else
      refuse
        {
          inherit field;
          value = v;
        }
        "refusing to render a non-integer chain/flowtable priority. The schema types `prio` as an integer; resolve a symbolic priority such as \"filter\" with `nftlib.compatibility.priorityValue` and add any offset with Nix arithmetic. A bare string here would land in the `priority <X>` clause unchecked and let a parser-meta byte split the clause into separate statements.";
in
{
  inherit
    addressIndex
    assertSafeString
    flags
    endsInName
    hasSingleColon
    identQuote
    isBareIdent
    isKeyword
    lastWord
    namedReference
    priority
    quoteIfname
    quoteLogPrefix
    quoteString
    range
    refuse
    refuseBarePrefix
    refuseBareRange
    refuseJsonIgnored
    refuseKeywordValue
    refuseMisreadNat
    refuseNoTextSpelling
    refuseUnidentified
    refuseUnknownWord
    safeInteger
    safeName
    safeToken
    synproxyMss
    synproxyWscale
    wordOf
    ;
}
