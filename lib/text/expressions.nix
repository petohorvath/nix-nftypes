/*
  Renderer for the recursive `expression` type. Mirrors the schema layout
  in lib/schema/expressions.nix:
    - scalar fallbacks: string, int, bool;
    - bare list, refused but in a value of a bitmask type and on the right
      of a match;
    - tagged union (the schema's `taggedExpression`) dispatched by single key.

  Two contexts in which expressions appear:
    - default — top-level, statement RHS, etc.
    - inside another binop — caller sets ctx.parentPrec; this renderer
      wraps the result in parens iff our precedence is lower than parent.
      A binop raises the parent precedence by one for every operand after
      the first, so a right operand of equal precedence is wrapped too.

  `set` / `map` / `elem` carry context-sensitive surface forms; the cases
  here cover the in-expression form (anonymous set literal, map lookup,
  element-with-options). The object renderer in lib/text/objects.nix calls
  its own variants for the named-object forms.
*/
{
  fail,
  lib,
  context,
  primitives,
  nftSafeScalar,
  statefulStatementTags,
}:

let
  inherit (context) resetPrec withPrec;
  inherit (primitives) safeInteger safeToken;
  inherit (import ../range-string.nix { }) isRangeString;
  inherit (import ../schema/expression-keys.nix { inherit lib; })
    isBitmaskDatatype
    isBitmaskKey
    keysByTag
    quoteOf
    quoteOfDatatype
    ;

  # C-style precedence of the binary operators. Higher = tighter binding.
  # `nft -f` accepts redundant parens, so adding more is always safe; we
  # only add them where required (see `renderOperationOf`).
  binopPrec = {
    "|" = 1;
    "^" = 2;
    "&" = 3;
    "<<" = 4;
    ">>" = 4;
  };

  # The strings nft's JSON parser reads as numbers wherever an expression
  # goes (constant_tbl in json_parse_constant), as its text does when they
  # are bare: the protocols it has a keyword for, and an icmp type.
  constantWords = [
    "tcp"
    "udp"
    "udplite"
    "esp"
    "ah"
    "icmp"
    "icmpv6"
    "comp"
    "dccp"
    "sctp"
    "redirect"
  ];

  isConstantWord = v: builtins.elem v constantWords;

  # The keywords nft's text takes as a value in a value to set, and on the
  # right of a match (keyword_expr and boolean_expr in src/parser_bison.y).
  symbolWords = [
    "arp"
    "destroy"
    "dnat"
    "ecn"
    "ether"
    "exists"
    "ip"
    "ip6"
    "last"
    "missing"
    "reset"
    "snat"
    "vlan"
  ];

  # Those it takes on the right of a match and in a set (primary_rhs_expr).
  rightWords =
    symbolWords
    ++ constantWords
    ++ [
      "gre"
      "igmp"
    ];

  # Whether nft's text reads `s` as a keyword that is none of `valueWords`.
  isSyntaxWord = valueWords: s: primitives.isKeyword s && !(builtins.elem s valueWords);

  # Render a numeric/string/bool atom.
  renderScalar =
    v:
    if builtins.isInt v then
      # nft's text lexes `-1` as a minus sign. Quoted, it is the symbol
      # JSON's integer becomes (parser_json.c json_parse_immediate).
      if v < 0 then ''"${toString v}"'' else toString v
    else if builtins.isBool v then
      (if v then "1" else "0")
    else if builtins.isString v then
      # A `@name` reference's name may hold a `/`, as nft's text and
      # JSON read it; any other string with one would load as a prefix.
      if lib.hasPrefix "@" v then
        primitives.namedReference "reference" "expression" v
      else if lib.hasInfix "/" v then
        primitives.refuseBarePrefix "expression" v
      else if isRangeString v then
        primitives.refuseBareRange "expression" v
      /*
        Any other string in expression position is an atom: an ip address
        or an identifier. It renders bare into the surrounding statement
        context, so one that nft's lexer splits into several tokens could
        break out of expression position entirely. The schema doesn't check
        this; the renderer does (ADR 0004).
      */
      else if !(nftSafeScalar.isSafe v) then
        primitives.refuse
          {
            field = "expression";
            value = v;
          }
          "refusing to render a scalar string at expression position that nft's lexer doesn't read as one token: a name, optionally with a trailing `*`, a number, a time, a class id, an IPv4, IPv6 or MAC address, or `*`. The renderer emits the value verbatim, and the lexer ends a token at the first byte that can't continue it, so the rest would load as further nft syntax: conditions, a verdict or whole commands. Write an operation as an expression, such as `dsl.expr.bitOr` builds."
      # One token can still be a keyword that starts other syntax.
      else if isSyntaxWord rightWords v then
        primitives.refuseKeywordValue "expression" v
      else
        v
    else
      fail "cannot render scalar of unknown type";

  # ---- compound values --------------------------------------------------

  # CIDR prefix: <addr>/<len>, the address rendered by `renderAddr`. nft's
  # lexer reads a `/` after a name as part of the name, and a bare string
  # with a single `:` is no address: `1:2/8` loads as `0.0.0.1` and more.
  renderPrefixOf =
    renderAddr:
    { addr, len }:
    let
      rendered = renderAddr addr;
      isQuoted = lib.hasSuffix "\"" rendered;
    in
    if
      !isQuoted
      && (primitives.endsInName rendered || primitives.hasSingleColon (primitives.lastWord rendered))
    then
      primitives.refuseNoTextSpelling "prefix addr" "`${rendered}` is no address, and nft's lexer would not end it before the `/`."
    else
      "${rendered}/${safeInteger "prefix len" len}";

  # Range: <lo>-<hi>, each end rendered by `renderEnd`. Schema enforces
  # exactly two elements.
  renderRangeOf =
    renderEnd: xs:
    primitives.range "range" (renderEnd (builtins.elemAt xs 0)) (renderEnd (builtins.elemAt xs 1));

  # The operands of a binary operation, or none for any other value.
  operandsOf =
    v:
    let
      tags = if builtins.isAttrs v then builtins.attrNames v else [ ];
      tag = builtins.head tags;
    in
    if builtins.length tags == 1 && binopPrec ? ${tag} && builtins.isList v.${tag} then
      v.${tag}
    else
      [ ];

  /*
    nft's grammar is left-associative, and its JSON parser folds an operand
    list left (`[a b c]` is `(a op b) op c`). The first operand needs
    parens only below this precedence; every later one also at it, or
    `mark << (1 << 2)` would load as `mark << 1 << 2`, which is `mark << 3`.
    `renderSecondOfTwo` renders the second operand when there are two, the
    only one that JSON takes a bare list for (see `renderBitmaskIn`).
  */
  renderOperationOf =
    {
      renderOperand,
      renderSecondOfTwo ? renderOperand,
    }:
    op: ctx: xs:
    let
      myPrec = binopPrec.${op};
      renderAt =
        index:
        (if index == 1 && builtins.length xs == 2 then renderSecondOfTwo else renderOperand) (
          withPrec (if index == 0 then myPrec else myPrec + 1) ctx
        );
      rendered = lib.concatStringsSep " ${op} " (lib.imap0 renderAt xs);
    in
    if myPrec < ctx.parentPrec then "(${rendered})" else rendered;

  # ---- bare lists -------------------------------------------------------

  refuseList =
    field: xs:
    primitives.refuseNoTextSpelling field (
      if xs == [ ] then
        "JSON reads an empty list as zero of the type at this position, and text has no empty list. Write the zero value, such as `0` for flags."
      else
        "JSON reads a bare list as one value, its items combined, and takes only constant flags of a bitmask, such as `tcp flags`, and not in every position. Text spells that with `|`, which also combines numbers and addresses, so the renderer writes it only where it knows that JSON takes the list. Combine flags with `dsl.expr.bitOr`."
    );

  /*
    Whether `v` can be an item of a bare list, which nft requires to be a
    constant of a bitmask type (expr_evaluate_list). Text would load some
    values that JSON rejects there: `*`, a `@name` reference, a constant
    word, and a boolean. It reads a negative integer, a symbol in text, as
    other flags than JSON does.
  */
  isFlagConstant =
    v:
    let
      parts = if builtins.isList v then v else operandsOf v;
    in
    (builtins.isString v && v != "*" && !(lib.hasPrefix "@" v) && !(isConstantWord v))
    || (builtins.isInt v && v >= 0)
    || (parts != [ ] && lib.all isFlagConstant parts);

  # The `ct event` flags that are keywords in nft's text: bare, `mark` is the
  # packet mark, and the others fail to parse. Quoted, each is the flag.
  keywordFlags = [
    "helper"
    "mark"
    "secmark"
  ];

  /*
    A value of a bitmask type. A bare list in it is one value, its items
    combined with `|`: commas would split a set element, and bind looser
    than an operation around the list.

    `lists` says where nft's JSON parser takes a bare list in `v`, which
    depends on the position (json_parse_expr):
    - `"value"`: as `v` itself, or as the second of two operands;
    - `"operand"`: only as the second of two operands;
    - `"none"`: nowhere. Every other operand is a primary expression, and so
      is all that is nested in it. A shift count is a number, for which nft
      rejects a list.
  */
  renderBitmaskIn =
    lists: field: ctx: v:
    if builtins.isList v then
      if lists != "value" || !(isFlagConstant v) then
        refuseList field v
      else if builtins.length v == 1 then
        renderBitmaskIn lists field ctx (builtins.head v)
      else
        renderOperationOf { renderOperand = renderBitmaskIn lists field; } "|" ctx v
    else if operandsOf v != [ ] then
      let
        op = lib.head (lib.attrNames v);
        isShift = op == "<<" || op == ">>";
      in
      renderOperationOf {
        renderOperand = renderBitmaskIn "none" field;
        renderSecondOfTwo = renderBitmaskIn (if lists == "none" || isShift then "none" else "value") field;
      } op ctx (operandsOf v)
    else if builtins.elem v keywordFlags then
      primitives.quoteString field v
    else
      renderExpression ctx v;

  # ---- quoted values ----------------------------------------------------

  # A quoter that leaves the constant words bare, where nft's text reads
  # them as the numbers that JSON loads.
  exceptConstantWords =
    quoter: field: s:
    if isConstantWord s then s else quoter field s;

  # Each `quote` of lib/schema/expression-keys.nix as a quoter: a function
  # of a Refusal field and the string.
  quoters = {
    ifname = primitives.quoteIfname;
    string = primitives.quoteString;
    symbol = exceptConstantWords primitives.quoteString;
  };

  quoterOf = quote: if quote == null then null else quoters.${quote};

  /*
    How the string values of expression `e` are quoted: a quoter, or null
    for values written bare. nft gives an operation's literals the type of
    its key, so an operation takes the quoter of the first operand that has
    one. JSON loads a constant word there as a number, for a key with a
    string value too.
  */
  quoterOfExpression =
    e:
    let
      operandQuoters = builtins.filter (quoter: quoter != null) (map quoterOfExpression (operandsOf e));
    in
    if operandQuoters != [ ] then
      exceptConstantWords (builtins.head operandQuoters)
    else
      quoterOf (quoteOf e);

  # Whether expression `e` has a `TYPE_BITMASK` datatype, including an
  # operation on one (such as `tcp flags & …`).
  isBitmaskExpression = e: isBitmaskKey e || lib.any isBitmaskExpression (operandsOf e);

  isConcat =
    v: builtins.isAttrs v && builtins.attrNames v == [ "concat" ] && builtins.isList v.concat;

  isRange = v: builtins.isAttrs v && builtins.attrNames v == [ "range" ] && builtins.isList v.range;

  isPrefix =
    v: builtins.isAttrs v && builtins.attrNames v == [ "prefix" ] && builtins.isAttrs v.prefix;

  plainComponent = {
    quote = null;
    bitmask = false;
  };

  componentOfExpression = e: {
    quote = quoterOfExpression e;
    bitmask = isBitmaskExpression e;
  };

  componentOfDatatype = t: {
    quote = quoterOf (quoteOfDatatype t);
    bitmask = isBitmaskDatatype t;
  };

  /*
    A slot is a position that holds values of a known key: `field` names
    it in a Refusal, and `shape` has one `{ quote; bitmask; }` entry per
    concatenation component: how that component's strings are quoted (see
    `quoterOfExpression`), or null, and whether its type is a bitmask.
    `lists`, by default `"value"`, says where a bitmask component takes a
    bare list (see `renderBitmaskIn`). `valueWords` are the
    keywords that nft's text takes as a value there, and `operandWords` those
    it takes as a later operand of an operation there.
  */
  slotOf = field: shape: {
    inherit field shape;
    valueWords = rightWords;
    operandWords = rightWords;
  };

  # A slot the renderer knows nothing about: every value is an expression,
  # and a string must be one nft's lexer reads as written, since the
  # renderer can't quote it for a type it doesn't know.
  unidentifiedSlot = field: slotOf field [ plainComponent ] // { identified = false; };

  plainSlot = unidentifiedSlot "expression";

  # The slot of a statement's key or data, where nft's text takes an
  # expression (concat_expr in src/parser_bison.y). No keyword is a value
  # there, as `skuid` selects the socket's user, but a later operand can be
  # one, as in `tcp flags & ecn`.
  statementSlot = field: slotOf field [ plainComponent ] // { valueWords = [ ]; };

  # The slot of the values an expression is compared with or keyed by.
  slotOfExpression =
    field: e:
    slotOf field (
      if isConcat e then map componentOfExpression e.concat else [ (componentOfExpression e) ]
    );

  # The slot of the values of a set or map datatype: a type name, a list
  # of them for a concatenation, or `{ typeof = <expression>; }`.
  slotOfDatatype =
    field: dt:
    if builtins.isString dt then
      slotOf field [ (componentOfDatatype dt) ]
    else if builtins.isList dt then
      slotOf field (map componentOfDatatype dt)
    else if builtins.isAttrs dt && dt ? typeof then
      slotOfExpression field dt.typeof
    else
      plainSlot;

  /*
    A value whose strings `quote` quotes, in a prefix, a range, and an
    operation too: `"010"/8`, `"010"-"020"`, `"010" | "020"`. JSON reads a
    leading `@` as a set reference and the string `*` as the catch-all
    element; both keep their bare spelling, which means the same in text.
    No key or datatype with a `quote` is a bitmask, so a bare list is
    refused.
  */
  renderQuotedComponent =
    quote: field: ctx: v:
    let
      renderPart = renderQuotedComponent quote field;
      renderOperand = renderQuotedComponent (exceptConstantWords quote) field;
    in
    if builtins.isString v && !(lib.hasPrefix "@" v) && v != "*" then
      quote field v
    else if isRange v then
      renderRangeOf (renderPart (resetPrec ctx)) v.range
    else if isPrefix v then
      renderPrefixOf (renderPart (resetPrec ctx)) v.prefix
    else if operandsOf v != [ ] then
      renderOperationOf { inherit renderOperand; } (lib.head (lib.attrNames v)) ctx (operandsOf v)
    else if builtins.isList v then
      refuseList field v
    else
      renderExpression ctx v;

  # The literal strings of a value: itself, or the parts of a
  # concatenation, range, prefix, operation, or bare list.
  literalStrings =
    v:
    if isConcat v then
      lib.concatMap literalStrings v.concat
    else if isRange v then
      lib.concatMap literalStrings v.range
    else if isPrefix v then
      literalStrings (v.prefix.addr or null)
    else if operandsOf v != [ ] then
      lib.concatMap literalStrings (operandsOf v)
    else if builtins.isList v then
      lib.concatMap literalStrings v
    else
      lib.optional (builtins.isString v) v;

  /*
    The strings in a value of `slot` that text writes bare and nft's text
    reads as a keyword, but as no value there. An operation's operands after
    the first take the slot's `operandWords`. An operation with a quoter
    quotes all but its constant words, and a value of a bitmask type
    (`bitmask`), or an operation on one, quotes the `keywordFlags`.
  */
  syntaxWordsIn =
    slot: bitmask:
    let
      isBareFlag = s: !(builtins.elem s keywordFlags);
      wordsIn =
        isBare: valueWords: v:
        let
          operands = operandsOf v;
          isBareOperand =
            if bitmask || isBitmaskExpression v then
              isBareFlag
            else if quoterOfExpression v != null then
              isConstantWord
            else
              isBare;
        in
        if isConcat v then
          lib.concatMap (wordsIn isBare valueWords) v.concat
        else if builtins.isList v then
          lib.concatMap (wordsIn isBare valueWords) v
        else if isRange v then
          lib.concatMap (wordsIn isBare valueWords) v.range
        else if isPrefix v then
          wordsIn isBare valueWords (v.prefix.addr or null)
        else if operands != [ ] then
          wordsIn isBareOperand valueWords (builtins.head operands)
          ++ lib.concatMap (wordsIn isBareOperand slot.operandWords) (builtins.tail operands)
        else
          lib.optional (builtins.isString v && isBare v && isSyntaxWord valueWords v) v;
    in
    wordsIn (if bitmask then isBareFlag else _: true) slot.valueWords;

  /*
    A value of `slot` that isn't quoted. A bare string with a `/`, but a
    `@name` reference, would load as a prefix, and one such as `1000-2000`
    as a range, so each is refused, as is a keyword that is no value in the
    slot. In an unidentified slot, so is a string nft's lexer reads as
    something else; a `@name` reference takes the checks of its writer
    instead. `bitmask` says whether the value's type is a bitmask, the only
    one that takes a bare list.
  */
  renderUnquotedIn =
    slot: bitmask: ctx: v:
    let
      misreadString = lib.findFirst (s: !(lib.hasPrefix "@" s || nftSafeScalar.isSymbol s)) null (
        literalStrings v
      );
      syntaxWords = syntaxWordsIn slot bitmask v;
    in
    if builtins.isString v && !(lib.hasPrefix "@" v) && lib.hasInfix "/" v then
      primitives.refuseBarePrefix slot.field v
    else if isRangeString v then
      primitives.refuseBareRange slot.field v
    else if !(slot.identified or true) && misreadString != null then
      primitives.refuseUnidentified slot.field misreadString
    else if syntaxWords != [ ] then
      primitives.refuseKeywordValue slot.field (builtins.head syntaxWords)
    else if bitmask then
      renderBitmaskIn (slot.lists or "value") slot.field ctx v
    else if builtins.isList v then
      refuseList slot.field v
    else
      renderExpression ctx v;

  # A value of the one `component` of a slot's shape.
  renderComponentIn =
    slot: component: ctx: v:
    if component.quote != null then
      renderQuotedComponent component.quote slot.field ctx v
    else
      renderUnquotedIn slot component.bitmask ctx v;

  # One value of `slot`.
  renderValueIn =
    slot: ctx: v:
    let
      inherit (slot) shape;
    in
    if builtins.length shape == 1 then
      renderComponentIn slot (builtins.head shape) ctx v
    else if isConcat v && builtins.length v.concat == builtins.length shape then
      lib.concatStringsSep " . " (
        lib.zipListsWith (component: x: renderComponentIn slot component (resetPrec ctx) x) shape v.concat
      )
    else
      renderUnquotedIn slot false ctx v;

  # ---- per-tag renderers ------------------------------------------------

  /*
    Anonymous set literal: { a, b, c }. Delegates element rendering to
    renderSetElementIn so map 2-tuples and elem-wrappers are handled.
    An empty list renders as `{ }`; the JSON parser accepts
    `{ set = []; }`, and whether the result is valid in context is the
    text parser's call, not the renderer's.

    An `@`-prefixed string body is the canonical named-set-reference form
    (`{"set":"@name"}` in libnftables-JSON); render it as the bare
    reference since text grammar wants `@name`, not `{ @name }`. nft's
    JSON parser reads it as it reads a bare `"@name"`, so it takes the
    same checks.

    A non-`@` string body is the footgun — `{"set":"name"}` reads as a
    1-element anonymous set whose sole element is the literal string
    `name`, never the caller's intent. The DSL's `expr.set` already throws
    on that shape, but raw attrsets bypassing the DSL still reach this
    renderer.

    Elements are values of `keySlot`; a map element's data is a value of
    `dataSlot`.
  */
  renderSetIn =
    keySlot: dataSlot: ctx: body:
    if builtins.isString body && lib.hasPrefix "@" body then
      primitives.namedReference "reference" "set expression" body
    else if !(builtins.isList body) then
      primitives.refuse
        {
          field = "set expression";
          value = body;
        }
        "refusing to render a `{ set = …; }` body that is neither a list (anonymous set) nor an `@`-prefixed string (named-set reference). For a named-set reference, use `expr.setRef \"<name>\"` or pass `\"@<name>\"` directly as the right operand."
    else if body == [ ] then
      "{ }"
    else
      "{ "
      + lib.concatMapStringsSep ", " (renderSetElementIn keySlot dataSlot (resetPrec ctx)) body
      + " }";

  renderSet = renderSetIn plainSlot plainSlot;

  # A value, or an anonymous set or map of values, of `slot`.
  renderRightIn =
    slot: ctx: v:
    if builtins.isAttrs v && builtins.attrNames v == [ "set" ] then
      renderSetIn slot plainSlot ctx v.set
    else
      renderValueIn slot ctx v;

  # The right side of a match, or the map of a lookup, whose left side or
  # key is `left`, of the slot `left` gives.
  renderRightOf = field: left: renderRightIn (slotOfExpression field left);

  # The value a mangle sets `key` to.
  renderMangleValue =
    key:
    renderRightIn (
      slotOfExpression "mangle value" key
      // {
        valueWords = symbolWords;
        operandWords = symbolWords;
      }
    );

  /*
    The right side of a match. Text has a list expression in this position
    only, `syn, ack`, which nft evaluates as it does JSON's, so a list of
    values that nft rejects in JSON fails in text too. One item has no
    comma to make it a list, and text loads some items that JSON rejects
    (see `isFlagConstant`): `renderRightOf` renders or refuses those. A
    nested list is flattened, which combines the same flags.
  */
  renderMatchRight =
    left: ctx: right:
    let
      slot = slotOfExpression "match right" left;
      items = lib.flatten right;
      bitmask = lib.any (component: component.bitmask) slot.shape;
    in
    if
      builtins.isList right && builtins.length items > 1 && (!bitmask || lib.all isFlagConstant items)
    then
      lib.concatMapStringsSep ", " (renderValueIn slot (resetPrec ctx)) items
    else
      renderRightOf "match right" left ctx right;

  # In-expression map lookup: <key> map <data>. Used as an RHS expression
  # like `tcp dport map @port_forward`. The named-map definition lives in
  # objects.nix; this is the lookup form.
  renderMapLookup =
    ctx:
    { key, data }:
    "${renderStatementValue "map lookup key" ctx key} map ${
      renderRightOf "map lookup key" key (resetPrec ctx) data
    }";

  renderPrefix = ctx: renderPrefixOf (renderExpression (resetPrec ctx));

  renderRange = ctx: renderRangeOf (renderExpression (resetPrec ctx));

  # Concat: <a> . <b> . <c> — used to compose multi-key set/map expressions.
  renderConcat = ctx: xs: lib.concatMapStringsSep " . " (renderExpression (resetPrec ctx)) xs;

  payloadFields = import ../schema/payload-fields.nix { };

  # A payload protocol, or the tunnel it is in. The payload field table
  # leaves out the last three (see its header).
  renderPayloadHeader = primitives.wordOf (
    builtins.attrNames payloadFields
    ++ [
      "geneve"
      "gretap"
      "vxlan"
    ]
  );

  # The field of a header or option. Any other word could complete the
  # expression before it, as `exists` does after an option's name, or start
  # a statement, as `counter` does.
  renderHeaderField = primitives.wordOf (
    lib.concatLists (builtins.attrValues payloadFields) ++ import ./header-fields.nix
  );

  # Payload — three disjoint shapes (parser_json.c:660-733). Discriminate by
  # key presence, mirroring the schema's addCheck predicates. `base` (raw
  # form) is enum-typed; the schema takes any string in the others, so
  # `renderPayloadHeader` and `renderHeaderField` check the words.
  renderPayload =
    _ctx: body:
    if body ? base && body ? offset && body ? len then
      "@${safeToken "payload base" body.base},${safeInteger "payload offset" body.offset},${safeInteger "payload len" body.len}"
    else if body ? tunnel then
      "${renderPayloadHeader "payload tunnel" body.tunnel} ${renderPayloadHeader "payload protocol" body.protocol} ${renderPayloadField body.protocol body.field}"
    else
      "${renderPayloadHeader "payload protocol" body.protocol} ${renderPayloadField body.protocol body.field}";

  /*
    Text spellings of payload fields that aren't one bare token: arp's
    two-word addresses, and icmpv6 `parameter-problem`, which nft lists but
    parses only as `param-problem`. Every other field must be one known
    word, so none can add to the match.
  */
  payloadFieldSpellings = {
    arp = lib.genAttrs [
      "saddr ether"
      "saddr ip"
      "daddr ether"
      "daddr ip"
    ] lib.id;
    icmpv6."parameter-problem" = "param-problem";
  };

  renderPayloadField =
    protocol: field:
    payloadFieldSpellings.${protocol}.${field} or (renderHeaderField "payload field" field);

  # Extension header (IPv6): <name> <field> for field access; bare <name>
  # for existence checks. The text grammar accepts both.
  # Without a field, an existence check: `exthdr <name>`, which nft's
  # text spells only for these headers.
  exthdrExistenceNames = [
    "hbh"
    "rt"
    "frag"
    "dst"
    "mh"
  ];

  # nft names a routing header's addresses with an index, as `sid[1]`.
  renderExthdrField =
    field:
    let
      indexed = if builtins.isString field then builtins.match "(addr|sid)\\[([0-9]+)]" field else null;
    in
    if indexed != null then
      "${builtins.elemAt indexed 0}[${primitives.addressIndex "exthdr field" (builtins.elemAt indexed 1)}]"
    else
      renderHeaderField "exthdr field" field;

  # rt0's fields, in the order of nft's templates (src/exthdr.c).
  rt0Fields = [
    "reserved"
    "addr[1]"
    "addr[2]"
  ];

  # The field of an rt0 header with an `offset`, which nft's JSON parser
  # adds to the field's index. Text spells only the addresses. Comparing
  # offsets as strings keeps a huge one from overflowing Nix's integers.
  renderRt0FieldAt =
    offset: field:
    let
      index = lib.lists.findFirstIndex (known: known == field) null rt0Fields;
      offsetString = safeInteger "exthdr offset" offset;
      reached = lib.findFirst (target: toString (target - index) == offsetString) null [
        1
        2
      ];
    in
    if index == null then
      primitives.refuseUnknownWord "exthdr field" field
    else if reached == null then
      primitives.refuseNoTextSpelling "exthdr offset" "nft's text spells only `addr[1]` and `addr[2]` of rt0, and the offset counts from the field through `reserved`, `addr[1]`, and `addr[2]`."
    else
      builtins.elemAt rt0Fields reached;

  # nft's extension headers (src/exthdr.c).
  exthdrNames = exthdrExistenceNames ++ [
    "rt0"
    "rt2"
    "srh"
  ];

  renderExthdr =
    _ctx: body:
    if (body.field or null) == null then
      if builtins.elem body.name exthdrExistenceNames then
        "exthdr ${body.name}"
      else
        primitives.refuseNoTextSpelling "exthdr name" "nft's text checks only ${lib.concatStringsSep ", " exthdrExistenceNames} for existence."
    else if body.name == "rt0" && (body.offset or null) != null then
      "rt0 ${renderRt0FieldAt body.offset body.field}"
    else
      "${primitives.wordOf exthdrNames "exthdr name" body.name} ${renderExthdrField body.field}";

  renderTcpOption =
    _ctx: body:
    if body ? base then
      "tcp option @${safeInteger "tcp option base" body.base},${safeInteger "tcp option offset" body.offset},${safeInteger "tcp option len" body.len}"
    else if (body.field or null) == null then
      "tcp option ${safeToken "tcp option name" body.name}"
    else
      "tcp option ${safeToken "tcp option name" body.name} ${renderHeaderField "tcp option field" body.field}";

  renderIpOption =
    _ctx: body:
    if (body.field or null) == null then
      "ip option ${safeToken "ip option name" body.name}"
    else
      "ip option ${safeToken "ip option name" body.name} ${renderHeaderField "ip option field" body.field}";

  renderSctpChunk =
    _ctx: body:
    if (body.field or null) == null then
      "sctp chunk ${safeToken "sctp chunk name" body.name}"
    else
      "sctp chunk ${safeToken "sctp chunk name" body.name} ${renderHeaderField "sctp chunk field" body.field}";

  renderDccpOption = _ctx: body: "dccp option ${safeInteger "dccp option type" body.type}";

  renderMeta = _ctx: body: "meta ${safeToken "meta key" body.key}";

  # Routing data: `rt <key>` or `rt <family> <key>` (for nexthop-style keys).
  renderRt =
    _ctx: body:
    "rt "
    +
      lib.optionalString ((body.family or null) != null)
        "${primitives.wordOf [ "ip" "ip6" ] "rt family" body.family} "
    + safeToken "rt key" body.key;

  # A ct key: one nft knows as it is, since `ip saddr` is one key though it
  # holds a space, or another token. `ct count <n>` is a statement, not a
  # key and its value.
  renderCtKey =
    key:
    if builtins.elem key keysByTag.ct then
      key
    else if key == "count" then
      primitives.refuseUnknownWord "ct key" key
    else
      safeToken "ct key" key;

  # Conntrack: `ct [<dir>] <key>`. A key such as `ip saddr` carries its
  # family. nft's JSON parser ignores a `family` field, while text would
  # load it as part of the key, so it is refused (ADR 0010).
  renderCt =
    _ctx: body:
    if (body.family or null) != null then
      primitives.refuseJsonIgnored "ct family"
    else
      lib.concatStringsSep " " (
        [ "ct" ]
        ++ lib.optional ((body.dir or null) != null) (
          primitives.wordOf [ "original" "reply" ] "ct dir" body.dir
        )
        ++ [ (renderCtKey body.key) ]
      );

  renderNumgen =
    _ctx: body:
    let
      base = "numgen ${safeToken "numgen mode" body.mode} mod ${safeInteger "numgen mod" body.mod}";
    in
    base
    + lib.optionalString (
      (body.offset or null) != null
    ) " offset ${safeInteger "numgen offset" body.offset}";

  renderJhash =
    ctx: body:
    let
      base = "jhash ${
        renderStatementValue "jhash expr" ctx body.expr
      } mod ${safeInteger "jhash mod" body.mod}";
    in
    base
    + lib.optionalString ((body.seed or null) != null) " seed ${safeInteger "jhash seed" body.seed}"
    + lib.optionalString (
      (body.offset or null) != null
    ) " offset ${safeInteger "jhash offset" body.offset}";

  renderSymhash =
    _ctx: body:
    "symhash mod ${safeInteger "symhash mod" body.mod}"
    + lib.optionalString (
      (body.offset or null) != null
    ) " offset ${safeInteger "symhash offset" body.offset}";

  # FIB: `fib <flags> <result>`, where flags is dot-separated when multiple.
  renderFib =
    _ctx: body:
    let
      flagsPrefix =
        if (body.flags or null) == null then
          ""
        else
          primitives.flags {
            field = "fib flags";
            sep = " . ";
          } body.flags
          + " ";
    in
    "fib ${flagsPrefix}${safeToken "fib result" body.result}";

  renderSocket = _ctx: body: "socket ${safeToken "socket key" body.key}";

  renderOsf =
    _ctx: body:
    "osf "
    + lib.optionalString ((body.ttl or null) != null) "ttl ${safeToken "osf ttl" body.ttl} "
    + safeToken "osf key" body.key;

  # ipsec: `ipsec <dir> [spnum N] <family> <key>`. The dir is required for
  # the text form; if absent we leave it off and rely on the parser to
  # accept the bare form (rare).
  renderIpsec =
    _ctx: body:
    let
      parts = [
        "ipsec"
      ]
      ++ lib.optional ((body.dir or null) != null) (safeToken "ipsec dir" body.dir)
      ++ lib.optional ((body.spnum or null) != null) "spnum ${safeInteger "ipsec spnum" body.spnum}"
      ++ lib.optional ((body.family or null) != null) (safeToken "ipsec family" body.family)
      ++ [ (safeToken "ipsec key" body.key) ];
    in
    lib.concatStringsSep " " parts;

  renderTunnelExpr = _ctx: body: "tunnel ${safeToken "tunnel key" body.key}";

  # An element without statements. The pattern stays closed, so a misspelt
  # field throws instead of being dropped.
  renderPlainElemIn =
    slot: ctx:
    {
      val,
      timeout ? null,
      expires ? null,
      comment ? null,
    }:
    renderValueIn slot (resetPrec ctx) val
    + lib.optionalString (timeout != null) " timeout ${safeInteger "element timeout" timeout}s"
    + lib.optionalString (expires != null) " expires ${safeInteger "element expires" expires}s"
    + lib.optionalString (
      comment != null
    ) " comment ${primitives.quoteString "element comment" comment}";

  # The keys that hold an element's statements: the Stateful statement
  # tags, as nft lists them, and a raw `stmt` list.
  refusedElemKeys = statefulStatementTags ++ [ "stmt" ];

  /*
    Element with options (used inside set element lists). The renderer for
    bare elements is renderSetElementIn, which dispatches to this when the
    value is `{ elem = { ... } }`.

    nft's JSON parser ignores element statements, while text would load
    them, so they are refused (ADR 0010). A null one is unset, and is
    dropped as JSON drops it.
  */
  renderElemIn =
    slot: ctx: body:
    let
      statementKeys = builtins.filter (key: (body.${key} or null) != null) refusedElemKeys;
    in
    if statementKeys != [ ] then
      primitives.refuseJsonIgnored "element ${builtins.head statementKeys}"
    else
      renderPlainElemIn slot ctx (removeAttrs body refusedElemKeys);

  renderElem = renderElemIn plainSlot;

  # Verdict target is a chain name; route through `primitives.safeName` so the
  # renderer's `assertSafeString` assert catches the parser-meta injection set
  # ('"', '\', control chars) and other invalid bytes land in the
  # quoted-form fallback that nft rejects in identifier position.
  renderJump = _ctx: { target }: "jump ${primitives.safeName "identifier" "jump target" target}";
  renderGoto = _ctx: { target }: "goto ${primitives.safeName "identifier" "goto target" target}";

  # Bare verdicts as expressions (vmap data position).
  renderVerdict =
    name: _ctx: _body:
    name;

  # An operation at a position that gives its literals no type: one of its
  # own operands does, if any.
  renderBinop =
    op: ctx: xs:
    let
      expr = {
        ${op} = xs;
      };
      quoter = quoterOfExpression expr;
    in
    if quoter != null then
      renderOperationOf { renderOperand = renderQuotedComponent quoter "expression"; } op ctx xs
    else if isBitmaskExpression expr then
      renderBitmaskIn "operand" "expression" ctx expr
    else
      renderOperationOf { renderOperand = renderExpression; } op ctx xs;

  # ---- dispatch table --------------------------------------------------

  taggedRenderers = {
    concat = renderConcat;
    set = renderSet;
    map = renderMapLookup;
    prefix = renderPrefix;
    range = renderRange;
    payload = renderPayload;
    exthdr = renderExthdr;
    "tcp option" = renderTcpOption;
    "ip option" = renderIpOption;
    "sctp chunk" = renderSctpChunk;
    "dccp option" = renderDccpOption;
    meta = renderMeta;
    rt = renderRt;
    ct = renderCt;
    numgen = renderNumgen;
    jhash = renderJhash;
    symhash = renderSymhash;
    fib = renderFib;
    socket = renderSocket;
    osf = renderOsf;
    ipsec = renderIpsec;
    tunnel = renderTunnelExpr;
    elem = renderElem;
    accept = renderVerdict "accept";
    drop = renderVerdict "drop";
    continue = renderVerdict "continue";
    return = renderVerdict "return";
    jump = renderJump;
    goto = renderGoto;
    "|" = renderBinop "|";
    "^" = renderBinop "^";
    "&" = renderBinop "&";
    "<<" = renderBinop "<<";
    ">>" = renderBinop ">>";
  };

  # Single set element, a value of `keySlot`, or a 2-tuple list [k, v], the
  # map element `<k> : <v>` with v of `dataSlot`. nft's JSON parser takes a
  # bare list for the key, but in the data only as an operand.
  renderSetElementIn =
    keySlot: dataSlot: ctx: v:
    if builtins.isList v && builtins.length v == 2 then
      "${renderElementKeyIn keySlot ctx (builtins.elemAt v 0)} : ${
        renderValueIn (dataSlot // { lists = "operand"; }) ctx (builtins.elemAt v 1)
      }"
    else
      renderElementKeyIn keySlot ctx v;

  # An element's value, or a map element's key: `{ elem = { val; …; } }`,
  # with a timeout, expiry, or comment, or the bare value.
  renderElementKeyIn =
    slot: ctx: v:
    if builtins.isAttrs v && builtins.attrNames v == [ "elem" ] then
      renderElemIn slot ctx v.elem
    else
      renderValueIn slot ctx v;

  # The key or data of a statement, such as the element a set statement
  # adds, the key of a map lookup, or the input of a hash.
  # A bare string may be one nft misreads, such as `010`, but not in an
  # `elem` wrapper, which `renderElem` refuses it in.
  renderStatementValue =
    field: ctx: v:
    let
      isWrapped = builtins.isAttrs v && builtins.attrNames v == [ "elem" ];
      slot = statementSlot field // lib.optionalAttrs isWrapped { identified = false; };
    in
    renderElementKeyIn slot (resetPrec ctx) v;

  # The value of an `add element` command, whose set type the renderer
  # can't see.
  renderElementCommandValue = renderSetElementIn (unidentifiedSlot "element") (
    unidentifiedSlot "element value"
  );

  # ---- main entry point ------------------------------------------------

  renderExpression =
    ctx: v:
    if builtins.isAttrs v then
      let
        names = builtins.attrNames v;
      in
      if builtins.length names != 1 then
        fail "tagged expression must have exactly one key, got [${lib.concatStringsSep ", " names}]"
      else
        let
          tag = builtins.head names;
          body = v.${tag};
        in
        if !(taggedRenderers ? ${tag}) then
          fail "no renderer for tag '${tag}'"
        else
          taggedRenderers.${tag} ctx body
    else if builtins.isList v then
      refuseList "expression" v
    else
      renderScalar v;
in
{
  inherit
    binopPrec
    isConstantWord
    literalStrings
    renderElem
    renderElementCommandValue
    renderExpression
    renderGoto
    renderJump
    renderMangleValue
    renderMatchRight
    renderRightOf
    renderSetElementIn
    renderStatementValue
    renderVerdict
    slotOfDatatype
    ;
  # The tag set this renderer's dispatch table accepts. Read by the
  # schema↔text drift test (tests/unit/schema.nix) to assert every tagged
  # expression tag has a renderer entry.
  tags = builtins.attrNames taggedRenderers;
}
