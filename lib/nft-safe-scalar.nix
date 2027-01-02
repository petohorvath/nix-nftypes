/*
  Shared predicate for the strings that the text renderer emits unquoted:
  an expression's scalar (`192.0.2.1`, `host-unreachable`), a protocol,
  field or key name, an enum value, a datatype.

  Such a string is safe only when nft's lexer (scanner.l) reads the whole
  of it as one token. The lexer ends a token at the first byte that can't
  continue it and needs no whitespace there, so excluding whitespace and
  punctuation such as `;` isn't enough: `192.0.2.1(mark)1` loads as an
  address and a further match. A string outside these
  token rules is refused, never escaped (ADR 0004).

  `isSafe` is the renderer's bare-token check (`safeToken` and
  `renderScalar` in lib/text). `isName` and `isSymbol` are narrower:
  `isSymbol` accepts the strings that nft reads as themselves, whatever
  type it expects, which `010`, a number, isn't.

  One token is safe only between spaces: a caller that writes `:`, `-` or
  `/` against a string must check what the two make together.
*/
{ lib }:

let
  matches = regex: s: builtins.match regex s != null;

  # The `string` rule, which names and keywords both match. A lone `.` is
  # the concatenation operator.
  isName = s: s != "." && matches "[A-Za-z_.][A-Za-z0-9/_.-]*" s;

  isIp4 = matches "[0-9]{1,3}(\\.[0-9]{1,3}){3}";
  isMac = matches "[0-9A-Fa-f]{1,2}(:[0-9A-Fa-f]{1,2}){5}";

  isIp6 =
    s:
    let
      isHex4 = matches "[0-9A-Fa-f]{1,4}";
      halves = lib.splitString "::" s;
      compressed = builtins.length halves == 2;
      groupsOf = part: if part == "" then [ ] else lib.splitString ":" part;
      tailGroups = groupsOf (lib.last halves);
      # Only a compressed address ends in an IPv4 address (`::ffff:1.2.3.4`).
      ip4Tail = compressed && tailGroups != [ ] && isIp4 (lib.last tailGroups);
      groups = lib.concatMap groupsOf halves;
      hexGroups = if ip4Tail then lib.init groups else groups;
      groupCount = builtins.length hexGroups + (if ip4Tail then 2 else 0);
    in
    lib.hasInfix ":" s
    && builtins.length halves <= 2
    && lib.all isHex4 hexGroups
    && (if compressed then groupCount <= 7 else groupCount == 8);

  /*
    Whether nft reads `s` as the symbol JSON makes of a string, its own
    text: a name (with an optional trailing `*`), an address, or the
    catch-all `*`. `010` is a number (8), `$x` a variable, `1-5` a range,
    `a|b` an expression. Times and class ids are one token too, but are
    left out. A name that is an nft keyword passes, though it lexes as the
    keyword: the renderer refuses one that is no value where it stands.
  */
  isSymbol = s: s == "*" || isName (lib.removeSuffix "*" s) || isIp4 s || isMac s || isIp6 s;

  isNumber = matches "[0-9]+|0[xX][0-9A-Fa-f]+";
  isTime = matches "([0-9]+d)?([0-9]+h)?([0-9]+m)?([0-9]+s)?([0-9]+ms)?";
  isClassId = matches "[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}";

  # The two names the lexer reads whole although they start with a digit.
  isEthernetTypeName = s: s == "8021q" || s == "8021ad";

  isSafe =
    s: s != "" && (isSymbol s || isNumber s || isTime s || isClassId s || isEthernetTypeName s);
in
{
  inherit isName isSafe isSymbol;
}
