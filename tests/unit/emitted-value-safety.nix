{
  helpers,
  lib,
  nftlib,
  ...
}:

/*
  Every value the text renderer writes bare, enum, closed-set and integer
  fields included. The schema types these fields, but raw attrsets bypass
  it, so the renderer checks each value it emits (ADR 0004). A raw chain
  `policy` of `drop; }` plus a newline and an `add chain` command used to
  load that extra chain with `policy accept`.

  `cases` holds the fields that take a word: a string that passes the
  bare-token check, but for a few spellings, such as a match operator, that
  the renderer matches exactly. Each case puts an injection string in one
  field and expects the Refusal that names the field.

  `integerCases` holds the integer fields, which take an integer or a plain
  decimal string. Each case takes the field's value, and is tried with
  strings nft would misread and with decimal strings.
*/
let
  inherit (nftlib) toText toTextPretty;
  inherit (helpers) refusals;

  injection = "x; }\nadd chain inet t pwned { type filter hook input priority -10; policy accept; }\n#";

  one = cmd: { nftables = [ cmd ]; };

  scope = {
    family = "inet";
    table = "t";
  };

  rule =
    statement:
    one {
      add.rule = scope // {
        chain = "c";
        expr = [ statement ];
      };
    };

  # A match whose left side is `left`.
  matchOn =
    left:
    rule {
      match = {
        inherit left;
        op = "==";
        right = 1;
      };
    };

  add = kind: body: one { add.${kind} = scope // { name = "o"; } // body; };

  set = body: add "set" ({ type = "ipv4_addr"; } // body);

  chain =
    body:
    add "chain" (
      {
        type = "filter";
        hook = "input";
        prio = 0;
      }
      // body
    );

  ctExpectation =
    body:
    add "ct expectation" (
      {
        protocol = "tcp";
        dport = 21;
        timeout = 1000;
        size = 1;
      }
      // body
    );

  # Field label → a raw ruleset carrying `injection` in that field.
  cases = {
    # Expressions
    "payload base" = matchOn {
      payload = {
        base = injection;
        offset = 0;
        len = 8;
      };
    };
    "meta key" = matchOn { meta.key = injection; };
    "rt key" = matchOn { rt.key = injection; };
    "rt family" = matchOn {
      rt = {
        key = "nexthop";
        family = injection;
      };
    };
    "ct dir" = matchOn {
      ct = {
        key = "saddr";
        dir = injection;
      };
    };
    "numgen mode" = matchOn {
      numgen = {
        mode = injection;
        mod = 2;
      };
    };
    "fib flags" = matchOn {
      fib = {
        flags = [ injection ];
        result = "oif";
      };
    };
    "fib result" = matchOn {
      fib = {
        flags = [ "daddr" ];
        result = injection;
      };
    };
    "socket key" = matchOn { socket.key = injection; };
    "osf key" = matchOn { osf.key = injection; };
    "osf ttl" = matchOn {
      osf = {
        key = "name";
        ttl = injection;
      };
    };
    "ipsec dir" = matchOn {
      ipsec = {
        key = "saddr";
        dir = injection;
        family = "ip";
      };
    };
    "ipsec family" = matchOn {
      ipsec = {
        key = "saddr";
        dir = "in";
        family = injection;
      };
    };
    "ipsec key" = matchOn {
      ipsec = {
        key = injection;
        dir = "in";
      };
    };
    "tunnel key" = matchOn { tunnel.key = injection; };

    # Statements
    "match op" = rule {
      match = {
        left.meta.key = "mark";
        op = injection;
        right = 1;
      };
    };
    "reject type" = rule { reject.type = injection; };
    "set op" = rule {
      set = {
        op = injection;
        elem.meta.key = "mark";
        set = "@s";
      };
    };
    "map op" = rule {
      map = {
        op = injection;
        elem.meta.key = "mark";
        data = 1;
        map = "@m";
      };
    };
    "log level" = rule { log.level = injection; };
    "queue flags" = rule {
      queue = {
        num = 1;
        flags = [ injection ];
      };
    };
    "xt type" = rule {
      xt = {
        type = injection;
        name = "x";
      };
    };
    "flow op" = rule {
      flow = {
        op = injection;
        flowtable = "@f";
      };
    };
    "tproxy family" = rule {
      tproxy = {
        family = injection;
        port = 80;
      };
    };
    "synproxy flags" = rule {
      synproxy = {
        mss = 1460;
        wscale = 7;
        flags = [ injection ];
      };
    };
    "limit per" = rule {
      limit = {
        rate = 1;
        per = injection;
      };
    };

    # Objects and commands
    family = one {
      add.table = {
        family = injection;
        name = "t";
      };
    };
    "table flags" = one {
      add.table = {
        family = "inet";
        name = "t";
        flags = [ injection ];
      };
    };
    "chain type" = chain { type = injection; };
    "chain hook" = chain { hook = injection; };
    "chain policy" = chain { policy = injection; };
    "set flags" = set { flags = [ injection ]; };
    "set policy" = set { policy = injection; };
    "flowtable hook" = add "flowtable" {
      hook = injection;
      prio = 0;
    };
    "ct helper protocol" = add "ct helper" {
      type = "ftp";
      protocol = injection;
    };
    "ct helper l3proto" = add "ct helper" {
      type = "ftp";
      protocol = "tcp";
      l3proto = injection;
    };
    "ct timeout protocol" = add "ct timeout" { protocol = injection; };
    "ct expectation protocol" = ctExpectation { protocol = injection; };
    "ct expectation l3proto" = ctExpectation { l3proto = injection; };
    "ruleset family" = one { flush.ruleset.family = injection; };
    "rename family" = one {
      rename.chain = scope // {
        family = injection;
        name = "c";
        newname = "d";
      };
    };
  };

  # Integer field label → a raw ruleset with a given value in that field:
  # every integer field the renderer writes.
  integerCases =
    let
      expression =
        tag: body: field: value:
        matchOn {
          ${tag} = body // {
            ${field} = value;
          };
        };
      payload = expression "payload" {
        base = "nh";
        offset = 0;
        len = 8;
      };
      tcpOption = expression "tcp option" {
        base = 1;
        offset = 0;
        len = 8;
      };
      numgen = expression "numgen" {
        mode = "inc";
        mod = 2;
      };
      jhash = expression "jhash" {
        expr.meta.key = "mark";
        mod = 2;
      };
      symhash = expression "symhash" { mod = 2; };
      element =
        field: value:
        set {
          elem = [
            {
              elem = {
                val = "10.0.0.1";
                ${field} = value;
              };
            }
          ];
        };
      statement =
        tag: body: field: value:
        rule {
          ${tag} = body // {
            ${field} = value;
          };
        };
      limit = statement "limit" {
        rate = 1;
        per = "second";
      };
      synproxy = {
        mss = 1460;
        wscale = 7;
      };
      object =
        kind: body: field: value:
        add kind (body // { ${field} = value; });
      map = object "map" {
        type = "ipv4_addr";
        map = "mark";
      };
      ruleBy =
        verb: field: value:
        one {
          ${verb}.rule = scope // {
            chain = "c";
            ${field} = value;
            expr = [ { accept = null; } ];
          };
        };
    in
    {
      # Expressions
      "payload offset" = payload "offset";
      "payload len" = payload "len";
      "exthdr field" =
        value:
        matchOn {
          exthdr = {
            name = "srh";
            field = "sid[${toString value}]";
          };
        };
      "tcp option base" = tcpOption "base";
      "tcp option offset" = tcpOption "offset";
      "tcp option len" = tcpOption "len";
      "dccp option type" = value: matchOn { "dccp option".type = value; };
      "numgen mod" = numgen "mod";
      "numgen offset" = numgen "offset";
      "jhash mod" = jhash "mod";
      "jhash seed" = jhash "seed";
      "jhash offset" = jhash "offset";
      "symhash mod" = symhash "mod";
      "symhash offset" = symhash "offset";
      "ipsec spnum" =
        value:
        matchOn {
          ipsec = {
            key = "spi";
            dir = "in";
            spnum = value;
          };
        };
      "prefix len" =
        value:
        rule {
          match = {
            left.payload = {
              protocol = "ip";
              field = "saddr";
            };
            op = "==";
            right.prefix = {
              addr = "10.0.0.0";
              len = value;
            };
          };
        };
      "element timeout" = element "timeout";
      "element expires" = element "expires";

      # Statements
      "counter packets" = statement "counter" { } "packets";
      "counter bytes" = statement "counter" { } "bytes";
      "quota val" = statement "quota" { } "val";
      "quota used" = statement "quota" { val = 1; } "used";
      "log group" = statement "log" { } "group";
      "log snaplen" = statement "log" { group = 1; } "snaplen";
      "log queue-threshold" = statement "log" { group = 1; } "queue-threshold";
      "meter size" = statement "meter" {
        name = "m";
        key.meta.key = "mark";
        stmt.counter = null;
      } "size";
      "ct count val" = statement "ct count" { } "val";
      "last used" = statement "last" { } "used";
      "synproxy mss" = statement "synproxy" synproxy "mss";
      "synproxy wscale" = statement "synproxy" synproxy "wscale";
      "limit rate" = limit "rate";
      "limit burst" = limit "burst";

      # Objects and commands
      "table handle" =
        value:
        one {
          delete.table = {
            family = "inet";
            handle = value;
          };
        };
      "object handle" =
        value:
        one {
          delete.set = scope // {
            handle = value;
          };
        };
      "rule handle" = ruleBy "replace" "handle";
      "rule index" = ruleBy "insert" "index";
      "set size" = value: set { size = value; };
      "set timeout" = value: set { timeout = value; };
      "set gc-interval" = value: set { "gc-interval" = value; };
      "map size" = map "size";
      "map timeout" = map "timeout";
      "map gc-interval" = map "gc-interval";
      "counter object packets" = object "counter" { } "packets";
      "counter object bytes" = object "counter" { } "bytes";
      "quota object bytes" = object "quota" { } "bytes";
      "quota object used" = object "quota" { bytes = 1; } "used";
      "ct count object val" = object "ct count" { } "val";
      "ct timeout policy value" =
        value:
        add "ct timeout" {
          protocol = "tcp";
          policy.established = value;
        };
      "ct expectation dport" = value: ctExpectation { dport = value; };
      "ct expectation timeout" = value: ctExpectation { timeout = value; };
      "ct expectation size" = value: ctExpectation { size = value; };
      "synproxy object mss" = object "synproxy" synproxy "mss";
      "synproxy object wscale" = object "synproxy" synproxy "wscale";
    };

  # Strings that an integer field would load as another value, or as more
  # than a value.
  misreadIntegers = {
    LeadingZero = "024";
    Hex = "0x10";
    Time = "10m";
    Name = "ten";
    Injection = injection;
  };

  testName = field: lib.replaceStrings [ " " "-" ] [ "_" "_" ] field;

  refusalTests = lib.concatMapAttrs (field: ruleset: {
    "testRefuses_${testName field}" = {
      expr = toText ruleset;
      expectedError.msg = refusals.bareToken field;
    };
    "testPrettyRefuses_${testName field}" = {
      expr = toTextPretty ruleset;
      expectedError.msg = refusals.bareToken field;
    };
  }) cases;

  # An indexed header field holds its number in a string, so a string that
  # is no number there makes another field name.
  integerRefusalTests = lib.concatMapAttrs (
    field: rulesetWith:
    lib.mapAttrs' (kind: value: {
      name = "testRefuses${kind}_${testName field}";
      value = {
        expr = toText (rulesetWith value);
        expectedError.msg =
          if field == "exthdr field" && kind != "LeadingZero" then
            refusals.bareToken field
          else
            refusals.integer field;
      };
    }) misreadIntegers
  ) integerCases;

  # A plain decimal string renders as the integer it spells does.
  decimalStringTests = lib.concatMapAttrs (field: rulesetWith: {
    "testDecimalStringRendersAsInteger_${testName field}" = {
      expr = map (value: toText (rulesetWith value)) [
        "0"
        "24"
      ];
      expected = map (value: toText (rulesetWith value)) [
        0
        24
      ];
    };
  }) integerCases;

  # Validated values render unchanged; the parity suites pin the rest.
  acceptanceTests = {
    testDecimalStringTimeoutRendersInSeconds = {
      expr = toText (set {
        timeout = "600";
      });
      expected = "add set inet t o { type ipv4_addr; timeout 600s; }\n";
    };
    testChainPolicyRendersBare = {
      expr = toText (chain {
        policy = "drop";
      });
      expected = "add chain inet t o { type filter hook input priority 0; policy drop; }\n";
    };
    testRejectTcpResetRendersTwoWords = {
      expr = toText (rule {
        reject = {
          type = "tcp reset";
        };
      });
      expected = "add rule inet t c reject with tcp reset\n";
    };
  };
in
refusalTests // integerRefusalTests // decimalStringTests // acceptanceTests
