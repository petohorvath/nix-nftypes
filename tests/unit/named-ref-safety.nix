{
  helpers,
  lib,
  nftlib,
  ...
}:

/*
  Regression coverage for the named-reference injection class. A rule
  carries an `@<name>` reference to a pre-declared object, rendered bare
  into the output, in a statement:

    set    statement → `<op> @<set>  { … }`
    map    statement → `<op> @<map>  { … }`
    flow   statement → `flow <op> @<flowtable>`

  or in an expression, as `"@<name>"` or `{ set = "@<name>"; }`, which
  nft's JSON parser reads alike:

    match      → `<left> <op> @<set>`
    vmap       → `<key> vmap @<map>`
    map lookup → `<key> map @<map>`
    element    → `{ @<set> }`

  Pre-fix, an unsafe byte in the name truncated the statement and dropped
  a fresh `add chain` payload into the rendered text that `nft -f` parsed
  as a real chain at attacker-chosen priority.

  Every reference flows through `namedReference`
  (lib/text/primitives.nix), which refuses one without its `@`, a name
  that nft's lexer doesn't read as one name, and a keyword.
*/

let
  inherit (nftlib) dsl toTextPretty;

  rulesetSetStmt =
    name:
    dsl.ruleset [
      (dsl.table "inet" "fw" {
        chains.input = {
          type = "filter";
          hook = "input";
          prio = 0;
          rules = [
            [
              (dsl.setStmt {
                op = "add";
                element = "1.2.3.4";
                set = name;
              })
            ]
          ];
        };
      })
    ];

  rulesetMapStmt =
    name:
    dsl.ruleset [
      (dsl.table "inet" "fw" {
        chains.input = {
          type = "filter";
          hook = "input";
          prio = 0;
          rules = [
            [
              (dsl.mapStmt {
                op = "update";
                key = "1.2.3.4";
                data = 1;
                map = name;
              })
            ]
          ];
        };
      })
    ];

  rulesetFlow =
    name:
    dsl.ruleset [
      (dsl.table "inet" "fw" {
        chains.c = {
          type = "filter";
          hook = "forward";
          prio = 0;
          rules = [
            [
              (dsl.flow name)
            ]
          ];
        };
      })
    ];

  # The DSL adds the `@` a name lacks.
  surfaces = {
    setStmt = rulesetSetStmt;
    mapStmt = rulesetMapStmt;
    flow = rulesetFlow;
  };

  # Field label each surface's renderer names in its refusal.
  fieldOf = {
    setStmt = "set reference";
    mapStmt = "map reference";
    flow = "flowtable reference";
  };

  refusal = helpers.refusals.bareToken;

  badInputs = {
    newline = "blocked\nadd chain inet fw pwned { type filter hook input priority -10; policy accept; }";
    semicolon = "blocked; add chain inet fw pwned;";
    brace = "blocked}";
    quote = ''blocked"'';
    backslash = ''blocked\'';
    space = "blocked extra";
    hash = "blocked#";
    comma = "blocked,extra";
    # nft's lexer ends the name at `(` and needs no whitespace after it, so
    # this loaded as a further match and a verdict.
    clause = "blocked(mark)>=0accept";
    operator = "blocked|1";
    leadingDigit = "1blocked";
    concatenationOperator = ".";
  };

  goodInputs = {
    bareName = "blocked";
    atPrefixed = "@blocked";
    withDigits = "blocked_v4";
    withHyphen = "block-list";
    withDot = "v4.list";
  };

  rejectionTests = lib.listToAttrs (
    lib.concatMap (
      surface:
      lib.mapAttrsToList (badName: badValue: {
        name = "testRendererRejects_${surface}_${badName}";
        value = {
          expr = nftlib.toText (surfaces.${surface} badValue);
          expectedError.msg = refusal fieldOf.${surface};
        };
      }) badInputs
    ) (builtins.attrNames surfaces)
  );

  # Pin the safe inputs against the compact renderer.
  acceptanceTests = lib.listToAttrs (
    lib.concatMap (
      surface:
      lib.mapAttrsToList (goodName: goodValue: {
        name = "testRendererAccepts_${surface}_${goodName}";
        value = {
          expr = builtins.isString (nftlib.toText (surfaces.${surface} goodValue));
          expected = true;
        };
      }) goodInputs
    ) (builtins.attrNames surfaces)
  );

  prettyTests = {
    testPrettyRejects_setStmt_newline = {
      expr = toTextPretty (rulesetSetStmt badInputs.newline);
      expectedError.msg = refusal "set reference";
    };
    testPrettyRejects_mapStmt_newline = {
      expr = toTextPretty (rulesetMapStmt badInputs.newline);
      expectedError.msg = refusal "map reference";
    };
    testPrettyRejects_flow_newline = {
      expr = toTextPretty (rulesetFlow badInputs.newline);
      expectedError.msg = refusal "flowtable reference";
    };
  };

  # Raw statements bypass the DSL and the schema, so the renderer
  # refuses a reference without its `@`, or with no name after it.
  rawRule = statement: {
    nftables = [
      {
        add.rule = {
          family = "inet";
          table = "fw";
          chain = "input";
          expr = [ statement ];
        };
      }
    ];
  };
  rawStatements = reference: {
    setStmt.set = {
      op = "add";
      elem = "1.2.3.4";
      set = reference;
    };
    mapStmt.map = {
      op = "update";
      elem = "1.2.3.4";
      data = 1;
      map = reference;
    };
    flow.flow = {
      op = "add";
      flowtable = reference;
    };
  };
  rawTests =
    lib.mapAttrs' (surface: statement: {
      name = "testRendererRejectsWithoutAt_${surface}";
      value = {
        expr = nftlib.toText (rawRule statement);
        expectedError.msg = helpers.refusals.namedReference fieldOf.${surface};
      };
    }) (rawStatements "blocked")
    // lib.mapAttrs' (surface: statement: {
      name = "testRendererRejectsEmptyName_${surface}";
      value = {
        expr = nftlib.toText (rawRule statement);
        expectedError.msg = refusal fieldOf.${surface};
      };
    }) (rawStatements "@");

  sourceAddress.payload = {
    protocol = "ip";
    field = "saddr";
  };

  # The expression positions that take a reference: the statement that
  # holds it, and the text of that statement before and after it.
  expressionSurfaces = {
    match = {
      statementOf = reference: {
        match = {
          op = "==";
          left = sourceAddress;
          right = reference;
        };
      };
      before = "ip saddr == ";
      after = "";
    };
    vmap = {
      statementOf = reference: {
        vmap = {
          key = sourceAddress;
          data = reference;
        };
      };
      before = "ip saddr vmap ";
      after = "";
    };
    mapLookup = {
      statementOf = reference: {
        mangle = {
          key.meta.key = "mark";
          value.map = {
            key = sourceAddress;
            data = reference;
          };
        };
      };
      before = "meta mark set ip saddr map ";
      after = "";
    };
    element = {
      statementOf = reference: {
        match = {
          op = "==";
          left = sourceAddress;
          right.set = [ reference ];
        };
      };
      before = "ip saddr == { ";
      after = " }";
    };
  };

  # The two spellings of a reference expression, and the field label a
  # refusal of each names.
  spellings = {
    bare = {
      referenceTo = name: "@${name}";
      field = "expression";
    };
    wrapped = {
      referenceTo = name: { set = "@${name}"; };
      field = "set expression";
    };
  };

  # One test per expression position, spelling, and input: `outcomeOf`
  # gives the expected text, or the expected error, of a name.
  genExpressionTests =
    prefix: inputs: outcomeOf:
    lib.pipe
      {
        surface = builtins.attrNames expressionSurfaces;
        spelling = builtins.attrNames spellings;
        input = builtins.attrNames inputs;
      }
      [
        (lib.mapCartesianProduct (
          {
            surface,
            spelling,
            input,
          }:
          let
            inherit (expressionSurfaces.${surface}) statementOf;
            reference = spellings.${spelling}.referenceTo inputs.${input};
          in
          lib.nameValuePair "${prefix}_${surface}_${spelling}_${input}" (
            {
              expr = nftlib.toText (rawRule (statementOf reference));
            }
            // outcomeOf expressionSurfaces.${surface} spellings.${spelling} inputs.${input}
          )
        ))
        lib.listToAttrs
      ];

  expressionRefusalTests =
    genExpressionTests "testRendererRejects" (badInputs // { empty = ""; }) (
      _surface: spelling: _name: { expectedError.msg = refusal spelling.field; }
    )
    // genExpressionTests "testRendererRejectsKeyword" { ll = "ll"; } (
      _surface: spelling: _name: {
        expectedError.msg = helpers.refusals.keywordName spelling.field;
      }
    );

  # `last` is a keyword nft's parser takes as a name, and a name may hold
  # a `/`.
  expressionAcceptanceTests =
    genExpressionTests "testRendererAccepts"
      {
        inherit (goodInputs)
          bareName
          withDigits
          withDot
          withHyphen
          ;
        last = "last";
        withSlash = "a/b";
      }
      (
        surface: _spelling: name: {
          expected = "add rule inet fw input ${surface.before}@${name}${surface.after}\n";
        }
      );

  # nft's JSON parser takes any name in either spelling, so the schema
  # accepts a reference that only text refuses (ADR 0004, ADR 0010).
  schemaTests = lib.mapAttrs' (
    spelling:
    { referenceTo, ... }:
    lib.nameValuePair "testSchemaAcceptsNamesTextRefuses_${spelling}" {
      expr = lib.genAttrs [
        "ll"
        "s x"
        "s;x"
      ] (name: helpers.validates nftlib.types.expression (referenceTo name));
      expected = {
        ll = true;
        "s x" = true;
        "s;x" = true;
      };
    }
  ) spellings;
in
rejectionTests
// acceptanceTests
// prettyTests
// rawTests
// expressionRefusalTests
// expressionAcceptanceTests
// schemaTests
