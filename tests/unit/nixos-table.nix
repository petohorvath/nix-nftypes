{
  fixtures,
  lib,
  nftlib,
  ...
}:

# Unit tests for `toNixosTable`, which renders one `dsl.table` Table tree
# as a `{ family; name; content; }` attrset for NixOS's
# `networking.nftables.tables.<name>`. The integration suite
# `nixos-nftables-module` evaluates one inside that module.

let
  inherit (fixtures.blockTables) baseChain;
  inherit (nftlib) dsl toNixosTable;

  # A non-Table-tree value must fail naming `toNixosTable`, whichever field
  # the caller reads.
  nonTreeFieldTests =
    prefix: value: expectedMessage:
    lib.listToAttrs (
      map
        (
          field:
          lib.nameValuePair "${prefix}_${field}" {
            expr = (toNixosTable value).${field};
            expectedError.msg = expectedMessage;
          }
        )
        [
          "family"
          "name"
          "content"
        ]
    );
in
{
  testBaseChainAndRule = {
    expr = toNixosTable (
      dsl.table "inet" "filter" {
        chains.input = baseChain // {
          policy = "drop";
          rules = [
            [
              (dsl.eq dsl.fields.tcp.dport 22)
              dsl.accept
            ]
          ];
        };
      }
    );
    expected = {
      family = "inet";
      name = "filter";
      content = ''
        chain input {
          type filter hook input priority 0;
          policy drop;
          tcp dport == 22 accept;
        }
      '';
    };
  };

  # `dstnat` is -300 in a bridge table and -100 in an inet one, so the
  # returned family must be the one the priority was resolved for.
  testBridgeSymbolicPriority = {
    expr = toNixosTable (
      dsl.table "bridge" "br" {
        chains.prerouting = {
          type = "filter";
          hook = "prerouting";
          prio = "dstnat";
          rules = [ [ dsl.accept ] ];
        };
      }
    );
    expected = {
      family = "bridge";
      name = "br";
      content = ''
        chain prerouting {
          type filter hook prerouting priority -300;
          accept;
        }
      '';
    };
  };

  # The NixOS module interpolates `name` bare in `table ${family} ${name} {`
  # and `delete table …`, so `toNixosTable` checks and spells it as text
  # writes a table name (`safeName "identifier" "table name"`).
  testKeywordNameRefused = {
    expr = (toNixosTable (dsl.table "inet" "counter" { })).name;
    expectedError.msg = "^nix-nftypes: toNixosTable: refusing to render a name that nft's text lexer reads as the keyword `counter`[^\n]*\nOffending value: \"counter\"\nField: table name\\.$";
  };

  testUnsafeNameRefused = {
    expr = (toNixosTable (dsl.table "inet" ''fw"bypass'' { })).name;
    expectedError.msg = "^nix-nftypes: toNixosTable: refusing to render a string containing a character unsafe[^\n]*\nOffending value: \"fw\\\\\"bypass\"\nField: table name\\.$";
  };

  # A non-identifier without unsafe characters comes back double-quoted, as
  # `toText` writes it, which nft rejects as a table name instead of parsing
  # as injected commands.
  testInjectingNameQuoted = {
    expr = toNixosTable (dsl.table "inet" "x { }; flush ruleset; table inet y" { });
    expected = {
      family = "inet";
      name = ''"x { }; flush ruleset; table inet y"'';
      content = "";
    };
  };

  # Reading `family` alone validates the table body.
  testInvalidFamilyRejectedOnFamilyRead = {
    expr = (toNixosTable (dsl.table "invalid" "fw" { })).family;
    expectedError.msg = "option `\"?dsl\\.table invalid\\.fw\"?\\.family' is not of type";
  };
}
//
  nonTreeFieldTests "testRulesetRejected" (dsl.ruleset [ (dsl.table "inet" "fw" { }) ])
    "^nix-nftypes: toNixosTable: expected one Table tree from `dsl\\.table`, got a ruleset; render a ruleset with `toText`$"
//
  nonTreeFieldTests "testRawCommandRejected"
    {
      add.table = {
        family = "inet";
        name = "fw";
      };
    }
    "^nix-nftypes: toNixosTable: expected one Table tree from `dsl\\.table`, got an attribute set with add; render a ruleset with `toText`$"
