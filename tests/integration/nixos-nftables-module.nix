/*
  `toNixosTable` inside its host: nixpkgs' own nftables module must accept
  the value as a `networking.nftables.tables.<name>` definition and keep
  each attribute. The returned `name` must win over the option's attribute
  name, or a table would load under a name its tree doesn't have.
*/
{ helpers, nftlib, ... }:
let
  inherit (nftlib) dsl toNixosTable;
in
{
  testModuleAcceptsTable = {
    expr = helpers.nixosNftablesTables {
      other = toNixosTable (
        dsl.table "bridge" "fw" {
          chains.prerouting = {
            type = "filter";
            hook = "prerouting";
            prio = "dstnat";
            rules = [ [ dsl.accept ] ];
          };
        }
      );
    };
    expected.other = {
      enable = true;
      family = "bridge";
      name = "fw";
      content = ''
        chain prerouting {
          type filter hook prerouting priority -300;
          accept;
        }
      '';
    };
  };
}
