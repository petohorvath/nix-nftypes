/*
  The Stateful statements as `nft -j list` gives them, one for each tag,
  as a key beside an element's `val`.

  - `tags`: the Stateful statement tags, read from the `stmt` option of a
    set, which takes only these.
  - `samples`: tag → body. `testElementStatementSamplesCoverEveryTag` in
    ../unit/schema.nix fails when a tag has no sample.
*/
{ nftlib, tagsOf }:
{
  tags =
    let
      stmtType = (nftlib.types.objectBodies.setBody.getSubOptions [ ]).stmt.type;
    in
    tagsOf stmtType.nestedTypes.elemType.nestedTypes.elemType;

  samples = {
    counter = {
      packets = 1;
      bytes = 2;
    };
    "ct count" = {
      val = 3;
      inv = true;
    };
    last.used = 1200;
    limit = {
      rate = 5;
      burst = 5;
      per = "second";
    };
    quota = {
      val = 100;
      val_unit = "bytes";
    };
  };
}
