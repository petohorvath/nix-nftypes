/*
  The lowest and highest value of each integer that nft stores in fewer
  bits than a Nix integer has, or converts to a smaller unit. nft reads an
  integer into 64 bits, or into a C int, and assigns it to most fields
  without a check, so a larger value loads as its low bits: a set `size`
  of 4294967297 loads as 1. The schema rejects such a value (ADR 0010).

  The widths come from nftables 1.1.6 and 1.1.7, which agree:
  include/rule.h (objects), include/statement.h (statements), and
  include/expression.h (expressions). A field that isn't here holds 64
  bits, which every non-negative Nix integer fits, such as a handle or a
  counter's bytes. An integer that is an expression has no range here.
*/
let
  uint8 = [
    0
    255
  ];
  uint16 = [
    0
    65535
  ];
  uint32 = [
    0
    4294967295
  ];
  int32 = [
    (-2147483648)
    2147483647
  ];

  # Seconds that nft multiplies by 1000 into 64 bits. The highest is also
  # how nft lists the `timeout never` of an element.
  seconds64 = [
    0
    18446744073709551
  ];
  # Seconds whose milliseconds fit 32 bits.
  seconds32 = [
    0
    4294967
  ];
in
{
  fields = {
    port = uint16;
    # An IPv6 prefix is at most 128 bits.
    prefixLength = [
      0
      128
    ];

    # Expressions
    payloadOffset = uint32;
    payloadLength = uint32;
    tcpOptionKind = uint8;
    tcpOptionOffset = uint16;
    tcpOptionLength = uint32;
    dccpOptionType = uint8;
    # nft adds the offset to the field's index in 8 bits, and has three
    # rt0 fields (`reserved`, `addr[1]`, `addr[2]`). It rejects most
    # indexes past them, crashes on others, and wraps 256 to 0.
    rt0Offset = [
      0
      2
    ];
    # numgen, jhash, and symhash
    modulus = [
      1
      4294967295
    ];
    generatorOffset = uint32;
    hashSeed = uint32;
    ipsecSpnum = uint8;
    elementSeconds = seconds64;
    # As input: nft takes a `timeout` of 0 as unset.
    elementInputTimeout = [
      1
      18446744073709551
    ];

    # Statements
    ctCount = uint32;
    limitBurst = uint32;
    logGroup = uint16;
    logQueueThreshold = uint16;
    logSnaplen = uint32;
    meterSize = uint32;
    synproxyMss = uint16;
    synproxyWscale = uint8;

    # Objects
    # A base chain's and a flowtable's `prio`.
    priority = int32;
    setSize = uint32;
    setTimeout = seconds64;
    setGcInterval = seconds32;
    ctExpectationSize = uint8;
    # In milliseconds already.
    ctExpectationTimeout = uint32;
    # nft keeps 32 bits of seconds, and the kernel multiplies them by its
    # tick rate, at most 1000 a second, in 32 bits as well.
    ctTimeoutSeconds = seconds32;
    # As Read-back lists it from a kernel with fewer ticks a second.
    ctTimeoutListedSeconds = uint32;
    tunnelId = uint32;
    tunnelTos = uint8;
    tunnelTtl = uint8;
    vxlanGbp = uint32;
    erspanIndex = uint32;
    # nft keeps 8 bits, and the kernel the lowest 6 of them.
    erspanHardwareId = [
      0
      63
    ];
    geneveClass = uint16;
    geneveOptionType = uint8;
  };

  /*
    The kernel stores two ends for each element of an interval set or map
    whose key is no concatenation, and doubles its `size` for them in 32
    bits, so 2147483653 loads as 5.
  */
  highestIntervalSize = 2147483647;

  # A routing header has two addresses nft names by index, `sid[1]` and
  # `sid[2]`, or `addr[1]` and `addr[2]` in rt0. Its text keeps 8 bits of
  # the index, so `sid[257]` loads as `sid[1]`.
  highestAddressIndex = 2;

  # nftables 1.1.7's text takes a smaller `wscale` than its JSON parser
  # ("wscale must be in range 0-14").
  highestTextWscale = 14;

  /*
    The highest amount of each unit whose bytes fit: nft multiplies a
    quota and a byte limit's rate by their unit in 64 bits, and keeps the
    product of a byte limit's burst in 32. Any Nix integer fits as bytes
    in 64 bits.
  */
  highestAmounts = {
    uint64 = {
      bytes = 9223372036854775807;
      kbytes = 18014398509481983;
      mbytes = 17592186044415;
    };
    uint32 = {
      bytes = 4294967295;
      kbytes = 4194303;
      mbytes = 4095;
    };
  };
}
