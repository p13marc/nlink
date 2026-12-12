- **Two tc words are read as tc reads them.** Both installed a value other
  than tc's, with no error:
  - a size with a bit suffix is binary: `burst 10kbit` is 1280 bytes
    (1024 bits), where it was 1250. This is `util::parse::get_size`, so
    `Bytes::parse`, `"10kbit".parse::<Bytes>()`, every `parse_params` that
    takes a size, and a size string in a JSON config. A rate's `kbit` stays
    1000 bits. Write `1250` or `1250b` for the old value;
  - `cake fwmark 16` is the mask 16, where it was read as hex (0x16)
    whatever the prefix. Write `0x16` for hex. A bare `ff`, which tc
    refuses, is refused.

  A bare number in a netem time (`delay 100`) is unchanged: microseconds,
  as tc 6.1 reads it; newer tc reads nanoseconds (#958).
