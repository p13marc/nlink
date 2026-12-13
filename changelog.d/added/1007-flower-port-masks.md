- **Masked flower ports, and a tunnel's source port** (#1007).
  `FlowerFilter::src_port_masked` and `dst_port_masked` match the bits of a
  port a mask sets, as tc's `dst_port 80/0xfff0` does, and `parse_params`
  reads that form, both numbers as tc reads them (`0x50/0xfff0` is port
  80). A port goes out with its mask, all-ones for an exact one, which is
  what the kernel keeps and dumps, so a declared filter that drops a mask
  is replaced; it compared equal to the live filter before. `enc_src_port`
  matches a tunnel's outer UDP source port (`TCA_FLOWER_KEY_ENC_UDP_SRC_PORT`),
  and a declared tree compares it; iproute2 has no word for it, and
  `parse_params` reads `enc_src_port` so that `to_params` can write it.
