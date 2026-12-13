- **`DeclaredLinkType::Vxlan` has five more fields** (#993): `ttl`, `tos`,
  `learning`, `external` and `vnifilter`. Code that builds the variant by
  hand or matches it without `..` names them; `LinkBuilder::vxlan` is
  unchanged.
