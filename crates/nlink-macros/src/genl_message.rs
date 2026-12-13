//! `#[derive(GenlMessage)]` expansion.
//!
//! Parses a struct annotated with `#[genl_message(cmd = EXPR)]`
//! and one `#[genl_attr(EXPR)]` per field, then generates
//! `impl GenlMessage` (CMD + to_bytes + from_bytes) by mapping
//! each field's Rust type at expand time to the right
//! `nlink::macros::__rt::*` helper.
//!
//! # Supported field types (0.16 Phase 3b)
//!
//! - `u8` / `u16` / `u32` / `u64`
//! - `String`
//! - `Vec<u8>`
//! - `Option<T>` where `T` is any of the above — omitted on
//!   `None`, present-only-when-set on emit, `Some(parsed)` on
//!   parse if the attribute is present.
//!
//! Unsupported types (`i32`, nested `T: NetlinkAttrs`, `bool`,
//! `IpAddr`, etc.) produce a compile-time error that names the
//! field and points at the unsupported-type message in the
//! derive's docstring. Nested-attribute support lands in a
//! later phase alongside `#[derive(NetlinkAttrs)]`.
//!
//! # from_bytes semantics
//!
//! `from_bytes` walks the attribute payload via
//! [`crate::macros::__rt::attr_iter`][`nlink::macros::__rt::attr_iter`]
//! and assigns each known attribute. **Missing attributes
//! produce default values** (zero for ints, empty for
//! strings/bytes, `None` for `Option<T>`). This is the
//! default. A field marked `#[genl_attr(EXPR, required)]` is the
//! exception (0.34, #996): `from_bytes` returns an error naming
//! the struct and the field when the attribute is absent. Such a
//! field needs no default, so a `GenlEnum` or a nested group can
//! be declared bare, without `Option`.
//!
//! # Byte order
//!
//! Attributes are native-endian unless the field says
//! `#[genl_attr(EXPR, be)]` (0.34, #996): a `u16`, `u32` or `u64`,
//! or a `repr` / `bitflags` field of 16 or 32 bits, then goes out
//! and is read in network byte order (`NLA_F_NET_BYTEORDER`
//! attributes: most of netfilter, several tunnel families).
//!
//! Unknown attribute types are silently skipped — forward
//! compatibility with newer kernels that emit attrs older
//! consumers don't understand. An enum value newer than the enum
//! is treated the same way (#727): an `Option<E>` field stays
//! `None` and a `Vec<E>` field skips the element, so one new value
//! does not cost the rest of the message. Unknown bits in a
//! bitflags field are kept (`from_bits_retain`).

use proc_macro2::{Span, TokenStream as TokenStream2};
use quote::quote;
use syn::{
    parse::{Parse, ParseStream},
    spanned::Spanned,
    Data, DeriveInput, Expr, Field, Fields, GenericArgument, Ident, LitStr, PathArguments, Token,
    Type,
};

use crate::{find_meta_list, ReprWidth};

pub(crate) fn expand(input: DeriveInput) -> syn::Result<TokenStream2> {
    let struct_ident = &input.ident;
    let span = struct_ident.span();

    // 1. Parse #[genl_message(cmd = EXPR)] — required.
    let cmd_expr = parse_genl_message_attr(&input)?;

    // 2. Require a named-field struct.
    let fields = require_named_struct(&input.data, span)?;
    if fields.named.is_empty() {
        return Err(syn::Error::new(
            span,
            "#[derive(GenlMessage)] requires at least one field; \
             zero-field messages have no on-wire representation",
        ));
    }

    // 3. Per-field: parse #[genl_attr(EXPR)] + classify the
    //    field's Rust type.
    let field_specs: Vec<FieldSpec> = fields
        .named
        .iter()
        .map(parse_field)
        .collect::<syn::Result<_>>()?;

    // 4. Generate the three impl bodies.
    let emit_calls = field_specs.iter().map(FieldSpec::emit_call);
    let field_defaults = field_specs.iter().map(FieldSpec::field_default);
    let parse_arms = field_specs.iter().map(FieldSpec::parse_arm);
    let field_inits = field_specs.iter().map(|s| s.field_init(struct_ident));

    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();

    Ok(quote! {
        impl #impl_generics ::nlink::macros::GenlMessage for #struct_ident #ty_generics #where_clause {
            const CMD: u8 = (#cmd_expr) as u8;

            fn to_bytes(
                &self,
                builder: &mut ::nlink::netlink::MessageBuilder,
            ) -> ::core::result::Result<(), ::nlink::Error> {
                #(#emit_calls)*
                ::core::result::Result::Ok(())
            }

            fn from_bytes(
                __payload: &[u8],
            ) -> ::core::result::Result<Self, ::nlink::Error> {
                // Generated locals use double-underscore prefix so
                // they can't collide with user field names — e.g.
                // a field named `payload` would otherwise shadow
                // the function parameter and break the attr_iter
                // call below.
                #(#field_defaults)*
                for (__ty, __attr_payload)
                    in ::nlink::macros::__rt::attr_iter(__payload)
                {
                    match __ty {
                        #(#parse_arms,)*
                        _ => {} // unknown attr — forward-compat with newer kernels
                    }
                }
                ::core::result::Result::Ok(Self {
                    #(#field_inits,)*
                })
            }
        }
    })
}

// --------------------------------------------------------------
// Helpers
// --------------------------------------------------------------

fn parse_genl_message_attr(input: &DeriveInput) -> syn::Result<Expr> {
    let ml = find_meta_list(&input.attrs, "genl_message").ok_or_else(|| {
        syn::Error::new(
            input.ident.span(),
            "#[derive(GenlMessage)] requires #[genl_message(cmd = EXPR)] attribute; \
             EXPR can be an integer literal (`cmd = 2`) or a typed-enum variant cast \
             (`cmd = MyCmd::Get`)",
        )
    })?;
    let mut found_cmd: Option<Expr> = None;
    ml.parse_nested_meta(|meta| {
        if meta.path.is_ident("cmd") {
            let value = meta.value()?;
            let expr: Expr = value.parse()?;
            found_cmd = Some(expr);
            Ok(())
        } else {
            Err(meta.error(format!(
                "unknown genl_message key {:?}; expected `cmd`",
                meta.path
                    .get_ident()
                    .map(|i| i.to_string())
                    .unwrap_or_default()
            )))
        }
    })?;
    found_cmd.ok_or_else(|| {
        syn::Error::new_spanned(ml, "#[genl_message(...)] must specify `cmd = EXPR`")
    })
}

fn require_named_struct(data: &Data, span: Span) -> syn::Result<&syn::FieldsNamed> {
    match data {
        Data::Struct(s) => match &s.fields {
            Fields::Named(n) => Ok(n),
            Fields::Unnamed(_) => Err(syn::Error::new(
                span,
                "#[derive(GenlMessage)] requires a struct with named fields, not a \
                 tuple struct",
            )),
            Fields::Unit => Err(syn::Error::new(
                span,
                "#[derive(GenlMessage)] requires a struct with named fields, not a \
                 unit struct",
            )),
        },
        Data::Enum(_) => Err(syn::Error::new(
            span,
            "#[derive(GenlMessage)] is only valid on structs; use #[derive(GenlEnum)] \
             for value enums or #[derive(GenlCommand)] for command enums",
        )),
        Data::Union(_) => Err(syn::Error::new(
            span,
            "#[derive(GenlMessage)] is only valid on structs, not unions",
        )),
    }
}

#[derive(Debug, Clone)]
enum WireKind {
    U8,
    U16,
    U32,
    U64,
    I32,
    /// Plan 206 — kernel `s64`. Used by DPLL `phase_offset`
    /// (attoseconds × 1000); routinely exceeds `i32::MAX`.
    I64,
    Str,
    Bytes,
    /// A `#[derive(GenlEnum)]`-typed field. `type_path` is the
    /// fully-qualified field type (e.g. `DpllMode`); `repr` is the
    /// underlying wire width supplied via
    /// `#[genl_attr(MyAttr::Foo, repr = "u32")]`.
    Enum {
        type_path: Box<Type>,
        repr: ReprWidth,
    },
    /// A repeated `GenlEnum`-typed field — `Vec<MyEnum>`. The
    /// kernel emits the same attribute type once per element. On
    /// parse we accumulate into the Vec; on emit we write one
    /// attribute per element.
    RepeatedEnum {
        type_path: Box<Type>,
        repr: ReprWidth,
    },
    /// A bitflags-style newtype — the type exposes
    /// `.bits() -> Repr` and `Type::from_bits_retain(Repr) -> Self`
    /// (the standard `bitflags::Flags` shape from the `bitflags`
    /// crate). Emit writes `.bits()`; parse round-trips through
    /// `from_bits_retain` so unknown kernel-side bits are
    /// preserved verbatim instead of being dropped.
    Bitflags {
        type_path: Box<Type>,
        repr: ReprWidth,
    },
    /// A `#[derive(NetlinkAttrs)]`-typed nested attribute group.
    /// Emit wraps the field's `write_attrs` output in an
    /// `NLA_F_NESTED` attribute. Parse calls `T::read_attrs` on
    /// the nested payload. Must be wrapped in `Option<T>` because
    /// nested-group structs typically don't derive `Default`.
    Nested { type_path: Box<Type> },
    /// A repeated nested group — `Vec<T>` with `nested`. The kernel
    /// emits the same nest once per element (a YNL `multi-attr` nest:
    /// a DPLL pin's `parent-device`, one per device it is attached to).
    /// Parse pushes each occurrence; emit writes one nest per element.
    RepeatedNested { type_path: Box<Type> },
    Optional(Box<WireKind>),
}

/// Parsed contents of the field annotation. Three mutually-exclusive
/// field-kind hints: `repr = "..."` (GenlEnum-typed), `bitflags
/// = "..."` (bitflags newtype), or `nested` (NetlinkAttrs-typed
/// nested group). Supplying more than one on a single field is a
/// compile error.
struct GenlAttrArgs {
    attr_expr: Expr,
    /// `Some(width, kind)` if the field carries a width-marker
    /// hint (repr or bitflags). Mutually exclusive with `nested`.
    width: Option<(ReprWidth, WidthKind)>,
    /// True if the field annotation supplied the `nested` keyword.
    /// Mutually exclusive with `width`.
    nested: bool,
    /// Plan 226 (0.20.1) — the `sint` keyword. Marks an `i32` or
    /// `i64` field as variable-length signed integer per the
    /// kernel's `nla_put_sint` / `nla_get_sint` contract: 4 bytes
    /// when the value fits in s32, 8 bytes otherwise. Parses both
    /// widths cleanly instead of silently truncating the 8-byte
    /// case to the low 32 bits. Mutually exclusive with `repr` /
    /// `bitflags` / `nested`.
    sint: bool,
    /// The `be` keyword (#996): the attribute is in network byte order.
    /// For `u16` / `u32` / `u64` and for `repr` / `bitflags` fields of
    /// 16 or 32 bits; not with `nested` or `sint`.
    be: bool,
    /// The `required` keyword (#996): `from_bytes` fails when the
    /// attribute is absent. Not on an `Option` or a repeated field.
    required: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WidthKind {
    /// `repr = "..."` — GenlEnum-typed field.
    Enum,
    /// `bitflags = "..."` — bitflags-newtype field.
    Bitflags,
}

impl Parse for GenlAttrArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let attr_expr: Expr = input.parse()?;
        let mut width: Option<(ReprWidth, WidthKind)> = None;
        let mut nested = false;
        let mut sint = false;
        let mut be: Option<Ident> = None;
        let mut required = false;
        while input.peek(Token![,]) {
            input.parse::<Token![,]>()?;
            if input.is_empty() {
                break;
            }
            let ident: Ident = input.parse()?;
            let key = ident.to_string();
            match key.as_str() {
                "repr" | "bitflags" => {
                    if width.is_some() || nested || sint {
                        return Err(syn::Error::new(
                            ident.span(),
                            "#[genl_attr] accepts at most one of `repr` / \
                             `bitflags` / `nested` / `sint` (mutually exclusive — \
                             pick the field-kind that matches your type)",
                        ));
                    }
                    input.parse::<Token![=]>()?;
                    let lit: LitStr = input.parse()?;
                    let w = ReprWidth::parse(&lit)?;
                    let kind = if key == "repr" {
                        WidthKind::Enum
                    } else {
                        WidthKind::Bitflags
                    };
                    width = Some((w, kind));
                }
                "nested" => {
                    if width.is_some() || nested || sint {
                        return Err(syn::Error::new(
                            ident.span(),
                            "#[genl_attr] accepts at most one of `repr` / \
                             `bitflags` / `nested` / `sint` (mutually exclusive — \
                             pick the field-kind that matches your type)",
                        ));
                    }
                    nested = true;
                }
                "sint" => {
                    if width.is_some() || nested || sint {
                        return Err(syn::Error::new(
                            ident.span(),
                            "#[genl_attr] accepts at most one of `repr` / \
                             `bitflags` / `nested` / `sint` (mutually exclusive — \
                             pick the field-kind that matches your type)",
                        ));
                    }
                    sint = true;
                }
                "be" => {
                    if be.is_some() {
                        return Err(syn::Error::new(ident.span(), "#[genl_attr] has `be` twice"));
                    }
                    be = Some(ident);
                }
                "required" => {
                    if required {
                        return Err(syn::Error::new(ident.span(), "#[genl_attr] has `required` twice"));
                    }
                    required = true;
                }
                other => {
                    return Err(syn::Error::new(
                        ident.span(),
                        format!(
                            "unknown #[genl_attr] key `{other}`; expected \
                             `repr = \"u8\"|\"u16\"|\"u32\"` (GenlEnum-typed), \
                             `bitflags = \"u8\"|\"u16\"|\"u32\"` (bitflags newtype), \
                             `nested` (NetlinkAttrs-typed nested group), \
                             `sint` (variable-length signed integer per kernel's \
                             `nla_put_sint`; Plan 226), `be` (network byte order) or \
                             `required` (an absent attribute is an error)"
                        ),
                    ))
                }
            }
        }
        if let Some(be) = &be
            && (nested || sint)
        {
            return Err(syn::Error::new(
                be.span(),
                "#[genl_attr(..., be)] is for an integer attribute: it cannot be \
                 combined with `nested` (a nest has no byte order) or `sint` \
                 (the kernel's variable-length integers are native-endian)",
            ));
        }
        Ok(Self { attr_expr, width, nested, sint, be: be.is_some(), required })
    }
}

impl WireKind {
    /// Token for the inner Rust type — e.g. `u32` or `String`.
    /// `Optional` returns the wrapped form `Option<T>`.
    fn type_token(&self) -> TokenStream2 {
        match self {
            Self::U8 => quote! { u8 },
            Self::U16 => quote! { u16 },
            Self::U32 => quote! { u32 },
            Self::U64 => quote! { u64 },
            Self::I32 => quote! { i32 },
            Self::I64 => quote! { i64 },
            Self::Str => quote! { ::std::string::String },
            Self::Bytes => quote! { ::std::vec::Vec<u8> },
            Self::Enum { type_path, .. } => quote! { #type_path },
            Self::RepeatedEnum { type_path, .. } => {
                quote! { ::std::vec::Vec<#type_path> }
            }
            Self::Bitflags { type_path, .. } => quote! { #type_path },
            Self::Nested { type_path } => quote! { #type_path },
            Self::RepeatedNested { type_path } => {
                quote! { ::std::vec::Vec<#type_path> }
            }
            Self::Optional(inner) => {
                let inner_ty = inner.type_token();
                quote! { ::core::option::Option<#inner_ty> }
            }
        }
    }

    /// The default-value expression used as the from_bytes seed
    /// before walking the attribute iterator.
    fn default_expr(&self) -> TokenStream2 {
        match self {
            Self::U8 | Self::U16 | Self::U32 | Self::U64 => quote! { 0 },
            Self::I32 => quote! { 0i32 },
            Self::I64 => quote! { 0i64 },
            Self::Str => quote! { ::std::string::String::new() },
            Self::Bytes => quote! { ::std::vec::Vec::new() },
            Self::Enum { .. } => {
                // Unreachable: classify_type rejects bare `MyEnum`
                // and requires `Option<MyEnum>`. The Enum default
                // therefore only ever appears wrapped inside
                // Optional, whose arm below returns None.
                quote! { unreachable!("bare-Enum WireKind reached default_expr") }
            }
            Self::RepeatedEnum { .. } | Self::RepeatedNested { .. } => {
                quote! { ::std::vec::Vec::new() }
            }
            Self::Bitflags { type_path, repr } => {
                // Default = empty / all-zero bits via from_bits_retain(0).
                // Sidesteps requiring `Default` on the user's type.
                let repr_ident = repr.ident();
                quote! { #type_path::from_bits_retain(0 as #repr_ident) }
            }
            Self::Nested { .. } => {
                // Unreachable: classify_type_inner requires Nested
                // fields to be wrapped in `Option<T>`.
                quote! { unreachable!("bare-Nested WireKind reached default_expr") }
            }
            Self::Optional(_) => quote! { ::core::option::Option::None },
        }
    }

    /// The `__rt::parse_*_attr` function for this kind; with `be`, the
    /// one that reads network byte order (#996).
    fn parse_fn(&self, be: bool) -> TokenStream2 {
        match self {
            Self::U8 => quote! { ::nlink::macros::__rt::parse_u8_attr },
            Self::U16 if be => quote! { ::nlink::macros::__rt::parse_u16_be_attr },
            Self::U32 if be => quote! { ::nlink::macros::__rt::parse_u32_be_attr },
            Self::U64 if be => quote! { ::nlink::macros::__rt::parse_u64_be_attr },
            Self::U16 => quote! { ::nlink::macros::__rt::parse_u16_attr },
            Self::U32 => quote! { ::nlink::macros::__rt::parse_u32_attr },
            Self::U64 => quote! { ::nlink::macros::__rt::parse_u64_attr },
            Self::I32 => quote! { ::nlink::macros::__rt::parse_i32_attr },
            Self::I64 => quote! { ::nlink::macros::__rt::parse_i64_attr },
            Self::Str => quote! { ::nlink::macros::__rt::parse_str_attr },
            Self::Bytes => quote! { ::nlink::macros::__rt::parse_bytes_attr },
            Self::Enum { repr, .. }
            | Self::RepeatedEnum { repr, .. }
            | Self::Bitflags { repr, .. } => {
                // Use the repr's underlying parse helper. The
                // outer parse_arm handles the TryFrom / from_bits
                // conversion.
                let fn_ident = rt_fn("parse", &repr.ident(), be);
                quote! { ::nlink::macros::__rt::#fn_ident }
            }
            Self::Nested { .. } => {
                // Nested has no scalar parse helper — the outer
                // parse_arm dispatches directly through
                // `T::read_attrs`. Defensive placeholder.
                quote! { compile_error!("internal: Nested in parse_fn") }
            }
            Self::RepeatedNested { .. } => {
                // As for Nested: parse_arm calls `T::read_attrs`.
                quote! { compile_error!("internal: RepeatedNested in parse_fn") }
            }
            Self::Optional(inner) => inner.parse_fn(be),
        }
    }

    /// Generate the emit call for a non-Option field.
    /// `self_expr` is the borrowed field value
    /// (e.g. `&self.label` for String/Bytes, `self.id` for ints).
    fn emit_call_inner(
        &self,
        builder: &TokenStream2,
        attr_expr: &Expr,
        value_expr: &TokenStream2,
        be: bool,
    ) -> TokenStream2 {
        match self {
            Self::U16 | Self::U32 | Self::U64 if be => {
                let fn_ident = rt_fn("emit", &self.type_token(), be);
                quote! {
                    ::nlink::macros::__rt::#fn_ident(#builder, (#attr_expr) as u16, #value_expr);
                }
            }
            Self::U8 => quote! {
                ::nlink::macros::__rt::emit_u8_attr(#builder, (#attr_expr) as u16, #value_expr);
            },
            Self::U16 => quote! {
                ::nlink::macros::__rt::emit_u16_attr(#builder, (#attr_expr) as u16, #value_expr);
            },
            Self::U32 => quote! {
                ::nlink::macros::__rt::emit_u32_attr(#builder, (#attr_expr) as u16, #value_expr);
            },
            Self::U64 => quote! {
                ::nlink::macros::__rt::emit_u64_attr(#builder, (#attr_expr) as u16, #value_expr);
            },
            Self::I32 => quote! {
                ::nlink::macros::__rt::emit_i32_attr(#builder, (#attr_expr) as u16, #value_expr);
            },
            Self::I64 => quote! {
                ::nlink::macros::__rt::emit_i64_attr(#builder, (#attr_expr) as u16, #value_expr);
            },
            Self::Str => quote! {
                ::nlink::macros::__rt::emit_str_attr(#builder, (#attr_expr) as u16, #value_expr);
            },
            Self::Bytes => quote! {
                ::nlink::macros::__rt::emit_bytes_attr(#builder, (#attr_expr) as u16, #value_expr);
            },
            Self::Enum { repr, .. } => {
                // Route through the repr's emit helper. The
                // GenlEnum derive ships `From<MyEnum> for Repr`
                // so `Repr::from(value)` converts losslessly.
                let ident = repr.ident();
                let fn_ident = rt_fn("emit", &ident, be);
                quote! {
                    ::nlink::macros::__rt::#fn_ident(
                        #builder,
                        (#attr_expr) as u16,
                        <#ident as ::core::convert::From<_>>::from(#value_expr),
                    );
                }
            }
            Self::RepeatedEnum { .. } => {
                // RepeatedEnum is handled at the FieldSpec::emit_call
                // level (loop over Vec elements); emit_call_inner is
                // never called for this variant. Defensive arm in
                // case a future refactor routes it here.
                quote! { compile_error!("internal: RepeatedEnum in emit_call_inner") }
            }
            Self::RepeatedNested { .. } => {
                // Likewise handled by FieldSpec::emit_call's loop.
                quote! { compile_error!("internal: RepeatedNested in emit_call_inner") }
            }
            Self::Bitflags { repr, .. } => {
                // Write field.bits() directly — bitflags' `.bits()`
                // returns the underlying repr type.
                let fn_ident = rt_fn("emit", &repr.ident(), be);
                quote! {
                    ::nlink::macros::__rt::#fn_ident(
                        #builder,
                        (#attr_expr) as u16,
                        #value_expr.bits(),
                    );
                }
            }
            Self::Nested { .. } => {
                // Open a nested-attribute container, delegate the
                // body to the nested type's write_attrs, then close
                // it. NLA_F_NESTED = 0x8000.
                quote! {
                    {
                        let __nest = #builder.nest_start(((#attr_expr) as u16) | 0x8000u16);
                        ::nlink::macros::NetlinkAttrs::write_attrs(#value_expr, #builder)?;
                        #builder.nest_end(__nest);
                    }
                }
            }
            Self::Optional(_) => {
                // Optional should never call emit_call_inner directly —
                // its outer emit_call handles the if-let-Some wrapping.
                quote! { compile_error!("internal: Optional in emit_call_inner") }
            }
        }
    }

    /// Whether the emit call takes `&` or moves: ints + enums copy,
    /// strings/bytes/nested-groups need `&` (write_attrs takes &self).
    fn needs_reference_on_emit(&self) -> bool {
        matches!(self, Self::Str | Self::Bytes | Self::Nested { .. })
    }
}

/// `__rt::{emit,parse}_<width>[_be]_attr`, for a width given as its type
/// token (`u16`).
fn rt_fn(what: &str, width: &dyn quote::ToTokens, be: bool) -> Ident {
    let width = width.to_token_stream().to_string();
    let order = if be { "_be" } else { "" };
    Ident::new(&format!("{what}_{width}{order}_attr"), Span::call_site())
}

pub(crate) struct FieldSpec {
    pub(crate) ident: Ident,
    pub(crate) attr_expr: Expr,
    kind: WireKind,
    /// Plan 226 — true if the field carries `#[genl_attr(..., sint)]`.
    /// Forces parse/emit through the variable-length sint helpers.
    /// Only valid on `i32` / `Option<i32>` / `i64` / `Option<i64>`.
    sint: bool,
    /// `#[genl_attr(..., be)]`: network byte order (#996).
    be: bool,
    /// `#[genl_attr(..., required)]`: absent is an error (#996).
    required: bool,
}

impl FieldSpec {
    /// Plan 226 — when `sint` is set, returns the special-case codegen
    /// that bypasses the WireKind dispatch and routes through the
    /// `emit_sint_attr` / `parse_sint_attr_as_*` helpers. Returns
    /// `None` otherwise so the regular codegen path applies.
    fn sint_emit_call(&self) -> Option<TokenStream2> {
        if !self.sint {
            return None;
        }
        let ident = &self.ident;
        let attr = &self.attr_expr;
        Some(match &self.kind {
            WireKind::I32 => quote! {
                ::nlink::macros::__rt::emit_sint_attr(
                    builder,
                    (#attr) as u16,
                    self.#ident as i64,
                );
            },
            WireKind::I64 => quote! {
                ::nlink::macros::__rt::emit_sint_attr(
                    builder,
                    (#attr) as u16,
                    self.#ident,
                );
            },
            WireKind::Optional(inner) => match inner.as_ref() {
                WireKind::I32 => quote! {
                    if let ::core::option::Option::Some(v) = self.#ident {
                        ::nlink::macros::__rt::emit_sint_attr(
                            builder,
                            (#attr) as u16,
                            v as i64,
                        );
                    }
                },
                WireKind::I64 => quote! {
                    if let ::core::option::Option::Some(v) = self.#ident {
                        ::nlink::macros::__rt::emit_sint_attr(
                            builder,
                            (#attr) as u16,
                            v,
                        );
                    }
                },
                _ => quote! { compile_error!("internal: sint Optional inner not i32/i64") },
            },
            _ => quote! { compile_error!("internal: sint kind not i32/i64") },
        })
    }

    /// Plan 226 — sint parse-arm codegen. See `sint_emit_call`.
    fn sint_parse_arm(&self) -> Option<TokenStream2> {
        if !self.sint {
            return None;
        }
        let ident = &self.ident;
        let attr = &self.attr_expr;
        Some(match &self.kind {
            WireKind::I32 => quote! {
                __ty if __ty == (#attr) as u16 => {
                    #ident = ::nlink::macros::__rt::parse_sint_attr_as_i32(__attr_payload)?;
                }
            },
            WireKind::I64 => quote! {
                __ty if __ty == (#attr) as u16 => {
                    #ident = ::nlink::macros::__rt::parse_sint_attr_as_i64(__attr_payload)?;
                }
            },
            WireKind::Optional(inner) => match inner.as_ref() {
                WireKind::I32 => quote! {
                    __ty if __ty == (#attr) as u16 => {
                        // Plan 226 — accept 4- or 8-byte sint payloads.
                        // For overflow values (kernel emits 8 bytes that
                        // don't fit in i32), the parse fails outright via
                        // `?`. Until the i64 field widening lands in 0.21
                        // this surfaces the overflow rather than silently
                        // truncating it.
                        #ident = ::core::option::Option::Some(
                            ::nlink::macros::__rt::parse_sint_attr_as_i32(__attr_payload)?,
                        );
                    }
                },
                WireKind::I64 => quote! {
                    __ty if __ty == (#attr) as u16 => {
                        #ident = ::core::option::Option::Some(
                            ::nlink::macros::__rt::parse_sint_attr_as_i64(__attr_payload)?,
                        );
                    }
                },
                _ => quote! { compile_error!("internal: sint Optional inner not i32/i64") },
            },
            _ => quote! { compile_error!("internal: sint kind not i32/i64") },
        })
    }

    pub(crate) fn emit_call(&self) -> TokenStream2 {
        if let Some(sint) = self.sint_emit_call() {
            return sint;
        }
        let ident = &self.ident;
        let attr = &self.attr_expr;
        let builder = quote! { builder };
        match &self.kind {
            WireKind::Optional(inner) => {
                // Flags are written through `.bits()`, a method call, which
                // takes the reference as it is: `*v.bits()` dereferenced
                // the integer (#948).
                let value_expr = if inner.needs_reference_on_emit()
                    || matches!(inner.as_ref(), WireKind::Bitflags { .. })
                {
                    quote! { v }
                } else {
                    quote! { *v }
                };
                let inner_emit = inner.emit_call_inner(&builder, attr, &value_expr, self.be);
                quote! {
                    if let ::core::option::Option::Some(v) = self.#ident.as_ref() {
                        #inner_emit
                    }
                }
            }
            WireKind::RepeatedEnum { repr, .. } => {
                // Emit one attribute per Vec element. `*v` copies the
                // (Copy) enum value; From<MyEnum> for Repr converts.
                let ident_repr = repr.ident();
                let fn_ident = rt_fn("emit", &ident_repr, self.be);
                quote! {
                    for __v in self.#ident.iter() {
                        ::nlink::macros::__rt::#fn_ident(
                            #builder,
                            (#attr) as u16,
                            <#ident_repr as ::core::convert::From<_>>::from(*__v),
                        );
                    }
                }
            }
            WireKind::RepeatedNested { .. } => {
                // One nest per element. NLA_F_NESTED = 0x8000.
                quote! {
                    for __v in self.#ident.iter() {
                        let __nest = #builder.nest_start(((#attr) as u16) | 0x8000u16);
                        ::nlink::macros::NetlinkAttrs::write_attrs(__v, #builder)?;
                        #builder.nest_end(__nest);
                    }
                }
            }
            other => {
                let value_expr = if other.needs_reference_on_emit() {
                    quote! { &self.#ident }
                } else {
                    quote! { self.#ident }
                };
                other.emit_call_inner(&builder, attr, &value_expr, self.be)
            }
        }
    }

    pub(crate) fn field_default(&self) -> TokenStream2 {
        let ident = &self.ident;
        let ty = self.kind.type_token();
        if self.required {
            // No default: absent stays `None` until `field_init` asks.
            return quote! {
                let mut #ident: ::core::option::Option<#ty> = ::core::option::Option::None;
            };
        }
        let default = self.kind.default_expr();
        quote! { let mut #ident: #ty = #default; }
    }

    /// The field in the struct the parse returns: the local of the same
    /// name, or for a `required` field its value, or an error that names
    /// the struct and the field (#996).
    pub(crate) fn field_init(&self, struct_ident: &Ident) -> TokenStream2 {
        let ident = &self.ident;
        if !self.required {
            return quote! { #ident };
        }
        let what = format!("{struct_ident}: the required attribute `{ident}` is missing");
        quote! {
            #ident: #ident.ok_or_else(|| ::nlink::Error::invalid_message(#what))?
        }
    }

    /// The parse arm of a `required` field: the local is an `Option`, and
    /// a value that does not parse is an error, never "absent" (#996).
    fn required_parse_arm(&self) -> TokenStream2 {
        let ident = &self.ident;
        let attr = &self.attr_expr;
        let parse_fn = self.kind.parse_fn(self.be);
        let some = |value: TokenStream2| quote! { #ident = ::core::option::Option::Some(#value); };
        match &self.kind {
            WireKind::I32 if self.sint => {
                let set = some(quote! { ::nlink::macros::__rt::parse_sint_attr_as_i32(__attr_payload)? });
                quote! { __ty if __ty == (#attr) as u16 => { #set } }
            }
            WireKind::I64 if self.sint => {
                let set = some(quote! { ::nlink::macros::__rt::parse_sint_attr_as_i64(__attr_payload)? });
                quote! { __ty if __ty == (#attr) as u16 => { #set } }
            }
            WireKind::Enum { type_path, .. } => {
                let set = some(quote! {
                    <#type_path as ::core::convert::TryFrom<_>>::try_from(#parse_fn(__attr_payload)?)
                        .map_err(|e| ::nlink::Error::invalid_message(::std::format!("{e}")))?
                });
                quote! { __ty if __ty == (#attr) as u16 => { #set } }
            }
            WireKind::Bitflags { type_path, .. } => {
                let set = some(quote! { #type_path::from_bits_retain(#parse_fn(__attr_payload)?) });
                quote! { __ty if __ty == (#attr) as u16 => { #set } }
            }
            WireKind::Nested { type_path } => {
                let set = some(quote! {
                    <#type_path as ::nlink::macros::NetlinkAttrs>::read_attrs(__attr_payload)?
                });
                quote! { __ty if (__ty & !0x8000u16) == (#attr) as u16 => { #set } }
            }
            _ => {
                let set = some(quote! { #parse_fn(__attr_payload)? });
                quote! { __ty if __ty == (#attr) as u16 => { #set } }
            }
        }
    }

    pub(crate) fn parse_arm(&self) -> TokenStream2 {
        if self.required {
            return self.required_parse_arm();
        }
        if let Some(sint) = self.sint_parse_arm() {
            return sint;
        }
        let ident = &self.ident;
        let attr = &self.attr_expr;
        let parse_fn = self.kind.parse_fn(self.be);
        match &self.kind {
            WireKind::Optional(inner) => match inner.as_ref() {
                WireKind::Enum { type_path, .. } => quote! {
                    __ty if __ty == (#attr) as u16 => {
                        let __raw = #parse_fn(__attr_payload)?;
                        // A value newer than the enum reads as an absent
                        // attribute, not a failed message (#727).
                        #ident = <#type_path as ::core::convert::TryFrom<_>>::try_from(__raw).ok();
                    }
                },
                // The raw integer was assigned to the field (#948).
                WireKind::Bitflags { type_path, .. } => quote! {
                    __ty if __ty == (#attr) as u16 => {
                        let __raw = #parse_fn(__attr_payload)?;
                        #ident = ::core::option::Option::Some(#type_path::from_bits_retain(__raw));
                    }
                },
                WireKind::Nested { type_path } => quote! {
                    // The kernel may set NLA_F_NESTED in the attr
                    // type byte; mask it off when matching, then
                    // dispatch to the nested type's read_attrs over
                    // the inner payload.
                    __ty if (__ty & !0x8000u16) == (#attr) as u16 => {
                        let __inner = <#type_path as ::nlink::macros::NetlinkAttrs>::read_attrs(__attr_payload)?;
                        #ident = ::core::option::Option::Some(__inner);
                    }
                },
                _ => quote! {
                    __ty if __ty == (#attr) as u16 => {
                        #ident = ::core::option::Option::Some(#parse_fn(__attr_payload)?);
                    }
                },
            },
            WireKind::Enum { type_path, .. } => quote! {
                __ty if __ty == (#attr) as u16 => {
                    let __raw = #parse_fn(__attr_payload)?;
                    #ident = <#type_path as ::core::convert::TryFrom<_>>::try_from(__raw)
                        .map_err(|e| ::nlink::Error::invalid_message(
                            ::std::format!("{e}")
                        ))?;
                }
            },
            WireKind::RepeatedEnum { type_path, .. } => quote! {
                __ty if __ty == (#attr) as u16 => {
                    // Kernel may emit the same attr type repeatedly
                    // for list-valued fields. Push each occurrence; a
                    // value newer than the enum is skipped (#727).
                    let __raw = #parse_fn(__attr_payload)?;
                    if let ::core::result::Result::Ok(__decoded) =
                        <#type_path as ::core::convert::TryFrom<_>>::try_from(__raw)
                    {
                        #ident.push(__decoded);
                    }
                }
            },
            WireKind::RepeatedNested { type_path } => quote! {
                // The same nest once per element; NLA_F_NESTED masked
                // off as for a single nest.
                __ty if (__ty & !0x8000u16) == (#attr) as u16 => {
                    #ident.push(<#type_path as ::nlink::macros::NetlinkAttrs>::read_attrs(__attr_payload)?);
                }
            },
            WireKind::Bitflags { type_path, .. } => quote! {
                __ty if __ty == (#attr) as u16 => {
                    let __raw = #parse_fn(__attr_payload)?;
                    // from_bits_retain preserves unknown bits, so a
                    // newer kernel emitting flags this binary doesn't
                    // recognize round-trips correctly instead of
                    // silently dropping bits.
                    #ident = #type_path::from_bits_retain(__raw);
                }
            },
            _ => quote! {
                __ty if __ty == (#attr) as u16 => {
                    #ident = #parse_fn(__attr_payload)?;
                }
            },
        }
    }
}

pub(crate) fn parse_field(field: &Field) -> syn::Result<FieldSpec> {
    let ident = field
        .ident
        .clone()
        .ok_or_else(|| syn::Error::new_spanned(field, "field must have a name"))?;

    let ml = find_meta_list(&field.attrs, "genl_attr").ok_or_else(|| {
        syn::Error::new_spanned(
            field,
            format!(
                "field `{ident}` is missing #[genl_attr(EXPR)] — every field in a \
                 #[derive(GenlMessage)] struct must declare its attribute kind"
            ),
        )
    })?;

    // #[genl_attr(EXPR [, repr | bitflags | nested | sint ...])]
    let GenlAttrArgs {
        attr_expr,
        width,
        nested,
        sint,
        be,
        required,
    } = ml.parse_args()?;

    // A required field has no default to need, so an enum or a nested
    // group may be declared bare.
    let kind = classify_type_inner(&field.ty, width, nested, required)?;

    if required
        && matches!(
            &kind,
            WireKind::Optional(_) | WireKind::RepeatedEnum { .. } | WireKind::RepeatedNested { .. }
        )
    {
        return Err(syn::Error::new_spanned(
            &field.ty,
            "#[genl_attr(..., required)] is for a field that must be present: \
             declare it without `Option`, or drop `required`. A repeated \
             (`Vec`) field cannot be required",
        ));
    }

    if be {
        let scalar = match &kind {
            WireKind::Optional(inner) => inner.as_ref(),
            other => other,
        };
        let ok = match scalar {
            WireKind::U16 | WireKind::U32 | WireKind::U64 => true,
            WireKind::Enum { repr, .. }
            | WireKind::RepeatedEnum { repr, .. }
            | WireKind::Bitflags { repr, .. } => !matches!(repr, ReprWidth::U8),
            _ => false,
        };
        if !ok {
            return Err(syn::Error::new_spanned(
                &field.ty,
                "#[genl_attr(..., be)] requires a `u16`, `u32` or `u64` field \
                 (or an `Option` of one), or a `repr` / `bitflags` field of 16 \
                 or 32 bits: one byte, a string, bytes and signed integers have \
                 no big-endian form here",
            ));
        }
    }

    // Plan 226 — `sint` only makes sense on signed-integer fields.
    if sint {
        let ok = matches!(&kind, WireKind::I32 | WireKind::I64)
            || matches!(&kind, WireKind::Optional(inner)
                if matches!(inner.as_ref(), WireKind::I32 | WireKind::I64));
        if !ok {
            return Err(syn::Error::new_spanned(
                &field.ty,
                "#[genl_attr(..., sint)] requires field type `i32`, `Option<i32>`, \
                 `i64`, or `Option<i64>` — sint is the kernel's variable-length \
                 signed-integer wire format (4 bytes if it fits in s32, 8 bytes \
                 otherwise; see Plan 226)",
            ));
        }
    }

    Ok(FieldSpec {
        ident,
        attr_expr,
        kind,
        sint,
        be,
        required,
    })
}

/// `inside_option`: the type needs no default of its own — it is inside
/// an `Option`, or the field is `required`.
fn classify_type_inner(
    ty: &Type,
    width_hint: Option<(ReprWidth, WidthKind)>,
    nested: bool,
    inside_option: bool,
) -> syn::Result<WireKind> {
    let Type::Path(p) = ty else {
        return Err(syn::Error::new_spanned(
            ty,
            "unsupported field-type shape; expected a named type",
        ));
    };
    let last = p.path.segments.last().ok_or_else(|| {
        syn::Error::new_spanned(ty, "empty type path")
    })?;
    let name = last.ident.to_string();
    match name.as_str() {
        "u8" => Ok(WireKind::U8),
        "u16" => Ok(WireKind::U16),
        "u32" => Ok(WireKind::U32),
        "u64" => Ok(WireKind::U64),
        "i32" => Ok(WireKind::I32),
        "i64" => Ok(WireKind::I64),
        "String" => Ok(WireKind::Str),
        "Vec" => {
            // Vec<u8> = whole-payload byte string (the existing
            // single-attribute meaning).
            // Vec<MyEnum> + repr hint = repeated GenlEnum attr.
            // Other Vec<T> with a repr hint = compile error
            // pointing at the supported shapes.
            let inner = single_type_arg(last, ty)?;
            let inner_path = match inner {
                Type::Path(p) => p,
                _ => {
                    return Err(syn::Error::new_spanned(
                        inner,
                        "Vec inner type must be a path; only Vec<u8> and \
                         Vec<MyGenlEnum> are supported in #[derive(GenlMessage)]",
                    ))
                }
            };
            let inner_last = inner_path.path.segments.last().ok_or_else(|| {
                syn::Error::new_spanned(inner, "empty inner type path")
            })?;
            if inner_last.ident == "u8" {
                return Ok(WireKind::Bytes);
            }
            // Vec<MyAttrs> + `nested` = the same nest once per element.
            if nested {
                return Ok(WireKind::RepeatedNested {
                    type_path: Box::new(inner.clone()),
                });
            }
            if let Some((repr, WidthKind::Enum)) = width_hint {
                return Ok(WireKind::RepeatedEnum {
                    type_path: Box::new(inner.clone()),
                    repr,
                });
            }
            Err(syn::Error::new_spanned(
                inner,
                format!(
                    "Vec<{}> needs a `repr = \"u8\"|\"u16\"|\"u32\"` hint on its \
                     `#[genl_attr(...)]` annotation — `Vec<MyGenlEnum>` is the \
                     repeated-attribute shape; bare Vec<{}> without a hint is \
                     ambiguous (could mean Vec<u8> bytes, but it's not u8). \
                     Repeated-bitflags fields aren't currently supported.",
                    inner_last.ident, inner_last.ident
                ),
            ))
        }
        "Option" => {
            let inner = single_type_arg(last, ty)?;
            let inner_kind = classify_type_inner(
                inner,
                width_hint,
                nested,
                /* inside_option = */ true,
            )?;
            if matches!(inner_kind, WireKind::Optional(_)) {
                return Err(syn::Error::new_spanned(
                    ty,
                    "nested Option<Option<T>> is not supported in #[derive(GenlMessage)]",
                ));
            }
            Ok(WireKind::Optional(Box::new(inner_kind)))
        }
        _ => {
            // Unknown type: dispatch on the field's hint kind.
            //   `repr = "u32"`     → GenlEnum-typed (requires Option<>)
            //   `bitflags = "u32"` → bitflags newtype (no Option needed —
            //                        from_bits_retain(0) is the natural
            //                        empty value)
            //   `nested`           → NetlinkAttrs-typed group (requires
            //                        Option<>, same reason as repr).
            // Without any hint, error pointing the user at how to fix it.
            if nested {
                if !inside_option {
                    return Err(syn::Error::new_spanned(
                        ty,
                        format!(
                            "nested-group field `{name}` must be wrapped in \
                             `Option<{name}>` for #[derive(GenlMessage)]. \
                             Nested attribute groups have no sensible Default \
                             (the kernel either emits the block or doesn't); \
                             `None` is the natural missing-group state. Change \
                             the field to `Option<{name}>` and re-derive."
                        ),
                    ));
                }
                return Ok(WireKind::Nested {
                    type_path: Box::new(ty.clone()),
                });
            }
            match width_hint {
                Some((repr, WidthKind::Enum)) => {
                    if !inside_option {
                        return Err(syn::Error::new_spanned(
                            ty,
                            format!(
                                "GenlEnum-typed field `{name}` must be wrapped in \
                                 `Option<{name}>` for #[derive(GenlMessage)] (kernel \
                                 UAPI enums typically don't have a sensible Default; \
                                 missing-attr semantics map cleanly to None). Change \
                                 the field to `Option<{name}>` and re-derive. Wire \
                                 repr stays `repr = \"{}\"`.",
                                match repr {
                                    ReprWidth::U8 => "u8",
                                    ReprWidth::U16 => "u16",
                                    ReprWidth::U32 => "u32",
                                }
                            ),
                        ));
                    }
                    Ok(WireKind::Enum {
                        type_path: Box::new(ty.clone()),
                        repr,
                    })
                }
                Some((repr, WidthKind::Bitflags)) => {
                    // Bitflags newtypes are self-empty-able via
                    // from_bits_retain(0); no Option<> required.
                    // Allowed at both top-level and inside Option<>.
                    Ok(WireKind::Bitflags {
                        type_path: Box::new(ty.clone()),
                        repr,
                    })
                }
                None => Err(syn::Error::new_spanned(
                    ty,
                    format!(
                        "unsupported field type `{name}` in #[derive(GenlMessage)]. \
                         Supported: u8, u16, u32, u64, i32, String, Vec<u8>, Option<T>. \
                         For `#[derive(GenlEnum)]`-typed fields, wrap in `Option<T>` \
                         and add `repr = \"u8\"|\"u16\"|\"u32\"`. \
                         For bitflags newtypes (`.bits()` + `from_bits_retain`), \
                         add `bitflags = \"u8\"|\"u16\"|\"u32\"`. \
                         For `#[derive(NetlinkAttrs)]`-typed nested groups, wrap \
                         in `Option<T>` and add `nested`."
                    ),
                )),
            }
        }
    }
}

/// Extract the single type argument from a generic segment
/// (e.g. `Option<T>` → `T`, `Vec<u8>` → `u8`).
fn single_type_arg<'a>(
    seg: &'a syn::PathSegment,
    parent_ty: &Type,
) -> syn::Result<&'a Type> {
    let args = match &seg.arguments {
        PathArguments::AngleBracketed(a) => a,
        _ => {
            return Err(syn::Error::new_spanned(
                parent_ty,
                format!("`{}` must have a single type parameter", seg.ident),
            ))
        }
    };
    let _ = parent_ty.span();
    if args.args.len() != 1 {
        return Err(syn::Error::new_spanned(
            args,
            format!(
                "`{}` requires exactly one type parameter; found {}",
                seg.ident,
                args.args.len()
            ),
        ));
    }
    match &args.args[0] {
        GenericArgument::Type(t) => Ok(t),
        other => Err(syn::Error::new_spanned(
            other,
            format!("`{}` type parameter must be a type", seg.ident),
        )),
    }
}
