//! The derive macros of the `fastatp` crate. Depend on `fastatp`, which
//! re-exports them beside the traits they implement and documents them
//! there (`fastatp::lexicon`).
//!
//! The macros decide nothing about validity. They read a type's fields
//! and write out its lexicon document and the moves between the type and
//! a record; whether a record is valid is the checker's answer, in the
//! core.

use proc_macro::TokenStream;
use proc_macro2::TokenStream as Tokens;
use quote::quote;
use syn::spanned::Spanned;
use syn::{Attribute, Data, DeriveInput, Error, Fields, GenericArgument, LitStr, Type};

/// A struct that is a record type. See `fastatp::lexicon`.
#[proc_macro_derive(Lexicon, attributes(lexicon))]
pub fn derive_lexicon(input: TokenStream) -> TokenStream {
    expand(input, record)
}

/// A struct that is an object inside a record. See `fastatp::lexicon`.
#[proc_macro_derive(LexiconObject, attributes(lexicon))]
pub fn derive_lexicon_object(input: TokenStream) -> TokenStream {
    expand(input, object)
}

/// An enum that is a union of record types. See `fastatp::lexicon`.
#[proc_macro_derive(LexiconUnion, attributes(lexicon))]
pub fn derive_lexicon_union(input: TokenStream) -> TokenStream {
    expand(input, union)
}

fn expand(input: TokenStream, derive: fn(&DeriveInput) -> syn::Result<Tokens>) -> TokenStream {
    let input = syn::parse_macro_input!(input as DeriveInput);
    let checked = if input.generics.params.is_empty() {
        derive(&input)
    } else {
        Err(Error::new(
            input.generics.span(),
            "a lexicon type cannot be generic: its document is one document",
        ))
    };
    checked.unwrap_or_else(Error::into_compile_error).into()
}

/// The doc comment of an item, as one line: a lexicon's `description`.
fn description(attrs: &[Attribute]) -> String {
    let mut words = Vec::new();
    for attr in attrs.iter().filter(|attr| attr.path().is_ident("doc")) {
        if let syn::Meta::NameValue(pair) = &attr.meta {
            if let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(text),
                ..
            }) = &pair.value
            {
                words.extend(text.value().split_whitespace().map(str::to_owned));
            }
        }
    }
    words.join(" ")
}

/// What `#[lexicon(...)]` says on a type.
#[derive(Default)]
struct OnType {
    nsid: Option<LitStr>,
    key: Option<LitStr>,
    name: Option<LitStr>,
    closed: bool,
}

/// Read a type's `#[lexicon(...)]`, which may say only the words in
/// `allowed`: a word that means nothing to this derive is a mistake, not
/// something to pass over.
fn on_type(attrs: &[Attribute], allowed: &[&str]) -> syn::Result<OnType> {
    let mut found = OnType::default();
    for attr in attrs.iter().filter(|attr| attr.path().is_ident("lexicon")) {
        attr.parse_nested_meta(|meta| {
            if !allowed.iter().any(|word| meta.path.is_ident(word)) {
                return Err(meta.error(format!("expected {}", allowed.join(" or "))));
            }
            if meta.path.is_ident("nsid") {
                found.nsid = Some(meta.value()?.parse()?);
            } else if meta.path.is_ident("key") {
                found.key = Some(meta.value()?.parse()?);
            } else if meta.path.is_ident("name") {
                found.name = Some(meta.value()?.parse()?);
            } else {
                found.closed = true;
            }
            Ok(())
        })?;
    }
    Ok(found)
}

/// The constraints a field may name, and the lexicon's word for each.
const INTEGER_LIMITS: [(&str, &str); 7] = [
    ("min_length", "minLength"),
    ("max_length", "maxLength"),
    ("min_graphemes", "minGraphemes"),
    ("max_graphemes", "maxGraphemes"),
    ("minimum", "minimum"),
    ("maximum", "maximum"),
    ("max_size", "maxSize"),
];
const LIST_LIMITS: [(&str, &str); 2] = [("known_values", "knownValues"), ("accept", "accept")];

/// One named field of a struct.
struct Field {
    ident: syn::Ident,
    /// Its name on the wire.
    name: String,
    /// The type a value of it has: the `T` of an `Option<T>`.
    ty: Type,
    optional: bool,
    description: String,
    limits: Vec<Tokens>,
    /// The lexicon's word for each limit, to check it applies to `ty`.
    limit_keys: Vec<&'static str>,
    /// The lexicon's word for each limit on the items of a `Vec`, to
    /// check it applies to the item type.
    item_keys: Vec<&'static str>,
}

/// `T` when the type is written `Vec<T>`.
fn inside_vec(ty: &Type) -> Option<&Type> {
    let Type::Path(path) = ty else { return None };
    let last = path.path.segments.last()?;
    if last.ident != "Vec" {
        return None;
    }
    let syn::PathArguments::AngleBracketed(args) = &last.arguments else {
        return None;
    };
    match args.args.first()? {
        GenericArgument::Type(inner) if args.args.len() == 1 => Some(inner),
        _ => None,
    }
}

/// Read one limit (`format = ..`, `max_length = ..`, `known_values(..)`
/// ...) into its tokens and its lexicon word. None when `word` names no
/// limit.
fn limit(
    word: &str,
    meta: &syn::meta::ParseNestedMeta,
) -> syn::Result<Option<(Tokens, &'static str)>> {
    if word == "format" {
        let format: LitStr = meta.value()?.parse()?;
        return Ok(Some((
            quote!(::fastatp::lexicon::__private::Limit::Str("format", #format)),
            "format",
        )));
    }
    if let Some((_, key)) = INTEGER_LIMITS.iter().find(|(w, _)| *w == word) {
        let n: syn::Expr = meta.value()?.parse()?;
        return Ok(Some((
            quote!(::fastatp::lexicon::__private::Limit::Int(#key, #n)),
            *key,
        )));
    }
    if let Some((_, key)) = LIST_LIMITS.iter().find(|(w, _)| *w == word) {
        let list;
        syn::parenthesized!(list in meta.input);
        let values = list.parse_terminated(|item| item.parse::<LitStr>(), syn::Token![,])?;
        let values = values.iter();
        return Ok(Some((
            quote!(::fastatp::lexicon::__private::Limit::Strs(#key, &[#(#values),*])),
            *key,
        )));
    }
    Ok(None)
}

/// `T` when the type is written `Option<T>`.
fn inside_option(ty: &Type) -> Option<&Type> {
    let Type::Path(path) = ty else { return None };
    let last = path.path.segments.last()?;
    if last.ident != "Option" {
        return None;
    }
    let syn::PathArguments::AngleBracketed(args) = &last.arguments else {
        return None;
    };
    match args.args.first()? {
        GenericArgument::Type(inner) if args.args.len() == 1 => Some(inner),
        _ => None,
    }
}

/// The struct's fields, and the one marked `#[lexicon(rest)]` if any: it
/// keeps every field of the object the struct does not name.
fn fields(input: &DeriveInput) -> syn::Result<(Vec<Field>, Option<syn::Ident>)> {
    let named = match &input.data {
        Data::Struct(data) => match &data.fields {
            Fields::Named(named) => &named.named,
            _ => {
                return Err(Error::new(
                    input.ident.span(),
                    "a lexicon object has named fields",
                ))
            }
        },
        _ => return Err(Error::new(input.ident.span(), "expected a struct")),
    };
    let mut found = Vec::new();
    let mut rest: Option<syn::Ident> = None;
    for field in named {
        let ident = field.ident.clone().expect("a named field");
        let mut name = ident.to_string().trim_start_matches("r#").to_owned();
        let mut renamed = false;
        let mut is_rest = false;
        let mut limits = Vec::new();
        let mut limit_keys = Vec::new();
        let mut item_limits = Vec::new();
        let mut item_keys = Vec::new();
        for attr in field.attrs.iter().filter(|a| a.path().is_ident("lexicon")) {
            attr.parse_nested_meta(|meta| {
                let word = meta.path.get_ident().map(ToString::to_string);
                let word = word.unwrap_or_default();
                if word == "rename" {
                    name = meta.value()?.parse::<LitStr>()?.value();
                    renamed = true;
                } else if word == "items" {
                    if inside_vec(inside_option(&field.ty).unwrap_or(&field.ty)).is_none() {
                        return Err(meta.error("items(..) is for the items of a Vec"));
                    }
                    meta.parse_nested_meta(|inner| {
                        let word = inner.path.get_ident().map(ToString::to_string);
                        match limit(&word.unwrap_or_default(), &inner)? {
                            Some((tokens, key)) => {
                                item_limits.push(tokens);
                                item_keys.push(key);
                                Ok(())
                            }
                            None => Err(inner.error(
                                "expected format, min_length, max_length, min_graphemes, \
                                 max_graphemes, known_values(..), minimum, maximum, max_size \
                                 or accept(..)",
                            )),
                        }
                    })?;
                } else if word == "rest" {
                    is_rest = true;
                } else if let Some((tokens, key)) = limit(&word, &meta)? {
                    limits.push(tokens);
                    limit_keys.push(key);
                } else {
                    return Err(meta.error(
                        "expected rename, format, min_length, max_length, min_graphemes, \
                         max_graphemes, known_values(..), minimum, maximum, max_size, \
                         accept(..), items(..) or rest",
                    ));
                }
                Ok(())
            })?;
        }
        if is_rest {
            if renamed || !limits.is_empty() || !item_limits.is_empty() {
                return Err(Error::new(
                    field.span(),
                    "#[lexicon(rest)] keeps the fields the struct does not name; \
                     it takes no name and no limits",
                ));
            }
            if rest.is_some() {
                return Err(Error::new(
                    field.span(),
                    "only one field can be #[lexicon(rest)]",
                ));
            }
            rest = Some(ident);
            continue;
        }
        if !item_limits.is_empty() {
            limits.push(quote!(::fastatp::lexicon::__private::Limit::Items(
                &[#(#item_limits),*]
            )));
        }
        let (ty, optional) = match inside_option(&field.ty) {
            Some(inner) => (inner.clone(), true),
            None => (field.ty.clone(), false),
        };
        if found.iter().any(|other: &Field| other.name == name) {
            return Err(Error::new(
                field.span(),
                format!("two fields are both named {name:?} on the wire"),
            ));
        }
        found.push(Field {
            ident,
            name,
            ty,
            optional,
            description: description(&field.attrs),
            limits,
            limit_keys,
            item_keys,
        });
    }
    Ok((found, rest))
}

/// The field list a document is built from.
fn specs(fields: &[Field]) -> Tokens {
    let specs = fields.iter().map(|field| {
        let (name, ty, description) = (&field.name, &field.ty, &field.description);
        let required = !field.optional;
        let limits = &field.limits;
        quote! {
            ::fastatp::lexicon::__private::FieldSpec {
                name: #name,
                required: #required,
                description: #description,
                limits: &[#(#limits),*],
                schema: <#ty as ::fastatp::lexicon::LexiconField>::schema,
            }
        }
    });
    quote!(&[#(#specs),*])
}

/// Each limit against the kind of field it is on, checked when the
/// program is compiled.
fn limit_checks(fields: &[Field]) -> Tokens {
    let checks = fields.iter().flat_map(|field| {
        let ty = &field.ty;
        field.limit_keys.iter().map(move |key| {
            quote! {
                const _: () = ::fastatp::lexicon::__private::limit_applies(
                    #key,
                    <#ty as ::fastatp::lexicon::LexiconField>::TYPE,
                );
            }
        })
    });
    // the items' limits against the item type: `items(..)` was refused
    // already on a field that is not a Vec
    let item_checks = fields.iter().flat_map(|field| {
        let item = inside_vec(&field.ty).cloned();
        field.item_keys.iter().filter_map(move |key| {
            let item = item.as_ref()?;
            Some(quote! {
                const _: () = ::fastatp::lexicon::__private::limit_applies(
                    #key,
                    <#item as ::fastatp::lexicon::LexiconField>::TYPE,
                );
            })
        })
    });
    quote!(#(#checks)* #(#item_checks)*)
}

/// A struct into and out of an object value.
fn moves(fields: &[Field], rest: Option<&syn::Ident>, type_name: Tokens) -> Tokens {
    let out = fields.iter().map(|field| {
        let (ident, name) = (&field.ident, &field.name);
        if field.optional {
            quote!((#name, self.#ident.as_ref().map(::fastatp::lexicon::LexiconField::to_field)))
        } else {
            quote!((#name, ::core::option::Option::Some(
                ::fastatp::lexicon::LexiconField::to_field(&self.#ident)
            )))
        }
    });
    let back = fields.iter().map(|field| {
        let (ident, name) = (&field.ident, &field.name);
        if field.optional {
            quote!(#ident: ::fastatp::lexicon::__private::take_optional(value, #name)?)
        } else {
            quote!(#ident: ::fastatp::lexicon::__private::take(value, #name)?)
        }
    });
    let named: Vec<&String> = fields.iter().map(|field| &field.name).collect();
    let (keep, take_rest) = match rest {
        Some(rest) => (
            quote!(::fastatp::lexicon::__private::with_rest(object, &self.#rest, &[#(#named),*])),
            quote!(#rest: ::fastatp::lexicon::__private::rest(value, &[#(#named),*]),),
        ),
        None => (quote!(object), quote!()),
    };
    quote! {
        fn to_field(&self) -> ::fastatp::dagcbor::Value {
            let object =
                ::fastatp::lexicon::__private::object_value(#type_name, ::std::vec![#(#out),*]);
            #keep
        }
        fn from_field(
            value: &::fastatp::dagcbor::Value,
        ) -> ::core::result::Result<Self, ::fastatp::lexicon::LexiconError> {
            ::core::result::Result::Ok(Self { #(#back,)* #take_rest })
        }
    }
}

fn record(input: &DeriveInput) -> syn::Result<Tokens> {
    let on = on_type(&input.attrs, &["nsid", "key"])?;
    let Some(nsid) = on.nsid else {
        return Err(Error::new(
            input.ident.span(),
            "a record type names its lexicon: #[lexicon(nsid = \"com.example.thing\")]. \
             For an object inside a record, derive LexiconObject",
        ));
    };
    let key = on.key.map_or_else(|| "tid".to_owned(), |key| key.value());
    let (fields, rest) = fields(input)?;
    let (ident, specs, description) = (&input.ident, specs(&fields), description(&input.attrs));
    let moves = moves(
        &fields,
        rest.as_ref(),
        quote!(::core::option::Option::Some(#nsid)),
    );
    let checks = limit_checks(&fields);
    Ok(quote! {
        #checks
        impl ::fastatp::lexicon::LexiconField for #ident {
            const TYPE: &'static str = "ref";
            fn schema(doc: &mut ::fastatp::lexicon::DocBuilder) -> ::fastatp::dagcbor::Value {
                doc.refer::<Self>()
            }
            #moves
        }
        impl ::fastatp::lexicon::Lexicon for #ident {
            const NSID: &'static str = #nsid;
            fn build_doc(doc: &mut ::fastatp::lexicon::DocBuilder) -> ::fastatp::dagcbor::Value {
                ::fastatp::lexicon::__private::record_doc(#nsid, #key, #description, #specs, doc)
            }
            fn catalog() -> &'static ::fastatp::lexicon::Catalog {
                static CATALOG: ::fastatp::lexicon::__private::OnceLock<::fastatp::lexicon::Catalog> =
                    ::fastatp::lexicon::__private::OnceLock::new();
                CATALOG.get_or_init(::fastatp::lexicon::__private::catalog::<Self>)
            }
        }
    })
}

fn object(input: &DeriveInput) -> syn::Result<Tokens> {
    if let Some(nsid) = on_type(&input.attrs, &["nsid", "name"])?.nsid {
        return Err(Error::new(
            nsid.span(),
            "an object has no NSID of its own; for a record type, derive Lexicon",
        ));
    }
    let on = on_type(&input.attrs, &["name"])?;
    // the definition's name: the type's, with a small first letter
    let (name, named_at) = match on.name {
        Some(name) => (name.value(), name.span()),
        None => {
            let ident = input.ident.to_string();
            let mut letters = ident.chars();
            let first = letters.next().map(|c| c.to_lowercase().to_string());
            let name = first.unwrap_or_default() + letters.as_str();
            (name, input.ident.span())
        }
    };
    if name == "main" {
        return Err(Error::new(
            named_at,
            "`main` is the record's own definition: give this object another name with \
             #[lexicon(name = \"...\")]",
        ));
    }
    let (fields, rest) = fields(input)?;
    let (ident, specs) = (&input.ident, specs(&fields));
    let moves = moves(&fields, rest.as_ref(), quote!(::core::option::Option::None));
    let checks = limit_checks(&fields);
    Ok(quote! {
        #checks
        impl ::fastatp::lexicon::LexiconField for #ident {
            const TYPE: &'static str = "ref";
            fn schema(doc: &mut ::fastatp::lexicon::DocBuilder) -> ::fastatp::dagcbor::Value {
                doc.define::<Self>(#name, |doc| ::fastatp::lexicon::__private::object(#specs, doc))
            }
            #moves
        }
    })
}

fn union(input: &DeriveInput) -> syn::Result<Tokens> {
    let on = on_type(&input.attrs, &["closed"])?;
    let Data::Enum(data) = &input.data else {
        return Err(Error::new(input.ident.span(), "a union is an enum"));
    };
    let ident = &input.ident;
    let (mut members, mut other) = (Vec::new(), None);
    for variant in &data.variants {
        let Fields::Unnamed(inner) = &variant.fields else {
            return Err(Error::new(
                variant.span(),
                "a union's variant holds one record type: `Note(Note)`",
            ));
        };
        if inner.unnamed.len() != 1 {
            return Err(Error::new(variant.span(), "a variant holds one type"));
        }
        let mut is_other = false;
        for attr in variant
            .attrs
            .iter()
            .filter(|a| a.path().is_ident("lexicon"))
        {
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("other") {
                    is_other = true;
                    Ok(())
                } else {
                    Err(meta.error("expected other"))
                }
            })?;
        }
        if is_other {
            other = Some(&variant.ident);
        } else {
            members.push((&variant.ident, &inner.unnamed[0].ty));
        }
    }
    let closed = on.closed;
    let unknown = match (closed, other) {
        (true, Some(extra)) => {
            return Err(Error::new(
                extra.span(),
                "a closed union takes only the types it names: it has no `other` variant",
            ))
        }
        (false, None) => {
            return Err(Error::new(
                ident.span(),
                "an open union can hold a type it does not know: give it a variant marked \
                 #[lexicon(other)] holding a Value, or mark the union #[lexicon(closed)]",
            ))
        }
        (true, None) => quote!(::fastatp::lexicon::__private::not_in_union(found)),
        (false, Some(extra)) => quote!(::core::result::Result::Ok(#ident::#extra(
            ::core::clone::Clone::clone(value)
        ))),
    };
    let types = members.iter().map(|(_, ty)| ty);
    let out = members.iter().map(|(variant, _)| {
        quote!(#ident::#variant(inner) => ::fastatp::lexicon::LexiconField::to_field(inner))
    });
    let out_other =
        other.map(|extra| quote!(#ident::#extra(inner) => ::core::clone::Clone::clone(inner)));
    let back = members.iter().map(|(variant, ty)| {
        quote! {
            if found == <#ty as ::fastatp::lexicon::Lexicon>::NSID {
                return <#ty as ::fastatp::lexicon::LexiconField>::from_field(value).map(#ident::#variant);
            }
        }
    });
    // no record type twice: the second variant could never be read back
    let mut distinct = Vec::new();
    for (i, (_, a)) in members.iter().enumerate() {
        for (_, b) in &members[i + 1..] {
            distinct.push(quote! {
                const _: () = ::fastatp::lexicon::__private::distinct_members(
                    <#a as ::fastatp::lexicon::Lexicon>::NSID,
                    <#b as ::fastatp::lexicon::Lexicon>::NSID,
                );
            });
        }
    }
    Ok(quote! {
        #(#distinct)*
        impl ::fastatp::lexicon::LexiconField for #ident {
            const TYPE: &'static str = "union";
            fn schema(doc: &mut ::fastatp::lexicon::DocBuilder) -> ::fastatp::dagcbor::Value {
                let refs = ::std::vec![#(<#types as ::fastatp::lexicon::LexiconField>::schema(doc)),*];
                ::fastatp::lexicon::__private::union(refs, #closed)
            }
            fn to_field(&self) -> ::fastatp::dagcbor::Value {
                match self {
                    #(#out,)*
                    #out_other
                }
            }
            fn from_field(
                value: &::fastatp::dagcbor::Value,
            ) -> ::core::result::Result<Self, ::fastatp::lexicon::LexiconError> {
                let found = ::fastatp::lexicon::__private::union_type(value)?;
                #(#back)*
                #unknown
            }
        }
    })
}
