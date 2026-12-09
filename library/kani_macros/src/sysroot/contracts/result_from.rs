// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Parsing and code generation for return pointer object constraints.

use proc_macro::TokenStream;
use proc_macro2::{Span, TokenStream as TokenStream2};
use quote::{format_ident, quote};
use syn::{
    Error, Expr, FnArg, Ident, Index, Pat, Signature, Stmt, Token, Type, TypePtr,
    parse::{Parse, ParseStream, Parser},
    punctuated::Punctuated,
    spanned::Spanned,
};

use super::{
    ContractMode, INTERNAL_RESULT_IDENT,
    helpers::{bracket_clause_expr, return_type_to_type},
    shared::split_for_remembers,
};

pub(super) struct ResultFrom {
    tuple: bool,
    fields: Vec<Field>,
}

struct Field {
    pointer: TypePtr,
    source: Option<Ident>,
}

struct Slot(Option<Ident>);

impl Parse for Slot {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        if input.peek(Token![_]) {
            input.parse::<Token![_]>()?;
            Ok(Self(None))
        } else if input.peek(Ident) {
            Ok(Self(Some(input.parse()?)))
        } else {
            Err(input.error("expected a parameter name or `_` in `result_from`"))
        }
    }
}

impl ResultFrom {
    pub(super) fn parse(attr: TokenStream, sig: &Signature) -> syn::Result<Self> {
        let slots =
            Punctuated::<Slot, Token![,]>::parse_terminated.parse(attr).map_err(reanchor_error)?;
        let return_type = return_type_to_type(&sig.output);
        let (tuple, types) = match ungroup(&return_type) {
            Type::Tuple(ty) if !ty.elems.is_empty() => (true, ty.elems.iter().collect::<Vec<_>>()),
            ty => (false, vec![ty]),
        };
        if slots.len() != types.len() {
            let message =
                format!("`result_from` expects {} slots for this return type", types.len());
            return Err(error_at(return_type.span(), message));
        }
        let fields = slots
            .into_iter()
            .zip(types)
            .map(|(Slot(source), ty)| {
                let Some(pointer) = explicit_pointer(ty) else {
                    return Err(error_at(
                        ty.span(),
                        "`result_from` requires a raw pointer or a tuple of raw pointers as the return type",
                    ));
                };
                if let Some(source) = &source
                    && !sig.inputs.iter().any(|arg| {
                        matches!(arg, FnArg::Typed(arg)
                            if matches!(arg.pat.as_ref(), Pat::Ident(binding)
                                if binding.ident == *source && binding.by_ref.is_none())
                            && explicit_pointer(&arg.ty).is_some()
                        )
                    })
                {
                    let message = format!(
                        "`result_from` candidate `{source}` must name a raw pointer parameter"
                    );
                    return Err(error_at(source.span(), message));
                }
                Ok(Field { pointer: pointer.clone(), source })
            })
            .collect::<syn::Result<_>>()?;
        Ok(Self { tuple, fields })
    }

    /// Compare each selected field with its argument's entry value on normal return.
    pub(super) fn assert_postcondition(
        &self,
        mut stmts: Vec<Stmt>,
        mode: ContractMode,
    ) -> TokenStream2 {
        let return_expr = stmts.pop();
        let (preconditions, body) = split_for_remembers(&stmts, mode);
        let result = Ident::new(INTERNAL_RESULT_IDENT, Span::call_site());
        let mut remember = TokenStream2::new();
        let mut asserts = TokenStream2::new();

        for (index, field) in self.fields.iter().enumerate() {
            let Some(source) = &field.source else { continue };
            let entry =
                format_ident!("__kani_result_from_source_{index}", span = Span::mixed_site());
            remember.extend(quote!(let #entry = #source;));
            let (field, label) = if self.tuple {
                let index = Index::from(index);
                (quote!(#result.#index), format!("result.{}", index.index))
            } else {
                (quote!(#result), "result".to_owned())
            };
            let predicate =
                bracket_clause_expr(quote!(kani::internal::same_object(#field, #entry)));
            let message = format!("result_from: {label} must have the same object as {source}");
            asserts.extend(quote!(kani::assert(#predicate, #message);));
        }
        quote!({
            #(#preconditions)*
            #remember
            #(#body)*
            #asserts
            #return_expr
        })
    }

    /// Generate a result initializer. The block distinguishes it from the default havoc
    /// during subsequent contract expansions, even when every slot is unrestricted.
    pub(super) fn generator(&self) -> Expr {
        let mut fields = self.fields.iter().map(|field| {
            let pointer = &field.pointer;
            let pointee = &pointer.elem;
            match &field.source {
                Some(source) => {
                    let value = quote!(kani::internal::raw_from::<#pointee, _>(#source));
                    if pointer.mutability.is_some() { quote!(#value.cast_mut()) } else { value }
                }
                // Keep the any_modifies call in the Replace closure so the compiler can
                // rewrite it to any_raw. The identity cast enforces a sized pointee.
                None => quote!(kani::any_modifies::<#pointer>().cast::<#pointee>()),
            }
        });
        if self.tuple {
            syn::parse_quote!({ (#(#fields,)*) })
        } else {
            let field = fields.next().unwrap();
            syn::parse_quote!({ #field })
        }
    }
}

fn error_at(span: Span, message: impl std::fmt::Display) -> Error {
    // Keep the diagnostic location without giving syn's compile_error path
    // the hygiene of tokens from a Rust 2015 crate.
    Error::new(Span::call_site().located_at(span), message)
}

fn reanchor_error(error: Error) -> Error {
    let mut errors = error.into_iter().map(|error| error_at(error.span(), error));
    let mut combined = errors.next().expect("syn::Error always contains an error");
    for error in errors {
        combined.combine(error);
    }
    combined
}

fn ungroup(ty: &Type) -> &Type {
    match ty {
        Type::Paren(inner) => ungroup(&inner.elem),
        Type::Group(inner) => ungroup(&inner.elem),
        _ => ty,
    }
}

fn explicit_pointer(ty: &Type) -> Option<&TypePtr> {
    match ungroup(ty) {
        Type::Ptr(pointer) => Some(pointer),
        _ => None,
    }
}
