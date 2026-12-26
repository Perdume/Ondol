//! The functions, structures and numbers of Windows that Ondol uses, and nothing else.
//!
//! bindings.rs is generated from Microsoft's own description of Windows, so that no layout is typed by hand. After a
//! change of names.txt, on a computer that can reach crates.io, and outside of this repository, which downloads nothing:
//!
//!     here=$PWD/host/win32; cp -r $here/generate /tmp/; cd /tmp/generate
//!     cargo run -- $here/names.txt $here/src/bindings.rs
#![cfg(windows)]
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals, clashing_extern_declarations, clippy::all)]

/// Stands for the crate of that name: every function comes from the library that has it, by its name, and no import
/// library is needed.
mod windows_link {
    macro_rules! function {
        ($library:literal $abi:literal $($name:literal)? fn $($function:tt)*) => {
            #[link(name = $library, kind = "raw-dylib", modifiers = "+verbatim")]
            unsafe extern $abi {
                $(#[link_name = $name])?
                pub fn $($function)*;
            }
        };
    }
    pub(crate) use function as link;
}

include!("bindings.rs");
