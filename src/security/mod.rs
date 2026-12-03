//! Security helpers shared by modules that call out to client-chosen URLs.

pub mod url_validator;

pub use url_validator::{
    HostResolver, StaticResolver, SystemResolver, UrlRejection, UrlSecurityValidator,
    ValidatedTarget,
};
