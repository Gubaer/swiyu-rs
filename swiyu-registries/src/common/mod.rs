//! Shared types used by every registry client in this crate.

mod auth;
mod error;
// Only the registry clients use it; without any of their features it would be dead code.
#[cfg(any(feature = "identifier", feature = "status", feature = "trust"))]
mod http;
#[cfg(any(feature = "identifier", feature = "trust"))]
mod page;

pub use auth::AccessToken;
pub use error::RegistryError;
#[cfg(any(feature = "identifier", feature = "status", feature = "trust"))]
pub use http::read_text;
#[cfg(any(feature = "identifier", feature = "status", feature = "trust"))]
pub(crate) use http::{default_http_client, ensure_success, read_json};
#[cfg(any(feature = "identifier", feature = "trust"))]
pub(crate) use page::{ListPage, fetch_all_pages};
