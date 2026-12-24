pub mod error;

mod bytes;
mod escape;
mod params;
mod pattern;
mod router;
mod sni;
mod tree;
mod vhost;

pub use params::{Params, ParamsIter};
pub use pattern::normalize_pattern;
pub use router::{Match, Router};
pub use vhost::VirtualHost;

/// Host of the routes that serve every host not listed by another route.
pub const ANY_HOST: &str = "*";

/// Hosts of a route that does not list any: the names of the local machine.
pub const LOCAL_HOSTS: [&str; 4] = ["localhost", "*.localhost", "127.0.0.1", "::1"];

#[cfg(test)]
mod tests;
