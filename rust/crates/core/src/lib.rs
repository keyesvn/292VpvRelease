//! Pure, OS-independent logic: share-link parsing, MIRAGE-X node links, sing-box
//! config building, split-tunnel rule synthesis. Everything here is unit-testable on
//! any host.

pub mod diag;
pub mod error;
pub mod mirage;
pub mod process;
pub mod share_link;
pub mod singbox;

pub use diag::{
    analyse, target_scope, Analysis, ClosedCause, DialCause, DialFailure, Endpoint, FailureReport,
    ProcessFailures, ProcessTraffic, TargetFailures, TargetScope,
};
pub use error::BuildError;
pub use mirage::{parse_mirage_link, CarrierMode, MirageLink};
pub use process::RunningProcess;
pub use share_link::{parse_share_link, Outbound};
pub use singbox::{build, BuildInput, MirageEndpoint, TunOptions};
