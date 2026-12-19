//! Where a node reports what happens. The library never writes to the
//! terminal itself: the program decides where the lines go.

use std::sync::Arc;

/// How much a line matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// What whoever runs the node wants to know: links, reachability, the
    /// port mapping, visitors.
    Info,
    /// Noise that helps finding a problem: failed handshakes, gossip and
    /// records refused. Anyone on the internet can cause these.
    Debug,
}

/// A destination for log lines. The default drops them.
#[derive(Clone, Default)]
pub struct Log(Option<Arc<Writer>>);

type Writer = dyn Fn(Level, &str) + Send + Sync;

impl Log {
    pub fn new(f: impl Fn(Level, &str) + Send + Sync + 'static) -> Log {
        Log(Some(Arc::new(f)))
    }

    pub fn write(&self, level: Level, msg: &str) {
        if let Some(f) = &self.0 {
            f(level, msg);
        }
    }
}

impl std::fmt::Debug for Log {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() { "Log" } else { "Log(none)" })
    }
}
