//! What the macOS waits for a process's exit, and for a child's reap, are built from: `exit_events`
//! registers and reads the kqueue such a wait blocks on, and `tracer_watch` follows a child's tracers.
//! The kqueue primitives they arm and block on are [`crate::os_process::macos::kqueue`].

#[path = "macos/exit_events.rs"]
mod exit_events;
#[path = "macos/tracer_watch.rs"]
mod tracer_watch;
#[cfg(test)]
pub(crate) use exit_events::reap_registration;
pub(crate) use exit_events::{drain_exit_events, register_child, register_exit_events, register_signals};
pub(crate) use tracer_watch::{OnTracer, TracerWatch};
