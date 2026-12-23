//! [`cosca::holders::of`] names a real process that uses a file.

#[cfg(target_os = "linux")]
#[path = "common/mod.rs"]
mod common;
#[cfg(target_os = "linux")]
#[path = "holders/real_holder.rs"]
mod real_holder;

#[path = "../src/test_harness.rs"]
mod test_harness;

fn main() {
    test_harness::run_suite()
}
