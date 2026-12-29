use super::*;
use crate::lookup::env::env_of;

/// Mutants: the entries are sorted; a name is written once.
#[skuld::test]
fn a_block_holds_every_entry_in_order() {
    let env = env_of([("zz", "1"), ("=C:", r"C:\x"), ("Path", "a"), ("PATH", "b"), ("E", "")]);
    assert_eq!(
        String::from_utf16(&block_of(&env)).unwrap(),
        "zz=1\0=C:=C:\\x\0Path=a\0PATH=b\0E=\0\0"
    );
}

/// Mutant: an empty environment is a lone NUL.
#[skuld::test]
fn an_empty_block_is_a_double_nul() {
    assert_eq!(block_of(&Env::new()), [0, 0]);
}
