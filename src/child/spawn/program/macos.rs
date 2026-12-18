//! macOS: the exec of a [`Program`], and the attributes of a start-suspended one.

use std::io;

use super::Program;
use crate::error::Error;

impl Program {
    /// This program, stopped before its first instruction by its exec.
    #[allow(dead_code, reason = "its macOS caller is the start-suspended spawn's (#1095 C1a)")]
    pub(crate) fn start_suspended(self) -> Result<Program, Error> {
        Ok(Program {
            suspended: Some(SpawnAttributes::start_suspended().map_err(Error::Io)?),
            ..self
        })
    }

    /// The exec of this program, start-suspended or not: returns only if it failed, with its errno.
    ///
    /// # Safety
    ///
    /// Called only in the forked child: on success it replaces the image.
    #[allow(dead_code, reason = "its macOS caller is the start-suspended spawn's (#1095 C1a)")]
    pub(in crate::child::spawn) unsafe fn exec(&self) -> libc::c_int {
        // SAFETY: the caller's contract; the pointers are into this program's strings, made before the fork;
        // `argv` and `envp` are null-terminated. Then the calling thread's errno.
        unsafe {
            if let Some(attributes) = &self.suspended {
                return attributes.exec(self);
            }
            libc::execve(self.path, self.argv.as_ptr(), self.envp.as_ptr());
            *libc::__error()
        }
    }
}

/// A `posix_spawnattr_t` with `POSIX_SPAWN_SETEXEC | POSIX_SPAWN_START_SUSPENDED` and nothing else
/// set, destroyed on drop.
pub(in crate::child::spawn) struct SpawnAttributes(libc::posix_spawnattr_t);

// SAFETY: the object is written only by `start_suspended` and `drop`, which own it, and read only by
// a forked child, through its own copy of the memory.
unsafe impl Send for SpawnAttributes {}
// SAFETY: as for `Send`: nothing writes it through a shared reference.
unsafe impl Sync for SpawnAttributes {}

impl SpawnAttributes {
    pub(in crate::child::spawn) fn start_suspended() -> io::Result<SpawnAttributes> {
        let mut attributes: libc::posix_spawnattr_t = std::ptr::null_mut();
        // SAFETY: `attributes` is a valid place for the object's pointer.
        let errno = unsafe { libc::posix_spawnattr_init(&mut attributes) };
        if errno != 0 {
            return Err(io::Error::from_raw_os_error(errno));
        }
        // Destroyed from here on, if setting the flags fails too.
        let mut attributes = SpawnAttributes(attributes);
        let flags = libc::POSIX_SPAWN_SETEXEC | libc::POSIX_SPAWN_START_SUSPENDED;
        let flags = libc::c_short::try_from(flags).expect("the posix_spawn flags fit a short");
        // SAFETY: an initialised attributes object.
        let errno = unsafe { libc::posix_spawnattr_setflags(&mut attributes.0, flags) };
        if errno != 0 {
            return Err(io::Error::from_raw_os_error(errno));
        }
        Ok(attributes)
    }

    /// `posix_spawn` of `program` and these attributes: returns only if it failed, with its errno.
    ///
    /// It is safe between fork and exec. `posix_spawn` in `libsyscall/wrappers/spawn/posix_spawn.c`,
    /// xnu-12377.121.6, given attributes and no file actions, fills a descriptor on its stack from the
    /// attributes' fields and calls `__posix_spawn`: it takes no lock and allocates nothing. Its one
    /// hook, `posix_spawn_with_filter`, is "Always NULL on customer installs". The only allocation is
    /// `posix_spawnattr_init`'s, which [`start_suspended`](Self::start_suspended) makes before the
    /// fork.
    ///
    /// # Safety
    ///
    /// Called only in the forked child.
    pub(in crate::child::spawn) unsafe fn exec(&self, program: &Program) -> libc::c_int {
        // SAFETY: the pointers are into `program`'s strings and this object, all made before the
        // fork and alive for the call; `argv` and `envp` are null-terminated.
        unsafe {
            libc::posix_spawn(
                std::ptr::null_mut(),
                program.path,
                std::ptr::null(),
                &self.0,
                program.argv.as_ptr().cast(),
                program.envp.as_ptr().cast(),
            )
        }
    }
}

impl Drop for SpawnAttributes {
    fn drop(&mut self) {
        // SAFETY: an initialised attributes object, destroyed once.
        let errno = unsafe { libc::posix_spawnattr_destroy(&mut self.0) };
        debug_assert_eq!(errno, 0, "posix_spawnattr_destroy");
    }
}
