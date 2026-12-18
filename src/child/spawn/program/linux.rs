//! Linux: the exec of a [`Program`].

use super::Program;

impl Program {
    /// `execve` of this program: returns only if it failed, with its errno.
    ///
    /// # Safety
    ///
    /// Called only in the forked child: on success it replaces the image.
    pub(in crate::child::spawn) unsafe fn exec(&self) -> libc::c_int {
        // SAFETY: the pointers are into this program's strings, made before the fork; `argv` and `envp` are
        // null-terminated. Then the calling thread's errno.
        unsafe {
            libc::execve(self.path, self.argv.as_ptr(), self.envp.as_ptr());
            *libc::__errno_location()
        }
    }
}
