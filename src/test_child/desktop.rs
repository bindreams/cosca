//! A desktop made for a test. Only the input desktop is on the screen, so a window a process opens on
//! another desktop of this window station is not seen. The exception is a console that Windows hands to
//! a default terminal such as Windows Terminal, whose window is on the input desktop. `Command` has no show-state
//! setter, so a test that starts a `new_console()` child starts it on such a desktop, which hides the window only
//! where no default terminal takes it.

use std::ffi::c_void;

use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::GENERIC_ALL;
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, CreateDesktopW, SetThreadDesktop, DESKTOP_CONTROL_FLAGS, HDESK,
};

/// The handle is held as a number, so the guard can be shared with the thread that is assigned the desktop.
pub(crate) struct Desktop(isize);

impl Desktop {
    /// A fresh, empty desktop named `name` on this process's window station.
    pub(crate) fn create(name: &str) -> Desktop {
        let name = HSTRING::from(name);
        // SAFETY: a NUL-terminated name; no device, mode or security attributes. The handle is closed by `drop`.
        let desktop = unsafe {
            CreateDesktopW(
                &name,
                PCWSTR::null(),
                None,
                DESKTOP_CONTROL_FLAGS(0),
                GENERIC_ALL.0,
                None,
            )
        }
        .expect("create a desktop");
        Desktop(desktop.0 as isize)
    }

    fn handle(&self) -> HDESK {
        HDESK(self.0 as *mut c_void)
    }

    /// Makes the calling thread, which must own no window, run on this desktop.
    pub(crate) fn assign_to_this_thread(&self) {
        // SAFETY: the handle is live; the calling thread owns no window or hook.
        unsafe { SetThreadDesktop(self.handle()) }.expect("assign the desktop to a thread that owns no window");
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        // SAFETY: the handle `create` made, closed once.
        let closed = unsafe { CloseDesktop(self.handle()) };
        if !std::thread::panicking() {
            closed.expect("close the desktop");
        }
    }
}
