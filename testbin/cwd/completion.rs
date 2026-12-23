//! The probe modes that measure how Win32 completes a name against state other than a plain cwd:
//! a drive's own directory (`=X:`) and a verbatim UNC cwd.

use std::ffi::OsStr;
use std::path::Path;

#[path = "../../tests/common/subst.rs"]
mod subst;

pub(crate) use subst::{assert_undefined, Subst};

use crate::probe::{canonical, cosca_output, outcome, set_cwd, spawned, std_output, verbatim_of, Render};

/// `GetFullPathNameW` on `path`, reading this process's cwd and environment.
fn gfpn(path: &OsStr) -> String {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetFullPathNameW;
    let wide: Vec<u16> = path.encode_wide().chain([0]).collect();
    // SAFETY: `wide` is NUL-terminated; `buf` is a live buffer the call writes at most its length of.
    crate::measure::wide_string(|buf| unsafe { GetFullPathNameW(PCWSTR(wide.as_ptr()), Some(buf), None) })
        .unwrap_or_else(|code| format!("err={code}"))
}

/// Sets `=<drive>` in this process's environment, or removes it for `None`.
fn set_drive_dir(drive: &str, value: Option<&str>) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::System::Environment::SetEnvironmentVariableW;
    let name: Vec<u16> = OsStr::new(&format!("={drive}")).encode_wide().chain([0]).collect();
    let value: Option<Vec<u16>> = value.map(|v| OsStr::new(v).encode_wide().chain([0]).collect());
    let value = value.as_ref().map_or(PCWSTR::null(), |v| PCWSTR(v.as_ptr()));
    // SAFETY: `name` and `value` are NUL-terminated and outlive the call.
    unsafe { SetEnvironmentVariableW(PCWSTR(name.as_ptr()), value) }.map_err(|e| format!("{e}"))
}

/// `=<drive>`'s value in this process's environment, or `unset`.
fn drive_dir_value(drive: &str) -> String {
    std::env::vars_os()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(&format!("={drive}")))
        .map_or_else(|| "unset".to_owned(), |(_, v)| v.to_string_lossy().into_owned())
}

/// `drive-dir <base> <image-child>`: maps a free drive letter `X:` to `<d>` for the logon session
/// (system-affecting, so its test runs on CI only), holding `sub`,
/// `exists\sub` and the file `afile`, and runs from `<d>` on another drive. For each value of
/// `=X:`, set afresh before each route, it reports where cosca's raw backend runs a child given
/// `current_dir("X:sub")`, what `GetFullPathNameW` makes of `X:sub` and the value it leaves in
/// `=X:`, and where std runs the child.
pub fn drive_dir(base: &str, image: &str) {
    let d = canonical(base);
    for sub in ["sub", r"exists\sub"] {
        std::fs::create_dir_all(d.join(sub)).expect("create the drive's directories");
    }
    std::fs::write(d.join("afile"), b"x").expect("create <d>\\afile");
    let _subst = match Subst::map_free(&d) {
        Ok(s) => s,
        Err(e) => return outln!("subst=err {e}"),
    };
    let drive = _subst.drive().to_owned();
    outln!("cwd_set={}", outcome(&set_cwd(d.as_os_str())));
    let render = Render(vec![(drive.clone(), "X:"), (d.to_str().unwrap().to_owned(), "<d>")]);
    let other = format!(r"{}\exists", d.display());
    for (label, value) in [
        ("unset", None),
        ("exists", Some(format!(r"{drive}\exists"))),
        ("gone", Some(format!(r"{drive}\gone"))),
        ("file", Some(format!(r"{drive}\afile"))),
        ("drive_rel", Some(format!("{drive}exists"))),
        ("relative", Some("exists".to_owned())),
        ("rooted", Some(r"\exists".to_owned())),
        ("other_drive", Some(other.clone())),
    ] {
        let set = || set_drive_dir(&drive, value.as_deref()).expect("set =X:");
        let name = format!("{drive}sub");
        set();
        let mut raw = cosca::Command::new();
        raw.executable(image).commandline("x").current_dir(&name);
        outln!("cosca_{label}={}", spawned(cosca_output(&mut raw), "cwd=", &render));
        set();
        outln!("gfpn_{label}={}", render.apply(&gfpn(OsStr::new(&name))));
        outln!("after_{label}={}", render.apply(&drive_dir_value(&drive)));
        set();
        let std_run = std_output(std::process::Command::new(image).current_dir(&name));
        outln!("std_{label}={}", spawned(std_run, "cwd=", &render));
    }
}

/// `digit-drive <base> <image-child>`: maps the drive `1:` to `<d>` for the logon session
/// (system-affecting, so its test runs on CI only), holding `bin\tool.exe` and `work`. Enters
/// `\\?\1:\work` and reports the cwd held and the image a rooted `raw_executable()` loads there, then
/// the image it loads from `<d>` with that directory as `current_dir`.
pub fn digit_drive(base: &str, image: &str) {
    let d = canonical(base);
    for sub in ["bin", "work"] {
        std::fs::create_dir_all(d.join(sub)).expect("create the drive's directories");
    }
    std::fs::copy(image, d.join(r"bin\tool.exe")).expect("copy the image child");
    let render = Render(vec![(d.to_str().unwrap().to_owned(), "<d>")]);
    let mut subst = match Subst::new("1:", &d) {
        Ok(s) => s,
        Err(e) => return outln!("subst=err {e}"),
    };
    let work = r"\\?\1:\work";
    let written = std_output(&mut std::process::Command::new(r"\\?\1:\bin\tool.exe"));
    outln!("std_written={}", spawned(written, "image=", &render));
    let set = set_cwd(OsStr::new(work));
    outln!("set={}", outcome(&set));
    if set.is_ok() {
        outln!("cwd={}", std::env::current_dir().expect("the cwd just set").display());
        let mut rooted = cosca::Command::new();
        rooted.raw_executable(r"\bin\tool.exe").commandline("tool");
        outln!("raw_rooted={}", spawned(cosca_output(&mut rooted), "image=", &render));
    }
    set_cwd(d.as_os_str()).expect("leave the mapped drive");
    let mut rooted = cosca::Command::new();
    rooted
        .raw_executable(r"\bin\tool.exe")
        .commandline("tool")
        .current_dir(work);
    outln!(
        "raw_rooted_in_dir={}",
        spawned(cosca_output(&mut rooted), "image=", &render)
    );
    subst.remove().expect("remove the mapping of 1:");
}

/// Where cosca and std run a child given the rooted `current_dir(r"\x")` from this process's cwd.
pub fn rooted_cwd(image: &str, render: &Render) {
    let mut raw = cosca::Command::new();
    raw.executable(image).commandline("x").current_dir(r"\x");
    outln!("cosca_rooted_cwd={}", spawned(cosca_output(&mut raw), "cwd=", render));
    let std_run = std_output(std::process::Command::new(image).current_dir(r"\x"));
    outln!("std_rooted_cwd={}", spawned(std_run, "cwd=", render));
}

/// Enters `cwd`, a `\\.\` spelling of a directory, and reports the cwd this process then holds, what
/// `GetFullPathNameW` makes of a rooted name against it, and [`rooted_cwd`]'s rows there.
pub fn device_cwd(key: &str, cwd: &str, image: &str, render: &Render) {
    let set = set_cwd(OsStr::new(cwd));
    outln!("{key}_set={}", outcome(&set));
    if set.is_err() {
        return;
    }
    let held = std::env::current_dir().expect("the cwd just set");
    outln!("{key}_cwd={}", render.apply(&held.display().to_string()));
    outln!("{key}_gfpn_rooted={}", render.apply(&gfpn(OsStr::new(r"\t.exe"))));
    rooted_cwd(image, render);
}

/// `GetFullPathNameW` of a rooted name and of a `..` run one past the root, on this process's cwd,
/// `depth` components below its root.
pub fn past_the_root(depth: usize, render: &Render) {
    outln!("gfpn_rooted={}", render.apply(&gfpn(OsStr::new(r"\t.exe"))));
    let up = format!(r"{}t.exe", r"..\".repeat(depth + 1));
    outln!("gfpn_up_past_root={}", render.apply(&gfpn(OsStr::new(&up))));
}

/// `verbatim-unc <base> <image-child>`: reaches `<d>` through the `\\localhost\<drive>$` share,
/// so it needs that administrative share served and an administrator's elevated token to open it.
/// First, from a plain cwd, where cosca and std run a child given that directory as
/// `current_dir`, plainly and verbatim. Then it enters the verbatim spelling itself and reports what
/// `GetFullPathNameW` makes of a rooted name, of `..` runs reaching and passing the share, and of a
/// written verbatim `..`. Last it enters the `\\.\UNC\` spelling for [`device_cwd`]'s rows.
pub fn verbatim_unc(base: &str, image: &str) {
    let d = canonical(base).join("u");
    std::fs::create_dir_all(&d).expect("create <d>");
    let text = d.to_str().unwrap();
    let (drive, rest) = text.split_at(2);
    let letter = &drive[..1];
    let share = format!(r"\\localhost\{letter}$");
    let vshare = format!(r"\\?\UNC\localhost\{letter}$");
    let unc = format!("{share}{rest}");
    let vd = verbatim_of(Path::new(&format!(r"UNC\localhost\{letter}${rest}")));
    let vd = vd.to_str().unwrap().to_owned();
    let dot_unc = format!(r"\\.\UNC\localhost\{letter}${rest}");
    let vparent = vd[..vd.rfind('\\').unwrap()].to_owned();
    let render = Render(vec![
        (vd.clone(), "<vd>"),
        (vparent, "<vparent>"),
        (unc.clone(), "<unc>"),
        (vshare.clone(), "<vshare>"),
        (share.clone(), "<share>"),
        (dot_unc.clone(), "<dot_unc>"),
        (text.to_owned(), "<d>"),
    ]);
    for (key, dir) in [("unc", &unc), ("vunc", &vd)] {
        let mut raw = cosca::Command::new();
        raw.executable(image).commandline("x").current_dir(dir);
        outln!("cosca_{key}_cwd={}", spawned(cosca_output(&mut raw), "cwd=", &render));
        let std_run = std_output(std::process::Command::new(image).current_dir(dir));
        outln!("std_{key}_cwd={}", spawned(std_run, "cwd=", &render));
    }
    let set = set_cwd(OsStr::new(&vd));
    outln!("set={}", outcome(&set));
    if set.is_err() {
        return;
    }
    let depth = rest.split('\\').filter(|c| !c.is_empty()).count();
    let up = |n: usize| format!(r"{}t.exe", r"..\".repeat(n));
    rooted_cwd(image, &render);
    for (key, name) in [
        ("rooted", r"\t.exe".to_owned()),
        ("up_depth", up(depth)),
        ("up_depth_1", up(depth + 1)),
        ("up_depth_2", up(depth + 2)),
        ("written_up", format!(r"{vd}\..\t.exe")),
        ("written_past_share", format!(r"{vd}\{}", up(depth + 1))),
    ] {
        outln!("gfpn_{key}={}", render.apply(&gfpn(OsStr::new(&name))));
    }
    device_cwd("dot_unc", &dot_unc, image, &render);
}
