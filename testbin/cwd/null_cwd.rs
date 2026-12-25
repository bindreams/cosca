//! Spawns from a process cwd that inheriting it (a NULL `lpCurrentDirectory`) and passing its string do
//! not serve alike: one whose name is gone, and a verbatim one (M13). std passes `NULL` when no
//! `current_dir` is set; so does cosca, unless the program was read against that cwd.

use std::path::Path;

use crate::measure::{cosca_run, std_run, Render};
use crate::probe::{canonical, cosca_output, outcome, set_cwd, spawned, verbatim_of};

/// `gone-cwd <link> <image>`: enters the junction `<link>`, removes it, and spawns `<image>` from there by
/// each setter.
pub fn gone_cwd(link: &str, image: &str) {
    let image = Path::new(image);
    let name = image.file_name().expect("the image's name");
    let image_dir = image.parent().expect("the image's directory");
    outln!("set={}", outcome(&set_cwd(link.as_ref())));
    std::fs::remove_dir(link).expect("remove the junction");
    outln!("link_opens={}", Path::new(link).exists());
    let render = crate::probe::Render(vec![(link.to_owned(), "<link>")]);
    let row = |key: &str, set: &dyn Fn(&mut cosca::Command)| {
        let mut cmd = cosca::Command::new();
        set(&mut cmd);
        outln!("{key}={}", spawned(cosca_output(&mut cmd), "cwd=", &render));
    };
    row("argv", &|c| {
        c.args([image]);
    });
    row("executable", &|c| {
        c.executable(image).commandline("x");
    });
    row("raw_executable", &|c| {
        c.raw_executable(image).commandline("x");
    });
    row("bare", &|c| {
        c.args([name]).env("PATH", image_dir);
    });
    row("raw_relative", &|c| {
        c.raw_executable(Path::new(".").join(name)).commandline("x");
    });
    let on_other_drive = Path::new("Q:").join(name);
    row("raw_other_drive", &|c| {
        c.raw_executable(&on_other_drive).commandline("x").env("=Q:", image_dir);
    });
    row("argv_other_drive", &|c| {
        c.args([&on_other_drive]).env("=Q:", image_dir);
    });
    row("current_dir", &|c| {
        c.args([image]).current_dir(link);
    });
}

/// `verbatim-null <base> <image>`: enters `\\?\<d>` and spawns `<image>` from there.
pub fn verbatim_null(base: &str, image: &str) {
    let d = canonical(base).join("v13");
    std::fs::create_dir_all(&d).expect("create <d>");
    std::fs::write(d.join("marker-v13"), b"").expect("plant the marker");
    let vd = verbatim_of(&d);
    let set = set_cwd(&vd);
    println!("set={}", outcome(&set));
    if set.is_err() {
        return;
    }
    let render = Render(vec![
        (vd.to_string_lossy().into_owned(), "<vd>".to_owned()),
        (d.display().to_string(), "<d>".to_owned()),
    ]);
    let image = Path::new(image);
    let gcd = std::env::current_dir().expect("the verbatim cwd");
    println!("gcd={}", render.apply(&gcd.display().to_string()));
    let keys = &["cwd"];
    println!(
        "null_std={}",
        std_run(&mut std::process::Command::new(image), keys, &render)
    );
    let mut null_cosca = cosca::Command::new();
    null_cosca.arg(image);
    println!("null_cosca={}", cosca_run(&mut null_cosca, keys, &render));
    let mut unset_raw = cosca::Command::new();
    unset_raw.executable(image).commandline("x");
    println!("unset_raw={}", cosca_run(&mut unset_raw, keys, &render));
    let string_std = std_run(std::process::Command::new(image).current_dir(&gcd), keys, &render);
    println!("string_std={string_std}");
    let mut string_raw = cosca::Command::new();
    string_raw.executable(image).commandline("x").current_dir(&gcd);
    println!("string_raw={}", cosca_run(&mut string_raw, keys, &render));
}
