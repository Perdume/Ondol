//! What an app sees: a root of its own, put together from the packages that it uses.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::package::INFO;
use ondol_calls::{self as sys, BIND, PRIVATE, RDONLY, RECURSIVE, REMOUNT};
use crate::{DATA, Error, Res, STATE, STORE};

fn at<T>(path: &Path, r: io::Result<T>) -> Res<T> {
    r.map_err(|e| Error::from(format!("{}: {e}", path.display())))
}

fn mount(what: &Path, to: &Path, kind: &str, flags: std::ffi::c_ulong, data: &str) -> Res<()> {
    at(to, sys::do_mount(what, to, kind, flags, data))
}

/// Shows a file or a folder in a second place, where nobody can change it.
fn show(what: &Path, to: &Path) -> Res<()> {
    mount(what, to, "", BIND, "")?;
    mount(what, to, "", BIND | REMOUNT | RDONLY, "")
}

/// Puts the folder `path` of all `packages` into the one of the root. If only one package has it, it is shown
/// as a whole, unless it is at the top, where others may have something to add.
fn merge(root: &Path, packages: &[PathBuf], path: &Path) -> Res<()> {
    let mut names: BTreeMap<_, Vec<&PathBuf>> = BTreeMap::new();
    for p in packages {
        let dir = p.join(path);
        for e in at(&dir, fs::read_dir(&dir))? {
            names.entry(at(&dir, e)?.file_name()).or_default().push(p);
        }
    }
    let top = path.as_os_str().is_empty();
    for (name, who) in names.into_iter().filter(|n| !top || n.0 != INFO) {
        let path = path.join(name);
        let (from, to) = (who[0].join(&path), root.join(&path));
        let kind = at(&from, fs::symlink_metadata(&from))?.file_type();
        if kind.is_symlink() {
            at(&to, std::os::unix::fs::symlink(at(&from, fs::read_link(&from))?, &to))?;
        } else if kind.is_dir() {
            if !to.is_dir() {
                at(&to, fs::create_dir(&to))?;
            }
            if who.len() == 1 && !top {
                show(&from, &to)?;
            } else {
                let who: Vec<PathBuf> = who.into_iter().cloned().collect();
                merge(root, &who, &path)?;
            }
        } else {
            at(&to, fs::write(&to, ""))?;
            show(&from, &to)?;
        }
    }
    Ok(())
}

/// Makes the view of an app the root of this process, whose working directory is then the app's folder.
fn enter(app: &str, packages: &[String]) -> Res<()> {
    let (none, slash) = (Path::new("none"), Path::new("/"));
    let root = &Path::new(STATE).join(".root");
    at(slash, sys::own_mounts())?;
    mount(none, slash, "", RECURSIVE | PRIVATE, "")?;
    mount(none, root, "tmpfs", 0, "mode=755")?;
    let home = Path::new(DATA).join(app);
    let inside = |p: &Path| root.join(p.strip_prefix("/").unwrap_or(p));
    for d in ["/store", "/bin", "/etc", "/proc", "/sys", "/dev", "/tmp", "/root"].map(Path::new).into_iter().chain([&*home]) {
        at(d, fs::create_dir_all(inside(d)))?;
    }
    let packages: Vec<PathBuf> = packages.iter().map(|p| Path::new(STORE).join(p)).collect();
    for p in &packages {
        let to = inside(p);
        at(&to, fs::create_dir(&to))?;
        show(p, &to)?;
    }
    merge(root, &packages, Path::new(""))?;
    for f in ["/etc/passwd", "/etc/group", "/etc/hosts", "/etc/resolv.conf"].map(Path::new) {
        if f.exists() {
            let to = inside(f);
            at(&to, fs::write(&to, ""))?;
            show(f, &to)?;
        }
    }
    show(Path::new("/bin"), &root.join("bin"))?;
    for d in ["/proc", "/sys", "/dev"].map(Path::new) {
        mount(d, &inside(d), "", BIND | RECURSIVE, "")?;
    }
    mount(none, &root.join("tmp"), "tmpfs", 0, "mode=1777")?;
    mount(&home, &inside(&home), "", BIND, "")?;
    mount(none, root, "", REMOUNT | BIND | RDONLY, "")?;
    at(root, env::set_current_dir(root))?;
    at(root, sys::pivot_here())?;
    at(&home, env::set_current_dir(&home))
}

/// Runs a command as the app. Comes back only if that is not possible, with an exit status.
pub fn run(app: &str, packages: &[String], command: &[String]) -> Res<i32> {
    let keep = |name: &str, or: &str| format!("{name}={}", env::var(name).unwrap_or(or.into()));
    let env = [format!("HOME={DATA}/{app}"), "PATH=/usr/bin:/bin".into(), keep("LANG", "C"), keep("TERM", "dumb")];
    enter(app, packages)?;
    let name = &command[0];
    let places = if name.contains('/') { vec![name.clone()] } else { vec![format!("/usr/bin/{name}"), format!("/bin/{name}")] };
    let mut worst = io::Error::from(io::ErrorKind::NotFound);
    for p in &places {
        let e = sys::exec(p, command, &env);
        if e.kind() != io::ErrorKind::NotFound {
            worst = e;
            break;
        }
    }
    eprintln!("ondol-store: {name}: {worst}");
    Ok(if worst.kind() == io::ErrorKind::NotFound { 127 } else { 126 })
}
