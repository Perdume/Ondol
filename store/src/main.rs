//! ondol-store: packages that lie in /store under the hash of what they are, and programs that see only those
//! that they use. docs/STORE.md says what it promises.

mod gzip;
mod package;
mod tar;
mod view;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ondol_calls as sys;
use package::Package;

const STORE: &str = "/store";
const DATA: &str = "/data/apps";
/// Which app uses which packages: a file for each app, with a line for each package. Names that begin with a
/// dot are no apps.
const STATE: &str = "/var/lib/ondol-store";

const USAGE: &str = "install APP PACKAGE --from DIR | remove APP | run APP [--] COMMAND... | list | refs | gc";

#[derive(Debug)]
pub struct Error(String);
pub type Res<T> = Result<T, Error>;

impl From<String> for Error {
    fn from(s: String) -> Error {
        Error(s)
    }
}

impl From<&str> for Error {
    fn from(s: &str) -> Error {
        Error(s.into())
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error(e.to_string())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn fail<T>(what: impl Into<Error>) -> Res<T> {
    Err(what.into())
}

/// Removes a folder and all that is in it, if it is there.
fn remove(path: &Path) -> Res<()> {
    match fs::remove_dir_all(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => fail(format!("{}: {e}", path.display())),
        _ => Ok(()),
    }
}

/// Makes sure that a change of names in a folder is on the disk.
fn settle(dir: &str) -> Res<()> {
    Ok(File::open(dir)?.sync_all()?)
}

fn check_name(app: &str) -> Res<&str> {
    let good = !app.is_empty() && !app.starts_with(['.', '-']) && !app.contains(['/', '\n']);
    if good { Ok(app) } else { fail(format!("{app:?} is no name for an app")) }
}

/// All apps, and the packages that they use.
fn apps() -> Res<BTreeMap<String, Vec<String>>> {
    let mut all = BTreeMap::new();
    for e in fs::read_dir(STATE)? {
        if let Ok(name) = e?.file_name().into_string()
            && !name.starts_with('.')
        {
            let text = fs::read_to_string(Path::new(STATE).join(&name))?;
            all.insert(name, text.lines().map(String::from).collect());
        }
    }
    Ok(all)
}

/// The package `main` and all that it needs, out of the packages in `folder`.
fn closure(main: &str, folder: &Path) -> Res<Vec<Package>> {
    let mut files: Vec<PathBuf> = fs::read_dir(folder)?.map(|e| Ok(e?.path())).collect::<Res<_>>()?;
    files.retain(|f| f.extension().is_some_and(|e| e == "apk"));
    files.sort();
    let (mut all, mut bad) = (Vec::new(), String::new());
    for f in &files {
        match Package::read(f) {
            Ok(p) => all.push(p),
            // It matters only if it is needed, which we cannot tell.
            Err(e) => bad += &format!(" ({}: {e})", f.display()),
        }
    }
    let mut chosen = BTreeSet::new();
    let mut todo = vec![main.to_string()];
    while let Some(need) = todo.pop() {
        // Paths are what the system has.
        if need.starts_with('/') || chosen.iter().any(|&i: &usize| all[i].gives.contains(&need)) {
            continue;
        }
        let by_name = all.iter().position(|p| p.name == need);
        let found = by_name.or_else(|| all.iter().position(|p| p.gives.contains(&need)));
        let i = found.ok_or_else(|| Error(format!("{need} is needed and not in {}{bad}", folder.display())))?;
        chosen.insert(i);
        todo.extend(all[i].needs.iter().cloned());
    }
    let mut n = 0;
    all.retain(|_| (chosen.contains(&n), n += 1).0);
    Ok(all)
}

fn install(app: &str, main: &str, folder: &Path) -> Res<()> {
    let chosen = closure(main, folder)?;
    let new = Path::new(STORE).join(".new");
    let mut names = BTreeSet::new();
    let mut made: Vec<PathBuf> = Vec::new();
    let mut each = || {
        for p in &chosen {
            let (name, data) = p.open()?;
            let place = Path::new(STORE).join(&name);
            names.insert(name);
            if place.exists() {
                continue;
            }
            // Under its own name it appears only when all of it is there, and on the disk.
            remove(&new)?;
            data.unpack(&new).map_err(|e| Error(format!("{}: {e}", p.name)))?;
            File::open(&new)?.sync_all()?;
            sys::sync();
            fs::rename(&new, &place)?;
            made.push(place);
        }
        settle(STORE)?;
        fs::create_dir_all(Path::new(DATA).join(app))?;
        let text: String = names.iter().map(|n| format!("{n}\n")).collect();
        let list = Path::new(STATE).join(".new");
        let mut f = File::create(&list)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        fs::rename(&list, Path::new(STATE).join(app))?;
        settle(STATE)
    };
    each().inspect_err(|_| {
        // Nobody uses these yet.
        made.iter().chain([&new]).for_each(|p| drop(remove(p)));
    })
}

/// Packages that nobody uses, and what an installation has left that did not come to its end.
fn collect() -> Res<()> {
    let used: BTreeSet<String> = apps()?.into_values().flatten().collect();
    for e in fs::read_dir(STORE)?.collect::<io::Result<Vec<_>>>()? {
        if !e.file_name().to_str().is_some_and(|n| used.contains(n)) {
            // Out of sight at once, so nobody sees half a package.
            let gone = Path::new(STORE).join(".old");
            remove(&gone)?;
            fs::rename(e.path(), &gone)?;
            remove(&gone)?;
        }
    }
    settle(STORE)
}

fn work(args: &[String]) -> Res<i32> {
    for d in [STORE, DATA, &format!("{STATE}/.root")] {
        fs::create_dir_all(d).map_err(|e| Error(format!("{d}: {e}")))?;
    }
    let args: Vec<&str> = args.iter().map(|a| &**a).collect();
    if let ["run", app, command @ ..] = &args[..] {
        let command: Vec<String> = command.strip_prefix(&["--"]).unwrap_or(command).iter().map(|a| a.to_string()).collect();
        let packages = apps()?.remove(check_name(app)?).ok_or(Error(format!("there is no app {app}")))?;
        if command.is_empty() {
            return fail("what shall the app run?");
        }
        return view::run(app, &packages, &command);
    }
    let lock = File::create(format!("{STATE}/.lock"))?;
    sys::lock(&lock)?;
    let mut out = String::new();
    match args[..] {
        ["install", app, main, "--from", folder] => install(check_name(app)?, main, Path::new(folder))?,
        ["remove", app] => {
            if !apps()?.contains_key(check_name(app)?) {
                return fail(format!("there is no app {app}"));
            }
            fs::remove_file(Path::new(STATE).join(app))?;
            settle(STATE)?;
            remove(&Path::new(DATA).join(app))?;
        }
        ["gc"] => collect()?,
        ["list"] => apps()?.keys().for_each(|a| out += &format!("{a}\n")),
        ["refs"] => {
            let users: Vec<String> = apps()?.into_values().flatten().collect();
            let mut names: Vec<_> = fs::read_dir(STORE)?.map(|e| Ok(e?.file_name())).collect::<Res<_>>()?;
            names.sort();
            for n in names.iter().filter_map(|n| n.to_str()).filter(|n| !n.starts_with('.')) {
                out += &format!("{} {n}\n", users.iter().filter(|u| *u == n).count());
            }
        }
        _ => return fail(USAGE),
    }
    io::stdout().write_all(out.as_bytes())?;
    Ok(0)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match work(&args) {
        Ok(status) => ExitCode::from(status as u8),
        Err(e) => {
            eprintln!("ondol-store: {e}");
            ExitCode::FAILURE
        }
    }
}
