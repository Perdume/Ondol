//! `ondol install` and `ondol uninstall`, without the rights of an administrator.

use crate::folder::{Folder, SYSTEM};
use crate::say;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

/// What was made for the registration and was not there before, one thing in each line. Kept in `state/`.
const RECORD: &str = "installed";
/// Never copied: they say what runs here, and what is registered.
const STATE: &str = "state";

fn bad(path: &Path) -> impl Fn(io::Error) -> String {
    move |e| format!("{}: {e}", path.display())
}

/// Registers the folder, or a copy of it that is made at `to`.
pub fn install(folder: &Folder, to: Option<&Path>) -> Result<(), String> {
    let target = os::Target::find()?;
    target.check(folder)?;
    let root = match to {
        None => folder.root().to_path_buf(),
        Some(to) => {
            let to = std::path::absolute(to).map_err(bad(to))?;
            copy_all(folder.root(), &to)?;
            ondol_sys::canonical(&to).map_err(bad(&to))?
        }
    };
    let made = target.register(&root)?;
    let record = root.join(STATE).join(RECORD);
    // The second time nothing is new, and the first record is still true.
    if !made.is_empty() || !record.exists() {
        fs::create_dir_all(root.join(STATE)).and_then(|()| fs::write(&record, made.join("\n"))).map_err(bad(&record))?;
    }
    say(&format!("{}을(를) 등록했습니다. {}", root.display(), target.hint()));
    Ok(())
}

pub fn uninstall(folder: &Folder) -> Result<(), String> {
    let record = folder.path(STATE).join(RECORD);
    let made = fs::read_to_string(&record).unwrap_or_default();
    if os::Target::find()?.unregister(folder.root(), &made.lines().collect::<Vec<_>>())? {
        say("등록을 되돌렸습니다. 자료는 그대로 있습니다.");
    } else {
        say("이 폴더는 등록되어 있지 않습니다.");
    }
    match fs::remove_file(&record) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(bad(&record)(e)),
        _ => Ok(()),
    }
}

fn copy_all(from: &Path, to: &Path) -> Result<(), String> {
    if to.starts_with(from) {
        return Err(format!("{}은(는) 이 폴더 안에 있습니다. 다른 자리를 적어 주세요.", to.display()));
    }
    // A copy that is there already gets the programs and the system, and keeps its own data.
    if to.exists() && !to.join(SYSTEM).exists() && to.read_dir().map_err(bad(to))?.next().is_some() {
        return Err(format!("{}에 다른 것이 있습니다.", to.display()));
    }
    // This comes first, so that a copy that was not finished is known by it.
    let system = to.join(SYSTEM);
    let above = system.parent().unwrap_or(to);
    fs::create_dir_all(above).map_err(bad(above))?;
    copy_file(&from.join(SYSTEM), &system, copy_whole)?;
    let mut folders: Vec<PathBuf> = vec![PathBuf::new()];
    while let Some(here) = folders.pop() {
        fs::create_dir_all(to.join(&here)).map_err(bad(&to.join(&here)))?;
        for e in from.join(&here).read_dir().map_err(bad(&from.join(&here)))? {
            let e = e.map_err(bad(from))?;
            let (name, kind) = (here.join(e.file_name()), e.file_type().map_err(bad(&e.path()))?);
            let its_own = here == Path::new("data");
            if name == Path::new(STATE) || name == Path::new(SYSTEM) {
                continue;
            } else if kind.is_dir() {
                folders.push(name);
            } else if kind.is_file() && !(its_own && to.join(&name).exists()) {
                copy_file(&e.path(), &to.join(&name), if its_own { copy_disk } else { copy_whole })?;
            }
        }
    }
    Ok(())
}

/// Next to its place first, so that there never is a half of it.
fn copy_file(from: &Path, to: &Path, copy: fn(&Path, &Path) -> io::Result<()>) -> Result<(), String> {
    let mut new = to.as_os_str().to_owned();
    new.push(".new");
    let new = PathBuf::from(new);
    copy(from, &new).and_then(|()| fs::rename(&new, to)).map_err(|e| {
        let _ = fs::remove_file(&new);
        bad(to)(e)
    })
}

fn copy_whole(from: &Path, to: &Path) -> io::Result<()> {
    fs::copy(from, to).map(drop)
}

/// The disk of an instance is mostly holes, and nothing but a machine that is off leaves it alone.
fn copy_disk(from: &Path, to: &Path) -> io::Result<()> {
    let from = File::open(from)?;
    if !ondol_sys::lock(&from)? {
        return Err(io::Error::other("이 자료를 쓰는 기계가 켜져 있습니다. `ondol down`으로 끈 뒤 다시 해 주세요."));
    }
    let to = File::create(to)?;
    ondol_sys::make_sparse(&to)?;
    ondol_image::instance::copy(&from, &ondol_sys::written(&from)?, &to)
}

#[cfg(unix)]
mod os {
    use super::*;

    /// A link in the folder where programs of a user are.
    pub struct Target {
        link: PathBuf,
    }

    impl Target {
        pub fn find() -> Result<Target, String> {
            let home = std::env::var_os("HOME").map(PathBuf::from).filter(|h| h.is_absolute()).ok_or("HOME이 없어서 등록할 자리를 알 수 없습니다.")?;
            Ok(Target { link: home.join(".local/bin/ondol") })
        }

        pub fn hint(&self) -> String {
            let there = self.link.parent();
            if std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|p| Some(&*p) == there)) {
                "새 터미널에서 `ondol`을 쓸 수 있습니다.".into()
            } else {
                format!("명령을 찾는 자리(PATH)에 {}이(가) 없으니 더해 주세요.", there.unwrap_or(Path::new("")).display())
            }
        }

        /// Is it a link to an Ondol, wherever that is? One that leads nowhere could be anybody's.
        fn is_ours(&self) -> bool {
            self.link.is_symlink() && self.link.canonicalize().is_ok_and(|p| p.parent().is_some_and(|p| p.join(SYSTEM).is_file()))
        }

        pub fn check(&self, _: &Folder) -> Result<(), String> {
            if self.link.symlink_metadata().is_ok() && !self.is_ours() {
                return Err(format!("{}에 다른 것이 있습니다. 건드리지 않았습니다.", self.link.display()));
            }
            Ok(())
        }

        /// Gives the folders that were made for it, the uppermost first.
        pub fn register(&self, root: &Path) -> Result<Vec<String>, String> {
            let there = self.link.parent().ok_or("등록할 자리가 없습니다.")?;
            let mut made: Vec<_> = there.ancestors().take_while(|p| !p.exists()).map(|p| p.to_string_lossy().into_owned()).collect();
            made.reverse();
            fs::create_dir_all(there).map_err(bad(there))?;
            if self.link.symlink_metadata().is_ok() {
                fs::remove_file(&self.link).map_err(bad(&self.link))?;
            }
            std::os::unix::fs::symlink(root.join("ondol"), &self.link).map_err(bad(&self.link))?;
            Ok(made)
        }

        /// False if it leads to somewhere else.
        pub fn unregister(&self, root: &Path, made: &[&str]) -> Result<bool, String> {
            if !self.link.is_symlink() || self.link.canonicalize().ok().as_deref().and_then(Path::parent) != Some(root) {
                return Ok(false);
            }
            fs::remove_file(&self.link).map_err(bad(&self.link))?;
            // Those that are still empty.
            made.iter().rev().take_while(|p| fs::remove_dir(p).is_ok()).count();
            Ok(true)
        }
    }
}

#[cfg(windows)]
mod os {
    use super::*;
    use crate::json::Json;
    use ondol_sys::UserPath;
    use std::ffi::OsStr;

    /// The longest value that the environment of a program can take.
    const LONGEST: usize = 32_760;
    /// Lines of the record that are no folders: what was added to the user's Path, and that there was none before.
    const ADDED: &str = "+";
    const FIRST: &str = "!";

    /// The user's Path, and the place from which Windows Terminal takes profiles of other programs.
    pub struct Target {
        fragment: PathBuf,
    }

    fn unreadable(e: io::Error) -> String {
        format!("사용자의 Path를 읽을 수 없습니다: {e}")
    }

    fn unwritable(e: io::Error) -> String {
        format!("사용자의 Path를 고칠 수 없습니다: {e}")
    }

    /// The folders in it. A semicolon between quotes belongs to a name.
    fn entries(path: &str) -> impl Iterator<Item = &str> {
        let mut quoted = false;
        path.split(move |c| {
            quoted ^= c == '"';
            c == ';' && !quoted
        })
    }

    /// Does it lead to this folder, however it is written?
    fn leads_to(entry: &str, folder: &str) -> bool {
        let plain = |s: &str| s.replace('"', "").trim().trim_end_matches('\\').to_lowercase();
        let whole = ondol_sys::expand(OsStr::new(entry)).ok().and_then(|e| e.into_string().ok());
        !entry.is_empty() && plain(whole.as_deref().unwrap_or(entry)) == plain(folder)
    }

    fn text(root: &Path) -> Result<&str, String> {
        let bad = || format!("폴더의 이름에 `;`, `%`, `\"`가 있거나 글자가 아닌 것이 있어서 Path에 넣을 수 없습니다: {}", root.display());
        root.to_str().filter(|s| !s.contains([';', '%', '"'])).ok_or_else(bad)
    }

    impl Target {
        pub fn find() -> Result<Target, String> {
            let base = ondol_sys::folder_for_programs().map_err(|e| format!("%LOCALAPPDATA%를 알 수 없습니다: {e}"))?;
            Ok(Target { fragment: base.join(r"Microsoft\Windows Terminal\Fragments\Ondol\ondol.json") })
        }

        pub fn hint(&self) -> String {
            "새로 여는 터미널에서 `ondol`을 쓸 수 있습니다. Windows Terminal의 새 탭 목록에는 다음에 켤 때 Ondol이 나옵니다.".into()
        }

        pub fn check(&self, _: &Folder) -> Result<(), String> {
            UserPath::read().map(drop).map_err(unreadable)
        }

        /// Gives what was added to the Path, and the folders that were made, the uppermost first.
        pub fn register(&self, root: &Path) -> Result<Vec<String>, String> {
            let folder = text(root)?;
            let mut made = Vec::new();
            let before = UserPath::read().map_err(unreadable)?;
            let path = before.as_ref().map_or("", |p| p.text.to_str().unwrap_or_default());
            if before.as_ref().is_some_and(|p| p.text.to_str().is_none()) {
                return Err("사용자의 Path에 글자가 아닌 것이 있어서 건드리지 않았습니다.".into());
            }
            if !entries(path).any(|e| leads_to(e, folder)) {
                // At the end, where it hides no other program.
                let added = format!("{}{folder}", if path.is_empty() || path.ends_with(';') { "" } else { ";" });
                let after = UserPath { text: format!("{path}{added}").into(), expands: before.as_ref().is_none_or(|p| p.expands) };
                if after.text.len() > LONGEST {
                    return Err("사용자의 Path가 너무 길어서 더할 수 없습니다.".into());
                }
                after.write().map_err(unwritable)?;
                UserPath::announce();
                made.extend(before.is_none().then(|| FIRST.into()));
                made.push(format!("{ADDED}{added}"));
            }
            let there = self.fragment.parent().unwrap_or(Path::new(""));
            let new: Vec<_> = there.ancestors().take_while(|p| !p.exists()).map(|p| p.to_string_lossy().into_owned()).collect();
            made.extend(new.into_iter().rev());
            let profile = Json::object([
                ("name", "Ondol".into()),
                ("commandline", format!("\"{folder}\\ondol.exe\" shell").into()),
                ("startingDirectory", "%USERPROFILE%".into()),
            ]);
            let json = Json::object([("profiles", Json::List(vec![profile]))]);
            fs::create_dir_all(there).and_then(|()| fs::write(&self.fragment, json.to_string())).map_err(bad(&self.fragment))?;
            Ok(made)
        }

        /// False if another folder is registered, or none.
        pub fn unregister(&self, root: &Path, made: &[&str]) -> Result<bool, String> {
            let folder = text(root)?;
            let before = UserPath::read().map_err(unreadable)?;
            let path = before.as_ref().and_then(|p| p.text.to_str()).unwrap_or_default();
            let registered = entries(path).any(|e| leads_to(e, folder));
            if registered {
                let added = made.iter().find_map(|m| m.strip_prefix(ADDED));
                // To the letter what it was, or, if somebody else has added something since, all but this folder.
                let rest = match added.and_then(|a| path.strip_suffix(a)) {
                    Some(rest) => rest.to_string(),
                    None => entries(path).filter(|e| !leads_to(e, folder)).collect::<Vec<_>>().join(";"),
                };
                if rest.is_empty() && made.contains(&FIRST) {
                    UserPath::remove().map_err(unwritable)?;
                } else {
                    UserPath { text: rest.into(), expands: before.as_ref().is_some_and(|p| p.expands) }.write().map_err(unwritable)?;
                }
                UserPath::announce();
            }
            // The profile may be that of another copy.
            let its_own = fs::read_to_string(&self.fragment).is_ok_and(|t| t.contains(&Json::from(format!("\"{folder}\\ondol.exe\" shell")).to_string()));
            if its_own {
                fs::remove_file(&self.fragment).map_err(bad(&self.fragment))?;
                // The folders that are still empty.
                let folders = made.iter().filter(|m| !m.starts_with(ADDED) && **m != FIRST);
                folders.rev().take_while(|p| fs::remove_dir(p).is_ok()).count();
            }
            Ok(registered || its_own)
        }
    }
}
