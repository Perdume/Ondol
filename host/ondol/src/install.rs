//! `ondol install` and `ondol uninstall`, without the rights of an administrator.

use crate::folder::{Folder, SYSTEM};
use crate::say;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// What was made for the registration and was not there before, a path in each line. Kept in `state/`.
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
            to.canonicalize().map_err(bad(&to))?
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
    let mut folders: Vec<PathBuf> = vec![PathBuf::new()];
    while let Some(here) = folders.pop() {
        fs::create_dir_all(to.join(&here)).map_err(bad(&to.join(&here)))?;
        for e in from.join(&here).read_dir().map_err(bad(&from.join(&here)))? {
            let e = e.map_err(bad(from))?;
            let (name, kind) = (here.join(e.file_name()), e.file_type().map_err(bad(&e.path()))?);
            let its_own = here == Path::new("data") && name != Path::new(SYSTEM);
            if name == Path::new(STATE) {
                continue;
            } else if kind.is_dir() {
                folders.push(name);
            } else if kind.is_file() && !(its_own && to.join(&name).exists()) {
                copy_file(&e.path(), &to.join(&name))?;
            }
        }
    }
    Ok(())
}

/// Next to its place first, so that there never is a half of it.
fn copy_file(from: &Path, to: &Path) -> Result<(), String> {
    let mut new = to.as_os_str().to_owned();
    new.push(".new");
    let new = PathBuf::from(new);
    fs::copy(from, &new).and_then(|_| fs::rename(&new, to)).map_err(|e| {
        let _ = fs::remove_file(&new);
        bad(to)(e)
    })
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
