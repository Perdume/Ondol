//! The folder that is all of Ondol. Only `data/` and `state/` in it are ever written to.

use std::path::{Path, PathBuf};

/// What is in it, by the names in there. Windows understands them as well.
pub const KERNEL: &str = "kernel/ondol.elf";
/// The disk with the system, which is only read.
pub const SYSTEM: &str = "data/base.img";

/// The disk of an instance.
pub fn disk(instance: &str) -> String {
    format!("data/{instance}.img")
}

#[derive(Clone)]
pub struct Folder {
    root: PathBuf,
}

impl Folder {
    /// The one that this program is in.
    pub fn here() -> Result<Folder, String> {
        let me = std::env::current_exe().and_then(|p| ondol_sys::canonical(&p)).map_err(|e| format!("실행 파일의 자리를 알 수 없습니다: {e}"))?;
        Ok(Folder { root: me.parent().unwrap_or(&me).into() })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
    /// Is there while the instance runs.
    pub fn state(&self, instance: &str) -> PathBuf {
        self.root.join("state").join(instance)
    }

    /// Files that have to be there and are not.
    pub fn missing(&self) -> Vec<String> {
        [KERNEL, SYSTEM].iter().map(|n| self.path(n)).filter(|p| !p.is_file()).map(|p| format!("{}이(가) 없습니다.", p.display())).collect()
    }
}
