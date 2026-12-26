//! Which engine runs the machines on this computer.

use crate::cell::{self, NotReady};
use crate::folder::Folder;
use crate::machine::{Accel, Engine};
use crate::qemu::{self, Qemu};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::Duration;

/// Whoever wants to choose by himself writes "qemu" or "builtin" into this variable.
pub const VARIABLE: &str = "ONDOL_ENGINE";
/// What came of the first machine that QEMU was to make here with the virtualization of the processor, in `state/`.
/// No instance can have this name.
const NOTE: &str = ".qemu";
const WORKS: &str = "ok";
/// With virtualization a machine is there in a fraction of a second.
const PATIENCE: Duration = Duration::from_secs(10);

pub struct Choice {
    pub engine: Engine,
    /// What makes the processors, and why it is not something else.
    pub accel: Accel,
    pub why: String,
}

/// QEMU is better only where it can use what the processor has for virtual machines. Without that, the engine that is
/// built in is faster, and it is always there.
pub fn choose(folder: &Folder) -> Result<Choice, String> {
    let (best, why) = qemu::accel();
    let builtin = |why: String| Choice { engine: Engine::Builtin, accel: Accel::Builtin, why };
    let translating = "내장 엔진으로 명령어를 번역해서 돕니다.";
    let alone = || {
        builtin(match best {
            Accel::Tcg => format!("{why} QEMU 없이 {translating}"),
            _ => format!("{translating} 이 컴퓨터의 가상화를 쓸 수 있으니 QEMU가 있으면 더 빨라집니다."),
        })
    };
    let with = |q| Choice { engine: Engine::Qemu(q), accel: best, why: why.clone() };
    let wish = std::env::var_os(VARIABLE).unwrap_or_default();
    match wish.to_str() {
        Some("builtin") => Ok(alone()),
        Some("qemu") => Qemu::find(folder).map(with).ok_or_else(|| qemu::HOW_TO_GET_IT.into()),
        Some("") if best == Accel::Tcg => Ok(alone()),
        Some("") => Ok(match Qemu::find(folder) {
            None => alone(),
            Some(q) => match works(folder, &q, best) {
                Ok(()) => with(q),
                Err(e) => builtin(format!("{translating} 가상화를 쓰는 QEMU({})로는 켜지지 않았습니다: {e}", q.path.display())),
            },
        }),
        _ => Err(format!("{VARIABLE}={}: qemu나 builtin이어야 합니다.", wish.to_string_lossy())),
    }
}

/// Does a machine come up with it? There are computers that say that they can, and then cannot. It is tried once, and
/// what came of it stays true for this QEMU on this computer.
fn works(folder: &Folder, q: &Qemu, accel: Accel) -> Result<(), String> {
    if !folder.missing().is_empty() {
        return Ok(()); // That is what is wrong, and somebody else says so.
    }
    let mut h = DefaultHasher::new();
    let about = q.path.metadata().ok();
    // The folder may be on a stick that goes from one computer to the next.
    (ondol_sys::computer(), accel.name(), &q.path, about.as_ref().map(|m| m.len()), about.and_then(|m| m.modified().ok())).hash(&mut h);
    let key = format!("{:016x} ", h.finish());
    let note = folder.state(NOTE);
    if let Some(known) = std::fs::read_to_string(&note).ok().as_ref().and_then(|t| t.strip_prefix(&key)) {
        return if known == WORKS { Ok(()) } else { Err(known.into()) };
    }
    let r = match cell::boot(folder, &Engine::Qemu(Qemu { path: q.path.clone() }), PATIENCE) {
        Ok(mut m) => {
            cell::burn(&mut m);
            Ok(())
        }
        Err(NotReady::Failed(why)) => Err(why),
        Err(NotReady::Strange(_)) => Err("알아들을 수 없는 말을 합니다.".into()),
    };
    // Without a note it is tried again the next time.
    let text = key + r.as_ref().map_or_else(|e| e.as_str(), |()| WORKS);
    let _ = std::fs::create_dir_all(folder.root().join("state")).and_then(|()| std::fs::write(&note, text));
    r
}

/// A machine has not come up. If it was QEMU's, it is tried once more before the next one.
pub fn doubt(folder: &Folder) {
    let _ = std::fs::remove_file(folder.state(NOTE));
}
