//! `ondol doctor`: how Ondol runs on this computer, and what is missing.

use crate::folder::Folder;
use crate::json::Json;
use crate::machine::Accel;
use crate::qemu::{self, Qemu};
use crate::say;

/// Gives the exit code.
pub fn doctor(folder: &Folder, json: bool) -> u8 {
    let (accel, why) = qemu::accel();
    let fast = accel != Accel::Tcg;
    let mut problems = folder.missing();
    let qemu = Qemu::find(folder);
    let version = qemu.as_ref().and_then(|q| q.version().map_err(|e| problems.push(e)).ok());
    if qemu.is_none() {
        problems.push(qemu::HOW_TO_GET_IT.into());
    }
    let code = !problems.is_empty() as u8;
    if json {
        let q = qemu.map(|q| Json::object([("path", q.path.display().to_string().into()), ("version", version.into())]));
        let j = Json::object([
            ("accel", accel.name().into()),
            ("mode", if fast { "fast" } else { "portable" }.into()),
            ("why", why.into()),
            ("qemu", q.unwrap_or(Json::Null)),
            ("problems", Json::List(problems.into_iter().map(Json::from).collect())),
        ]);
        println!("{j}");
        return code;
    }
    say(&format!("{}: {why}", if fast { "빠른 방식" } else { "어디서나 되는 방식" }));
    if let Some(q) = &qemu {
        say(&format!("QEMU {}: {}", version.as_deref().unwrap_or("?"), q.path.display()));
    }
    problems.iter().for_each(|p| say(&format!("문제: {p}")));
    if problems.is_empty() {
        say("빠진 것이 없습니다.");
    }
    code
}
