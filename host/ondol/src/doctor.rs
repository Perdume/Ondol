//! `ondol doctor`: how Ondol runs on this computer, and what is missing.

use crate::folder::Folder;
use crate::json::Json;
use crate::machine::{Accel, Engine};
use crate::qemu::Qemu;
use crate::say;

/// Gives the exit code.
pub fn doctor(folder: &Folder, json: bool) -> u8 {
    let mut problems = folder.missing();
    let engine = Engine::find(folder).map_err(|e| problems.push(e)).ok();
    let (accel, why) = engine.as_ref().map(Engine::accel).unzip();
    let fast = matches!(accel, Some(Accel::Kvm | Accel::Whpx));
    // It is of interest even if it is not used.
    let qemu = Qemu::find(folder);
    let version = qemu.as_ref().map(Qemu::version);
    if let (Some(Engine::Qemu(_)), Some(Err(e))) = (&engine, &version) {
        problems.push(e.clone());
    }
    let version = version.and_then(Result::ok);
    let code = !problems.is_empty() as u8;
    if json {
        let q = qemu.map(|q| Json::object([("path", q.path.display().to_string().into()), ("version", version.into())]));
        let j = Json::object([
            ("accel", accel.map(Accel::name).into()),
            ("mode", if fast { "fast" } else { "portable" }.into()),
            ("why", why.into()),
            ("qemu", q.unwrap_or(Json::Null)),
            ("problems", Json::List(problems.into_iter().map(Json::from).collect())),
        ]);
        println!("{j}");
        return code;
    }
    if let Some(why) = why {
        say(&format!("{}: {why}", if fast { "빠른 방식" } else { "어디서나 되는 방식" }));
    }
    if let Some(q) = &qemu {
        say(&format!("QEMU {}: {}", version.as_deref().unwrap_or("?"), q.path.display()));
    }
    problems.iter().for_each(|p| say(&format!("문제: {p}")));
    if problems.is_empty() {
        say("빠진 것이 없습니다.");
    }
    code
}
