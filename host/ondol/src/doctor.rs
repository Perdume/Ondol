//! `ondol doctor`: how Ondol runs on this computer, and what is missing.

use crate::choice;
use crate::folder::Folder;
use crate::json::Json;
use crate::machine::{Accel, Engine};
use crate::qemu::Qemu;
use crate::say;

/// Gives the exit code.
pub fn doctor(folder: &Folder, json: bool) -> u8 {
    let mut problems = folder.missing();
    let choice = choice::choose(folder).map_err(|e| problems.push(e)).ok();
    let uses_qemu = choice.as_ref().is_some_and(|c| matches!(c.engine, Engine::Qemu(_)));
    let (accel, why) = choice.map(|c| (c.accel, c.why)).unzip();
    let fast = matches!(accel, Some(Accel::Kvm | Accel::Whpx));
    // It is of interest even if it is not used.
    let qemu = Qemu::find(folder);
    let version = qemu.as_ref().map(Qemu::version);
    if let (true, Some(Err(e))) = (uses_qemu, &version) {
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
    let (mem, cpus) = crate::machine::instance_resources(None, None, false);
    let ram = ondol_sys::total_memory_mib().map_or_else(|| "알 수 없음".into(), |m| format!("{m} MiB"));
    let profile = if crate::machine::is_low_spec() { "저사양 경량" } else { "기본" };
    say(&format!("자원: 호스트 CPU {}개, 메모리 {ram} → {profile} 설정 (기계당 CPU {cpus}개, 메모리 {mem} MiB)", crate::machine::host_cpus()));
    problems.iter().for_each(|p| say(&format!("문제: {p}")));
    if problems.is_empty() {
        say("빠진 것이 없습니다.");
    }
    code
}
