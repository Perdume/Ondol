//! `ondol quarantine`: a safe copy of a file that nobody trusts (docs/CONTRACT_V5.md, section 5).
//!
//! The file is opened in a machine of its own, which is killed afterwards. What comes back are pixels and a report, and
//! both are believed to come from an enemy: a byte that is not what it has to be ends it.

use crate::cell::{self, Cell, NotReady, Stop};
use crate::choice;
use crate::folder::Folder;
use crate::json::Json;
use crate::paper::{self, Paper, Sheet};
use crate::report::Report;
use crate::say;
use ondol_proto::quarantine::{Answer, Hint, Job, MOST_FILE, MOST_PIXELS, MOST_SIDE, Page, Status};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const MOST_PAGES: u32 = 500;
/// What files in an archive may unpack to, all those together that are to be shown.
const MOST_UNPACKED: u64 = 256 << 20;

/// Why there is no safe copy. The first three are what `reason` says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Why {
    TimeIsUp,
    Memory,
    /// Something that must not come out of a machine.
    Protocol,
    /// The machine has ended by itself.
    Crash,
}

impl Why {
    fn name(self) -> &'static str {
        match self {
            Why::TimeIsUp => "timeout",
            Why::Memory => "memory",
            Why::Protocol => "protocol",
            Why::Crash => "crash",
        }
    }

    fn words(self) -> &'static str {
        match self {
            Why::TimeIsUp => "정해진 시간 안에 끝나지 않았습니다. 오래 걸릴 만한 파일이면 --timeout을 늘려 보세요",
            Why::Memory => "허락된 메모리보다 많이 쓰려고 했습니다",
            Why::Protocol => "격리된 기계가 약속에 없는 것을 내보내려고 했습니다",
            Why::Crash => "격리된 기계가 도중에 죽었습니다",
        }
    }
}

/// What comes out of a machine, in this order.
pub enum Part {
    /// It is a file of this kind and so many pages follow.
    #[cfg_attr(not(windows), expect(dead_code, reason = "only the window shows something before it is all there"))]
    Start { kind: String, pages: u32 },
    Page(paper::Page),
    /// A page that could not be drawn.
    Lost,
}

pub enum Fail {
    /// Nothing is wrong with the file, as far as anybody knows.
    Trouble(String),
    Blocked(Why),
    /// It cannot be shown.
    Unsupported(Status),
}

/// What is known, however it ends.
#[derive(Default)]
pub struct Told {
    pub machine: Option<u32>,
    pub warm: bool,
    pub report: Option<Report>,
    pub shown: u32,
    /// Pages that could not be drawn: their numbers, from 0 on, and why.
    pub lost: Vec<(u32, Status)>,
    pub first_page: Option<Duration>,
    pub out: Vec<PathBuf>,
}

impl Told {
    /// The report counts all pages. In the copy those that are lost are not there.
    fn count_in_the_copy(&mut self) {
        let Some(entries) = self.report.as_mut().and_then(|r| r.entries.as_mut()) else { return };
        let all = self.shown as u64 + self.lost.len() as u64;
        let firsts: Vec<u64> = entries.iter().filter_map(|e| e.page).collect();
        for e in entries {
            let Some(first) = e.page else { continue };
            let end = firsts.iter().copied().filter(|p| *p > first).min().unwrap_or(all);
            let is_lost = |n: u64| self.lost.iter().any(|l| l.0 as u64 == n);
            e.page = (first..end).find(|n| !is_lost(*n)).map(|n| n - self.lost.iter().filter(|l| (l.0 as u64) < n).count() as u64);
        }
    }
}

pub struct Order<'a> {
    pub file: &'a Path,
    pub out: &'a Path,
    pub pdf: bool,
    /// From when the file goes in.
    pub time: Duration,
}

pub fn read_file(path: &Path) -> Result<Vec<u8>, Fail> {
    let bad = |e: std::io::Error| Fail::Trouble(format!("{}을(를) 읽을 수 없습니다: {e}", path.display()));
    let f = ondol_sys::open_to_read(path).map_err(bad)?;
    let mut data = Vec::new();
    f.take(MOST_FILE + 1).read_to_end(&mut data).map_err(bad)?;
    if data.len() as u64 > MOST_FILE {
        return Err(Fail::Trouble(format!("{}: {} MiB보다 큰 파일은 검역할 수 없습니다.", path.display(), MOST_FILE >> 20)));
    }
    Ok(data)
}

pub fn hint(path: &Path) -> Hint {
    match path.extension().unwrap_or_default().to_ascii_lowercase().to_str() {
        Some("pdf") => Hint::Pdf,
        Some("jpg" | "jpeg" | "png" | "webp") => Hint::Picture,
        Some("zip") => Hint::Zip,
        _ => Hint::None,
    }
}

/// Makes the copy. The machine is gone when this comes back.
pub fn copy(folder: &Folder, order: &Order, told: &mut Told) -> Result<(), Fail> {
    let data = read_file(order.file)?;
    let bad_target = |e: std::io::Error| Fail::Trouble(format!("{}을(를) 쓸 수 없습니다: {e}", order.out.display()));
    let mut paper = Paper::new(order.out, order.pdf).map_err(bad_target)?;
    let cell = match Cell::warm(folder) {
        Some(c) => c,
        None => start(folder, told)?,
    };
    (told.machine, told.warm) = (Some(cell.pid), cell.is_warm());
    let mut number = 0;
    talk(cell, hint(order.file), data, order.time, told, |part| {
        if let Part::Page(page) = part {
            paper.add(number, &Sheet::new(&page, !order.pdf)).map_err(bad_target)?;
            number += 1;
        }
        Ok(())
    })?;
    told.count_in_the_copy();
    if told.shown > 0 {
        told.out = paper.finish().map_err(bad_target)?;
        return Ok(());
    }
    nothing_shown(told)
}

/// Is that all right?
pub fn nothing_shown(told: &Told) -> Result<(), Fail> {
    // It is all right if nothing in an archive can be shown, but not if something could not be.
    let lost = |why| told.lost.iter().any(|l| l.1 == why);
    match () {
        _ if lost(Status::TooLarge) => Err(Fail::Blocked(Why::Memory)),
        _ if lost(Status::Late) => Err(Fail::Blocked(Why::TimeIsUp)),
        _ if !told.lost.is_empty() => Err(Fail::Unsupported(Status::Broken)),
        _ => Ok(()),
    }
}

/// A machine of its own.
fn start(folder: &Folder, told: &mut Told) -> Result<Cell, Fail> {
    let missing = folder.missing();
    if !missing.is_empty() {
        return Err(Fail::Trouble(missing.join(" ")));
    }
    let engine = choice::choose(folder).map_err(Fail::Trouble)?.engine;
    match cell::boot(folder, &engine, cell::BOOT) {
        Ok(m) => Ok(Cell::own(m)),
        Err(NotReady::Failed(why)) => Err(Fail::Trouble(why)),
        Err(NotReady::Strange(pid)) => {
            told.machine = Some(pid);
            Err(Fail::Blocked(Why::Protocol))
        }
    }
}

/// Gives the file to the machine and everything that comes of it to `take`, which works on it while the next page is on
/// its way.
pub fn talk(mut cell: Cell, hint: Hint, data: Vec<u8>, time: Duration, told: &mut Told, mut take: impl FnMut(Part) -> Result<(), Fail> + Send) -> Result<(), Fail> {
    let in_vain = AtomicBool::new(false);
    std::thread::scope(|scope| {
        // One page is on its way, one waits and one is worked on.
        let (send, parts) = mpsc::sync_channel::<Part>(1);
        let is_in_vain = &in_vain;
        let worker = scope.spawn(move || parts.into_iter().take_while(|_| !is_in_vain.load(Relaxed)).try_for_each(&mut take));
        let r = converse(&mut cell, hint, data, time, told, |p| send.send(p).is_ok());
        in_vain.store(r.is_err(), Relaxed);
        cell.burn();
        drop(send);
        let worked = worker.join().expect("this program aborts when a thread panics");
        // If a page could not be taken, that is why there was nobody for the next one.
        worked.and(r)
    })
}

fn converse(cell: &mut Cell, hint: Hint, data: Vec<u8>, time: Duration, told: &mut Told, mut send: impl FnMut(Part) -> bool) -> Result<(), Fail> {
    use Fail::{Blocked, Unsupported};
    // Nobody could answer who has not read the job.
    let id = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), data.len());
    let job = Job { hint, id, len: data.len() as u64, side: MOST_SIDE, pages: MOST_PAGES, limit: MOST_UNPACKED };
    let start = Instant::now();
    let mut end = start + time;
    cell.give([job.to_bytes().into(), data]);
    let stopped = |s| Blocked(if matches!(s, Stop::TimeIsUp) { Why::TimeIsUp } else { Why::Crash });
    let wrong = |_| Blocked(Why::Protocol);

    let mut head = [0; Answer::LEN];
    cell.read(&mut head, end).map_err(stopped)?;
    let answer = Answer::parse(&head).map_err(wrong)?;
    if answer.id != id || answer.pages > job.pages {
        return Err(Blocked(Why::Protocol));
    }
    let mut report = vec![0; answer.report as usize];
    cell.read(&mut report, end).map_err(stopped)?;
    match answer.status {
        Status::Good => {}
        Status::TooLarge => return Err(Blocked(Why::Memory)),
        Status::Late => return Err(Blocked(Why::TimeIsUp)),
        why => return Err(Unsupported(why)),
    }
    let report = Report::parse(&report, answer.pages).ok_or(Blocked(Why::Protocol))?;
    let kind = report.kind.clone();
    told.report = Some(report);
    // Where `send` has nobody any more, it is known there what has gone wrong.
    if !send(Part::Start { kind, pages: answer.pages }) {
        return Ok(());
    }
    let mut room = MOST_PIXELS;
    for number in 0..answer.pages {
        let mut head = [0; Page::LEN];
        cell.read(&mut head, end).map_err(stopped)?;
        match Page::parse(&head).map_err(wrong)? {
            Page::Lost { index, why } if index == number => {
                told.lost.push((index, why));
                if !send(Part::Lost) {
                    return Ok(());
                }
            }
            Page::Shown { index, width, height } if index == number && width.max(height) <= job.side => {
                let len = width as u64 * height as u64 * 4;
                room = room.checked_sub(len).ok_or(Blocked(Why::Protocol))?;
                let mut pixels = vec![0; len as usize];
                cell.read(&mut pixels, end).map_err(stopped)?;
                told.first_page.get_or_insert_with(|| start.elapsed());
                told.shown += 1;
                let now = Instant::now();
                if !send(Part::Page(paper::Page { width, height, pixels })) {
                    return Ok(());
                }
                // The time is that of the machine, not ours.
                end += now.elapsed();
            }
            _ => return Err(Blocked(Why::Protocol)),
        }
    }
    Ok(())
}

/// The command. Gives the exit code.
pub fn quarantine(folder: &Folder, order: &Order, json: bool) -> u8 {
    let start = Instant::now();
    let mut told = Told::default();
    let r = copy(folder, order, &mut told);
    let (code, result, reason) = match &r {
        Ok(()) => (0, "clean", None),
        Err(Fail::Trouble(_)) => (1, "failed", None),
        Err(Fail::Blocked(why)) => (3, "blocked", Some(why.name())),
        Err(Fail::Unsupported(_)) => (4, "unsupported", None),
    };
    if r.is_err() {
        told.shown = 0;
    }
    explain(order, &told, &r);
    if json {
        println!("{}", as_json(&told, result, reason, start.elapsed()));
    }
    code
}

impl Fail {
    /// What to tell a person.
    pub fn words(&self) -> String {
        match self {
            Fail::Trouble(why) => why.clone(),
            Fail::Blocked(why) => format!("안전하게 막았습니다. {}. 파일을 연 기계는 없앴고, 사본은 만들지 않았습니다.", why.words()),
            Fail::Unsupported(Status::Unknown) => "보여 줄 수 없는 파일입니다. PDF, JPEG, PNG, WebP, ZIP만 되고, 암호가 걸린 것은 안 됩니다.".into(),
            Fail::Unsupported(_) => "깨진 파일이라 보여 줄 수 없습니다.".into(),
        }
    }
}

impl Told {
    /// What a person should know of a file that has been opened.
    pub fn notes(&self) -> Vec<String> {
        let Some(report) = &self.report else { return Vec::new() };
        let mut all = Vec::new();
        let missing = report.pages.saturating_sub(self.shown as u64);
        if missing > 0 {
            all.push(format!("{}쪽 가운데 {missing}쪽은 사본에 없습니다.", report.pages));
        }
        if !report.found.is_empty() {
            let found: Vec<_> = report.found.iter().map(|(what, count)| format!("{what} {count}개")).collect();
            all.push(format!("원래 파일에 있던 것 가운데 사본에 없는 것: {}", found.join(", ")));
        }
        all
    }

    /// What is in the archive, if it is one.
    pub fn entries(&self) -> impl Iterator<Item = String> {
        self.report.iter().flat_map(|r| r.entries.iter().flatten()).map(|e| {
            let more = match (&e.danger, e.page) {
                (Some(d), _) => format!("  주의: {d}"),
                (_, Some(p)) => format!("  {}쪽부터", p + 1),
                _ => String::new(),
            };
            format!("{}{}{more}", e.name, if e.folder { "/" } else { "" })
        })
    }
}

fn explain(order: &Order, told: &Told, r: &Result<(), Fail>) {
    let file = order.file.display();
    match r {
        Ok(()) => {}
        // These say of which file they speak.
        Err(Fail::Trouble(why)) => return say(why),
        Err(e) => return say(&format!("{file}: {}", e.words())),
    }
    match &told.out[..] {
        [] => say(&format!("{file}: 안에 보여 줄 그림이나 PDF가 없습니다. 목록만 있습니다.")),
        [one] => say(&format!("{file}: 안전한 사본을 만들었습니다. {} ({}쪽)", one.display(), told.shown)),
        [first, ..] => say(&format!("{file}: 안전한 사본을 만들었습니다. {}부터 {}개", first.display(), told.out.len())),
    }
    told.notes().iter().for_each(|n| say(n));
    if !crate::is_muted() {
        told.entries().for_each(|e| eprintln!("  {e}"));
    }
}

fn as_json(told: &Told, result: &'static str, reason: Option<&'static str>, total: Duration) -> Json {
    let ms = |d: Duration| Json::Number((d.as_secs_f64() * 10_000.0).round() / 10.0);
    let number = |n: u64| Json::Number(n as f64);
    let r = told.report.as_ref();
    let found = r.iter().flat_map(|r| &r.found).map(|(what, count)| Json::object([("what", what.as_str().into()), ("count", number(*count))]));
    let entry = |e: &crate::report::Entry| {
        Json::object([
            ("name", e.name.as_str().into()),
            ("size", number(e.size)),
            ("folder", Json::Bool(e.folder)),
            ("danger", e.danger.as_deref().into()),
            ("page", e.page.map_or(Json::Null, number)),
        ])
    };
    Json::object([
        ("result", result.into()),
        ("reason", reason.into()),
        ("kind", r.map(|r| r.kind.as_str()).into()),
        ("pages", r.map_or(Json::Null, |r| number(r.pages))),
        ("shown", told.shown.into()),
        ("lost", (told.lost.len() as u32).into()),
        ("out", Json::List(told.out.iter().map(|p| p.display().to_string().into()).collect())),
        ("found", Json::List(found.collect())),
        ("entries", r.and_then(|r| r.entries.as_ref()).map_or(Json::Null, |all| Json::List(all.iter().map(entry).collect()))),
        ("first_frame_ms", told.first_page.map_or(Json::Null, ms)),
        ("total_ms", ms(total)),
        ("warm", Json::Bool(told.warm)),
        ("machine_pid", told.machine.into()),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_are_counted_in_the_copy() {
        // Files with 1, 3, 1 and 2 pages, and a text. The first two pages, the fifth and the last one are lost.
        let entry = |page: &str| format!(r#"{{"name":"a","size":1,"folder":false,"danger":null,"page":{page}}}"#);
        let entries = ["0", "1", "null", "4", "5"].map(entry).join(",");
        let report = Report::parse(format!(r#"{{"kind":"zip","pages":7,"found":[],"entries":[{entries}]}}"#).as_bytes(), 7);
        let lost = [0, 1, 4, 6].map(|n| (n, Status::Broken)).into();
        let mut told = Told { report, shown: 3, lost, ..Told::default() };
        told.count_in_the_copy();
        let pages: Vec<_> = told.report.iter().flat_map(|r| r.entries.iter().flatten()).map(|e| e.page).collect();
        assert_eq!(pages, [None, Some(0), None, None, Some(2)]);
    }
}
