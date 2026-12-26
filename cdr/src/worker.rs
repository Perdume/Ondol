//! The process that has the job (docs/CONTRACT_V5.md, section 4, CH2). By the time it says that it is ready, it is
//! locked up (`cage`).

use crate::cage::FOLDER;
use crate::photo::Format;
use crate::pdf::is_pdf;
use crate::report::{Entry, Found, Report, What};
use crate::source::{Outline, Reader, lose};
use crate::zip::{Archive, Kind, is_zip};
use ondol_calls as calls;
use ondol_proto::quarantine::{Answer, HELLO, Hint, Job, MOST_FILE, MOST_PIXELS, Status};
use std::fs::File;
use std::io::{self, PipeWriter, Read, Write};

/// The largest file in an archive that is unpacked to be shown.
const MOST_UNPACKED: u64 = 64 << 20;

/// The host, and the process that watches over this one.
struct Out {
    host: File,
    boss: PipeWriter,
    id: u64,
}

impl Out {
    fn answer(&mut self, status: Status, report: &str, pages: u32) -> io::Result<()> {
        // From here on nobody else can answer any more.
        self.boss.write_all(&[1])?;
        self.host.write_all(&Answer { status, id: self.id, report: report.len() as u32, pages }.to_bytes())?;
        self.host.write_all(report.as_bytes())
    }
}

pub fn work(mut from: File, host: File, mut boss: PipeWriter) -> io::Result<()> {
    (&host).write_all(&HELLO)?;
    let mut head = [0; Job::LEN];
    from.read_exact(&mut head)?;
    let job = Job::parse(&head).map_err(|_| io::Error::other("this is no job"))?;
    boss.write_all(&job.id.to_le_bytes())?;
    let mut out = Out { host, boss, id: job.id };
    if job.len > MOST_FILE {
        return out.answer(Status::TooLarge, "", 0);
    }
    let d = receive(&mut from, job.len)?;
    drop(from);
    let shown = if is_zip(d) { archive(d, &job, &mut out)? } else { single(d, &job, &mut out)? };
    shown.map_or_else(|status| out.answer(status, "", 0), Ok)
}

fn receive(from: &mut File, len: u64) -> io::Result<&'static [u8]> {
    let mut file = File::options().read(true).write(true).create_new(true).open(format!("{FOLDER}/in"))?;
    let (mut left, mut buffer) = (len as usize, vec![0; 256 << 10]);
    while left > 0 {
        let most = left.min(buffer.len());
        let n = from.read(&mut buffer[..most])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        file.write_all(&buffer[..n])?;
        left -= n;
    }
    calls::map(&file)
}

/// The sizes of pages of several sources, so that all of them together are not more than the host takes. Some at the
/// end may be missing.
fn sizes(all: &[&Outline], job: &Job) -> Vec<Vec<(u32, u32)>> {
    let bytes = |s: (u32, u32)| s.0 as u64 * s.1 as u64 * 4;
    let make = |fine| all.iter().map(|o| o.pixels(job.side, fine).collect::<Vec<_>>()).collect::<Vec<_>>();
    let mut sizes = make(true);
    if sizes.iter().flatten().map(|&s| bytes(s)).sum::<u64>() > MOST_PIXELS {
        sizes = make(false);
    }
    let (mut room, mut pages) = (MOST_PIXELS, job.pages);
    for source in &mut sizes {
        let fits = source.iter().take_while(|&&s| {
            let fits = pages > 0 && bytes(s) <= room;
            if fits {
                room -= bytes(s);
                pages -= 1;
            } else {
                // No later one either, or the order would not be right.
                (room, pages) = (0, 0);
            }
            fits
        });
        let fits = fits.count();
        source.truncate(fits);
    }
    sizes
}

type Shown = io::Result<Result<(), Status>>;

fn single(d: &'static [u8], job: &Job, out: &mut Out) -> Shown {
    let (reader, mut outline) = match Reader::start(job.pages, job.side, &out.host, || Ok(d))? {
        Ok(both) => both,
        Err(status) => return Ok(Err(status)),
    };
    let honest = match job.hint {
        Hint::None => true,
        Hint::Pdf => is_pdf(d) && Format::of(d).is_none(),
        Hint::Picture => Format::of(d).is_some(),
        Hint::Zip => false,
    };
    outline.found.many(What::WrongName, !honest as u32);
    let sizes = sizes(&[&outline], job).remove(0);
    let report = Report { pages: outline.pages as u64, found: outline.found, ..Report::new(outline.kind) };
    out.answer(Status::Good, &report.json().unwrap_or_default(), sizes.len() as u32)?;
    reader.show(0, &sizes, &out.host).map(Ok)
}

fn archive(d: &'static [u8], job: &Job, out: &mut Out) -> Shown {
    let mut report = Report::new("zip");
    report.found.many(What::WrongName, !matches!(job.hint, Hint::None | Hint::Zip) as u32);
    let archive = match Archive::open(d, &mut report.found) {
        Ok(a) => a,
        Err(status) => return Ok(Err(status)),
    };
    let can_be_shown = || archive.items.iter().filter(|i| matches!(i.kind, Kind::Pdf | Kind::Picture));
    let mut left = job.limit;
    for i in can_be_shown() {
        let Some(l) = left.checked_sub(i.size).filter(|_| i.size <= MOST_UNPACKED) else { return Ok(Err(Status::TooLarge)) };
        left = l;
    }
    let load = |n: usize| archive.unpack(&archive.items[n]).map(|v| &*v.leak());
    // Looked at one after the other, so that never more than one is in memory. They are opened again when it is their
    // turn to be shown.
    let mut outlines: Vec<(usize, Outline)> = Vec::new();
    let mut wanted = job.pages;
    for (n, _) in archive.items.iter().enumerate().filter(|(_, i)| matches!(i.kind, Kind::Pdf | Kind::Picture)) {
        if wanted == 0 {
            // At least one each.
            report.pages += 1;
            continue;
        }
        // One that cannot be opened has a page that is lost, so that nobody misses it.
        let outline = match Reader::start(wanted, job.side, &out.host, || load(n))? {
            Ok((reader, o)) => {
                reader.leave()?;
                o
            }
            Err(_) => Outline { kind: "", found: Found::default(), pages: 1, sizes: vec![(1.0, 1.0)] },
        };
        wanted -= outline.sizes.len() as u32;
        report.pages += outline.pages as u64;
        outline.found.0.iter().for_each(|&(what, count)| report.found.many(what, count));
        outlines.push((n, outline));
    }
    let sizes = sizes(&outlines.iter().map(|o| &o.1).collect::<Vec<_>>(), job);
    let mut first = 0;
    let mut turns = Vec::new();
    for ((n, _), sizes) in outlines.iter().zip(&sizes).filter(|(_, sizes)| !sizes.is_empty()) {
        turns.push((*n, first, sizes));
        first += sizes.len() as u32;
    }
    let page = |n: usize| turns.iter().find(|t| t.0 == n).map(|t| t.1);
    let entries = archive.items.iter().enumerate().map(|(n, i)| Entry {
        name: i.name.clone(),
        size: i.size,
        folder: i.kind == Kind::Folder,
        danger: if let Kind::Other(d) = i.kind { d } else { None },
        page: page(n),
    });
    report.entries = Some(entries.collect());
    let Some(json) = report.json() else { return Ok(Err(Status::TooLarge)) };
    out.answer(Status::Good, &json, first)?;
    for (n, first, sizes) in turns {
        match Reader::start(sizes.len() as u32, job.side, &out.host, || load(n))? {
            Ok((reader, _)) => reader.show(first, sizes, &out.host)?,
            Err(why) => lose(first..first + sizes.len() as u32, why, &out.host)?,
        }
    }
    Ok(Ok(()))
}
