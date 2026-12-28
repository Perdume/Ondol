//! `ondol drop --ui`: a window over which files are let go. One machine is always warm. It opens one file and is gone,
//! and what it has made of the file is kept here until the next one comes.

use crate::cell::Cell;
use crate::folder::Folder;
use crate::paper::{Paper, Sheet};
use crate::quarantine::{self, Fail, Part, Told};
use crate::warm::Warmer;
use ondol_proto::quarantine::is_hidden;
use ondol_sys::Stream;
use ondol_window::{Desk, Leaf, Title, View, Wish};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::Duration;

const WELCOME: &str = "수상한 파일을 여기에 끌어다 놓으세요.\n\n\
인터넷이 없는 격리실에서 열고, 눈에 보이는 모습만 담은 안전한 사본을 만듭니다. 원본은 그대로 둡니다.\n\n\
PDF, JPEG, PNG, WebP, ZIP을 볼 수 있습니다. 탐색기에서 파일을 복사한 뒤 여기서 Ctrl+V를 눌러도 됩니다. \
메일이나 메신저에 붙은 파일은 먼저 저장한 뒤 놓아 주세요.";

const RAISED: &str = "이 창은 관리자 권한으로 열렸습니다.\n\n\
수상한 파일을 다루는 창은 높은 권한을 가지면 안 되고, 이 상태에서는 탐색기에서 끌어다 놓는 것도 Windows가 막습니다.\n\n\
이 창을 닫고, `관리자 권한으로 실행`이 아니라 평소처럼 두 번 눌러 열어 주세요.";

const NOTHING: &str = "놓은 것이 폴더에 저장된 파일이 아닙니다.\n\n\
메일이나 메신저에 붙은 파일, 휴지통이나 압축 폴더 안의 항목은 먼저 바탕 화면 같은 곳에 저장한 뒤 놓아 주세요.";

#[derive(Default)]
struct Orders {
    /// The file that was let go last. The ones before it are of no interest any more.
    next: Option<(PathBuf, usize)>,
    save: bool,
    ending: bool,
    /// The way to the machine that is at work.
    line: Option<Arc<Stream>>,
}

impl Orders {
    fn is_enough(&self) -> bool {
        self.ending || self.next.is_some()
    }
}

#[derive(Default)]
struct Office {
    orders: Mutex<Orders>,
    changed: Condvar,
}

impl Office {
    fn lock(&self) -> MutexGuard<'_, Orders> {
        self.orders.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives an order. If nobody needs what is being done now, that ends.
    fn order(&self, change: impl FnOnce(&mut Orders)) {
        let mut o = self.lock();
        change(&mut o);
        if o.is_enough()
            && let Some(line) = o.line.take()
        {
            line.close();
        }
        self.changed.notify_all();
    }
}

/// A file that is shown.
struct Shown {
    path: PathBuf,
    sheets: Vec<Arc<Sheet>>,
    is_picture: bool,
}

/// Runs until the window is closed.
pub fn run(folder: &Folder, seconds: Option<u32>, warm: bool) -> io::Result<()> {
    let desk = Arc::new(Desk::default());
    if ondol_sys::is_raised() {
        desk.change(|v| *v = View { title: Title::Raised, text: RAISED.into(), ..View::default() });
        return ondol_window::run(desk, |_| {});
    }
    let timeout = Duration::from_secs(seconds.map_or(if crate::machine::is_low_spec() { 20 } else { 10 }, u64::from));
    desk.change(|v| {
        v.text = WELCOME.into();
        if !warm {
            v.title = Title::Waiting;
        }
    });
    let warmer = warm.then(Warmer::new);
    let office = Arc::new(Office::default());
    let (send, all_gone) = mpsc::channel::<()>();
    if let Some(warmer) = &warmer {
        {
            let (warmer, folder, send) = (warmer.clone(), folder.clone(), send.clone());
            thread::spawn(move || {
                warmer.keep_trying(&folder);
                drop(send);
            });
        }
        let (warmer, desk) = (warmer.clone(), desk.clone());
        thread::spawn(move || {
            let r = warmer.first();
            desk.change(|v| {
                // Somebody may have let go a file already.
                if matches!(v.title, Title::Preparing) {
                    match r {
                        Ok(()) => v.title = Title::Waiting,
                        Err(why) => (v.title, v.text) = (Title::Broken, format!("격리실을 켤 수 없습니다.\n\n{why}")),
                    }
                }
            });
        });
    }
    {
        let (warmer, folder, desk, office) = (warmer.clone(), folder.clone(), desk.clone(), office.clone());
        thread::spawn(move || {
            work(warmer.as_deref(), &folder, &desk, &office, timeout);
            drop(send);
        });
    }
    let orders = office.clone();
    let on_desk = desk.clone();
    let r = ondol_window::run(desk, move |wish| match wish {
        Wish::Open(path, others) => orders.order(|o| (o.next, o.save) = (Some((path, others)), false)),
        Wish::OpenNothing => {
            // Nobody waits for a file that was let go before.
            orders.order(|o| (o.next, o.save) = (Some((PathBuf::new(), 0)), false));
        }
        Wish::Save => {
            orders.order(|o| o.save = true);
            on_desk.change(|v| v.status = "사본을 만들고 있습니다.".into());
        }
    });
    office.order(|o| o.ending = true);
    if let Some(warmer) = &warmer {
        warmer.end();
    }
    // Windows ends what is left of the machines with this process. Something may still wait for a file on a network.
    let _ = all_gone.recv_timeout(Duration::from_secs(5));
    r
}

fn work(warmer: Option<&Warmer>, folder: &Folder, desk: &Desk, office: &Office, timeout: Duration) {
    let mut shown: Option<Shown> = None;
    loop {
        let mut o = office.lock();
        while !o.ending && o.next.is_none() && !o.save {
            o = office.changed.wait(o).unwrap_or_else(PoisonError::into_inner);
        }
        if o.ending {
            return;
        }
        if let Some((path, others)) = o.next.take() {
            drop(o);
            shown = open(warmer, folder, desk, office, path, others, timeout);
            continue;
        }
        o.save = false;
        drop(o);
        let status = match &shown {
            Some(s) if !s.sheets.is_empty() => match save(s) {
                Ok(path) => format!("저장했습니다: {}", path.display()),
                Err(e) => format!("저장할 수 없습니다: {e}"),
            },
            _ => String::new(),
        };
        desk.change(|v| v.status = status);
    }
}

/// The name of a file as it can be shown: without letters that nobody sees, or that turn the others around.
fn name_of(path: &Path) -> String {
    const MOST: usize = 120;
    let name = path.file_name().unwrap_or(path.as_os_str()).to_string_lossy();
    let mut short: String = name.chars().filter(|c| !is_hidden(*c)).take(MOST + 1).collect();
    if short.chars().count() > MOST {
        short.pop();
        short.push('…');
    }
    short
}

/// Puts something else on the desk.
fn put(desk: &Desk, title: Title, text: String) {
    desk.change(|v| *v = View { title, text, file: v.file + 1, ..View::default() });
}

fn open(warmer: Option<&Warmer>, folder: &Folder, desk: &Desk, office: &Office, path: PathBuf, others: usize, timeout: Duration) -> Option<Shown> {
    if path.as_os_str().is_empty() {
        put(desk, Title::Refused("파일이 아닌 것".into()), NOTHING.into());
        return None;
    }
    let name = name_of(&path);
    put(desk, Title::Opening(name.clone()), "격리실에서 열고 있습니다.".into());
    let mut told = Told::default();
    let mut shown = Shown { path, sheets: Vec::new(), is_picture: false };
    let r = look(warmer, folder, desk, office, &name, &mut told, &mut shown, timeout);
    if office.lock().is_enough() {
        return None;
    }
    let is_empty = shown.sheets.is_empty();
    let r = r.and_then(|()| if is_empty { quarantine::nothing_shown(&told) } else { Ok(()) });
    if let Err(why) = r {
        let title = if matches!(why, Fail::Blocked(_)) { Title::Blocked(name) } else { Title::Refused(name) };
        put(desk, title, why.words());
        return None;
    }
    let mut notes = told.notes();
    if others > 0 {
        notes.push(format!("한 번에 한 파일만 엽니다. 같이 놓은 {others}개는 열지 않았습니다."));
    }
    if is_empty {
        notes.push("안에 보여 줄 그림이나 PDF가 없습니다.".into());
    }
    let entries: Vec<_> = told.entries().collect();
    if !entries.is_empty() {
        notes.push(format!("들어 있는 것\n{}", entries.join("\n")));
    }
    let notes = notes.join("\n\n");
    desk.change(|v| {
        if is_empty {
            // There is room for the list in the middle, but it can be long.
            (v.title, v.text) = (Title::List(name), "보여 줄 쪽이 없습니다. 목록은 오른쪽에 있습니다.".into());
        }
        v.notes = notes;
        if v.status.is_empty() {
            v.status = "격리실은 없앴습니다. 원본은 그대로 있습니다.".into();
        }
    });
    Some(shown)
}

/// Has a machine open the file. Pages are shown as they come.
fn look(warmer: Option<&Warmer>, folder: &Folder, desk: &Desk, office: &Office, name: &str, told: &mut Told, shown: &mut Shown, timeout: Duration) -> Result<(), Fail> {
    let data = quarantine::read_file(&shown.path)?;
    let hint = quarantine::hint(&shown.path);
    let m = match warmer {
        Some(warmer) => {
            let Some(m) = warmer.wait(|| office.lock().is_enough()).map_err(Fail::Trouble)? else { return Ok(()) };
            m
        }
        None => {
            let missing = folder.missing();
            if !missing.is_empty() {
                return Err(Fail::Trouble(missing.join(" ")));
            }
            let engine = crate::choice::choose(folder).map_err(Fail::Trouble)?.engine;
            crate::cell::boot(folder, &engine, crate::cell::BOOT).map_err(|e| match e {
                crate::cell::NotReady::Failed(why) => Fail::Trouble(why),
                crate::cell::NotReady::Strange(_) => Fail::Blocked(quarantine::Why::Protocol),
            })?
        }
    };
    let cell = Cell::own(m);
    let mut o = office.lock();
    if !o.is_enough() {
        o.line = Some(cell.line());
    }
    drop(o);
    let r = quarantine::talk(cell, hint, data, timeout, told, |part| {
        let leaf = match part {
            Part::Start { kind, pages } => {
                shown.is_picture = pages == 1 && matches!(kind.as_str(), "jpeg" | "png" | "webp");
                desk.change(|v| v.total = pages as usize);
                return Ok(());
            }
            Part::Page(page) => {
                let sheet = Arc::new(Sheet::new(&page, shown.is_picture));
                shown.sheets.push(sheet.clone());
                Leaf::Page(sheet)
            }
            Part::Lost => Leaf::Lost,
        };
        desk.change(|v| {
            v.leaves.push(leaf);
            v.title = Title::Pages(name.into());
        });
        Ok(())
    });
    office.lock().line = None;
    if let Some(warmer) = warmer {
        warmer.is_gone();
    }
    r
}

/// Beside the file, or on the desktop if nobody may write there.
fn save(s: &Shown) -> io::Result<PathBuf> {
    let beside = s.path.parent().unwrap_or(Path::new("."));
    write(s, beside).or_else(|e| match ondol_sys::desktop() {
        Ok(d) if d != beside => write(s, &d),
        _ => Err(e),
    })
}

fn write(s: &Shown, folder: &Path) -> io::Result<PathBuf> {
    // Windows wants at most 255 characters in a name, and some more are to come.
    let stem: String = s.path.file_stem().unwrap_or_default().to_string_lossy().chars().filter(|c| !is_hidden(*c)).take(110).collect();
    let end = if s.is_picture { "png" } else { "pdf" };
    let names = (1..1000).map(|n| folder.join(if n == 1 { format!("{stem} (안전).{end}") } else { format!("{stem} (안전) ({n}).{end}") }));
    let mut paper = Paper::new(&folder.join(format!("{stem} (안전).{end}")), !s.is_picture)?;
    for (i, sheet) in s.sheets.iter().enumerate() {
        paper.add(i as u32, sheet)?;
    }
    paper.finish_as_new(names)
}
