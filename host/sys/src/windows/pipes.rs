//! Named pipes that only programs of this user can open.
//!
//! What might go wrong, and what is there against it:
//! - Another user, or a program that the user himself does not trust (a tab of a browser): the access list has nobody
//!   but the user in it, and the label lets nobody read or write from below.
//! - Somebody has the name first and waits for commands. The server insists on being the first one. The client looks at
//!   the pipe itself, whose owner and label nobody can set to more than he is, and at the program behind it, which has
//!   to be this very one.
//! - The number of a process is used again: that is why it only is the second check. It has to have been there before
//!   the connection was.
//! - Whoever is connected to acts in the client's name: he may only ask who it is.
//! - Another computer: the pipe takes nobody from there.

use super::identity::{self, Identity, MEDIUM};
use super::processes::Child;
use super::{Local, check, is, own, wide};
use ondol_win32::*;
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

const BUFFER: u32 = 64 << 10;
/// Until a program that has just been told to end, or to begin, has done so.
const PATIENCE: Duration = Duration::from_secs(5);
/// The most that goes to Windows at once.
const PIECE: usize = 1 << 20;

fn denied(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One that is set by hand, and has no name.
fn event() -> io::Result<OwnedHandle> {
    // SAFETY: no memory involved.
    unsafe { own(CreateEventW(null_mut(), 1, 0, null())) }
}

// --- Connections ---------------------------------------------------------------------------------------------------

/// A connection. One thread may read while another one writes.
pub struct Stream {
    pipe: OwnedHandle,
    /// The event of the operation that is going on. There is one at a time in each direction.
    reading: Mutex<OwnedHandle>,
    writing: Mutex<OwnedHandle>,
    /// Set by `close`.
    closed: OwnedHandle,
    is_closed: AtomicBool,
    /// Milliseconds, or INFINITE.
    limit: AtomicU32,
    /// Windows can say who has opened the pipe as soon as something has been read from it.
    stranger: AtomicBool,
}

impl Stream {
    /// The pipe must have been opened for overlapped operations.
    fn new(pipe: OwnedHandle) -> io::Result<Stream> {
        Ok(Stream {
            pipe,
            reading: Mutex::new(event()?),
            writing: Mutex::new(event()?),
            closed: event()?,
            is_closed: AtomicBool::new(false),
            limit: AtomicU32::new(INFINITE as u32),
            stranger: AtomicBool::new(false),
        })
    }

    /// A read that takes longer is an error of the kind `WouldBlock`.
    pub fn limit_reads(&self, time: Option<Duration>) -> io::Result<()> {
        let ms = time.map_or(INFINITE as u32, |t| t.as_millis().clamp(1, i32::MAX as u128) as u32);
        self.limit.store(ms, Ordering::Relaxed);
        Ok(())
    }

    /// Nothing goes in or out any more, also for those who are waiting for it now.
    pub fn close(&self) {
        self.is_closed.store(true, Ordering::SeqCst);
        // SAFETY: an open event.
        unsafe { SetEvent(self.closed.as_raw_handle()) };
    }

    /// One operation. It comes back only when Windows does not use the memory for it any more.
    fn run(&self, event: &Mutex<OwnedHandle>, limit: u32, begin: impl FnOnce(HANDLE, *mut OVERLAPPED) -> BOOL) -> io::Result<usize> {
        let event = lock(event);
        if self.is_closed.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let pipe = self.pipe.as_raw_handle();
        let mut o = OVERLAPPED { hEvent: event.as_raw_handle(), ..Default::default() };
        let mut why = None;
        if begin(pipe, &mut o) == 0 {
            let e = io::Error::last_os_error();
            if !is(&e, ERROR_IO_PENDING as u32) {
                return Err(e);
            }
            let both = [event.as_raw_handle(), self.closed.as_raw_handle()];
            // SAFETY: two open events.
            let r = unsafe { WaitForMultipleObjects(2, both.as_ptr(), 0, limit) };
            if r != WAIT_OBJECT_0 as u32 {
                why = Some(if r == WAIT_TIMEOUT as u32 { io::ErrorKind::WouldBlock } else { io::ErrorKind::BrokenPipe });
                // SAFETY: `o` belongs to an operation of this pipe. If that has just ended, nothing happens.
                unsafe { CancelIoEx(pipe, &mut o) };
            }
        }
        let mut n = 0;
        // SAFETY: waits for the end, also that of an operation that was cancelled. From then on `o` is free.
        let done = check(unsafe { GetOverlappedResult(pipe, &mut o, &mut n, 1) });
        match why {
            // It had ended in the moment in which it was cancelled: what has been moved counts.
            Some(_) if done.is_ok() && n > 0 => Ok(n as usize),
            Some(why) => Err(why.into()),
            None => done.map(|()| n as usize),
        }
    }

    /// Whoever has opened the pipe is this user, and no program that he does not trust.
    fn check_client(&self) -> io::Result<()> {
        let mut t = null_mut();
        // SAFETY: this thread takes on what the client allows, which is to ask who it is, and gives it back. `t` receives
        // a handle that is ours.
        let token = unsafe {
            check(ImpersonateNamedPipeClient(self.pipe.as_raw_handle()))?;
            let opened = check(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY as u32, 1, &mut t));
            if RevertToSelf() == 0 {
                // To go on would be to go on as somebody else.
                std::process::abort();
            }
            opened?;
            own(t)?
        };
        let me = Identity::mine()?;
        if Identity::of_token(&token)?.is_ours(&me, me.level) { Ok(()) } else { Err(denied("다른 사용자의 프로그램입니다")) }
    }
}

impl Read for &Stream {
    /// 0 is the end, on either side.
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        if b.is_empty() {
            return Ok(0);
        }
        let (to, len) = (b.as_mut_ptr(), b.len().min(PIECE) as u32);
        let n = self.run(&self.reading, self.limit.load(Ordering::Relaxed), |pipe, o| {
            // SAFETY: there is room for `len` bytes, and `run` comes back only when the operation has ended.
            unsafe { ReadFile(pipe, to.cast(), len, null_mut(), o) }
        });
        match n {
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe || is(&e, ERROR_PIPE_NOT_CONNECTED as u32) => Ok(0),
            Ok(n) if n > 0 && self.stranger.load(Ordering::Relaxed) => {
                self.check_client()?;
                self.stranger.store(false, Ordering::Relaxed);
                Ok(n)
            }
            r => r,
        }
    }
}

impl Write for &Stream {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if b.is_empty() {
            return Ok(0);
        }
        let len = b.len().min(PIECE) as u32;
        self.run(&self.writing, INFINITE as u32, |pipe, o| {
            // SAFETY: there are `len` bytes, and `run` comes back only when the operation has ended.
            unsafe { WriteFile(pipe, b.as_ptr().cast_mut().cast(), len, null_mut(), o) }
        })
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// --- Those who wait for them ---------------------------------------------------------------------------------------

/// The pipe for a folder: the same one whenever it is asked for.
fn name_for(folder: &Path, me: &Identity) -> String {
    // FNV-1a. It is no secret, and only keeps the folders of a user apart.
    let bytes = folder.as_os_str().as_encoded_bytes();
    let hash = bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ *b as u64).wrapping_mul(0x100_0000_01b3));
    format!(r"\\.\pipe\ondol-{}-{hash:016x}", me.user)
}

/// What others would call the place where a `Listener` for this folder listens.
pub fn address(folder: &Path) -> io::Result<String> {
    Ok(name_for(folder, &Identity::mine()?))
}

/// One end of a pipe with this name. Everything is for the user and nothing for anybody else, and whoever is trusted
/// less than this program can neither read nor write.
fn instance(name: &[u16], me: &Identity, first: bool, most: u32) -> io::Result<OwnedHandle> {
    let words = wide(format!("O:{0}D:P(A;;GA;;;{0})S:(ML;;NWNRNX;;;S-1-16-{1})", me.user, me.level.max(MEDIUM)))?;
    let mut descriptor = null_mut();
    // SAFETY: a string with a zero at its end; the result is given back below.
    check(unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(words.as_ptr(), SDDL_REVISION_1 as u32, &mut descriptor, null_mut()) })?;
    let _free = Local(descriptor);
    let mut attributes = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: descriptor, bInheritHandle: 0 };
    let first = if first { FILE_FLAG_FIRST_PIPE_INSTANCE as u32 } else { 0 };
    // SAFETY: the name has a zero at its end, and all of it lives until the call is over.
    unsafe {
        own(CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX as u32 | FILE_FLAG_OVERLAPPED as u32 | first,
            (PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS) as u32,
            most,
            BUFFER,
            BUFFER,
            0,
            &mut attributes,
        ))
    }
}

/// Opens the other end. Whoever has made the pipe may learn who we are, and may not act in our name.
fn open(name: &[u16]) -> io::Result<OwnedHandle> {
    // SAFETY: the name has a zero at its end.
    unsafe {
        own(CreateFileW(
            name.as_ptr(),
            GENERIC_READ as u32 | GENERIC_WRITE as u32,
            0,
            null_mut(),
            OPEN_EXISTING as u32,
            (FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION) as u32,
            null_mut(),
        ))
    }
}

/// Waits for programs of the same user.
pub struct Listener {
    name: Vec<u16>,
    me: Identity,
    /// What the next one connects to. There always is one, so that nobody else can have the name.
    next: Mutex<OwnedHandle>,
}

impl Listener {
    /// Makes the folder, which says that somebody listens. Only one process at a time may do this with it.
    pub fn bind(folder: &Path) -> io::Result<Listener> {
        std::fs::create_dir_all(folder)?;
        let me = Identity::mine()?;
        let name = wide(name_for(folder, &me))?;
        let end = Instant::now() + PATIENCE;
        loop {
            match instance(&name, &me, true, PIPE_UNLIMITED_INSTANCES as u32) {
                Ok(next) => return Ok(Listener { name, me, next: Mutex::new(next) }),
                // The process that had it before may not be quite gone yet.
                Err(e) if is(&e, ERROR_ACCESS_DENIED as u32) && Instant::now() < end => std::thread::sleep(Duration::from_millis(20)),
                Err(e) if is(&e, ERROR_ACCESS_DENIED as u32) => return Err(denied("다른 프로그램이 그 이름을 쓰고 있습니다")),
                Err(e) => return Err(e),
            }
        }
    }

    /// The next one. An error of the kind `PermissionDenied` is about that one alone.
    pub fn accept(&self) -> io::Result<Stream> {
        let mut next = lock(&self.next);
        let connected = event()?;
        let mut o = OVERLAPPED { hEvent: connected.as_raw_handle(), ..Default::default() };
        let mut n = 0;
        // SAFETY: `o` stays where it is until GetOverlappedResult says that the operation has ended.
        let r = check(unsafe { ConnectNamedPipe(next.as_raw_handle(), &mut o) }).or_else(|e| match e {
            e if is(&e, ERROR_PIPE_CONNECTED as u32) => Ok(()),
            // SAFETY: as above.
            e if is(&e, ERROR_IO_PENDING as u32) => check(unsafe { GetOverlappedResult(next.as_raw_handle(), &mut o, &mut n, 1) }),
            e => Err(e),
        });
        if let Err(e) = r {
            // Whoever it was has gone already. This end can be used again.
            // SAFETY: an open pipe.
            unsafe { DisconnectNamedPipe(next.as_raw_handle()) };
            return Err(if is(&e, ERROR_NO_DATA as u32) || is(&e, ERROR_BROKEN_PIPE as u32) { denied("그 사이에 사라졌습니다") } else { e });
        }
        let now = SystemTime::now();
        // While this one is open, nobody else can have the name.
        let pipe = match instance(&self.name, &self.me, false, PIPE_UNLIMITED_INSTANCES as u32) {
            Ok(fresh) => std::mem::replace(&mut *next, fresh),
            Err(e) => {
                // There is no room for another one, so this one has to go.
                // SAFETY: an open pipe.
                unsafe { DisconnectNamedPipe(next.as_raw_handle()) };
                return Err(e);
            }
        };
        drop(next);
        let mut pid = 0;
        // SAFETY: an open pipe.
        check(unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) }).map_err(|_| denied("그 사이에 사라졌습니다"))?;
        Peer::find(pid, now)?.check(&self.me, self.me.level)?;
        let s = Stream::new(pipe)?;
        s.stranger.store(true, Ordering::Relaxed);
        Ok(s)
    }
}

/// The process at the other end.
struct Peer {
    process: OwnedHandle,
    who: Identity,
}

impl Peer {
    fn find(pid: u32, connected: SystemTime) -> io::Result<Peer> {
        let hidden = |_| denied("누구인지 알 수 없는 프로그램입니다");
        // SAFETY: a handle that is ours. While it is open nobody else gets the number.
        let process = unsafe { own(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION as u32 | SYNCHRONIZE as u32, 0, pid)) }.map_err(hidden)?;
        let mut t = [FILETIME::default(); 4];
        let [begin, end, kernel, user] = &mut t;
        // SAFETY: an open process, and four places.
        check(unsafe { GetProcessTimes(process.as_raw_handle(), begin, end, kernel, user) })?;
        // Since 1601, in units of 100 ns.
        let begin = Duration::from_nanos(((begin.dwHighDateTime as u64) << 32 | begin.dwLowDateTime as u64).saturating_sub(116_444_736_000_000_000).saturating_mul(100));
        // The clocks of both are not equally fine.
        if SystemTime::UNIX_EPOCH + begin > connected + Duration::from_millis(50) {
            return Err(denied("그 사이에 다른 프로그램으로 바뀌었습니다"));
        }
        let who = Identity::of_process(&process).map_err(hidden)?;
        Ok(Peer { process, who })
    }

    fn check(&self, me: &Identity, level: u32) -> io::Result<()> {
        if self.who.is_ours(me, level) { Ok(()) } else { Err(denied("다른 사용자의 프로그램입니다")) }
    }

    fn program(process: HANDLE) -> io::Result<Vec<u16>> {
        let mut b = vec![0; 32 << 10];
        let mut n = b.len() as u32;
        // SAFETY: an open process, and room for as many characters as is said.
        check(unsafe { QueryFullProcessImageNameW(process, 0, b.as_mut_ptr(), &mut n) })?;
        b.truncate(n as usize);
        Ok(b)
    }

    /// Does it run the same file as this process?
    fn is_the_same_program(&self) -> io::Result<bool> {
        // SAFETY: the handle that stands for this process is always open.
        let mine = Self::program(unsafe { GetCurrentProcess() })?;
        let its = Self::program(self.process.as_raw_handle())?;
        // SAFETY: two texts with their lengths.
        Ok(unsafe { CompareStringOrdinal(mine.as_ptr(), mine.len() as i32, its.as_ptr(), its.len() as i32, 1) } == CSTR_EQUAL)
    }
}

/// The pipe itself belongs to this user, and nobody can write to it who is not trusted.
fn check_pipe(pipe: &OwnedHandle, me: &Identity) -> io::Result<()> {
    let (mut owner, mut list, mut descriptor) = (null_mut(), null_mut(), null_mut());
    let what = OWNER_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;
    // SAFETY: an open pipe. `owner` and `list` point into `descriptor`, which is given back below.
    let e = unsafe { GetSecurityInfo(pipe.as_raw_handle(), SE_KERNEL_OBJECT, what as u32, &mut owner, null_mut(), null_mut(), &mut list, &mut descriptor) };
    if e != ERROR_SUCCESS as u32 {
        return Err(io::Error::from_raw_os_error(e as i32));
    }
    let _free = Local(descriptor.cast());
    // SAFETY: Windows has returned a valid SID.
    if owner.is_null() || unsafe { identity::sid_text(owner) }? != me.user {
        return Err(denied("다른 사용자의 파이프입니다"));
    }
    // SAFETY: a valid list, or null.
    let count = if list.is_null() { 0 } else { unsafe { (*list).AceCount as u32 } };
    let labels = (0..count).filter_map(|i| {
        let mut entry = null_mut();
        // SAFETY: Windows checks the number, and `entry` has the type that it says it has.
        unsafe {
            if GetAce(list, i, &mut entry) == 0 {
                return None;
            }
            let label = entry.cast::<SYSTEM_MANDATORY_LABEL_ACE>();
            if (*label).Header.AceType as u32 != SYSTEM_MANDATORY_LABEL_ACE_TYPE as u32 {
                return None;
            }
            Some((identity::last_part((&raw mut (*label).SidStart).cast()), (*label).Mask))
        }
    });
    match labels.collect::<Vec<_>>()[..] {
        [(level, mask)] if level >= MEDIUM && mask & SYSTEM_MANDATORY_LABEL_NO_WRITE_UP as u32 != 0 => Ok(()),
        _ => Err(denied("믿을 수 없는 프로그램이 만든 파이프입니다")),
    }
}

/// Connects to who listens for this folder. None if nobody does.
pub fn connect(folder: &Path) -> io::Result<Option<Stream>> {
    // Whoever ends takes it away first, and only then the pipe goes.
    if !folder.exists() {
        return Ok(None);
    }
    let me = Identity::mine()?;
    let name = wide(name_for(folder, &me))?;
    let end = Instant::now() + PATIENCE;
    let pipe = loop {
        match open(&name) {
            Ok(pipe) => break pipe,
            Err(e) if is(&e, ERROR_FILE_NOT_FOUND as u32) => return Ok(None),
            Err(e) if is(&e, ERROR_PIPE_BUSY as u32) && Instant::now() < end => {
                // SAFETY: the name has a zero at its end. Whatever comes of it, the next turn finds out.
                unsafe { WaitNamedPipeW(name.as_ptr(), 100) };
            }
            Err(e) => return Err(e),
        }
    };
    let now = SystemTime::now();
    check_pipe(&pipe, &me)?;
    let mut pid = 0;
    // SAFETY: an open pipe.
    check(unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) })?;
    let peer = Peer::find(pid, now)?;
    peer.check(&me, MEDIUM)?;
    if !peer.is_the_same_program()? {
        return Err(denied("다른 프로그램이 그 이름으로 기다리고 있습니다"));
    }
    Stream::new(pipe).map(Some)
}

// --- With programs that this one starts ----------------------------------------------------------------------------

/// A connection with a program that is about to be started.
pub struct Channel(End);

enum End {
    /// Both ends are there, and the program inherits the other one.
    Pair { ours: Stream, theirs: OwnedHandle },
    /// The program makes a pipe with this name. That is the only way that QEMU knows.
    Name(String),
}

/// A name that nobody else has.
fn fresh_name() -> String {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
    format!("ondol-{}-{now:x}-{}", std::process::id(), LAST.fetch_add(1, Ordering::Relaxed))
}

impl Channel {
    pub fn new() -> io::Result<Channel> {
        let name = wide(format!(r"\\.\pipe\{}", fresh_name()))?;
        // There is one place, and it is taken at once.
        let ours = instance(&name, &Identity::mine()?, true, 1)?;
        let theirs = open(&name)?;
        Ok(Channel(End::Pair { ours: Stream::new(ours)?, theirs }))
    }

    /// For a QEMU.
    pub fn for_qemu() -> io::Result<Channel> {
        Ok(Channel(End::Name(fresh_name())))
    }

    /// What the program has to inherit.
    pub(super) fn theirs(&self) -> Option<&OwnedHandle> {
        match &self.0 {
            End::Pair { theirs, .. } => Some(theirs),
            End::Name(_) => None,
        }
    }

    /// How this very program is told of its end, if it is the one that is started. For `inherited`.
    pub fn name(&self) -> String {
        match &self.0 {
            End::Pair { theirs, .. } => (theirs.as_raw_handle() as usize).to_string(),
            End::Name(n) => n.clone(),
        }
    }

    /// How QEMU is told of its end, in the words of `-chardev`.
    pub fn chardev(&self, id: &str) -> String {
        format!("pipe,id={id},path={}", self.name())
    }

    /// Our end, once the program runs. QEMU makes its pipes one after the other, in the order of its command line, and
    /// waits for each.
    pub fn open(self, program: &mut Child) -> io::Result<Stream> {
        let name = match self.0 {
            End::Pair { ours, .. } => return Ok(ours),
            End::Name(n) => wide(format!(r"\\.\pipe\{n}"))?,
        };
        let end = Instant::now() + 6 * PATIENCE;
        let pipe = loop {
            match open(&name) {
                Err(e) if is(&e, ERROR_FILE_NOT_FOUND as u32) && !program.has_ended() && Instant::now() < end => std::thread::sleep(Duration::from_millis(5)),
                r => break r?,
            }
        };
        let mut pid = 0;
        // SAFETY: an open pipe.
        check(unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) })?;
        if pid != program.pid() {
            return Err(denied("다른 프로그램이 채널의 이름을 가로챘습니다"));
        }
        Stream::new(pipe)
    }
}

/// The end of a channel that this program was started with.
pub fn inherited(name: &str) -> io::Result<Stream> {
    let h = name.parse::<usize>().ok().filter(|n| *n != 0).ok_or(io::ErrorKind::InvalidInput)? as HANDLE;
    // SAFETY: Windows says so if it is no open handle, and nothing is done with it but to look.
    if unsafe { GetFileType(h) } != FILE_TYPE_PIPE as u32 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // Nobody else may get it.
    // SAFETY: an open handle, which whoever has started us has named only once.
    let pipe = unsafe {
        check(SetHandleInformation(h, HANDLE_FLAG_INHERIT as u32, 0))?;
        OwnedHandle::from_raw_handle(h)
    };
    Stream::new(pipe)
}
