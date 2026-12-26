//! Processes. `std::process::Command` cannot put a program into a job before its first instruction, cannot take rights
//! from it, and lets it have every handle that can be inherited. So Windows is asked directly.

use super::identity::{lower, my_token};
use super::pipes::Channel;
use super::{check, is, own, wide};
use ondol_win32::*;
use std::ffi::{OsStr, OsString};
use std::fs::OpenOptions;
use std::io::{self, PipeReader, Read};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::ptr::{null, null_mut};

/// Windows itself does not work without these. Sockets, for example.
const NEEDED: [&str; 2] = ["SystemDrive", "SystemRoot"];

fn invalid(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why)
}

/// Appends an argument in such a way that the program finds the same one again: a quote is written as \", and the
/// backslashes in front of a quote are doubled.
fn quote(line: &mut Vec<u16>, arg: &OsStr) {
    const Q: u16 = b'"' as u16;
    const B: u16 = b'\\' as u16;
    if !line.is_empty() {
        line.push(b' ' as u16);
    }
    // What needs no quotes has none: it is easier to read in a list of processes.
    let plain = arg.encode_wide().all(|c| ![b' ', b'\t', b'"', b'\n', 0x0b].map(u16::from).contains(&c)) && !arg.is_empty();
    if plain {
        line.extend(arg.encode_wide());
        return;
    }
    line.push(Q);
    let mut slashes = 0;
    for c in arg.encode_wide() {
        match c {
            B => slashes += 1,
            Q => {
                line.extend(std::iter::repeat_n(B, slashes + 1));
                slashes = 0;
            }
            _ => slashes = 0,
        }
        line.push(c);
    }
    line.extend(std::iter::repeat_n(B, slashes));
    line.push(Q);
}

/// The variables with these names, in the way in which Windows wants them.
fn variables(names: &[&str]) -> Vec<u16> {
    let mut all: Vec<(String, OsString)> = names.iter().chain(&NEEDED).filter_map(|n| Some((n.to_uppercase(), std::env::var_os(n)?))).collect();
    all.sort();
    all.dedup();
    let mut block: Vec<u16> = Vec::new();
    for (name, value) in all {
        block.extend(name.encode_utf16().chain([b'=' as u16]).chain(value.encode_wide()).chain([0]));
    }
    // An empty one has two zeros as well.
    block.push(0);
    block.push(0);
    block
}

/// What CreateProcessW takes beyond STARTUPINFO.
struct Attributes(Vec<u64>);

impl Attributes {
    fn new(count: u32) -> io::Result<Attributes> {
        let mut size = 0;
        // SAFETY: asks for the size, and fails on purpose.
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size) };
        let mut a = Attributes(vec![0; size.div_ceil(8)]);
        // SAFETY: the buffer has the size that Windows has asked for.
        check(unsafe { InitializeProcThreadAttributeList(a.0.as_mut_ptr().cast(), count, 0, &mut size) })?;
        Ok(a)
    }

    /// The list keeps a pointer to `values`: they must stay where they are until it is gone.
    fn set<T>(&mut self, which: i32, values: &[T]) -> io::Result<()> {
        // SAFETY: an initialised list, and values that live long enough by this function's contract.
        check(unsafe {
            UpdateProcThreadAttribute(self.0.as_mut_ptr().cast(), 0, which as usize, values.as_ptr().cast_mut().cast(), size_of_val(values), null_mut(), null_mut())
        })
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: `new` has initialised it.
        unsafe { DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast()) };
    }
}

struct Launch<'a> {
    program: &'a Path,
    args: Vec<&'a OsStr>,
    folder: &'a Path,
    /// None: nothing.
    output: Option<HANDLE>,
    errors: Option<HANDLE>,
    others: Vec<HANDLE>,
    environment: Vec<u16>,
    job: Option<&'a OwnedHandle>,
    /// Whose rights it has, if not ours.
    token: Option<&'a OwnedHandle>,
    flags: i32,
}

/// Gives the process and its number.
fn launch(l: &Launch) -> io::Result<(OwnedHandle, u32)> {
    let (program, folder) = (wide(l.program)?, wide(l.folder)?);
    let mut line = Vec::new();
    quote(&mut line, l.program.as_os_str());
    l.args.iter().for_each(|a| quote(&mut line, a));
    if line.contains(&0) {
        return Err(invalid("a zero in an argument"));
    }
    line.push(0);

    let nothing = OpenOptions::new().read(true).write(true).open("NUL")?;
    let nothing = nothing.as_raw_handle();
    let [output, errors] = [l.output, l.errors].map(|h| h.unwrap_or(nothing));
    let mut handles = vec![nothing, output, errors];
    handles.extend(&l.others);
    // None may be there twice.
    handles.sort();
    handles.dedup();
    for h in &handles {
        // SAFETY: open handles.
        check(unsafe { SetHandleInformation(*h, HANDLE_FLAG_INHERIT as u32, HANDLE_FLAG_INHERIT as u32) })?;
    }
    let job = l.job.map(AsRawHandle::as_raw_handle);
    let policy = [PROCESS_CREATION_CHILD_PROCESS_RESTRICTED as u32];
    let mut attributes = Attributes::new(3)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
    if let Some(job) = &job {
        attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, std::slice::from_ref(job))?;
        attributes.set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &policy)?;
    }
    let mut info = STARTUPINFOEXW::default();
    info.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    info.StartupInfo.dwFlags = STARTF_USESTDHANDLES as u32;
    info.StartupInfo.hStdInput = nothing;
    info.StartupInfo.hStdOutput = output;
    info.StartupInfo.hStdError = errors;
    info.lpAttributeList = attributes.0.as_mut_ptr().cast();
    let info = (&raw mut info).cast();
    let flags = (l.flags | DETACHED_PROCESS | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT) as u32;
    let environment = l.environment.as_ptr().cast_mut().cast();
    let mut made = PROCESS_INFORMATION::default();
    // SAFETY: all texts have a zero at their end, the command line can be written to, and everything that the attributes
    // point to lives until the call is over. Only the handles in the list are inherited.
    unsafe {
        check(match l.token {
            None => CreateProcessW(program.as_ptr(), line.as_mut_ptr(), null_mut(), null_mut(), 1, flags, environment, folder.as_ptr(), info, &mut made),
            Some(t) => {
                CreateProcessAsUserW(t.as_raw_handle(), program.as_ptr(), line.as_mut_ptr(), null_mut(), null_mut(), 1, flags, environment, folder.as_ptr(), info, &mut made)
            }
        })?;
        CloseHandle(made.hThread);
        Ok((OwnedHandle::from_raw_handle(made.hProcess), made.dwProcessId))
    }
}

/// Whoever is in it dies when nobody has a handle of it any more, and nobody but us ever has one.
fn job() -> io::Result<OwnedHandle> {
    // SAFETY: a new one without a name. The handle is ours, and nobody inherits it.
    let job = unsafe { own(CreateJobObjectW(null_mut(), null())) }?;
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION | JOB_OBJECT_LIMIT_ACTIVE_PROCESS) as u32;
    // A machine has no reason to start programs. One that its guest has taken over cannot do it either.
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    // SAFETY: the structure that this class asks for.
    check(unsafe { SetInformationJobObject(job.as_raw_handle(), JobObjectExtendedLimitInformation, (&raw mut limits).cast(), size_of_val(&limits) as u32) })?;
    Ok(job)
}

/// The same user, trusted no more than what comes out of a browser.
fn low_token() -> io::Result<OwnedHandle> {
    let mine = my_token((TOKEN_DUPLICATE | TOKEN_QUERY) as u32)?;
    let rights = (TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ADJUST_DEFAULT | TOKEN_ASSIGN_PRIMARY) as u32;
    let mut t = null_mut();
    // SAFETY: an open token; `t` receives a handle that is ours.
    let low = unsafe {
        check(DuplicateTokenEx(mine.as_raw_handle(), rights, null_mut(), SecurityAnonymous, TokenPrimary, &mut t))?;
        own(t)?
    };
    lower(&low)?;
    Ok(low)
}

/// A program that ends when this one does, however that happens.
pub struct Child {
    process: OwnedHandle,
    pid: u32,
    errors: Option<PipeReader>,
    _job: OwnedHandle,
}

impl Child {
    /// It cannot belong to another process while this value exists.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// What it complains about.
    pub fn complaints(&mut self) -> Option<impl Read + Send + 'static> {
        self.errors.take()
    }

    fn wait(&self, ms: u32) -> bool {
        // SAFETY: an open process.
        (unsafe { WaitForSingleObject(self.process.as_raw_handle(), ms) }) == WAIT_OBJECT_0 as u32
    }

    /// Kills it, if it has not ended, and waits until it is gone.
    pub fn end(&mut self) -> io::Result<ExitStatus> {
        let mut code = 0;
        // SAFETY: an open process. The first call fails only if there is nothing to kill.
        unsafe {
            TerminateProcess(self.process.as_raw_handle(), 1);
            if !self.wait(INFINITE as u32) {
                return Err(io::Error::last_os_error());
            }
            check(GetExitCodeProcess(self.process.as_raw_handle(), &mut code))?;
        }
        Ok(ExitStatus::from_raw(code))
    }

    /// True once it has ended.
    pub fn has_ended(&mut self) -> bool {
        self.wait(0)
    }
}

/// Starts a program in this folder. It has nothing of ours but its ends of the channels. If it `only_reads`, it can also
/// change nothing on this computer, from its first instruction on.
pub fn start(program: &Path, args: &[impl AsRef<OsStr>], folder: &Path, channels: &[&Channel], only_reads: bool) -> io::Result<Child> {
    let (job, token) = (job()?, if only_reads { Some(low_token()?) } else { None });
    let (ours, theirs) = io::pipe()?;
    let (process, pid) = launch(&Launch {
        program,
        args: args.iter().map(AsRef::as_ref).collect(),
        folder,
        output: None,
        errors: Some(theirs.as_raw_handle()),
        others: channels.iter().filter_map(|c| c.theirs()).map(AsRawHandle::as_raw_handle).collect(),
        environment: variables(&[]),
        job: Some(&job),
        token: token.as_ref(),
        flags: 0,
    })?;
    Ok(Child { process, pid, errors: Some(ours), _job: job })
}

/// Starts this very program once more, in the background, where it outlives us and our terminal. Of our environment it
/// has only those that are named. Gives what it writes to its standard output.
pub fn start_background(args: &[impl AsRef<OsStr>], environment: &[&str]) -> io::Result<PipeReader> {
    let (ours, theirs) = io::pipe()?;
    let mut b = [0; 300];
    // SAFETY: room for as many characters as is said.
    let n = unsafe { GetSystemDirectoryW(b.as_mut_ptr(), b.len() as u32) } as usize;
    // A process keeps its folder from being removed. This one is always there.
    let folder = PathBuf::from(OsString::from_wide(b.get(..n).unwrap_or_default()));
    let mut l = Launch {
        program: &std::env::current_exe()?,
        args: args.iter().map(AsRef::as_ref).collect(),
        folder: &folder,
        output: Some(theirs.as_raw_handle()),
        errors: None,
        others: Vec::new(),
        environment: variables(environment),
        job: None,
        token: None,
        flags: CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB,
    };
    // A terminal may have put us into a job that it ends when it is closed. Some do not let anybody out.
    match launch(&l) {
        Err(e) if is(&e, ERROR_ACCESS_DENIED as u32) => {
            l.flags = CREATE_NEW_PROCESS_GROUP;
            launch(&l)?;
        }
        r => drop(r?),
    }
    Ok(ours)
}

/// From now on this process can do nothing but go on with the files and the connections that it has open. With
/// `network` it can also make new connections.
pub fn give_up_rights(network: bool) -> io::Result<()> {
    // What programs that Windows does not trust may do with the network is up to others.
    if network { Ok(()) } else { lower(&my_token((TOKEN_QUERY | TOKEN_ADJUST_DEFAULT) as u32)?) }
}

/// Has the user started this program as an administrator?
pub fn is_raised() -> bool {
    let mut kind = 0;
    let mut n = 0;
    my_token(TOKEN_QUERY as u32).is_ok_and(|t| {
        // SAFETY: a number, which is what this class asks for.
        check(unsafe { GetTokenInformation(t.as_raw_handle(), TokenElevationType, (&raw mut kind).cast(), size_of_val(&kind) as u32, &mut n) }).is_ok()
    }) && kind == TokenElevationTypeFull
}

/// Its name, to tell it from others.
pub fn computer() -> OsString {
    let mut b = [0; MAX_COMPUTERNAME_LENGTH as usize + 1];
    let mut n = b.len() as u32;
    // SAFETY: room for as many characters as is said.
    let ok = unsafe { GetComputerNameW(b.as_mut_ptr(), &mut n) } != 0;
    OsString::from_wide(if ok { &b[..n as usize] } else { &[] })
}

/// Can programs use here what the processor has for virtual machines? If not, the error says why.
pub fn can_virtualize() -> io::Result<()> {
    type GetCapability = unsafe extern "system" fn(u32, *mut u32, u32, *mut u32) -> i32;
    /// WHvCapabilityCodeHypervisorPresent
    const PRESENT: u32 = 0;
    let name = wide("WinHvPlatform.dll")?;
    // SAFETY: the library is one of Windows, and nowhere else is it looked for. The function has the type that
    // Microsoft's documentation gives it. The library stays: some do not like to be sent away.
    let present = unsafe {
        let library = LoadLibraryExW(name.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32 as u32);
        if library.is_null() {
            return Err(io::Error::last_os_error());
        }
        let f = GetProcAddress(library, c"WHvGetCapability".as_ptr().cast()).ok_or_else(io::Error::last_os_error)?;
        let f = std::mem::transmute::<unsafe extern "system" fn() -> isize, GetCapability>(f);
        let (mut present, mut n) = (0, 0);
        f(PRESENT, &mut present, size_of::<u32>() as u32, &mut n) >= 0 && present != 0
    };
    if present { Ok(()) } else { Err(io::ErrorKind::Unsupported.into()) }
}
