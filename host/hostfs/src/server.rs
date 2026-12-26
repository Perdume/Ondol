//! Answers the questions of the guest, one after the other: it never has two at once.

use crate::os::{Id, Node, Root};
use crate::{Errno, Item, Result};
use ondol_proto::files::{MOST_DATA, ROOT, Request, is_name, place, tell};
use ondol_proto::wire::HEADER;
use ondol_proto::{Enc, Header};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::Path;

/// Nothing is written behind this, so that nobody can make a file that no program can work with.
const FAR: u64 = 1 << 40;
/// The most bytes of names in one answer.
const PART: usize = 60 << 10;

struct Held {
    node: Node,
    /// How often the guest has got the handle and not given it back.
    given: u64,
}

pub struct Server {
    root: Root,
    /// Numbers are never used twice, so an old handle is an error and never another file.
    files: HashMap<u64, Held>,
    known: HashMap<Id, u64>,
    next: u64,
    most: usize,
    /// The listing that the guest is in the middle of, in the order of `place`.
    listing: Option<(u64, Vec<Item>)>,
    /// The file that the guest is reading.
    reading: Option<u64>,
}

fn one_part(name: &[u8]) -> Result<&[u8]> {
    if is_name(name) { Ok(name) } else { Err(Errno::EINVAL) }
}

impl Server {
    /// Links in `folder` itself are the choice of whoever shares it. The guest may have `most` files at a time.
    pub fn new(folder: &Path, most: usize) -> io::Result<Server> {
        let (root, top) = Root::open(folder)?;
        let known = HashMap::from([(top.id(), ROOT)]);
        let files = HashMap::from([(ROOT, Held { node: top, given: 1 })]);
        Ok(Server { root, files, known, next: ROOT + 1, most, listing: None, reading: None })
    }

    /// Serves until the guest is gone. The error is that it has said something that is not a question.
    pub fn serve(&mut self, input: &mut impl Read, output: &mut impl Write) -> io::Result<()> {
        loop {
            let mut head = [0; HEADER];
            if let Err(e) = input.read_exact(&mut head) {
                return if e.kind() == io::ErrorKind::UnexpectedEof { Ok(()) } else { Err(e) };
            }
            // Without a header nothing says where the next question begins.
            let broken = |_| io::Error::new(io::ErrorKind::InvalidData, "the guest has sent something that is no question");
            let h = Header::parse(&head).map_err(broken)?;
            let mut body = vec![0; h.len as usize];
            input.read_exact(&mut body)?;
            if let Some(a) = self.answer(&h, &body) {
                output.write_all(&a)?;
                output.flush()?;
            }
        }
    }

    /// The whole frame, unless the question wants no answer.
    pub fn answer(&mut self, h: &Header, body: &[u8]) -> Option<Vec<u8>> {
        let request = Request::parse(h.kind, body);
        // It does not say when it has read enough. Whoever goes on with something else has.
        let now = if let Ok(Request::Read { file, .. }) = request { Some(file) } else { None };
        if let Some(before) = std::mem::replace(&mut self.reading, now).filter(|f| Some(*f) != now)
            && let Some(f) = self.files.get_mut(&before)
        {
            f.node.let_go();
        }
        let a = match request {
            Ok(Request::Forget { file }) => {
                self.forget(file);
                return None;
            }
            Ok(Request::Close { file }) => {
                if let Some(f) = self.files.get_mut(&file) {
                    f.node.rest();
                }
                return None;
            }
            Ok(r) => self.try_answer(r),
            Err(bad) => Err(bad.into()),
        };
        let (kind, body) = a.unwrap_or_else(|e| (tell::ERROR, Enc::frame().u32(e.0)));
        Some(body.end(kind, h.id, 0))
    }

    /// Closes what is open only to be faster the next time. To be called when nothing has been asked for a while.
    pub fn rest(&mut self) {
        self.files.values_mut().for_each(|f| f.node.rest());
        self.listing = None;
    }

    fn node(&mut self, file: u64) -> Result<&mut Node> {
        self.files.get_mut(&file).map(|h| &mut h.node).ok_or(Errno::EBADF)
    }

    fn forget(&mut self, file: u64) {
        let Some(h) = self.files.get_mut(&file).filter(|_| file != ROOT) else { return };
        h.given -= 1;
        if h.given == 0
            && let Some(h) = self.files.remove(&file)
        {
            self.known.remove(&h.node.id());
        }
    }

    /// Gives the guest a handle, the same one as before if it has the file.
    fn give(&mut self, mut node: Node) -> Result<(u8, Enc)> {
        let attr = node.attr()?;
        let id = node.id();
        let file = match self.known.get(&id) {
            Some(file) => *file,
            None => {
                let file = self.next;
                self.next += 1;
                node.let_go();
                self.known.insert(id, file);
                self.files.insert(file, Held { node, given: 0 });
                file
            }
        };
        self.files.get_mut(&file).ok_or(Errno::EIO)?.given += 1;
        Ok((tell::HANDLE, attr.put(Enc::frame().u64(file))))
    }

    /// Before the work, because a file that has been made must not go without an answer.
    fn check_room(&self) -> Result<()> {
        if self.files.len() < self.most { Ok(()) } else { Err(Errno::ENFILE) }
    }

    fn try_answer(&mut self, r: Request) -> Result<(u8, Enc)> {
        let done = || (tell::DONE, Enc::frame());
        Ok(match r {
            Request::Lookup { folder, name } => {
                self.check_room()?;
                let node = self.node(folder)?.lookup(one_part(name)?)?;
                self.give(node)?
            }
            Request::GetAttr { file } => (tell::ATTR, self.node(file)?.attr()?.put(Enc::frame())),
            Request::Read { file, at, len } => {
                let node = self.node(file)?;
                (tell::DATA, Enc::frame().space(len.min(MOST_DATA) as usize, |b| node.read(at, b))?)
            }
            Request::Write { file, at, data } => {
                if at.checked_add(data.len() as u64).is_none_or(|end| end > FAR) {
                    return Err(Errno::EFBIG);
                }
                if data.len() > MOST_DATA as usize {
                    return Err(Errno::EINVAL);
                }
                (tell::WRITTEN, Enc::frame().u32(self.node(file)?.write(at, data)? as u32))
            }
            Request::Create { folder, name, kind } => {
                self.check_room()?;
                let node = self.node(folder)?.create(one_part(name)?, kind)?;
                self.give(node)?
            }
            Request::Unlink { folder, name, kind } => {
                self.keep_contents(folder, one_part(name)?)?;
                self.node(folder)?.remove(name, kind)?;
                done()
            }
            Request::Rename { folder, name, to_folder, to_name, replace } => {
                (one_part(name)?, one_part(to_name)?);
                if replace {
                    self.keep_contents(to_folder, to_name)?;
                }
                let to = self.node(to_folder)?.twin()?;
                self.node(folder)?.rename(name, &to, to_name, replace)?;
                done()
            }
            Request::Truncate { file, len } => {
                if len > FAR {
                    return Err(Errno::EFBIG);
                }
                self.node(file)?.truncate(len)?;
                done()
            }
            Request::ReadDir { folder, after } => (tell::NAMES, self.list(folder, after)?),
            Request::Sync { file } => {
                self.node(file)?.sync()?;
                done()
            }
            Request::SetTime { file, mtime } => {
                self.node(file)?.set_time(mtime)?;
                done()
            }
            Request::SetMode { file, executable } => {
                self.node(file)?.set_executable(executable)?;
                done()
            }
            Request::StatFs => {
                let s = self.root.space()?;
                (tell::SPACE, Enc::frame().u32(s.block).u64(s.all).u64(s.free))
            }
            // `answer` has dealt with these.
            Request::Forget { .. } | Request::Close { .. } => return Err(Errno::EINVAL),
        })
    }

    /// A file is about to lose its name. If the guest has it, it may go on reading and writing it.
    fn keep_contents(&mut self, folder: u64, name: &[u8]) -> Result<()> {
        if !Node::NEEDS_NAME {
            return Ok(());
        }
        // Whatever is wrong with it will be found out again.
        let Ok(node) = self.node(folder)?.lookup(name) else { return Ok(()) };
        if let Some(file) = self.known.get(&node.id()).copied() {
            self.node(file)?.keep_contents()?;
        }
        Ok(())
    }

    /// The names behind the place `after`. A listing that takes several answers is that of one moment, or else
    /// listing a large folder would take the square of its size.
    fn list(&mut self, folder: u64, after: u64) -> Result<Enc> {
        let items = match self.listing.take() {
            Some((f, items)) if f == folder && after != 0 => items,
            _ => {
                let mut items = self.node(folder)?.list()?;
                items.retain(|i| is_name(&i.name));
                items.sort_by_cached_key(|i| place(&i.name));
                items.dedup_by_key(|i| place(&i.name));
                items
            }
        };
        let from = items.partition_point(|i| place(&i.name) <= after);
        let mut size = 0;
        let count = items[from..].iter().take_while(|i| {
            size += i.name.len() + 13;
            size <= PART
        });
        let some = &items[from..from + count.count()];
        let next = if from + some.len() < items.len() { some.last().map_or(0, |i| place(&i.name)) } else { 0 };
        let e = Enc::frame().u64(next).u32(some.len() as u32);
        let e = some.iter().fold(e, |e, i| i.kind.put(e.bytes(&i.name).u64(i.ino)));
        if next != 0 {
            self.listing = Some((folder, items));
        }
        Ok(e)
    }
}
