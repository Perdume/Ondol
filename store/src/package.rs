//! Alpine packages: up to three gzip members one after the other.  The first one has the signature, the
//! second one `.PKGINFO`, which knows the hash of the third one, and that has the files.

use std::collections::BTreeMap;
use std::fs::{self, File, FileTimes, Permissions};
use std::io::{BufWriter, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, lchown, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::tar::{Entry, Kind, Taker, Tar};
use crate::{Error, Res, fail, gzip};
use ondol_ab::sha256;

pub const INFO: &str = ".PKGINFO";

/// Keeps the files of a small archive in memory.
#[derive(Default)]
struct InMemory(BTreeMap<String, Vec<u8>>, String);

impl Taker for InMemory {
    fn begin(&mut self, e: &Entry) -> Res<()> {
        self.1.clone_from(&e.name);
        self.0.insert(e.name.clone(), Vec::new());
        Ok(())
    }

    fn data(&mut self, b: &[u8]) -> Res<()> {
        const MOST: usize = 4 << 20;
        let v = self.0.entry(self.1.clone()).or_default();
        if v.len() + b.len() > MOST {
            return fail("the control part is too large");
        }
        v.extend(b);
        Ok(())
    }

    fn end(&mut self) -> Res<()> {
        Ok(())
    }
}

pub struct Package {
    path: PathBuf,
    info: Vec<u8>,
    pub name: String,
    version: String,
    datahash: String,
    /// What it needs, and what it is good for, without versions.
    pub needs: Vec<String>,
    pub gives: Vec<String>,
}

/// A name without the version that is asked for.
fn plain(s: &str) -> String {
    s.split(['<', '>', '=', '~']).next().unwrap_or("").to_string()
}

impl Package {
    /// Reads what the package says about itself.
    pub fn read(path: &Path) -> Res<Package> {
        let raw = fs::read(path)?;
        let (info, _) = control(&raw)?;
        let text = std::str::from_utf8(&info).or(fail("its description is not UTF-8"))?;
        let all = |key: &str| -> Vec<String> {
            let pairs = text.lines().filter_map(|l| l.split_once(" = "));
            pairs.filter(|p| p.0 == key).map(|p| p.1.trim().to_string()).collect()
        };
        let one = |key: &str| all(key).pop().ok_or(Error::from(format!("it does not tell its {key}")));
        let (name, version) = (one("pkgname")?, one("pkgver")?);
        if name.is_empty() || [&name, &version].iter().any(|s| s.contains('/')) {
            return fail("it has a strange name");
        }
        let mut gives: Vec<String> = all("provides").iter().map(|s| plain(s)).collect();
        gives.push(name.clone());
        // With a `!` in front it is something that must not be there, for which other tools care.
        let needs = all("depend").iter().filter(|s| !s.starts_with('!')).map(|s| plain(s)).collect();
        Ok(Package { path: path.into(), name, version, datahash: one("datahash")?, needs, gives, info })
    }

    /// The name of its folder in the store, and the files, still packed. Nobody has changed them on the way.
    pub fn open(&self) -> Res<(String, Data)> {
        let raw = fs::read(&self.path)?;
        let (info, at) = control(&raw)?;
        if info != self.info || sha256::hex(&raw[at..]) != self.datahash {
            return fail(format!("{} is damaged", self.path.display()));
        }
        Ok((format!("{}-{}-{}", sha256::hex(&raw), self.name, self.version), Data { raw, at, info }))
    }
}

pub struct Data {
    raw: Vec<u8>,
    at: usize,
    info: Vec<u8>,
}

impl Data {
    /// Makes the folder `to`, with all that is in the package.
    pub fn unpack(&self, to: &Path) -> Res<()> {
        fs::create_dir(to)?;
        let mut t = Tar::new(OnDisk { root: to.into(), now: None, dirs: Vec::new() });
        gzip::unpack(&self.raw[self.at..], &mut |b| t.feed(b))?;
        for (path, e) in t.finish()?.dirs.iter().rev() {
            set(path, e)?;
        }
        fs::write(to.join(INFO), &self.info)?;
        fs::set_permissions(to, Permissions::from_mode(0o755))?;
        Ok(())
    }
}

/// Finds `.PKGINFO`, and where the files begin.
fn control(raw: &[u8]) -> Res<(Vec<u8>, usize)> {
    let mut at = 0;
    for _ in 0..2 {
        let mut t = Tar::new(InMemory::default());
        at += gzip::unpack(&raw[at..], &mut |b| t.feed(b))?;
        if let Some(info) = t.finish()?.0.remove(INFO) {
            return Ok((info, at));
        }
    }
    fail("it is no package")
}

/// Puts an archive into a folder.
struct OnDisk {
    root: PathBuf,
    now: Option<(PathBuf, Option<BufWriter<File>>, Entry)>,
    dirs: Vec<(PathBuf, Entry)>,
}

/// Mode, owner and time, as the archive has them.
fn set(path: &Path, e: &Entry) -> Res<()> {
    let m = fs::metadata(path)?;
    if (m.uid(), m.gid()) != e.owner {
        lchown(path, Some(e.owner.0), Some(e.owner.1))?;
    }
    fs::set_permissions(path, Permissions::from_mode(e.mode))?;
    let t = SystemTime::UNIX_EPOCH + Duration::from_secs(e.time);
    File::open(path)?.set_times(FileTimes::new().set_accessed(t).set_modified(t))?;
    Ok(())
}

impl OnDisk {
    /// The place of a name. It is below the root, and no link leads away from there.
    fn place(&self, name: &str) -> Res<PathBuf> {
        let mut path = self.root.clone();
        let parts: Vec<&str> = name.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
        for (i, p) in parts.iter().enumerate() {
            if *p == ".." || i > 0 && !fs::symlink_metadata(&path)?.is_dir() {
                return fail(format!("{name} is not inside the package"));
            }
            path.push(p);
        }
        Ok(path)
    }
}

impl Taker for OnDisk {
    fn begin(&mut self, e: &Entry) -> Res<()> {
        // Archives need not have the folders that their files are in.
        if let Some((dir, _)) = e.name.trim_end_matches('/').rsplit_once('/') {
            let mut path = String::new();
            for p in dir.split('/') {
                path = path + p + "/";
                let dir = self.place(&path)?;
                if fs::symlink_metadata(&dir).is_err() {
                    fs::create_dir(&dir)?;
                }
            }
        }
        let path = self.place(&e.name)?;
        let mut file = None;
        match &e.kind {
            Kind::Dir if path == self.root => {}
            Kind::Dir => {
                if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                    fs::create_dir(&path)?;
                }
                self.dirs.push((path.clone(), e.clone()));
            }
            Kind::File => file = Some(BufWriter::with_capacity(64 << 10, File::create_new(&path)?)),
            Kind::Symlink(to) => symlink(to, &path)?,
            Kind::Link(to) => fs::hard_link(self.place(to)?, &path)?,
        }
        self.now = Some((path, file, e.clone()));
        Ok(())
    }

    fn data(&mut self, b: &[u8]) -> Res<()> {
        if let Some((_, Some(f), _)) = &mut self.now {
            f.write_all(b)?;
        }
        Ok(())
    }

    fn end(&mut self) -> Res<()> {
        if let Some((path, Some(f), e)) = self.now.take() {
            f.into_inner().map_err(|e| e.into_error())?;
            set(&path, &e)?;
        }
        Ok(())
    }
}
