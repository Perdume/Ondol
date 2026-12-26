//! Builds a bootable Ondol disk image. Usually called through `../mkimage`, which also
//! builds the kernel and the boot code. The image format is specified in docs/BOOT.md.

mod kernel;

use ondol_ab::disk::{Bytes, lay_out};
use ondol_ab::package::{Part, hash};
use ondol_image::{layout, rootfs};
use ondol_ab::{BLOCK, Header, Meta, Package, PublicKey, Refusal, Region, SecretKey};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage: ondol-mkimage --mbr FILE --stage2 FILE --kernel ELF [--no-fs] OUT.img SIZE_MIB DEST=SRC [DEST=SRC ...]
       ondol-mkimage --data OUT.img SIZE_MIB
       ondol-mkimage --base OUT.img FOLDER
       ondol-mkimage --bare OUT.elf ELF
       ondol-mkimage --package OUT.opk --key KEY.pem --version TEXT --security-epoch N --kernel ELF SYSTEM_MIB DEST=SRC [DEST=SRC ...]
       ondol-mkimage --device OUT.img --trust PUB.pem --slot-mib N --data-mib N PACKAGE";
const MIB: u64 = 1 << 20;

struct Args {
    out: PathBuf,
    what: What,
}

type Files = Vec<(String, PathBuf)>;

enum What {
    /// A disk that boots.
    System { mib: u64, mbr: PathBuf, stage2: PathBuf, kernel: PathBuf, no_fs: bool, files: Files },
    /// One with an empty filesystem and nothing else.
    Data { mib: u64 },
    /// The system of `ondol`, which is only read: exactly as large as it has to be, with what is in the folder.
    Base { tree: PathBuf },
    /// A kernel for a launcher: only what is loaded.
    Bare { kernel: PathBuf },
    /// A signed kernel and system (docs/UPDATE.md).
    Package { system_mib: u64, key: PathBuf, version: String, security: u64, kernel: PathBuf, files: Files },
    /// A disk with two slots for them, and one of them in the first.
    Device { trust: PathBuf, slot_mib: u64, data_mib: u64, package: PathBuf },
}

fn main() -> ExitCode {
    match parse(std::env::args().skip(1)).and_then(|a| build(&a)) {
        Ok(summary) => {
            println!("{summary}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("mkimage: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Options that take a value.
const VALUES: [&str; 11] = [
    "--mbr", "--stage2", "--kernel", "--package", "--key", "--version", "--security-epoch", "--device", "--trust", "--slot-mib", "--data-mib",
];

fn parse(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    let usage = |why: String| format!("{why}\n{USAGE}");
    let (mut given, mut plain) = (BTreeMap::new(), Vec::new());
    while let Some(a) = args.next() {
        if matches!(a.as_str(), "--no-fs" | "--data" | "--base" | "--bare") {
            given.insert(a, String::new());
        } else if VALUES.contains(&a.as_str()) {
            let value = args.next().ok_or_else(|| usage(format!("{a} needs a value")))?;
            given.insert(a, value);
        } else if a.starts_with("--") {
            return Err(usage(format!("unknown option {a}")));
        } else {
            plain.push(a);
        }
    }
    let number = |s: &str| s.parse().map_err(|_| format!("bad number: {s:?}"));
    let mut plain = plain.into_iter();
    let mut next = |what: &str| plain.next().ok_or_else(|| usage(format!("{what} is missing")));
    let a = if given.remove("--data").is_some() {
        Args { out: next("OUT.img")?.into(), what: What::Data { mib: number(&next("SIZE_MIB")?)? } }
    } else if given.remove("--base").is_some() {
        Args { out: next("OUT.img")?.into(), what: What::Base { tree: next("FOLDER")?.into() } }
    } else if given.remove("--bare").is_some() {
        Args { out: next("OUT.elf")?.into(), what: What::Bare { kernel: next("ELF")?.into() } }
    } else if let Some(out) = given.remove("--package") {
        let mut value = |k: &str| given.remove(k).ok_or_else(|| usage(format!("--package needs {k}")));
        let (key, version, security, kernel) = (value("--key")?, value("--version")?, value("--security-epoch")?, value("--kernel")?);
        let system_mib = number(&next("SYSTEM_MIB")?)?;
        let files = parse_files(&mut plain)?;
        Args { out: out.into(), what: What::Package { system_mib, key: key.into(), version, security: number(&security)?, kernel: kernel.into(), files } }
    } else if let Some(out) = given.remove("--device") {
        let mut value = |k: &str| given.remove(k).ok_or_else(|| usage(format!("--device needs {k}")));
        let (trust, slot_mib, data_mib) = (value("--trust")?, number(&value("--slot-mib")?)?, number(&value("--data-mib")?)?);
        Args { out: out.into(), what: What::Device { trust: trust.into(), slot_mib, data_mib, package: next("PACKAGE")?.into() } }
    } else {
        let (out, mib) = (next("OUT.img")?, number(&next("SIZE_MIB")?)?);
        let mut value = |k: &str| given.remove(k).map(PathBuf::from).ok_or_else(|| usage(format!("{k} is required")));
        let (mbr, stage2, kernel) = (value("--mbr")?, value("--stage2")?, value("--kernel")?);
        let no_fs = given.remove("--no-fs").is_some();
        let files = parse_files(&mut plain)?;
        if no_fs && !files.is_empty() {
            return Err("--no-fs leaves nowhere to put files".into());
        }
        Args { out: out.into(), what: What::System { mib, mbr, stage2, kernel, no_fs, files } }
    };
    match (given.keys().next(), plain.next()) {
        (None, None) => Ok(a),
        (Some(k), _) => Err(usage(format!("{k} does not belong here"))),
        (None, Some(x)) => Err(usage(format!("{x:?} does not belong here"))),
    }
}

fn parse_files(args: &mut impl Iterator<Item = String>) -> Result<Files, String> {
    let files = args.map(|f| parse_file(&f)).collect::<Result<Vec<_>, _>>()?;
    for (i, (dest, _)) in files.iter().enumerate() {
        if files[..i].iter().any(|(d, _)| d == dest) {
            return Err(format!("{dest} is given twice"));
        }
    }
    Ok(files)
}

/// `DEST=SRC`, split at the first `=`. DEST must be a clean absolute path.
fn parse_file(arg: &str) -> Result<(String, PathBuf), String> {
    let (dest, src) = arg.split_once('=').ok_or_else(|| format!("expected DEST=SRC, got {arg:?}"))?;
    let clean = dest.strip_prefix('/').is_some_and(|rest| {
        rest.split('/').all(|name| !matches!(name, "" | "." | ".."))
    });
    if !clean {
        return Err(format!("{dest:?} is not a plain absolute path"));
    }
    match fs::metadata(src) {
        Ok(m) if m.is_file() => Ok((dest.into(), src.into())),
        Ok(_) => Err(format!("{src} is not a regular file")),
        Err(e) => Err(format!("{src}: {e}")),
    }
}

/// Removes the unfinished image unless it was renamed into place.
struct Temporary(PathBuf);

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn io<T>(what: &str, r: std::io::Result<T>) -> Result<T, String> {
    r.map_err(|e| format!("{what}: {e}"))
}

fn mib(n: u64) -> Result<u64, String> {
    n.checked_mul(MIB).filter(|n| *n > 0).ok_or(format!("{n} MiB is no size"))
}

fn build(a: &Args) -> Result<String, String> {
    let name = match a.out.components().next_back() {
        Some(Component::Normal(n)) => n.to_string_lossy().into_owned(),
        _ => return Err(format!("{}: not a file name", a.out.display())),
    };
    let tmp = Temporary(a.out.with_file_name(format!(".{name}.{}.tmp", std::process::id())));
    let mut image: File = OpenOptions::new().read(true).write(true).create_new(true).open(&tmp.0)
        .map_err(|e| format!("{}: {e}", tmp.0.display()))?;
    let content = match &a.what {
        What::Data { mib: size } => {
            let bytes = mib(*size)?;
            io("setting the image size", image.set_len(bytes))?;
            let part = io("partition table", layout::place_data(&image, bytes))?;
            io("filesystem", rootfs::build_empty(&image, part.first_block, part.blocks, &[]))?;
            format!("{size} MiB, empty filesystem from LBA {}", part.first_block * 8)
        }
        What::Base { tree: from } => {
            let tree = rootfs::Tree::read(from).map_err(|e| format!("{}: {e}", from.display()))?;
            let bytes = MIB + tree.format().1 * BLOCK;
            io("setting the image size", image.set_len(bytes))?;
            let part = io("partition table", layout::place_data(&image, bytes))?;
            io("filesystem", rootfs::build_base(&image, part.first_block, part.blocks, &tree))?;
            format!("{} MiB, the system of ondol", bytes / MIB)
        }
        What::Bare { kernel } => {
            let elf = kernel::stripped(&read(kernel)?).map_err(|e| format!("{}: {e}", kernel.display()))?;
            io("the kernel", image.write_all(&elf))?;
            format!("a kernel of {} bytes", elf.len())
        }
        What::System { mib: size, mbr, stage2, kernel, no_fs, files } => {
            let bytes = mib(*size)?;
            io("setting the image size", image.set_len(bytes))?;
            let elf = kernel::Kernel::from_elf(&read(kernel)?).map_err(|e| format!("{}: {e}", kernel.display()))?;
            let part = io("boot area", layout::place(&image, bytes, &read(mbr)?, &read(stage2)?, &elf.to_disk()))?;
            let filesystem = if *no_fs {
                "empty partition"
            } else {
                io("root filesystem", rootfs::build(&image, part.first_block, part.blocks, files, &[]))?;
                "filesystem"
            };
            format!("{size} MiB, kernel {} bytes, {filesystem} from LBA {}", elf.file_bytes(), part.first_block * 8)
        }
        What::Package { system_mib, key, version, security, kernel, files } => {
            package(&mut image, mib(*system_mib)?, key, version, *security, kernel, files)?
        }
        What::Device { trust, slot_mib, data_mib, package } => device(&mut image, trust, mib(*slot_mib)?, mib(*data_mib)?, package)?,
    };
    drop(image);
    fs::rename(&tmp.0, &a.out).map_err(|e| format!("{}: {e}", a.out.display()))?;
    Ok(format!("{}: {content}", a.out.display()))
}

/// Programs that have more than one name.
const NAMES: [(&str, &str); 2] = [("/sbin/ondol-update", "ondol-init"), ("/sbin/ondol-boot-confirm", "ondol-init")];

/// The names of what is in this busybox. Only it knows, so it has to run here.
fn applets(busybox: &Path) -> Result<Vec<String>, String> {
    use std::os::unix::{fs::PermissionsExt, process::CommandExt};
    let failed = |e: String| format!("{}: cannot ask it for its applets: {e}", busybox.display());
    let copy = Temporary(std::env::temp_dir().join(format!("ondol-busybox-{}", std::process::id())));
    let ready = fs::write(&copy.0, read(busybox)?).and_then(|()| fs::set_permissions(&copy.0, fs::Permissions::from_mode(0o700)));
    ready.map_err(|e| failed(e.to_string()))?;
    let answer = std::process::Command::new(&copy.0).arg0("busybox").arg("--list").env_clear().stdin(std::process::Stdio::null()).output();
    let answer = answer.map_err(|e| failed(e.to_string()))?;
    if !answer.status.success() {
        return Err(failed(answer.status.to_string()));
    }
    let names = String::from_utf8_lossy(&answer.stdout).lines().map(String::from).collect::<Vec<_>>();
    match names.iter().find(|n| n.is_empty() || n.contains('/') || n.starts_with('.')) {
        Some(n) => Err(failed(format!("{n:?} is no name"))),
        None => Ok(names),
    }
}

fn package(out: &mut File, system: u64, key: &Path, version: &str, security: u64, kernel: &Path, files: &Files) -> Result<String, String> {
    let key = SecretKey::from_pem(&text(key)?).map_err(|e| format!("{}: {e}", key.display()))?;
    let kernel = kernel::stripped(&read(kernel)?).map_err(|e| format!("{}: {e}", kernel.display()))?;
    let part = |len: u64| Part { len, sha256: [0; 32] };
    let mut h = Header { security, version: version.into(), kernel: part(kernel.len() as u64), system: part(system) };
    io("setting the size", out.set_len(h.len()))?;
    io("kernel", out.write_at(h.kernel_at(), &kernel))?;
    let source = |dest: &str| files.iter().find(|(d, _)| d == dest).map(|(_, src)| src);
    // Nobody can add names later: the system is only read.
    let mut links: Vec<(String, &str)> = Vec::new();
    if source("/sbin/ondol-init").is_some() {
        links.extend(NAMES.map(|(path, to)| (path.to_string(), to)));
    }
    if let Some(busybox) = source("/bin/busybox") {
        links.extend(applets(busybox)?.into_iter().map(|name| (format!("/bin/{name}"), "busybox")));
    }
    links.retain(|(path, _)| source(path).is_none());
    io("system", rootfs::build(out, h.system_at() / BLOCK, system / BLOCK, files, &links))?;
    let (kernel_at, system_at) = (h.kernel_at(), h.system_at());
    for (at, part) in [(kernel_at, &mut h.kernel), (system_at, &mut h.system)] {
        part.sha256 = io("reading it again", hash(out, Region { at, len: part.len }))?;
    }
    io("header", out.write_at(0, &h.to_bytes(&key).map_err(|e| e.to_string())?))?;
    Ok(format!("version {version}, security epoch {security}, kernel {} bytes, system {} MiB", kernel.len(), system / MIB))
}

fn device(out: &mut File, trust: &Path, slot: u64, data: u64, package: &Path) -> Result<String, String> {
    let key = PublicKey::from_pem(&text(trust)?).map_err(|e| format!("{}: {e}", trust.display()))?;
    let bad = |e: Refusal| format!("{}: {e}", package.display());
    let mut from = File::open(package).map_err(|e| bad(e.into()))?;
    let place = Region { at: 0, len: from.len().map_err(|e| bad(e.into()))? };
    let p = Package::open(&mut from, place, &key).and_then(|p| p.check(&mut from).map(|()| p)).map_err(bad)?;
    if p.header.len() != place.len {
        return Err(format!("{}: there is something behind its end", package.display()));
    }
    let parts = io("partition table", lay_out(out, slot, data, key, Meta::first(p.header.security)))?;
    io("setting the image size", out.set_len(parts[3].at + parts[3].len))?;
    p.copy(&mut from, out, parts[1]).map_err(bad)?;
    // What the system calls /data/epochs/1. Later ones begin as copies.
    io("data", rootfs::build_empty(out, parts[3].at / BLOCK, parts[3].len / BLOCK, &["/epochs", "/epochs/1", "/current"]))?;
    Ok(format!("version {} in slot A, 2 slots of {} MiB, {} MiB for data", p.header.version, slot / MIB, data / MIB))
}

fn text(p: &Path) -> Result<String, String> {
    fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn read(p: &Path) -> Result<Vec<u8>, String> {
    fs::read(p).map_err(|e| format!("{}: {e}", p.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Result<Args, String> {
        let boot = "--mbr m --stage2 s --kernel k ";
        parse((boot.to_string() + line).split_whitespace().map(String::from))
    }

    #[test]
    fn accepts_the_contract_command_line() {
        let a = args("out.img 128 /bin/sh=/proc/self/exe /a/b=/proc/self/exe").unwrap();
        let What::System { mib, files, no_fs, .. } = a.what else { panic!("not a system") };
        assert_eq!((mib, files.len(), no_fs), (128, 2, false));
        assert_eq!(files[1].0, "/a/b");
    }

    #[test]
    fn a_data_disk_needs_no_kernel() {
        let parsed = |line: &str| parse(line.split_whitespace().map(String::from));
        assert!(matches!(parsed("--data out.img 64"), Ok(Args { what: What::Data { mib: 64 }, .. })));
        for bad in ["--data out.img", "--data out.img 64 /a=/proc/self/exe", "--data --no-fs out.img 64", "--data --kernel k out.img 64"] {
            assert!(parsed(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn packages_and_devices() {
        let parsed = |line: &str| parse(line.split_whitespace().map(String::from));
        let package = "--package p.opk --key k --version 4.1 --security-epoch 7 --kernel k";
        assert!(matches!(parsed(&format!("{package} 16 /a=/proc/self/exe")).unwrap().what, What::Package { system_mib: 16, security: 7, .. }));
        assert!(matches!(parsed("--device d.img --trust t --slot-mib 64 --data-mib 9 p.opk").unwrap().what, What::Device { slot_mib: 64, data_mib: 9, .. }));
        for bad in [package, "--package p.opk 16", &format!("{package} 16 --trust t"), &format!("{package} --security-epoch x 16"),
                    "--device d.img --trust t --slot-mib 64 p.opk", "--device d.img --trust t --slot-mib 64 --data-mib 9",
                    "--device d.img --trust t --slot-mib 64 --data-mib 9 p.opk another"] {
            assert!(parsed(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn splits_at_the_first_equals_sign() {
        let dir = std::env::temp_dir().join(format!("mk=image-{}", std::process::id()));
        fs::write(&dir, "x").unwrap();
        let got = parse_file(&format!("/a={}", dir.display()));
        fs::remove_file(&dir).unwrap();
        assert_eq!(got.unwrap(), ("/a".to_string(), dir));
    }

    #[test]
    fn rejects_bad_arguments() {
        for bad in ["", "o.img", "o.img x", "o.img -1", "o.img 1 /a", "o.img 1 a=/proc/self/exe", "o.img 1 /=/proc/self/exe",
                    "o.img 1 /a/../b=/proc/self/exe", "o.img 1 /a//b=/proc/self/exe", "o.img 1 /a/=/proc/self/exe",
                    "o.img 1 /a=/no/such/file", "o.img 1 /a=/tmp", "o.img 1 /a=/proc/self/exe /a=/proc/self/exe",
                    "--wat o.img 1", "--no-fs o.img 1 /a=/proc/self/exe", "o.img 1 --kernel"] {
            assert!(args(bad).is_err(), "accepted {bad:?}");
        }
    }
}
