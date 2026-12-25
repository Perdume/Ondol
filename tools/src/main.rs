//! Builds a bootable Ondol disk image. Usually called through `../mkimage`, which also
//! builds the kernel and the boot code. The image format is specified in docs/BOOT.md.

mod kernel;
mod layout;
mod rootfs;

use std::fs::{self, File, OpenOptions};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage: ondol-mkimage --mbr FILE --stage2 FILE --kernel ELF [--no-fs] \
                     OUT.img SIZE_MIB DEST=SRC [DEST=SRC ...]";
const MIB: u64 = 1 << 20;

struct Args {
    mbr: PathBuf,
    stage2: PathBuf,
    kernel: PathBuf,
    no_fs: bool,
    out: PathBuf,
    mib: u64,
    files: Vec<(String, PathBuf)>,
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

fn parse(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    let (mut mbr, mut stage2, mut kernel, mut no_fs) = (None, None, None, false);
    let mut plain = Vec::new();
    while let Some(a) = args.next() {
        let slot = match a.as_str() {
            "--mbr" => &mut mbr,
            "--stage2" => &mut stage2,
            "--kernel" => &mut kernel,
            "--no-fs" => {
                no_fs = true;
                continue;
            }
            s if s.starts_with("--") => return Err(format!("unknown option {s}\n{USAGE}")),
            _ => {
                plain.push(a);
                continue;
            }
        };
        *slot = Some(PathBuf::from(args.next().ok_or_else(|| format!("{a} needs a value\n{USAGE}"))?));
    }
    let (Some(mbr), Some(stage2), Some(kernel)) = (mbr, stage2, kernel) else {
        return Err(format!("--mbr, --stage2 and --kernel are required\n{USAGE}"));
    };
    let [out, mib, files @ ..] = plain.as_slice() else {
        return Err(USAGE.into());
    };
    let mib = mib.parse().map_err(|_| format!("bad size in MiB: {mib:?}"))?;
    let files = files.iter().map(|f| parse_file(f)).collect::<Result<Vec<_>, _>>()?;
    for (i, (dest, _)) in files.iter().enumerate() {
        if files[..i].iter().any(|(d, _)| d == dest) {
            return Err(format!("{dest} is given twice"));
        }
    }
    if no_fs && !files.is_empty() {
        return Err("--no-fs leaves nowhere to put files".into());
    }
    Ok(Args { mbr, stage2, kernel, no_fs, out: out.into(), mib, files })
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

fn build(a: &Args) -> Result<String, String> {
    let read = |p: &Path| fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
    let kernel = kernel::Kernel::from_elf(&read(&a.kernel)?).map_err(|e| format!("{}: {e}", a.kernel.display()))?;
    let bytes = a.mib.checked_mul(MIB).ok_or("the image is too large")?;

    let name = match a.out.components().next_back() {
        Some(Component::Normal(n)) => n.to_string_lossy().into_owned(),
        _ => return Err(format!("{}: not a file name", a.out.display())),
    };
    let tmp = Temporary(a.out.with_file_name(format!(".{name}.{}.tmp", std::process::id())));
    let io = |what: &'static str| move |e: std::io::Error| format!("{what}: {e}");
    let image: File = OpenOptions::new().read(true).write(true).create_new(true).open(&tmp.0)
        .map_err(|e| format!("{}: {e}", tmp.0.display()))?;
    image.set_len(bytes).map_err(io("setting the image size"))?;

    let part = layout::place(&image, bytes, &read(&a.mbr)?, &read(&a.stage2)?, &kernel.to_disk())
        .map_err(io("boot area"))?;
    let filesystem = if a.no_fs {
        "empty partition"
    } else {
        rootfs::build(&image, part.first_block, part.blocks, &a.files).map_err(io("root filesystem"))?;
        "filesystem"
    };
    drop(image);
    fs::rename(&tmp.0, &a.out).map_err(|e| format!("{}: {e}", a.out.display()))?;
    Ok(format!("{}: {} MiB, kernel {} bytes, {filesystem} from LBA {}",
               a.out.display(), a.mib, kernel.file_bytes(), part.first_block * 8))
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
        assert_eq!((a.mib, a.files.len(), a.no_fs), (128, 2, false));
        assert_eq!(a.files[1].0, "/a/b");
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
