//! The command line.

use crate::Fail;
use crate::machine::Net;
use ondol_proto::commands::is_snapshot_name;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

pub const HELP: &str = "\
Ondol: 폴더 하나에 든 작은 컴퓨터

  ondol shell                     셸을 엽니다. 기계가 꺼져 있으면 켭니다.
  ondol run -- 명령 …             명령 하나를 돌립니다. 입력, 출력, 종료 코드가 그대로 이어집니다.
  ondol up [--mount 폴더] [--net none|user]
                                  기계를 켭니다. --mount는 그 폴더를 /mnt/host에 보이고, --net user는 인터넷에 잇습니다.
  ondol down                      기계를 끕니다.
  ondol status [--json]           켜져 있는지 봅니다.

  ondol snap 이름                 지금의 파일을 이름으로 남깁니다.
  ondol rewind 이름               그때로 되돌립니다. 돌던 명령과 셸은 끝납니다.
  ondol snaps [--json]            남긴 이름들

  ondol doctor [--json]           이 컴퓨터에서 어떻게 도는지, 빠진 것이 있는지 봅니다.
  ondol install [--dir 폴더]      관리자 권한 없이 `ondol` 명령을 등록합니다.
  ondol uninstall                 등록한 것을 되돌립니다. 자료는 그대로 둡니다.

어느 명령에나 `--instance 이름`을 붙여 다른 기계를 쓸 수 있습니다. 안 적으면 main입니다.
";

#[derive(Default)]
pub struct Options {
    /// The folder that the guest sees at /mnt/host.
    pub share: Option<PathBuf>,
    pub net: Net,
}

pub enum Command {
    Help,
    Version,
    Up(Options),
    Down,
    Status { json: bool },
    Shell,
    Run { args: Vec<OsString> },
    Snap(String),
    Rewind(String),
    Snaps { json: bool },
    Doctor { json: bool },
    Install { to: Option<PathBuf> },
    Uninstall,
    /// What `client` starts in the background. Nobody types this.
    Serve(Options),
}

pub struct Args {
    pub instance: String,
    pub command: Command,
}

/// The name of `Command::Serve`.
pub const SERVE: &str = "--serve-instance";

/// Options, and whether they take a value.
const OPTIONS: [(&str, bool); 6] =
    [("--instance", true), ("--mount", true), ("--net", true), ("--json", false), ("--in-place", false), ("--dir", true)];

fn usage<T>(why: impl Into<String>) -> Result<T, Fail> {
    Err(Fail::Usage(why.into()))
}

/// What was given, until somebody has asked for it.
struct Given {
    options: Vec<(&'static str, OsString)>,
    words: std::vec::IntoIter<OsString>,
    /// What comes behind `--`.
    rest: Option<Vec<OsString>>,
}

impl Given {
    fn read(mut args: impl Iterator<Item = OsString>) -> Result<Given, Fail> {
        let (mut options, mut words) = (Vec::new(), Vec::new());
        while let Some(a) = args.next() {
            if a == "--" {
                return Ok(Given { options, words: words.into_iter(), rest: Some(args.collect()) });
            }
            let text = a.to_string_lossy();
            if !text.starts_with("--") || a == SERVE || matches!(&*text, "--help" | "--version") {
                // Everything behind `run` belongs to its command, also what looks like an option of ours.
                let runs = words.is_empty() && a == "run";
                words.push(a);
                if runs && let Some(next) = args.next() {
                    if next == "--instance" {
                        let Some(name) = args.next() else { return usage("--instance 뒤에 이름이 없습니다.") };
                        options.push(("--instance", name));
                        args.next().filter(|a| a != "--").into_iter().for_each(|a| words.push(a));
                    } else if next != "--" {
                        words.push(next);
                    }
                    let rest = words.drain(1..).chain(args).collect();
                    return Ok(Given { options, words: words.into_iter(), rest: Some(rest) });
                }
                continue;
            }
            let Some((name, takes)) = OPTIONS.iter().find(|(n, _)| a == *n) else { return usage(format!("{text}: 모르는 선택지입니다.")) };
            if options.iter().any(|(n, _)| n == name) {
                return usage(format!("{name}을(를) 두 번 적었습니다."));
            }
            let value = if *takes { args.next() } else { Some(OsString::new()) };
            let Some(value) = value else { return usage(format!("{name} 뒤에 값이 없습니다.")) };
            options.push((name, value));
        }
        Ok(Given { options, words: words.into_iter(), rest: None })
    }

    fn option(&mut self, name: &str) -> Option<OsString> {
        let i = self.options.iter().position(|(n, _)| *n == name)?;
        Some(self.options.swap_remove(i).1)
    }

    fn flag(&mut self, name: &str) -> bool {
        self.option(name).is_some()
    }

    fn word(&mut self, what: &str) -> Result<OsString, Fail> {
        self.words.next().map_or_else(|| usage(format!("{what}을(를) 적어 주세요.")), Ok)
    }

    fn snapshot(&mut self) -> Result<String, Fail> {
        let name = self.word("스냅샷의 이름")?;
        match name.to_str().filter(|n| is_snapshot_name(n.as_bytes())) {
            Some(n) => Ok(n.into()),
            None => usage("스냅샷의 이름은 영어 글자, 숫자, `.`, `_`, `-`로 64자까지이고, 글자나 숫자로 시작합니다."),
        }
    }

    fn machine(&mut self) -> Result<Options, Fail> {
        let net = match self.option("--net").as_deref().map(OsStr::to_str) {
            None | Some(Some("none")) => Net::None,
            Some(Some("user")) => Net::User,
            _ => return usage("--net은 none이나 user입니다."),
        };
        Ok(Options { share: self.option("--mount").map(PathBuf::from), net })
    }

    fn path(&mut self, name: &str) -> Option<PathBuf> {
        self.option(name).map(PathBuf::from)
    }
}

/// It is a part of the name of a file, on every system there is.
fn is_instance(name: &str) -> bool {
    (1..=32).contains(&name.len()) && name.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-')) && !name.starts_with('-') && !is_taken(name)
}

/// Windows does not make files with these names, whatever is behind the dot.
fn is_taken(name: &str) -> bool {
    let numbered = |n: &str| n.strip_prefix("com").or(n.strip_prefix("lpt")).is_some_and(|n| n.len() == 1 && n != "0");
    // The system is in the same folder as the disks.
    matches!(name, "con" | "prn" | "aux" | "nul" | "base") || numbered(name)
}

pub fn parse(args: impl Iterator<Item = OsString>) -> Result<Args, Fail> {
    let mut g = Given::read(args)?;
    let instance = g.option("--instance").map_or(Ok("main".into()), OsString::into_string);
    let Some(instance) = instance.ok().filter(|n| is_instance(n)) else {
        return usage("인스턴스의 이름은 영어 소문자, 숫자, `-`로 32자까지입니다.");
    };
    let what = g.word("무엇을 할지")?;
    let command = match what.to_str().unwrap_or_default() {
        "help" | "--help" => Command::Help,
        "version" | "--version" => Command::Version,
        "up" => Command::Up(g.machine()?),
        "down" => Command::Down,
        "status" => Command::Status { json: g.flag("--json") },
        "shell" => Command::Shell,
        "run" => match g.rest.take() {
            Some(args) if !args.is_empty() => Command::Run { args },
            _ => return usage("돌릴 명령을 적어 주세요. 예: ondol run -- ls -l"),
        },
        "snap" => Command::Snap(g.snapshot()?),
        "rewind" => Command::Rewind(g.snapshot()?),
        "snaps" => Command::Snaps { json: g.flag("--json") },
        "doctor" => Command::Doctor { json: g.flag("--json") },
        "install" => {
            let (here, to) = (g.flag("--in-place"), g.path("--dir"));
            if here && to.is_some() {
                return usage("--in-place와 --dir 가운데 하나만 적어 주세요.");
            }
            Command::Install { to }
        }
        "uninstall" => Command::Uninstall,
        SERVE => Command::Serve(g.machine()?),
        _ => return usage(format!("{}: 모르는 명령입니다.", what.to_string_lossy())),
    };
    let what = what.to_string_lossy();
    if let Some((name, _)) = g.options.first() {
        return usage(format!("`{what}`에는 {name}을(를) 붙일 수 없습니다."));
    }
    if let Some(w) = g.words.next().or(g.rest.and_then(|r| r.into_iter().next())) {
        return usage(format!("`{what}`에 {}은(는) 필요 없습니다.", w.to_string_lossy()));
    }
    Ok(Args { instance, command })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(args: &[&str]) -> Option<Args> {
        parse(args.iter().map(OsString::from)).ok()
    }

    #[test]
    fn what_belongs_to_the_command_of_run_is_not_looked_at() {
        for line in [&["run", "--", "ls", "--json", "--"][..], &["run", "ls", "--json", "--"], &["--instance", "main", "run", "ls", "--json", "--"]] {
            let Some(Args { instance, command: Command::Run { args } }) = read(line) else { panic!("{line:?}") };
            assert_eq!((&*instance, args), ("main", vec!["ls".into(), "--json".into(), "--".into()]));
        }
        for line in [&["run", "--instance", "x", "--", "ls"][..], &["run", "--instance", "x", "ls"], &["--instance", "x", "run", "--", "ls"]] {
            let Some(Args { instance, command: Command::Run { args } }) = read(line) else { panic!("{line:?}") };
            assert_eq!((&*instance, args), ("x", vec!["ls".into()]));
        }
        for line in [&["run"][..], &["run", "--"], &["run", "--instance", "x"], &["run", "--instance"]] {
            assert!(read(line).is_none(), "{line:?}");
        }
    }

    #[test]
    fn mistakes_are_seen() {
        for line in ["", "frobnicate", "snap", "snap a b", "snap 처음", "up --net wifi", "up --mount", "up x", "up --json", "down --net user", "status --json --json", "install --in-place --dir x", "up -- x"] {
            assert!(read(&line.split_whitespace().collect::<Vec<_>>()).is_none(), "{line}");
        }
        for name in ["..", "a/b", "", "A", "a b", "-x", "con", "lpt1", "base", &"x".repeat(33)] {
            assert!(read(&["up", "--instance", name]).is_none(), "{name}");
        }
        for line in ["up --net user --mount x --instance com10", "snap v1.0", "install --dir x", "help", "--version", "status"] {
            assert!(read(&line.split_whitespace().collect::<Vec<_>>()).is_some(), "{line}");
        }
    }
}
