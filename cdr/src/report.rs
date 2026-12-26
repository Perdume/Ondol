//! What is told about a file besides its pixels. The host shows it to people, and takes none of it on trust: it
//! refuses a report with one character in it that must not be there (docs/CONTRACT_V5.md, section 4).

use ondol_proto::quarantine::MOST_REPORT;

/// Something in a file that is not in its safe copy.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum What {
    Script,
    AtOpening,
    Launch,
    Address,
    Attachment,
    Form,
    Multimedia,
    OldVersion,
    Metadata,
    Place,
    Comment,
    Frames,
    Behind,
    WrongName,
    /// Nobody can look into it without the password.
    Locked,
    /// Names that the list had no room for.
    Unlisted,
}

/// All of them in their order, and what people call them.
const WORDS: [(What, &str); 16] = [
    (What::Script, "스크립트"),
    (What::AtOpening, "여는 순간 하는 일"),
    (What::Launch, "프로그램 실행"),
    (What::Address, "바깥 주소"),
    (What::Attachment, "붙은 파일"),
    (What::Form, "입력 양식"),
    (What::Multimedia, "소리나 영상"),
    (What::OldVersion, "고치기 전의 내용"),
    (What::Metadata, "메타데이터"),
    (What::Place, "찍은 자리"),
    (What::Comment, "숨은 글"),
    (What::Frames, "다른 장면"),
    (What::Behind, "끝에 붙은 자료"),
    (What::WrongName, "속이는 이름"),
    (What::Locked, "암호로 잠긴 파일"),
    (What::Unlisted, "목록에 다 못 적은 파일"),
];

impl What {
    fn words(self) -> &'static str {
        WORDS[self as usize].1
    }

    /// The one that `as u8` makes this number of.
    pub fn numbered(n: u8) -> Option<What> {
        WORDS.get(n as usize).map(|w| w.0)
    }
}

#[derive(Default, PartialEq, Debug)]
pub struct Found(pub Vec<(What, u32)>);

impl Found {
    pub fn add(&mut self, what: What) {
        self.many(what, 1);
    }

    pub fn many(&mut self, what: What, count: u32) {
        match self.0.iter_mut().find(|f| f.0 == what) {
            Some(f) => f.1 = f.1.saturating_add(count),
            None if count > 0 => self.0.push((what, count)),
            None => {}
        }
    }
}

/// Something in an archive.
pub struct Entry {
    pub name: String,
    pub size: u64,
    pub folder: bool,
    /// Why one should not open it.
    pub danger: Option<&'static str>,
    pub page: Option<u32>,
}

const MOST_NAME: usize = 1024;

/// Characters that nobody sees, or that change how others are read.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c as u32, 0xad | 0x34f | 0x61c | 0x115f..=0x1160 | 0x17b4..=0x17b5 | 0x180b..=0x180f | 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x206f
            | 0x3164 | 0xe000..=0xf8ff | 0xfe00..=0xfe0f | 0xfeff | 0xffa0 | 0xfff0..=0xfffb | 0x1d173..=0x1d17a | 0xe0000..=0x10ffff)
        || c as u32 & 0xfffe == 0xfffe
}

/// A name from an archive as a path that leads nowhere else and looks like what it is. The second value says whether
/// it had to be changed in a way that an honest one does not need.
pub fn harmless(name: &str) -> (String, bool) {
    let mut wrong = false;
    let mut out = String::new();
    let shown: String = name.chars().filter(|&c| !is_hidden(c) || { wrong = true; false }).collect();
    // Windows writes some archives with the wrong strokes.
    let shown = shown.replace('\\', "/");
    wrong |= shown.starts_with('/');
    for part in shown.split('/') {
        let part = part.replace(':', "_");
        wrong |= part == "..";
        if matches!(part.trim(), "" | "." | "..") {
            continue;
        }
        if out.len() + 1 + part.len() > MOST_NAME {
            wrong = true;
            break;
        }
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(&part);
    }
    if out.is_empty() {
        out.push_str("이름 없음");
    }
    (out, wrong)
}

pub struct Report {
    pub kind: &'static str,
    /// How many pages there are, also those that are not shown.
    pub pages: u64,
    pub found: Found,
    pub entries: Option<Vec<Entry>>,
}

fn string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
}

impl Report {
    pub fn new(kind: &'static str) -> Report {
        Report { kind, pages: 0, found: Found::default(), entries: None }
    }

    /// If there are more names than a report may hold, the last of those that are neither shown nor dangerous are
    /// left out, and counted. Nothing if that does not help.
    pub fn json(mut self) -> Option<String> {
        let room = MOST_REPORT as usize - 4096;
        let mut lines: Vec<(bool, String)> = self.entries.iter().flatten().map(|e| (e.page.is_some() || e.danger.is_some(), e.json())).collect();
        let mut long: usize = lines.iter().map(|l| l.1.len() + 1).sum();
        if long > room {
            let mut left_out = 0;
            let mut n = lines.len();
            while long > room && n > 0 {
                n -= 1;
                if !lines[n].0 {
                    long -= lines[n].1.len() + 1;
                    lines[n].1.clear();
                    left_out += 1;
                }
            }
            lines.retain(|l| !l.1.is_empty());
            self.found.many(What::Unlisted, left_out);
        }
        let found: Vec<_> = self.found.0.iter().map(|(what, count)| format!("{{\"what\":\"{}\",\"count\":{count}}}", what.words())).collect();
        let entries = match self.entries {
            None => "null".into(),
            Some(_) => format!("[{}]", lines.iter().map(|l| l.1.as_str()).collect::<Vec<_>>().join(",")),
        };
        let out = format!("{{\"kind\":\"{}\",\"pages\":{},\"found\":[{}],\"entries\":{entries}}}", self.kind, self.pages, found.join(","));
        (out.len() <= MOST_REPORT as usize).then_some(out)
    }
}

impl Entry {
    fn json(&self) -> String {
        let mut out = String::from("{\"name\":");
        string(&mut out, &self.name);
        // No JSON is sure to keep larger numbers.
        out += &format!(",\"size\":{},\"folder\":{},\"danger\":", self.size.min(1 << 53), self.folder);
        match self.danger {
            Some(why) => string(&mut out, why),
            None => out += "null",
        }
        match self.page {
            Some(p) => out + &format!(",\"page\":{p}}}"),
            None => out + ",\"page\":null}",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_are_in_order() {
        assert!(WORDS.iter().enumerate().all(|(i, w)| w.0 as usize == i));
    }

    #[test]
    fn names() {
        for (name, shown, wrong) in [
            ("문서/보고서 최종.txt", "문서/보고서 최종.txt", false),
            ("a//b/./c", "a/b/c", false),
            ("folder/", "folder", false),
            ("a\\b.txt", "a/b.txt", false),
            ("../../etc/passwd", "etc/passwd", true),
            ("/etc/passwd", "etc/passwd", true),
            ("C:\\Windows\\x.exe", "C_/Windows/x.exe", false),
            ("a\u{202e}gpj.exe", "agpj.exe", true),
            ("a\u{200b}\u{feff}\u{2066}b", "ab", true),
            ("a\x1b[31m\r\n", "a[31m", true),
            ("x:y", "x_y", false),
            ("..", "이름 없음", true),
            (" / ", "이름 없음", false),
            ("", "이름 없음", false),
        ] {
            assert_eq!(harmless(name), (shown.into(), wrong), "{name:?}");
        }
        assert!(harmless(&"한".repeat(5000)).0.len() <= 1024);
        assert!(harmless(&"abc/".repeat(5000)).0.len() <= 1024);
    }

    #[test]
    fn json() {
        assert_eq!(Report::new("zip").json().unwrap(), r#"{"kind":"zip","pages":0,"found":[],"entries":null}"#);
        let mut r = Report::new("zip");
        r.found.add(What::Script);
        r.found.many(What::Script, 2);
        r.found.many(What::Place, 0);
        r.entries = Some(vec![Entry { name: "a\"b".into(), size: u64::MAX, folder: false, danger: Some("실행 파일"), page: Some(1) }]);
        assert_eq!(r.json().unwrap(), r#"{"kind":"zip","pages":0,"found":[{"what":"스크립트","count":3}],"entries":[{"name":"a\"b","size":9007199254740992,"folder":false,"danger":"실행 파일","page":1}]}"#);
    }

    #[test]
    fn too_many_names() {
        let mut r = Report::new("zip");
        r.entries = Some((0..9000).map(|n| Entry { name: format!("{n:020}"), size: 1, folder: false, danger: None, page: (n == 8999).then_some(0) }).collect());
        let out = r.json().unwrap();
        assert!((200 << 10..=256 << 10).contains(&out.len()) && out.contains("00008999") && out.contains("00000000") && !out.contains("00008998"));
        let listed = out.matches("\"name\"").count();
        assert!(out.contains(&format!("\"목록에 다 못 적은 파일\",\"count\":{}", 9000 - listed)));
    }
}
