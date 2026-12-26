//! What a quarantine machine says about a file. Whoever has written the file may have taken over the machine, so this
//! reads exactly what docs/CONTRACT_V5.md has in section 4 and nothing else: every key once, no number that is not a
//! plain one, no character that a person would not see.

use ondol_proto::quarantine::{MOST_NAME, is_hidden};

#[derive(PartialEq, Debug)]
pub struct Report {
    pub kind: String,
    /// How many pages there are, shown or not.
    pub pages: u64,
    /// What is in the file and not in the safe copy, and how often.
    pub found: Vec<(String, u64)>,
    /// What is in an archive.
    pub entries: Option<Vec<Entry>>,
}

#[derive(PartialEq, Debug)]
pub struct Entry {
    pub name: String,
    pub size: u64,
    pub folder: bool,
    pub danger: Option<String>,
    pub page: Option<u64>,
}

const MOST_WORDS: usize = 200;
/// Beyond that, some programs do not keep numbers as they are.
const MOST_NUMBER: u64 = 1 << 53;

impl Report {
    /// `pages`: how many follow. None if a single byte is not as it has to be.
    pub fn parse(text: &[u8], pages: u32) -> Option<Report> {
        let mut p = Parser(std::str::from_utf8(text).ok()?);
        let (mut kind, mut count, mut found, mut entries) = (None, None, None, None);
        p.object(|key, p| match key {
            "kind" => once(&mut kind, p.text(16)?),
            "pages" => once(&mut count, p.number()?),
            "found" => once(&mut found, p.list(Parser::found)?),
            "entries" => once(&mut entries, p.or_null(|p| p.list(|p| p.entry(pages)))?),
            _ => None,
        })?;
        let r = Report { kind: kind?, pages: count?, found: found?, entries: entries? };
        let plain = r.kind.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        (p.0.is_empty() && plain).then_some(r)
    }
}

fn once<T>(place: &mut Option<T>, value: T) -> Option<()> {
    place.replace(value).is_none().then_some(())
}

/// What is left to read. Nothing it is asked for goes deeper than the format does, so nothing in it can make it.
struct Parser<'a>(&'a str);

impl<'a> Parser<'a> {
    fn spaces(&mut self) {
        self.0 = self.0.trim_start_matches(' ');
    }

    /// The next thing is this.
    fn take(&mut self, what: &str) -> Option<()> {
        self.spaces();
        self.0 = self.0.strip_prefix(what)?;
        self.spaces();
        Some(())
    }

    fn text(&mut self, most: usize) -> Option<String> {
        self.0 = self.0.strip_prefix('"')?;
        let mut out = String::new();
        let mut chars = self.0.chars();
        loop {
            let c = match chars.next()? {
                '"' => break,
                // Nothing else has to be written in another way.
                '\\' => chars.next().filter(|c| matches!(c, '"' | '\\'))?,
                c if is_hidden(c) => return None,
                c => c,
            };
            out.push(c);
            if out.len() > most * 4 {
                return None;
            }
        }
        self.0 = chars.as_str();
        (!out.is_empty() && out.chars().count() <= most).then_some(out)
    }

    fn number(&mut self) -> Option<u64> {
        let end = self.0.find(|c: char| !c.is_ascii_digit()).unwrap_or(self.0.len());
        let (digits, rest) = self.0.split_at(end);
        self.0 = rest;
        let fine = digits == "0" || !digits.starts_with('0');
        digits.parse().ok().filter(|n| fine && *n <= MOST_NUMBER)
    }

    fn yes_or_no(&mut self) -> Option<bool> {
        let yes = self.0.starts_with("true");
        self.take(if yes { "true" } else { "false" }).map(|()| yes)
    }

    fn or_null<T>(&mut self, read: impl FnOnce(&mut Self) -> Option<T>) -> Option<Option<T>> {
        if self.0.starts_with("null") { self.take("null").map(|()| None) } else { read(self).map(Some) }
    }

    fn list<T>(&mut self, mut one: impl FnMut(&mut Self) -> Option<T>) -> Option<Vec<T>> {
        let mut out = Vec::new();
        self.take("[")?;
        if self.take("]").is_some() {
            return Some(out);
        }
        loop {
            out.push(one(self)?);
            if self.take("]").is_some() {
                return Some(out);
            }
            self.take(",")?;
        }
    }

    fn object(&mut self, mut member: impl FnMut(&str, &mut Self) -> Option<()>) -> Option<()> {
        self.take("{")?;
        loop {
            let key = self.text(16)?;
            self.take(":")?;
            member(&key, self)?;
            if self.take("}").is_some() {
                return Some(());
            }
            self.take(",")?;
        }
    }

    fn found(&mut self) -> Option<(String, u64)> {
        let (mut what, mut count) = (None, None);
        self.object(|key, p| match key {
            "what" => once(&mut what, p.text(MOST_WORDS)?),
            "count" => once(&mut count, p.number()?),
            _ => None,
        })?;
        Some((what?, count?))
    }

    fn entry(&mut self, pages: u32) -> Option<Entry> {
        let (mut name, mut size, mut folder, mut danger, mut page) = (None, None, None, None, None);
        self.object(|key, p| match key {
            "name" => once(&mut name, p.text(MOST_NAME).filter(|n| is_harmless(n))?),
            "size" => once(&mut size, p.number()?),
            "folder" => once(&mut folder, p.yes_or_no()?),
            "danger" => once(&mut danger, p.or_null(|p| p.text(MOST_WORDS))?),
            "page" => once(&mut page, p.or_null(|p| p.number().filter(|n| *n < pages as u64))?),
            _ => None,
        })?;
        Some(Entry { name: name?, size: size?, folder: folder?, danger: danger?, page: page? })
    }
}

/// A path that leads nowhere but down, on every system.
fn is_harmless(name: &str) -> bool {
    name.len() <= MOST_NAME && !name.contains(['\\', ':']) && name.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"{"kind":"zip","pages":3,"found":[{"what":"스크립트","count":2}],"entries":[{"name":"가/\"b\".txt","size":9007199254740992,"folder":false,"danger":null,"page":1}]}"#;

    #[test]
    fn a_good_one() {
        let r = Report::parse(GOOD.as_bytes(), 2).unwrap();
        assert_eq!((r.kind.as_str(), r.pages, r.found), ("zip", 3, vec![("스크립트".into(), 2)]));
        assert_eq!(r.entries.unwrap()[0], Entry { name: "가/\"b\".txt".into(), size: 1 << 53, folder: false, danger: None, page: Some(1) });
        // The order does not matter, and spaces do not either.
        let r = Report::parse(br#" { "entries" : null , "found" : [ ] , "pages" : 0 , "kind" : "pdf" } "#, 0).unwrap();
        assert_eq!((r.found.len(), r.entries), (0, None));
        assert!(Report::parse(GOOD.as_bytes(), 1).is_none(), "a page that does not follow");
    }

    #[test]
    fn whatever_is_cut_off_or_changed_is_refused() {
        for n in 0..GOOD.len() {
            assert!(Report::parse(&GOOD.as_bytes()[..n], 2).is_none(), "{n}");
            // No byte can be a control character, or missing.
            for b in [0, 9, 10, 27, 127, 255] {
                let mut bad = GOOD.as_bytes().to_vec();
                bad[n] = b;
                assert!(Report::parse(&bad, 2).is_none(), "{b} at {n}");
            }
        }
        for (from, to) in [("3", "03"), ("3", "-3"), ("3", "3.0"), ("3", "3e1"), ("3", "\"3\""), ("3", "null"), ("3", "9007199254740993"), ("3", "99999999999999999999999"), ("3", ""), ("zip", "ZIP"), ("zip", "a b"), ("zip", ""),
            ("zip", "aaaaaaaaaaaaaaaaa"), ("false", "0"), ("false", "null"), ("null", "\"\""), ("null", "{}"), ("\"pages\":3", "\"pages\":3,\"pages\":3"), ("\"pages\":3", "\"pages\":3,\"x\":3"), ("\"pages\":3,", ""),
            ("스크립트", "a\u{202e}b"), ("스크립트", "\\u0041"), ("스크립트", "\\n"), ("스크립트", "a\u{85}"), ("가/", "../"), ("가/", "/"), ("가/", "가//"), ("가/", "가/./"), ("가/", "가\\\\"), ("가/", "C:"), ("}]}", "}],}"), ("}]}", "}]}}"), ("}]}", "},]}")] {
            assert!(GOOD.contains(from) && Report::parse(GOOD.replacen(from, to, 1).as_bytes(), 2).is_none(), "{from} becomes {to}");
        }
    }

    #[test]
    fn limits() {
        let what = |s: &str| Report::parse(GOOD.replace("스크립트", s).as_bytes(), 2).is_some();
        assert!(what(&"한".repeat(200)) && !what(&"한".repeat(201)) && !what(&"\u{1f600}".repeat(201)));
        let name = |s: &str| Report::parse(GOOD.replace("가/\\\"b\\\".txt", s).as_bytes(), 2).is_some();
        assert!(name(&"x".repeat(1024)) && !name(&"x".repeat(1025)) && name(&"한".repeat(341)) && !name(&"한".repeat(342)));
        assert!(Report::parse(&b"[".repeat(1 << 18), 1).is_none());
    }
}
