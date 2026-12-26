//! What `--json` prints.

use std::fmt::{self, Display, Formatter, Write};

pub enum Json {
    Null,
    Bool(bool),
    Number(f64),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(&'static str, Json)>),
}

impl Json {
    pub fn object<const N: usize>(members: [(&'static str, Json); N]) -> Json {
        Json::Object(members.into())
    }
}

impl From<&str> for Json {
    fn from(s: &str) -> Json {
        Json::Text(s.into())
    }
}

impl From<String> for Json {
    fn from(s: String) -> Json {
        Json::Text(s)
    }
}

impl From<u32> for Json {
    fn from(n: u32) -> Json {
        Json::Number(n.into())
    }
}

impl<T: Into<Json>> From<Option<T>> for Json {
    fn from(o: Option<T>) -> Json {
        o.map_or(Json::Null, T::into)
    }
}

fn text(s: &str, f: &mut Formatter) -> fmt::Result {
    f.write_char('"')?;
    for c in s.chars() {
        match c {
            '"' | '\\' => write!(f, "\\{c}")?,
            // Also what a terminal would act on, and what looks like the end of a line to some.
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => write!(f, "\\u{:04x}", c as u32)?,
            c => f.write_char(c)?,
        }
    }
    f.write_char('"')
}

impl Display for Json {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        match self {
            Json::Null => f.write_str("null"),
            Json::Bool(b) => write!(f, "{b}"),
            Json::Number(n) => write!(f, "{n}"),
            Json::Text(s) => text(s, f),
            Json::List(l) => {
                f.write_char('[')?;
                for (i, x) in l.iter().enumerate() {
                    write!(f, "{}{x}", if i > 0 { ", " } else { "" })?;
                }
                f.write_char(']')
            }
            Json::Object(o) => {
                f.write_char('{')?;
                for (i, (k, x)) in o.iter().enumerate() {
                    write!(f, "{}\"{k}\": {x}", if i > 0 { ", " } else { "" })?;
                }
                f.write_char('}')
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_looks_right() {
        let j = Json::object([
            ("a", Json::List(vec![1u32.into(), Json::Bool(true), None::<u32>.into()])),
            ("b", "가\"\\\n\u{1b}\u{2028}".into()),
            ("c", Json::Number(1.5)),
        ]);
        assert_eq!(j.to_string(), r#"{"a": [1, true, null], "b": "가\"\\\u000a\u001b\u2028", "c": 1.5}"#);
    }
}
