//! PDF: every page becomes a picture of what is printed on it. What the document would have done is looked up and
//! counted, and never carried out.

use crate::photo::behind;
use crate::picture::Pixels;
use crate::report::{Found, What};
use hayro::hayro_interpret::InterpreterSettings;
use hayro::hayro_interpret::font::FontQuery;
use hayro::hayro_interpret::hayro_cmap::CidFamily;
use hayro::hayro_syntax::object::{Array, Dict, MaybeRef, Name, Object};
use hayro::hayro_syntax::{DecryptionError, LoadPdfError, Pdf, PdfData};
use hayro::vello_cpu::color::palette::css::WHITE;
use hayro::{PixmapSettings, RenderCache, RenderSettings, render};
use ondol_proto::quarantine::Status;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Stands in for the Korean fonts that a document names and does not contain (OFL, assets/OFL.txt).
static HANGUL: &[u8] = include_bytes!("../assets/NanumGothic-Regular.ttf");

/// The search for actions must leave time for the pages.
const SEARCH: Duration = Duration::from_secs(1);
/// Dictionaries in dictionaries.
const DEEPEST: u32 = 12;

pub fn is_pdf(d: &[u8]) -> bool {
    // Readers take one that begins later, too.
    find(&d[..d.len().min(1024)], b"%PDF-").is_some()
}

pub struct Document(Pdf);

impl Document {
    pub fn open(d: PdfData, found: &mut Found) -> Result<Document, Status> {
        around(d.as_ref(), found);
        match Pdf::new(d) {
            Ok(p) if p.pages().is_empty() => Err(Status::Broken),
            Ok(p) => {
                search(&p, found);
                Ok(Document(p))
            }
            // There is nobody to ask for the password.
            Err(LoadPdfError::Decryption(DecryptionError::PasswordProtected)) => Err(Status::Unknown),
            Err(_) => Err(Status::Broken),
        }
    }

    pub fn count(&self) -> usize {
        self.0.pages().len()
    }

    /// In points, which are 1/72 of an inch.
    pub fn size(&self, page: usize) -> (f32, f32) {
        self.0.pages()[page].render_dimensions()
    }

    /// The page as a picture of this size.
    pub fn draw(&self, page: usize, (width, height): (u32, u32)) -> Pixels {
        let page = &self.0.pages()[page];
        let (w, h) = page.render_dimensions();
        let standard = InterpreterSettings::default();
        let others = standard.font_resolver.clone();
        let settings = InterpreterSettings {
            font_resolver: Arc::new(move |q| match q {
                FontQuery::Fallback(f) if f.character_collection.as_ref().is_some_and(|c| matches!(c.family, CidFamily::AdobeKorea1)) => Some((Arc::new(HANGUL), 0)),
                _ => others(q),
            }),
            ..standard
        };
        // The size is rounded down there. A hundredth of a pixel keeps it what it is.
        let scale = |to: u32, from: f32| (to as f32 + 0.01) / from;
        let size = PixmapSettings { x_scale: scale(width, w), y_scale: scale(height, h), bg_color: WHITE };
        let p = render(page, &RenderCache::new(), &settings, &RenderSettings::default(), &size);
        // On white paper every pixel is opaque.
        Pixels { width: p.width() as u32, height: p.height() as u32, channels: 4, data: p.data_as_u8_slice().to_vec() }
    }
}

fn find(d: &[u8], what: &[u8]) -> Option<usize> {
    d.windows(what.len()).position(|w| w == what)
}

/// What is in the file before, behind and under the document.
fn around(d: &[u8], found: &mut Found) {
    let start = find(&d[..d.len().min(2048)], b"%PDF-").unwrap_or(0);
    behind(&d[..start], found);
    if let Some(end) = d.windows(5).rposition(|w| w == b"%%EOF") {
        behind(&d[end + 5..], found);
    }
    // Every change appends to the file and leaves what was there. A file made for the web begins with an end.
    let ends = d.windows(9).filter(|w| w == b"startxref").count() as u32;
    let web = find(&d[start..d.len().min(start + 1024)], b"/Linearized").is_some();
    found.many(What::OldVersion, ends.saturating_sub(1 + web as u32));
}

fn search(pdf: &Pdf, found: &mut Found) {
    let m = pdf.metadata();
    found.many(What::Metadata, [&m.title, &m.author, &m.subject, &m.keywords, &m.creator, &m.producer].into_iter().flatten().count() as u32);
    let end = Instant::now() + SEARCH;
    for o in pdf.objects() {
        if Instant::now() > end {
            break;
        }
        visit(&o, DEEPEST, found);
    }
}

/// Looks at an object and at what is written inside it. What it refers to has its own turn.
fn visit(o: &Object, deep: u32, found: &mut Found) {
    let inside = |v: MaybeRef<Object>, found: &mut Found| {
        if let MaybeRef::NotRef(v) = v
            && deep > 0
        {
            visit(&v, deep - 1, found);
        }
    };
    match o {
        Object::Array(a) => a.raw_iter().for_each(|v| inside(v, found)),
        Object::Dict(d) => {
            look(d, found);
            d.entries().for_each(|(_, v)| inside(v, found));
        }
        Object::Stream(s) => {
            look(s.dict(), found);
            s.dict().entries().for_each(|(_, v)| inside(v, found));
        }
        _ => {}
    }
}

fn look(d: &Dict, found: &mut Found) {
    let is = |key: &str, values: &[&[u8]]| d.get::<Name>(key).is_some_and(|n| values.contains(&n.as_ref()));
    let mut note = |what, yes: bool| found.many(what, yes as u32);
    note(What::Script, is("S", &[b"JavaScript"]));
    note(What::Launch, is("S", &[b"Launch"]));
    note(What::Address, is("S", &[b"URI", b"SubmitForm", b"GoToR", b"GoToE", b"ImportData", b"Thread"]));
    note(What::Multimedia, is("S", &[b"Rendition", b"Movie", b"Sound", b"RichMediaExecute", b"GoTo3DView"]) || is("Subtype", &[b"RichMedia", b"Movie", b"Sound", b"Screen", b"3D"]));
    note(What::AtOpening, d.contains_key("OpenAction") || d.contains_key("AA"));
    note(What::Attachment, d.contains_key("EF"));
    note(What::Form, d.contains_key("XFA") || d.get::<Array>("Fields").is_some_and(|f| f.raw_iter().next().is_some()));
    note(What::Metadata, is("Type", &[b"Metadata"]));
}
