//! JPEG, PNG and WebP. What a picture is made of is looked at twice: by the decoder, for the pixels, and here, for
//! everything that a decoder passes over.

use crate::picture::{Pixels, Shrink, Turn};
use crate::report::{Found, What};
use moxcms::{ColorProfile, DataColorSpace, Layout, TransformOptions};
use ondol_proto::quarantine::Status;
use std::io::Cursor;
use zune_jpeg::{JpegDecoder, ScanlineReadStatus};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    Jpeg,
    Png,
    WebP,
}

impl Format {
    pub fn of(d: &[u8]) -> Option<Format> {
        match d {
            [0xff, 0xd8, 0xff, ..] => Some(Format::Jpeg),
            [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, ..] => Some(Format::Png),
            [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P', ..] => Some(Format::WebP),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Format::Jpeg => "jpeg",
            Format::Png => "png",
            Format::WebP => "webp",
        }
    }
}

/// What can be said about a picture before its pixels are there.
pub struct Photo {
    format: Format,
    pub width: u32,
    pub height: u32,
    pub turn: Turn,
}

impl Photo {
    pub fn open(d: &[u8], format: Format, found: &mut Found) -> Result<Photo, Status> {
        let mut parts = Parts::default();
        // A part that ends too early is the business of the decoder.
        let _ = match format {
            Format::Jpeg => jpeg_parts(d, &mut parts, found),
            Format::Png => png_parts(d, &mut parts, found),
            Format::WebP => webp_parts(d, &mut parts, found),
        };
        let (width, height) = parts.size.ok_or(Status::Broken)?;
        if width == 0 || height == 0 {
            return Err(Status::Broken);
        }
        if width > 0xffff || height > 0xffff {
            return Err(Status::TooLarge);
        }
        if let Some(rest) = parts.end.and_then(|end| d.get(end..)) {
            behind(rest, found);
        }
        Ok(Photo { format, width, height, turn: parts.turn.unwrap_or(Turn::NONE) })
    }

    pub fn pixels(&self, d: &[u8], side: u32) -> Result<Pixels, Status> {
        let (mut p, profile) = match self.format {
            Format::Jpeg => jpeg(d, side)?,
            Format::Png => png(d, side)?,
            Format::WebP => webp(d, side)?,
        };
        if let Some(profile) = profile {
            to_srgb(&mut p, &profile);
        }
        Ok(p)
    }
}

/// Bytes that belong to nothing.
pub fn behind(rest: &[u8], found: &mut Found) {
    if rest.iter().any(|b| !matches!(b, 0 | b' ' | b'\r' | b'\n' | b'\t' | 0xff)) {
        found.add(What::Behind);
    }
}

// ---------------------------------------------------------------- pixels

type Decoded = (Pixels, Option<Vec<u8>>);

fn jpeg(d: &[u8], side: u32) -> Result<Decoded, Status> {
    let wants = zune_core::options::DecoderOptions::default()
        .set_max_width(0xffff)
        .set_max_height(0xffff)
        .jpeg_set_out_colorspace(zune_core::colorspace::ColorSpace::RGB);
    let mut decoder = JpegDecoder::new_with_options(Cursor::new(d), wants);
    decoder.decode_headers().map_err(|_| Status::Broken)?;
    let profile = decoder.icc_profile();
    let info = decoder.info().ok_or(Status::Broken)?;
    let mut to = Shrink::new(info.width as u32, info.height as u32, 3, side);
    let wide = info.width as usize * 3;
    // As much as the decoder has at once, for the coarsest colours there are.
    let mut lines = vec![0; wide * 64];
    let mut rows = decoder.scanline_output();
    loop {
        match rows.read_scanlines(&mut lines, wide) {
            Ok(ScanlineReadStatus::RowsProcessed { rows }) if rows > 0 => lines[..rows * wide].chunks_exact(wide).for_each(|l| to.line(l)),
            Ok(ScanlineReadStatus::Complete) => break,
            // There is no more input.
            _ => return Err(Status::Broken),
        }
    }
    Ok((to.finish().ok_or(Status::Broken)?, profile))
}

fn png(d: &[u8], side: u32) -> Result<Decoded, Status> {
    /// The lines of an interlaced picture do not come one after the other.
    const MOST_AT_ONCE: usize = 72 << 20;
    let mut decoder = png::Decoder::new_with_limits(Cursor::new(d), png::Limits { bytes: 16 << 20 });
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    decoder.set_ignore_text_chunk(true);
    let mut reader = decoder.read_info().map_err(|_| Status::Broken)?;
    let info = reader.info();
    let (width, height, interlaced) = (info.width, info.height, info.interlaced);
    let profile = info.icc_profile.as_ref().map(|p| p.to_vec());
    let kind = reader.output_color_type().0;
    let channels = if matches!(kind, png::ColorType::GrayscaleAlpha | png::ColorType::Rgba) { 4 } else { 3 };
    let mut to = Shrink::new(width, height, channels, side);
    let mut line = Vec::with_capacity(width as usize * channels);
    let mut take = |row: &[u8]| {
        match kind {
            png::ColorType::Grayscale => {
                line.clear();
                line.extend(row.iter().flat_map(|&g| [g; 3]));
                to.line(&line);
            }
            png::ColorType::GrayscaleAlpha => {
                line.clear();
                line.extend(row.as_chunks::<2>().0.iter().flat_map(|&[g, a]| [g, g, g, a]));
                to.line(&line);
            }
            _ => to.line(row),
        };
    };
    if interlaced {
        let size = reader.output_buffer_size().filter(|&s| s <= MOST_AT_ONCE).ok_or(Status::TooLarge)?;
        let mut all = vec![0; size];
        let frame = reader.next_frame(&mut all).map_err(|_| Status::Broken)?;
        all.chunks_exact(frame.line_size).take(height as usize).for_each(&mut take);
    } else {
        while let Some(row) = reader.next_row().map_err(|_| Status::Broken)? {
            take(row.data());
        }
    }
    Ok((to.finish().ok_or(Status::Broken)?, profile))
}

fn webp(d: &[u8], side: u32) -> Result<Decoded, Status> {
    let broken = |e| match e {
        image_webp::DecodingError::MemoryLimitExceeded | image_webp::DecodingError::ImageTooLarge => Status::TooLarge,
        _ => Status::Broken,
    };
    let mut decoder = image_webp::WebPDecoder::new(Cursor::new(d)).map_err(broken)?;
    decoder.set_memory_limit(16 << 20);
    let profile = decoder.icc_profile().map_err(broken)?;
    let (width, height) = decoder.dimensions();
    let channels = if decoder.has_alpha() { 4 } else { 3 };
    let mut data = vec![0; decoder.output_buffer_size().ok_or(Status::TooLarge)?];
    decoder.read_image(&mut data).map_err(broken)?;
    if width.max(height) <= side {
        return Ok((Pixels { width, height, channels, data }, profile));
    }
    let mut to = Shrink::new(width, height, channels, side);
    data.chunks_exact(width as usize * channels).for_each(|l| to.line(l));
    Ok((to.finish().ok_or(Status::Broken)?, profile))
}

/// Says the same colours in the way that every screen understands. A profile that makes no sense is left alone.
fn to_srgb(p: &mut Pixels, profile: &[u8]) {
    let Ok(from) = ColorProfile::new_from_slice(profile) else { return };
    if from.color_space != DataColorSpace::Rgb {
        return;
    }
    let srgb = ColorProfile::new_srgb();
    let make = |layout| from.create_transform_8bit(layout, &srgb, layout, TransformOptions::default());
    // Most profiles say that it is sRGB, more or less. Then the pixels stay what they are.
    const STEPS: [u8; 6] = [0, 51, 102, 153, 204, 255];
    let some: Vec<u8> = STEPS.iter().flat_map(|&r| STEPS.iter().flat_map(move |&g| STEPS.iter().flat_map(move |&b| [r, g, b]))).collect();
    let mut same = vec![0; some.len()];
    let Ok(()) = make(Layout::Rgb).and_then(|t| t.transform(&some, &mut same)) else { return };
    if some.iter().zip(&same).all(|(a, b)| a.abs_diff(*b) <= 3) {
        return;
    }
    let Ok(change) = make(if p.channels == 4 { Layout::Rgba } else { Layout::Rgb }) else { return };
    let line = p.width as usize * p.channels;
    let mut before = vec![0; line];
    for l in p.data.chunks_exact_mut(line) {
        before.copy_from_slice(l);
        if change.transform(&before, l).is_err() {
            l.copy_from_slice(&before);
        }
    }
}

// ---------------------------------------------------------------- everything else

#[derive(Default)]
struct Parts {
    size: Option<(u32, u32)>,
    turn: Option<Turn>,
    /// Where the format says that the file is over.
    end: Option<usize>,
}

fn be16(d: &[u8], at: usize) -> Option<u32> {
    Some(u16::from_be_bytes(*d.get(at..)?.first_chunk()?) as u32)
}

fn be32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*d.get(at..)?.first_chunk()?))
}

fn le32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*d.get(at..)?.first_chunk()?))
}

fn le24(d: &[u8], at: usize) -> Option<u32> {
    let [a, b, c] = *d.get(at..)?.first_chunk()?;
    Some(u32::from_le_bytes([a, b, c, 0]))
}

impl Parts {
    fn exif(&mut self, d: &[u8], found: &mut Found) {
        if let Some(turn) = exif(d, found) {
            self.turn.get_or_insert(turn);
        }
    }
}

/// Goes through the fields of a TIFF. Gives how the camera was held.
fn exif(d: &[u8], found: &mut Found) -> Option<Turn> {
    const ORIENTATION: u32 = 0x112;
    const PLACE: u32 = 0x8825;
    let little = match d.get(..4)? {
        b"II*\0" => true,
        b"MM\0*" => false,
        _ => return None,
    };
    let two = |at: usize| Some(if little { u16::from_le_bytes(*d.get(at..)?.first_chunk()?) } else { u16::from_be_bytes(*d.get(at..)?.first_chunk()?) } as u32);
    let four = |at: usize| Some(if little { u32::from_le_bytes(*d.get(at..)?.first_chunk()?) } else { u32::from_be_bytes(*d.get(at..)?.first_chunk()?) } as usize);
    let list = four(4)?;
    let mut turn = None;
    for i in 0..two(list)? as usize {
        let at = list + 2 + i * 12;
        match two(at)? {
            // How it was held does not say anything about anybody.
            ORIENTATION => turn = two(at + 8).map(Turn::new),
            PLACE => found.add(What::Place),
            _ => found.add(What::Metadata),
        }
    }
    turn
}

fn jpeg_parts(d: &[u8], p: &mut Parts, found: &mut Found) -> Option<()> {
    let mut at = 2;
    loop {
        // Any number of 0xff may come before a marker.
        while *d.get(at)? == 0xff && *d.get(at + 1)? == 0xff {
            at += 1;
        }
        let marker = if d[at] == 0xff { d[at + 1] } else { return None };
        match marker {
            0xd9 => {
                p.end = Some(at + 2);
                return Some(());
            }
            0x01 | 0xd0..=0xd8 => {
                at += 2;
                continue;
            }
            _ => {}
        }
        let len = be16(d, at + 2)? as usize;
        let body = d.get(at + 4..at + 2 + len)?;
        match marker {
            0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf => p.size = p.size.or(Some((be16(body, 3)?, be16(body, 1)?))),
            0xe1 if body.starts_with(b"Exif\0\0") => p.exif(&body[6..], found),
            0xe1 | 0xed => found.add(What::Metadata),
            0xfe => found.add(What::Comment),
            _ => {}
        }
        at += 2 + len;
        if marker == 0xda {
            // The pixels go on until a marker that is not a part of them.
            loop {
                at += d.get(at..)?.iter().position(|&b| b == 0xff)?;
                match *d.get(at + 1)? {
                    0 | 0xd0..=0xd7 => at += 2,
                    0xff => at += 1,
                    _ => break,
                }
            }
        }
    }
}

fn png_parts(d: &[u8], p: &mut Parts, found: &mut Found) -> Option<()> {
    let mut at = 8;
    loop {
        let len = be32(d, at)? as usize;
        let name = d.get(at + 4..at + 8)?;
        let body = d.get(at + 8..(at + 8).checked_add(len)?)?;
        match name {
            b"IHDR" => p.size = p.size.or(Some((be32(body, 0)?, be32(body, 4)?))),
            b"tEXt" | b"zTXt" | b"iTXt" if body.starts_with(b"XML:com.adobe.xmp") => found.add(What::Metadata),
            b"tEXt" | b"zTXt" | b"iTXt" => found.add(What::Comment),
            b"eXIf" => p.exif(body, found),
            b"acTL" => found.many(What::Frames, be32(body, 0)?.saturating_sub(1)),
            b"IEND" => {
                p.end = Some(at + 12 + len);
                return Some(());
            }
            _ => {}
        }
        at += 12 + len;
    }
}

fn webp_parts(d: &[u8], p: &mut Parts, found: &mut Found) -> Option<()> {
    let end = (le32(d, 4)? as usize).checked_add(8)?;
    p.end = Some(end);
    let mut at = 12;
    let mut frames = 0u32;
    while at + 8 <= end {
        let name = d.get(at..at + 4)?;
        let len = le32(d, at + 4)? as usize;
        let body = d.get(at + 8..)?;
        let body = &body[..len.min(body.len())];
        let size = match name {
            b"VP8X" => Some((le24(body, 4)? + 1, le24(body, 7)? + 1)),
            // Behind the frame tag and the start code.
            b"VP8 " => Some((le32(body, 6)? & 0x3fff, le32(body, 6)? >> 16 & 0x3fff)),
            b"VP8L" => {
                let bits = le32(body, 1)?;
                Some(((bits & 0x3fff) + 1, (bits >> 14 & 0x3fff) + 1))
            }
            _ => None,
        };
        p.size = p.size.or(size);
        match name {
            b"ANMF" => frames += 1,
            b"EXIF" => p.exif(body.strip_prefix(b"Exif\0\0").unwrap_or(body), found),
            b"XMP " => found.add(What::Metadata),
            _ => {}
        }
        at = at.checked_add(8 + len + len % 2)?;
    }
    found.many(What::Frames, frames.saturating_sub(1));
    Some(())
}
