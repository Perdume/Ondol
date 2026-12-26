//! What only Windows does. The rest is tested by a guest: tests/v5/hostfs.py, and G17-W.
//!
//!     cargo test -p ondol-hostfs --target x86_64-pc-windows-gnu --no-run      and then run it there
//!
//! In wine they pass, too, but there nobody is kept from renaming a folder.

use crate::Errno;
use crate::os::{Node, Root};
use ondol_proto::files::Kind;
use std::fs;
use std::path::PathBuf;

/// An empty folder that is gone afterwards.
struct Place(PathBuf);

impl Place {
    fn new(name: &str) -> Place {
        let p = std::env::temp_dir().join(format!("ondol-hostfs-{}-{name}", std::process::id()));
        fs::create_dir_all(p.join("share/a")).unwrap();
        fs::write(p.join("share/a/b.txt"), "inside").unwrap();
        Place(p)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(n: &mut Node) -> Result<String, Errno> {
    let mut b = [0; 64];
    let len = n.read(0, &mut b)?;
    Ok(String::from_utf8_lossy(&b[..len]).into())
}

/// The guest has read a file in a folder and remembers both. That is nothing to anybody else.
#[test]
fn a_folder_that_is_known_can_be_renamed() {
    let p = Place::new("rename");
    let (_root, top) = Root::open(&p.0.join("share")).unwrap();
    let mut a = top.lookup(b"a").unwrap();
    let mut b = a.lookup(b"b.txt").unwrap();
    assert_eq!(text(&mut b).unwrap(), "inside");
    a.let_go();
    b.let_go();
    fs::rename(p.0.join("share/a"), p.0.join("share/c")).unwrap();
    // They are the same as before.
    assert_eq!(text(&mut b).unwrap(), "inside");
    assert_eq!(b.attr().unwrap().size, 6);
    assert_eq!(a.lookup(b"b.txt").unwrap().id(), b.id());
    assert_eq!(top.lookup(b"c").unwrap().id(), a.id());
    b.let_go();
    fs::rename(p.0.join("share/c"), p.0.join("share/a")).unwrap();
}

/// What has left the shared folder, or is gone, is not found by its number.
#[test]
fn what_is_gone_is_gone() {
    let p = Place::new("gone");
    let (_root, top) = Root::open(&p.0.join("share")).unwrap();
    let mut a = top.lookup(b"a").unwrap();
    let mut b = a.lookup(b"b.txt").unwrap();
    a.let_go();
    b.let_go();
    fs::rename(p.0.join("share/a"), p.0.join("elsewhere")).unwrap();
    assert_eq!(a.lookup(b"b.txt").err(), Some(Errno::ESTALE));
    assert_eq!(b.attr().err(), Some(Errno::ESTALE));
    assert_eq!(text(&mut b), Err(Errno::ESTALE));
    fs::rename(p.0.join("elsewhere"), p.0.join("share/a")).unwrap();
    assert_eq!(text(&mut b).unwrap(), "inside");
    b.let_go();
    fs::remove_file(p.0.join("share/a/b.txt")).unwrap();
    assert_eq!(text(&mut b), Err(Errno::ESTALE));
    fs::write(p.0.join("share/a/b.txt"), "another").unwrap();
    // Windows counts how often a number was used, and wine does not.
    if std::env::var_os("WINEHOMEDIR").is_none() {
        assert_eq!(b.attr().err(), Some(Errno::ESTALE));
        assert_eq!(text(&mut b), Err(Errno::ESTALE));
    }
    assert_eq!(text(&mut a.lookup(b"b.txt").unwrap()).unwrap(), "another");
}

/// The guest goes on with a file that has lost its name.
#[test]
fn an_open_file_outlives_its_name() {
    let p = Place::new("open");
    let (_root, top) = Root::open(&p.0.join("share")).unwrap();
    let a = top.lookup(b"a").unwrap();
    let mut b = a.lookup(b"b.txt").unwrap();
    b.let_go();
    b.keep_contents().unwrap();
    a.remove(b"b.txt", Kind::File).unwrap();
    b.let_go();
    b.rest();
    assert_eq!(b.write(6, b"!").unwrap(), 1);
    assert_eq!(text(&mut b).unwrap(), "inside!");
    assert_eq!(b.attr().unwrap().size, 7);
    assert_eq!(a.lookup(b"b.txt").err(), Some(Errno(2)));
}

/// The guest gives a folder another name while it is writing to a file in it.
#[test]
fn a_folder_with_an_open_file_gets_another_name() {
    let p = Place::new("busy");
    let (_root, top) = Root::open(&p.0.join("share")).unwrap();
    let a = top.lookup(b"a").unwrap();
    let mut b = a.lookup(b"b.txt").unwrap();
    assert_eq!(b.write(0, b"I").unwrap(), 1);
    top.rename(b"a", &top, b"c", false).unwrap();
    assert_eq!(b.write(1, b"N").unwrap(), 1);
    assert_eq!(text(&mut b).unwrap(), "INside");
    assert_eq!(fs::read_to_string(p.0.join("share/c/b.txt")).unwrap(), "INside");
}
