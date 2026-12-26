//! What a machine cannot do any more once it runs. The filter counts for a thread and for those that it starts, so that a
//! thread can stand for a machine here.
#![cfg(target_os = "linux")]

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::Command;

#[test]
fn a_machine_keeps_what_it_has_and_gets_nothing_new() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut file = File::open("/proc/self/exe").unwrap();
    let (mut ours, mut theirs) = UnixStream::pair().unwrap();
    std::thread::spawn(move || {
        ondol_sys::give_up_rights(false).unwrap();
        // With what is open it goes on, also in new threads.
        let first = std::thread::spawn(move || {
            let mut b = [0; 4];
            file.read_exact(&mut b).unwrap();
            theirs.write_all(&b).unwrap();
            vec![1u8; 8 << 20].len()
        });
        assert_eq!(first.join().unwrap(), 8 << 20);
        let mut b = [0; 4];
        ours.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"\x7fELF");
        let denied = |what: &str, r: std::io::Result<()>| assert_eq!(r.map_err(|e| e.kind()), Err(ErrorKind::PermissionDenied), "{what}");
        denied("a file", File::open("/proc/self/exe").map(drop));
        denied("a new file", File::create("/tmp/ondol-rights-test").map(drop));
        denied("a folder", std::fs::read_dir("/").map(drop));
        denied("a name", std::fs::remove_file("/tmp/ondol-rights-test"));
        denied("a connection", TcpStream::connect(address).map(drop));
        denied("a socket", UnixStream::pair().map(drop));
        denied("a program", Command::new("/proc/self/exe").arg("--list").status().map(drop));
    })
    .join()
    .unwrap();
}

#[test]
fn one_with_a_network_can_still_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        ondol_sys::give_up_rights(true).unwrap();
        TcpStream::connect(address).unwrap();
        let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
        assert!(status.lines().any(|l| l == "NoNewPrivs:\t1"));
    })
    .join()
    .unwrap();
}
