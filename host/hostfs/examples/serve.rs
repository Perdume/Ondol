//! For tests/v5/hostfs.py: shares a folder with whoever is at the other end of standard input.
//!
//!     serve FOLDER [MOST_FILES]

use ondol_hostfs::Server;
use std::path::Path;

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let most = args.get(2).and_then(|n| n.parse().ok()).unwrap_or(512);
    let mut server = Server::new(Path::new(&args[1]), most)?;
    server.serve(&mut std::io::stdin().lock(), &mut std::io::stdout().lock())
}
