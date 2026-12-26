//! `generate NAMES OUT`: see ../src/lib.rs.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [names, out] = &args[..] else { panic!("generate NAMES OUT") };
    let text = std::fs::read_to_string(names).expect("the list of names");
    let names = text.lines().filter(|l| !l.starts_with('#')).flat_map(str::split_whitespace);
    windows_bindgen::builder().filters(names).sys().output(out).write();
}
