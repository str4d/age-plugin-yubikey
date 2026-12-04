use flate2::{Compression, write::GzEncoder};
use man::prelude::*;
use std::fs::{File, create_dir_all};
use std::io::prelude::*;

const MANPAGES_DIR: &str = "./target/manpages";

fn generate_manpage(page: String, name: &str) {
    let file = File::create(format!("{MANPAGES_DIR}/{name}.1.gz"))
        .expect("Should be able to open file in target directory");
    let mut encoder = GzEncoder::new(file, Compression::best());
    encoder
        .write_all(page.as_bytes())
        .expect("Should be able to write to file in target directory");
}

fn main() {
    // Create the target directory if it does not exist.
    let _ = create_dir_all(MANPAGES_DIR);

    let builder = Manual::new("age-plugin-yubikey")
        .about("An age plugin adding support for YubiKeys and other PIV hardware tokens")
        .author(Author::new("Jack Grigg").email("thestr4d@gmail.com"))
        .flag(
            Flag::new()
                .short("-h")
                .long("--help")
                .help("Display help text and exit."),
        )
        .flag(
            Flag::new()
                .short("-V")
                .long("--version")
                .help("Display version info and exit."),
        )
        .flag(
            Flag::new()
                .short("-f")
                .long("--force")
                .help("Force --generate to overwrite a filled slot."),
        )
        .flag(
            Flag::new()
                .short("-g")
                .long("--generate")
                .help("Generate a new YubiKey identity."),
        )
        .flag(
            Flag::new()
                .short("-i")
                .long("--identity")
                .help("Print identities stored in connected YubiKeys."),
        )
        .flag(
            Flag::new()
                .short("-l")
                .long("--list")
                .help("List recipients for age identities in connected YubiKeys."),
        )
        .flag(
            Flag::new()
                .long("--list-all")
                .help("List recipients for all YubiKey keys that are compatible with age."),
        )
        .option(
            Opt::new("NAME")
                .long("--name")
                .help("Name for the generated identity. Defaults to 'age identity HEX_TAG'."),
        )
        .option(
            Opt::new("PIN-POLICY")
                .long("--pin-policy")
                .help("One of [always, once, never]. Defaults to 'once'."),
        )
        .option(
            Opt::new("SERIAL")
                .long("--serial")
                .help("Specify which YubiKey to use, if more than one is plugged in."),
        )
        .option(
            Opt::new("SLOT")
                .long("--slot")
                .help("Specify which slot to use. Defaults to first usable slot."),
        )
        .option(
            Opt::new("TOUCH-POLICY")
                .long("--touch-policy")
                .help("One of [always, cached, never]. Defaults to 'always'."),
        )
        .option(
            Opt::new("TYPE")
                .short("-t")
                .long("--type")
                .default_value("tagpq")
                .help("Type of identity to generate. One of [tag, tagpq]."),
        );
    let page = builder.render();

    generate_manpage(page, "age-plugin-yubikey");
}
