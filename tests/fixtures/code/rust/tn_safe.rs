// RsaPrivateKey::new(&mut rng, 1024)
/* outer /* nested Md5::new() */ still a comment: TdesEde3::new(&k) */
use sha2::{Digest, Sha256};

fn safe<'a>(x: &'a str) -> char {
    let h = Sha256::new();
    let quote = '"';
    let url = "https://example.com//md5";
    let raw = r#"a "quoted" string"#;
    quote
}
