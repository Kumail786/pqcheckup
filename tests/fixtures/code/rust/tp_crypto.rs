use des::TdesEde3;
use md5::Md5;
use p256::ecdsa::SigningKey;
use rsa::{Oaep, RsaPrivateKey};
use x25519_dalek::EphemeralSecret;

fn main() {
    let weak = RsaPrivateKey::new(&mut rng, 1024).unwrap(); // expect: RS-RSA-KEYGEN:critical
    let key = RsaPrivateKey::new(&mut rng, 3072).unwrap(); // expect: RS-RSA-KEYGEN:medium
    let ct = pub_key.encrypt(&mut rng, Oaep::new::<sha2::Sha256>(), msg).unwrap(); // expect: RS-RSA-USE:high
    let sk = p256::ecdsa::SigningKey::random(&mut rng); // expect: RS-ECDSA:medium
    let secret = EphemeralSecret::random_from_rng(&mut rng); // expect: RS-ECDH-X25519:high
    let h = Md5::new(); // expect: RS-WEAK-HASH:medium
    let c = TdesEde3::new_from_slice(&key).unwrap(); // expect: RS-WEAK-CIPHER:critical
    let cfg = CryptoProvider { kx_groups: vec![X25519, SECP256R1], ..provider }; // expect: RS-RUSTLS-KX:high
    let ed = ed25519_dalek::SigningKey::generate(&mut csprng); // expect: RS-ED25519:medium
}
