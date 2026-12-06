use ml_kem::{KemCore, MlKem768}; // expect: RS-PQ:info
use pqcrypto_kyber::kyber768; // expect: RS-PQ-PRESTANDARD:low

fn pq() {
    let (dk, ek) = MlKem768::generate(&mut rng); // expect: RS-PQ:info
}
