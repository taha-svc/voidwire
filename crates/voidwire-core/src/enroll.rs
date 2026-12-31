use hkdf::Hkdf;
use iroh::{EndpointId, PublicKey, SecretKey, Signature, SignatureError};
use sha2::{Digest, Sha256};

/// Mints a fresh 32-byte link code.
pub fn new_code() -> [u8; 32] {
    // why: `ThreadRng` is ChaCha12 seeded from the OS, the same CSPRNG iroh's
    // `SecretKey::generate` uses.
    rand::random()
}

/// Derives the one-time enrollment key for a link `code` on `server`.
pub fn enrollment_key(code: &[u8; 32], server: &EndpointId) -> SecretKey {
    let mut secret = [0; 32];
    Hkdf::<Sha256>::new(Some(server.as_bytes()), code)
        .expand(b"voidwire/enroll-key/2", &mut secret)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    SecretKey::from_bytes(&secret)
}

/// The bytes an `enroll` signature covers.
fn enroll_message(server: &EndpointId, tunnel: &str, enrollment: &PublicKey) -> Vec<u8> {
    [
        b"voidwire/enroll/2".as_slice(),
        &[0],
        server.as_bytes(),
        &[0],
        tunnel.as_bytes(),
        &[0],
        enrollment.as_bytes(),
    ]
    .concat()
}

/// Signs an `enroll` request with the new pairing key.
pub fn sign_enroll(
    pairing: &SecretKey,
    server: &EndpointId,
    tunnel: &str,
    enrollment: &PublicKey,
) -> Signature {
    pairing.sign(&enroll_message(server, tunnel, enrollment))
}

/// Checks an `enroll` signature against the pairing public key it pins.
pub fn verify_enroll(
    pairing: &PublicKey,
    server: &EndpointId,
    tunnel: &str,
    enrollment: &PublicKey,
    sig: &Signature,
) -> Result<(), SignatureError> {
    pairing.verify(&enroll_message(server, tunnel, enrollment), sig)
}

/// Device id: lowercase hex of the first 16 bytes of SHA-256(public key), as in 0.1.
pub fn device_id(key: &PublicKey) -> String {
    Sha256::digest(key.as_bytes())[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Server id for the fixed server secret `[seed; 32]`.
    fn server(seed: u8) -> EndpointId {
        SecretKey::from_bytes(&[seed; 32]).public()
    }

    // why: the hex vectors below come from `openssl kdf HKDF`, `openssl pkey`
    // and `openssl pkeyutl -sign -rawin`, not from this code, so a changed
    // derivation or message layout can't pass by construction.

    #[test]
    fn enrollment_key_matches_fixed_vector() {
        assert_eq!(
            server(1).to_string(),
            "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
        );
        assert_eq!(
            enrollment_key(&[7; 32], &server(1)).public().to_string(),
            "6c5e42c5c8d04c2eefd9191169ccf6e60a60c8119a62e899e2b9a3036f5519a3"
        );
    }

    #[test]
    fn enrollment_key_differs_per_server() {
        assert_ne!(
            enrollment_key(&[7; 32], &server(1)).public(),
            enrollment_key(&[7; 32], &server(2)).public()
        );
    }

    #[test]
    fn enroll_signature_matches_fixed_vector_and_verifies() {
        let pairing = SecretKey::from_bytes(&[2; 32]);
        let enrollment = enrollment_key(&[7; 32], &server(1)).public();
        let sig = sign_enroll(&pairing, &server(1), "web", &enrollment);
        assert_eq!(
            sig.to_string(),
            "4DB5600C5230D1F760A6B8E173D39B784E099CF6973C2F17E25A98FBA4550536\
             5F5EBEAC5AD94551B8757B98EE6848FEEBDE6E604041E9F1888ABEF9A8DBD90D"
        );
        assert!(verify_enroll(&pairing.public(), &server(1), "web", &enrollment, &sig).is_ok());
    }

    #[test]
    fn enroll_signature_fails_for_another_tunnel_server_or_enrollment_key() {
        let pairing = SecretKey::from_bytes(&[2; 32]);
        let enrollment = enrollment_key(&[7; 32], &server(1)).public();
        let sig = sign_enroll(&pairing, &server(1), "web", &enrollment);
        let pairing = pairing.public();
        let other_enrollment = enrollment_key(&[8; 32], &server(1)).public();
        assert!(verify_enroll(&pairing, &server(1), "ssh", &enrollment, &sig).is_err());
        assert!(verify_enroll(&pairing, &server(2), "web", &enrollment, &sig).is_err());
        assert!(verify_enroll(&pairing, &server(1), "web", &other_enrollment, &sig).is_err());
    }

    #[test]
    fn device_id_is_hex_of_first_16_sha256_bytes() {
        // why: expected value from `sha256sum` over the public key bytes.
        let key = SecretKey::from_bytes(&[2; 32]).public();
        assert_eq!(device_id(&key), "6a3803d5f059902a1c6dafbc9ba47292");
    }

    #[test]
    fn new_code_is_fresh_each_call() {
        assert_ne!(new_code(), new_code());
    }
}
