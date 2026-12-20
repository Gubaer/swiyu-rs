use std::fs;
use std::io;
use std::path::Path;

use ed25519_dalek::SigningKey as Ed25519SigningKey;
use ed25519_dalek::VerifyingKey as Ed25519VerifyingKey;
use p256::ecdsa::{SigningKey as EcdsaSigningKey, VerifyingKey as EcdsaVerifyingKey};
use p256::elliptic_curve::Generate;
use pkcs8::spki::{DecodePublicKey, EncodePublicKey, Error as SpkiError};
use pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use thiserror::Error;

use crate::atomic_file;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid private key: {0}")]
    PrivateKey(#[from] pkcs8::Error),
    #[error("invalid public key: {0}")]
    PublicKey(#[from] SpkiError),
}

pub type CryptoResult<T> = Result<T, CryptoError>;

/// Generates an ECDSA key pair over P-256 (secp256r1).
///
/// P-256 is fixed: while ECDSA supports multiple curves, P-256 is the curve
/// mandated by the did:webvh specification for ECDSA keys.
pub fn generate_ecdsa_key_pair() -> (EcdsaSigningKey, EcdsaVerifyingKey) {
    let signing_key = EcdsaSigningKey::generate_from_rng(&mut UnwrapErr(SysRng));
    let verifying_key = *signing_key.verifying_key();
    (signing_key, verifying_key)
}

/// Generates an EdDSA key pair over Ed25519 (Edwards25519).
///
/// Curve25519 is fixed: while EdDSA supports multiple curves, Ed25519 over
/// Curve25519 is the curve mandated by the did:webvh specification for EdDSA
/// keys.
pub fn generate_eddsa_key_pair() -> (Ed25519SigningKey, Ed25519VerifyingKey) {
    let signing_key = Ed25519SigningKey::generate(&mut UnwrapErr(SysRng));
    let verifying_key = signing_key.verifying_key();
    (signing_key, verifying_key)
}

/// Writes an ECDSA private key to a file in PKCS#8 PEM format.
pub fn write_private_key_ecdsa(key: &EcdsaSigningKey, path: &Path) -> CryptoResult<()> {
    let pem = key.to_pkcs8_pem(LineEnding::LF)?;
    atomic_file::write(path, pem.as_bytes())?;
    Ok(())
}

/// Reads an ECDSA private key from a PKCS#8 PEM file.
pub fn read_private_key_ecdsa(path: &Path) -> CryptoResult<EcdsaSigningKey> {
    let pem = zeroize::Zeroizing::new(fs::read_to_string(path)?);
    parse_private_key_ecdsa(&pem)
}

/// Parses an ECDSA private key from a PKCS#8 PEM string.
pub fn parse_private_key_ecdsa(pem: &str) -> CryptoResult<EcdsaSigningKey> {
    Ok(EcdsaSigningKey::from_pkcs8_pem(pem)?)
}

/// Writes an ECDSA public key to a file in SPKI PEM format.
pub fn write_public_key_ecdsa(key: &EcdsaVerifyingKey, path: &Path) -> CryptoResult<()> {
    let pem = key.to_public_key_pem(LineEnding::LF)?;
    fs::write(path, pem.as_bytes())?;
    Ok(())
}

/// Reads an ECDSA public key from a SPKI PEM file.
pub fn read_public_key_ecdsa(path: &Path) -> CryptoResult<EcdsaVerifyingKey> {
    let pem = fs::read_to_string(path)?;
    Ok(EcdsaVerifyingKey::from_public_key_pem(&pem)?)
}

/// Writes an EdDSA private key to a file in PKCS#8 PEM format.
pub fn write_private_key_eddsa(key: &Ed25519SigningKey, path: &Path) -> CryptoResult<()> {
    let pem = key.to_pkcs8_pem(LineEnding::LF)?;
    atomic_file::write(path, pem.as_bytes())?;
    Ok(())
}

/// Writes an EdDSA private key to a new file in PKCS#8 PEM format. Fails if the
/// file already exists.
pub fn write_new_private_key_eddsa(key: &Ed25519SigningKey, path: &Path) -> CryptoResult<()> {
    let pem = key.to_pkcs8_pem(LineEnding::LF)?;
    atomic_file::write_new(path, pem.as_bytes())?;
    Ok(())
}

/// Reads an EdDSA private key from a PKCS#8 PEM file.
pub fn read_private_key_eddsa(path: &Path) -> CryptoResult<Ed25519SigningKey> {
    let pem = zeroize::Zeroizing::new(fs::read_to_string(path)?);
    parse_private_key_eddsa(&pem)
}

/// Parses an EdDSA private key from a PKCS#8 PEM string.
pub fn parse_private_key_eddsa(pem: &str) -> CryptoResult<Ed25519SigningKey> {
    Ok(Ed25519SigningKey::from_pkcs8_pem(pem)?)
}

/// Writes an EdDSA public key to a file in SPKI PEM format.
pub fn write_public_key_eddsa(key: &Ed25519VerifyingKey, path: &Path) -> CryptoResult<()> {
    let pem = key.to_public_key_pem(LineEnding::LF)?;
    fs::write(path, pem.as_bytes())?;
    Ok(())
}

/// Reads an EdDSA public key from a SPKI PEM file.
pub fn read_public_key_eddsa(path: &Path) -> CryptoResult<Ed25519VerifyingKey> {
    let pem = fs::read_to_string(path)?;
    Ok(Ed25519VerifyingKey::from_public_key_pem(&pem)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    // Key files as written with ed25519-dalek 2 and p256 0.13, for the private key [7; 32].
    // Key stores in use contain files in exactly this format, so they must stay readable.
    const EDDSA_PRIVATE_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MFECAQEwBQYDK2VwBCIEIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH
gSEA6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=
-----END PRIVATE KEY-----
";
    const EDDSA_PUBLIC_PEM: &str = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=
-----END PUBLIC KEY-----
";
    const ECDSA_PRIVATE_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgBwcHBwcHBwcHBwcH
BwcHBwcHBwcHBwcHBwcHBwcHBwehRANCAAQeGFMv1HVMAvMEHZx1zrM7g//YGsfO
T+iCzLHJi8WJbqRsMRxOL/QN2Wo2U+bkVEXTLf5Ibs7XXHqQxqGIgcCj
-----END PRIVATE KEY-----
";
    const ECDSA_PUBLIC_PEM: &str = "\
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEHhhTL9R1TALzBB2cdc6zO4P/2BrH
zk/ogsyxyYvFiW6kbDEcTi/0DdlqNlPm5FRF0y3+SG7O11x6kMahiIHAow==
-----END PUBLIC KEY-----
";

    #[test]
    fn eddsa_key_file_format_is_stable() {
        let dir = tempfile::tempdir().unwrap();
        let private_path = dir.path().join("private.pem");
        let public_path = dir.path().join("public.pem");

        let key = parse_private_key_eddsa(EDDSA_PRIVATE_PEM).unwrap();
        assert_eq!(key.to_bytes(), [7; 32]);

        write_private_key_eddsa(&key, &private_path).unwrap();
        write_public_key_eddsa(&key.verifying_key(), &public_path).unwrap();
        assert_eq!(
            fs::read_to_string(&private_path).unwrap(),
            EDDSA_PRIVATE_PEM
        );
        assert_eq!(fs::read_to_string(&public_path).unwrap(), EDDSA_PUBLIC_PEM);
        assert_eq!(
            read_public_key_eddsa(&public_path).unwrap(),
            key.verifying_key()
        );
    }

    #[test]
    fn ecdsa_key_file_format_is_stable() {
        let dir = tempfile::tempdir().unwrap();
        let private_path = dir.path().join("private.pem");
        let public_path = dir.path().join("public.pem");

        let key = parse_private_key_ecdsa(ECDSA_PRIVATE_PEM).unwrap();
        assert_eq!(key.to_bytes().as_slice(), [7; 32]);

        write_private_key_ecdsa(&key, &private_path).unwrap();
        write_public_key_ecdsa(key.verifying_key(), &public_path).unwrap();
        assert_eq!(
            fs::read_to_string(&private_path).unwrap(),
            ECDSA_PRIVATE_PEM
        );
        assert_eq!(fs::read_to_string(&public_path).unwrap(), ECDSA_PUBLIC_PEM);
        assert_eq!(
            &read_public_key_ecdsa(&public_path).unwrap(),
            key.verifying_key()
        );
    }

    #[test]
    fn ecdsa_key_pair_signs_and_verifies() {
        use p256::ecdsa::{
            Signature,
            signature::{Signer as _, Verifier as _},
        };
        let (signing_key, verifying_key) = generate_ecdsa_key_pair();
        let signature: Signature = signing_key.sign(b"test message");
        assert!(verifying_key.verify(b"test message", &signature).is_ok());
    }

    #[test]
    fn ecdsa_verifying_key_matches_signing_key() {
        let (signing_key, verifying_key) = generate_ecdsa_key_pair();
        assert_eq!(signing_key.verifying_key(), &verifying_key);
    }

    #[test]
    fn eddsa_key_pair_signs_and_verifies() {
        use ed25519_dalek::{Signer as _, Verifier as _};
        let (signing_key, verifying_key) = generate_eddsa_key_pair();
        let signature = signing_key.sign(b"test message");
        assert!(verifying_key.verify(b"test message", &signature).is_ok());
    }

    #[test]
    fn eddsa_verifying_key_matches_signing_key() {
        let (signing_key, verifying_key) = generate_eddsa_key_pair();
        assert_eq!(signing_key.verifying_key(), verifying_key);
    }

    #[test]
    fn ecdsa_private_key_roundtrip() {
        let path = env::temp_dir().join("swiyu_test_ecdsa_private.pem");
        let (key, _) = generate_ecdsa_key_pair();
        write_private_key_ecdsa(&key, &path).unwrap();
        let read_back = read_private_key_ecdsa(&path).unwrap();
        assert_eq!(key.verifying_key(), read_back.verifying_key());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn ecdsa_public_key_roundtrip() {
        let path = env::temp_dir().join("swiyu_test_ecdsa_public.pem");
        let (_, key) = generate_ecdsa_key_pair();
        write_public_key_ecdsa(&key, &path).unwrap();
        let read_back = read_public_key_ecdsa(&path).unwrap();
        assert_eq!(key, read_back);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn eddsa_private_key_roundtrip() {
        let path = env::temp_dir().join("swiyu_test_eddsa_private.pem");
        let (key, _) = generate_eddsa_key_pair();
        write_private_key_eddsa(&key, &path).unwrap();
        let read_back = read_private_key_eddsa(&path).unwrap();
        assert_eq!(key.verifying_key(), read_back.verifying_key());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn eddsa_public_key_roundtrip() {
        let path = env::temp_dir().join("swiyu_test_eddsa_public.pem");
        let (_, key) = generate_eddsa_key_pair();
        write_public_key_eddsa(&key, &path).unwrap();
        let read_back = read_public_key_eddsa(&path).unwrap();
        assert_eq!(key, read_back);
        let _ = fs::remove_file(&path);
    }

    #[test]
    #[cfg(unix)]
    fn ecdsa_private_key_has_restricted_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let path = env::temp_dir().join("swiyu_test_ecdsa_private_perms.pem");
        let (key, _) = generate_ecdsa_key_pair();
        write_private_key_ecdsa(&key, &path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = fs::remove_file(&path);
    }

    #[test]
    #[cfg(unix)]
    fn eddsa_private_key_has_restricted_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let path = env::temp_dir().join("swiyu_test_eddsa_private_perms.pem");
        let (key, _) = generate_eddsa_key_pair();
        write_private_key_eddsa(&key, &path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = fs::remove_file(&path);
    }
}
