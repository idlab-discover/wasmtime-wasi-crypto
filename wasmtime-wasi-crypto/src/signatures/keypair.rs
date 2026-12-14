use crate::{
    bindings::wasi::crypto::common::CryptoErrno,
    bindings::wasi::crypto::common::KeypairEncoding,
    error::CryptoResult,
    signatures::{
        SignatureAlgorithm, SignatureAlgorithmFamily, SignatureOptions,
        ecdsa::EcdsaSignatureKeyPair, eddsa::EddsaSignatureKeyPair, publickey::SignaturePublicKey,
        rsa::RsaSignatureKeyPair, secretkey::SignatureSecretKey,
    },
};

#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub enum SignatureKeyPair {
    Ecdsa(EcdsaSignatureKeyPair),
    Eddsa(EddsaSignatureKeyPair),
    Rsa(RsaSignatureKeyPair),
}

impl SignatureKeyPair {
    pub(crate) fn export(&self, encoding: KeypairEncoding) -> CryptoResult<Vec<u8>> {
        let encoded = match self {
            SignatureKeyPair::Ecdsa(kp) => kp.export(encoding)?,
            SignatureKeyPair::Eddsa(kp) => kp.export(encoding)?,
            SignatureKeyPair::Rsa(kp) => kp.export(encoding)?,
        };
        Ok(encoded)
    }

    pub(crate) fn generate(
        alg: SignatureAlgorithm,
        options: Option<SignatureOptions>,
    ) -> CryptoResult<SignatureKeyPair> {
        // Contexts belong to signatures, not to keys.
        if let Some(options) = &options {
            options.ensure_no_context()?;
        }
        let kp = match alg.family() {
            SignatureAlgorithmFamily::ECDSA => {
                SignatureKeyPair::Ecdsa(EcdsaSignatureKeyPair::generate(alg, options)?)
            }
            SignatureAlgorithmFamily::EdDSA => {
                SignatureKeyPair::Eddsa(EddsaSignatureKeyPair::generate(alg, options)?)
            }
            SignatureAlgorithmFamily::RSA => {
                SignatureKeyPair::Rsa(RsaSignatureKeyPair::generate(alg, options)?)
            }
        };
        Ok(kp)
    }

    pub(crate) fn import(
        alg: SignatureAlgorithm,
        encoded: &[u8],
        encoding: KeypairEncoding,
    ) -> CryptoResult<SignatureKeyPair> {
        let kp = match alg.family() {
            SignatureAlgorithmFamily::ECDSA => {
                SignatureKeyPair::Ecdsa(EcdsaSignatureKeyPair::import(alg, encoded, encoding)?)
            }
            SignatureAlgorithmFamily::EdDSA => {
                SignatureKeyPair::Eddsa(EddsaSignatureKeyPair::import(alg, encoded, encoding)?)
            }
            SignatureAlgorithmFamily::RSA => {
                SignatureKeyPair::Rsa(RsaSignatureKeyPair::import(alg, encoded, encoding)?)
            }
        };
        Ok(kp)
    }

    pub(crate) fn public_key(&self) -> CryptoResult<SignaturePublicKey> {
        let pk = match self {
            SignatureKeyPair::Ecdsa(kp) => SignaturePublicKey::Ecdsa(kp.public_key()?),
            SignatureKeyPair::Eddsa(kp) => SignaturePublicKey::Eddsa(kp.public_key()?),
            SignatureKeyPair::Rsa(kp) => SignaturePublicKey::Rsa(kp.public_key()?),
        };
        Ok(pk)
    }

    pub(crate) fn secret_key(&self) -> CryptoResult<SignatureSecretKey> {
        Err(CryptoErrno::NotImplemented.into())
    }

    /// Only checks that the two keys belong together.
    // TODO: build the key pair once the per-algorithm key pairs can be
    // assembled from their parts.
    pub(crate) fn from_pk_and_sk(
        pk: &SignaturePublicKey,
        sk: &SignatureSecretKey,
    ) -> CryptoResult<SignatureKeyPair> {
        if pk.alg() != sk.alg() {
            return Err(CryptoErrno::IncompatibleKeys.into());
        }
        Err(CryptoErrno::NotImplemented.into())
    }
}
