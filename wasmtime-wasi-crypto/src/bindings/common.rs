use crate::{
    bindings::wasi::crypto::common::{CryptoErrno, Host},
    error::CryptoError,
};

impl Host for crate::crypto::WasiCryptoCtxView<'_> {
    fn convert_crypto_errno(&mut self, err: CryptoError) -> wasmtime::Result<CryptoErrno> {
        err.downcast()
    }
}
