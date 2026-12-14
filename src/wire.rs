//! Both control protocols use a random nonce followed by authenticated
//! ciphertext. Each protocol supplies its own key and direction labels.
use anyhow::{ensure, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::Serialize;

pub struct Wire {
    cipher: XChaCha20Poly1305,
    client: &'static [u8],
    server: &'static [u8],
}

impl Wire {
    pub fn new(key: &[u8; 32], client: &'static [u8], server: &'static [u8]) -> Self {
        Self {
            cipher: XChaCha20Poly1305::new(key.into()),
            client,
            server,
        }
    }

    fn payload<'a>(&self, msg: &'a [u8], server: bool) -> Payload<'a, 'static> {
        Payload {
            msg,
            aad: if server { self.server } else { self.client },
        }
    }

    // Postcard is self-delimiting. Only probes and handshakes need padding.
    pub fn seal(
        &self,
        message: &impl Serialize,
        server: bool,
        size: Option<usize>,
    ) -> Result<Vec<u8>> {
        let mut plain = postcard::to_allocvec(message)?;
        if let Some(n) = size {
            ensure!(plain.len() + 40 <= n, "control message exceeds wire size");
            plain.resize(n - 40, 0);
        }
        let mut nonce = [0; 24];
        OsRng.fill_bytes(&mut nonce);
        let encrypted = self
            .cipher
            .encrypt(XNonce::from_slice(&nonce), self.payload(&plain, server))
            .map_err(|_| anyhow::anyhow!("control encryption failed"))?;
        Ok([nonce.as_slice(), &encrypted].concat())
    }

    pub fn decrypt(&self, packet: &[u8], server: bool) -> Option<Vec<u8>> {
        let (nonce, ciphertext) = packet.split_first_chunk::<24>()?;
        self.cipher
            .decrypt(XNonce::from_slice(nonce), self.payload(ciphertext, server))
            .ok()
    }
}
