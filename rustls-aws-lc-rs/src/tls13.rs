use alloc::boxed::Box;

use aws_lc_rs::hkdf::KeyType;
use aws_lc_rs::{aead, hkdf, hmac};
use pki_types::FipsStatus;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaque, Iv, Nonce, OutboundPlain, Record, RecordDecrypter, RecordEncrypter,
    Tls13AeadAlgorithm, TlsOutputBuffer, UnsupportedOperationError, decrypt_to_by_in_place_copy,
    encode_record_header, make_tls13_aad, unpad_tls13_plaintext,
};
use rustls::crypto::tls13::{Hkdf, HkdfExpander, OkmBlock, OutputLengthError};
use rustls::crypto::{self, CipherSuite};
use rustls::enums::ContentType;
use rustls::error::{ApiMisuse, Error};
use rustls::version::TLS13_VERSION;
use rustls::{CipherSuiteCommon, ConnectionTrafficSecrets, Tls13CipherSuite};

/// The TLS1.3 cipher suite configuration that an application should use by default.
///
/// This will be [`ALL_TLS13_CIPHER_SUITES`] sans any supported cipher suites that
/// shouldn't be enabled by most applications.
pub static DEFAULT_TLS13_CIPHER_SUITES: &[&Tls13CipherSuite] = &[
    TLS13_AES_128_GCM_SHA256,
    TLS13_AES_256_GCM_SHA384,
    #[cfg(not(feature = "fips"))]
    TLS13_CHACHA20_POLY1305_SHA256,
];

/// A list of all the TLS1.3 cipher suites supported by the rustls aws-lc-rs provider.
pub static ALL_TLS13_CIPHER_SUITES: &[&Tls13CipherSuite] = &[
    TLS13_AES_128_GCM_SHA256,
    TLS13_AES_256_GCM_SHA384,
    TLS13_CHACHA20_POLY1305_SHA256,
];

/// The TLS1.3 ciphersuite TLS_CHACHA20_POLY1305_SHA256
pub static TLS13_CHACHA20_POLY1305_SHA256: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &super::hash::SHA256,
        // ref: <https://www.ietf.org/archive/id/draft-irtf-cfrg-aead-limits-08.html#section-5.2.1>
        confidentiality_limit: u64::MAX,
    },
    protocol_version: TLS13_VERSION,
    hkdf_provider: &AwsLcHkdf(hkdf::HKDF_SHA256, hmac::HMAC_SHA256),
    aead_alg: &Chacha20Poly1305Aead(AeadAlgorithm(&aead::CHACHA20_POLY1305)),
    quic: Some(&super::quic::KeyBuilder {
        packet_alg: &aead::CHACHA20_POLY1305,
        header_alg: &aead::quic::CHACHA20,
        // ref: <https://www.rfc-editor.org/info/rfc9001#section-6.6>
        confidentiality_limit: u64::MAX,
        // ref: <https://www.rfc-editor.org/info/rfc9001#section-6.6>
        integrity_limit: 1 << 36,
    }),
};

/// The TLS1.3 ciphersuite TLS_AES_256_GCM_SHA384
pub static TLS13_AES_256_GCM_SHA384: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
        hash_provider: &super::hash::SHA384,
        confidentiality_limit: 1 << 24,
    },
    protocol_version: TLS13_VERSION,
    hkdf_provider: &AwsLcHkdf(hkdf::HKDF_SHA384, hmac::HMAC_SHA384),
    aead_alg: &Aes256GcmAead(AeadAlgorithm(&aead::AES_256_GCM)),
    quic: Some(&super::quic::KeyBuilder {
        packet_alg: &aead::AES_256_GCM,
        header_alg: &aead::quic::AES_256,
        // ref: <https://www.rfc-editor.org/info/rfc9001#section-b.1.1>
        confidentiality_limit: 1 << 23,
        // ref: <https://www.rfc-editor.org/info/rfc9001#section-b.1.2>
        integrity_limit: 1 << 52,
    }),
};

/// The TLS1.3 ciphersuite TLS_AES_128_GCM_SHA256
pub static TLS13_AES_128_GCM_SHA256: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: &super::hash::SHA256,
        confidentiality_limit: 1 << 24,
    },
    protocol_version: TLS13_VERSION,
    hkdf_provider: &AwsLcHkdf(hkdf::HKDF_SHA256, hmac::HMAC_SHA256),
    aead_alg: &Aes128GcmAead(AeadAlgorithm(&aead::AES_128_GCM)),
    quic: Some(&super::quic::KeyBuilder {
        packet_alg: &aead::AES_128_GCM,
        header_alg: &aead::quic::AES_128,
        // ref: <https://www.rfc-editor.org/info/rfc9001#section-b.1.1>
        confidentiality_limit: 1 << 23,
        // ref: <https://www.rfc-editor.org/info/rfc9001#section-b.1.2>
        integrity_limit: 1 << 52,
    }),
};

struct Chacha20Poly1305Aead(AeadAlgorithm);

impl Tls13AeadAlgorithm for Chacha20Poly1305Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordEncrypter> {
        // safety: the caller arranges that `key` is `key_len()` in bytes, so this unwrap is safe.
        Box::new(AeadRecordEncrypter {
            enc_key: aead::LessSafeKey::new(aead::UnboundKey::new(self.0.0, key.as_ref()).unwrap()),
            iv,
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordDecrypter> {
        // safety: the caller arranges that `key` is `key_len()` in bytes, so this unwrap is safe.
        Box::new(AeadRecordDecrypter {
            dec_key: aead::LessSafeKey::new(aead::UnboundKey::new(self.0.0, key.as_ref()).unwrap()),
            iv,
        })
    }

    fn key_len(&self) -> usize {
        self.0.key_len()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv })
    }

    fn fips(&self) -> FipsStatus {
        FipsStatus::Unvalidated // not FIPS approved
    }
}

struct Aes256GcmAead(AeadAlgorithm);

impl Tls13AeadAlgorithm for Aes256GcmAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordEncrypter> {
        self.0.encrypter(key, iv)
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordDecrypter> {
        self.0.decrypter(key, iv)
    }

    fn key_len(&self) -> usize {
        self.0.key_len()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes256Gcm { key, iv })
    }

    fn fips(&self) -> FipsStatus {
        super::fips()
    }
}

struct Aes128GcmAead(AeadAlgorithm);

impl Tls13AeadAlgorithm for Aes128GcmAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordEncrypter> {
        self.0.encrypter(key, iv)
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordDecrypter> {
        self.0.decrypter(key, iv)
    }

    fn key_len(&self) -> usize {
        self.0.key_len()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes128Gcm { key, iv })
    }

    fn fips(&self) -> FipsStatus {
        super::fips()
    }
}

// common encrypter/decrypter/key_len items for above Tls13AeadAlgorithm impls
struct AeadAlgorithm(&'static aead::Algorithm);

impl AeadAlgorithm {
    // using aead::TlsRecordSealingKey
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordEncrypter> {
        // safety:
        // - the caller arranges that `key` is `key_len()` in bytes, so this unwrap is safe.
        // - this function should only be used for `Algorithm::AES_128_GCM` or `Algorithm::AES_256_GCM`
        Box::new(GcmRecordEncrypter {
            enc_key: aead::TlsRecordSealingKey::new(
                self.0,
                aead::TlsProtocolId::TLS13,
                key.as_ref(),
            )
            .unwrap(),
            iv,
        })
    }

    // using aead::TlsRecordOpeningKey
    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordDecrypter> {
        // safety:
        // - the caller arranges that `key` is `key_len()` in bytes, so this unwrap is safe.
        // - this function should only be used for `Algorithm::AES_128_GCM` or `Algorithm::AES_256_GCM`
        Box::new(GcmRecordDecrypter {
            dec_key: aead::TlsRecordOpeningKey::new(
                self.0,
                aead::TlsProtocolId::TLS13,
                key.as_ref(),
            )
            .unwrap(),
            // `TlsRecordOpeningKey` cannot open from one buffer into another, so
            // `decrypt_to()` needs a key that can. Under FIPS, only the approved
            // key type is used, and `decrypt_to()` takes the default copying path.
            gather_key: match aws_lc_rs::try_fips_mode() {
                Ok(()) => None,
                Err(_) => Some(aead::LessSafeKey::new(
                    aead::UnboundKey::new(self.0, key.as_ref()).unwrap(),
                )),
            },
            iv,
        })
    }

    fn key_len(&self) -> usize {
        self.0.key_len()
    }
}

struct AeadRecordEncrypter {
    enc_key: aead::LessSafeKey,
    iv: Iv,
}

struct AeadRecordDecrypter {
    dec_key: aead::LessSafeKey,
    iv: Iv,
}

impl RecordEncrypter for AeadRecordEncrypter {
    fn encrypt(
        &mut self,
        msg: Record<OutboundPlain<'_>>,
        seq: u64,
        out: &mut dyn TlsOutputBuffer,
    ) -> Result<(), Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());

        let typ = ContentType::ApplicationData;
        let nonce = aead::Nonce::assume_unique_for_key(Nonce::new(&self.iv, seq).to_array()?);
        let aad = aead::Aad::from(make_tls13_aad(typ, msg.version.encode(), total_len));

        let header = encode_record_header(typ, msg.version, total_len as u16);
        out.reserve(header.len() + total_len);
        out.extend_from_slice(&header);
        let start = out.len();

        match msg.payload.single_chunk() {
            // Contiguous plaintext is sealed out-of-place, straight from the borrowed
            // input and the inner content type byte is specified as `extra_in`.
            Some(plain) => {
                let (ciphertext, typ_and_tag) = out
                    .grow(total_len)
                    .split_at_mut(plain.len());
                self.enc_key
                    .seal_out_of_place_scatter(
                        nonce,
                        aad,
                        plain,
                        ciphertext,
                        &msg.typ.to_array(),
                        typ_and_tag,
                    )
                    .map_err(|_| Error::EncryptError)?;
            }
            // Fragmented plaintext is gathered into `out` and then sealed in place.
            // We can't use the out-of-place seal as it requires contiguous input.
            None => {
                msg.payload.copy_to(out);
                out.extend_from_slice(&msg.typ.to_array());

                let tag = self
                    .enc_key
                    .seal_in_place_separate_tag(nonce, aad, out.tail_mut(start))
                    .map_err(|_| Error::EncryptError)?;
                out.extend_from_slice(tag.as_ref());
            }
        }

        Ok(())
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + self.enc_key.algorithm().tag_len()
    }
}

impl RecordDecrypter for AeadRecordDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut record: Record<InboundOpaque<'a>>,
        seq: u64,
    ) -> Result<Record<&'a [u8]>, Error> {
        let payload = &mut record.payload;
        if payload.len() < self.dec_key.algorithm().tag_len() {
            return Err(Error::DecryptError);
        }

        let nonce = aead::Nonce::assume_unique_for_key(Nonce::new(&self.iv, seq).to_array()?);
        let aad = aead::Aad::from(make_tls13_aad(
            record.typ,
            record.version.version(),
            payload.len(),
        ));
        let plain_len = self
            .dec_key
            .open_in_place(nonce, aad, payload)
            .map_err(|_| Error::DecryptError)?
            .len();

        payload.truncate(plain_len);
        record.into_tls13_unpadded_record()
    }

    fn decrypt_to(
        &mut self,
        record: Record<&[u8]>,
        seq: u64,
        out: &mut [u8],
    ) -> Result<(ContentType, usize), Error> {
        open_tls13_to(&self.dec_key, &self.iv, record, seq, out)
    }
}

/// Open a TLS1.3 record from where it lies into `out`, without copying the ciphertext
/// first: [`RecordDecrypter::decrypt_to()`] for a key that can do so.
fn open_tls13_to(
    key: &aead::LessSafeKey,
    iv: &Iv,
    record: Record<&[u8]>,
    seq: u64,
    out: &mut [u8],
) -> Result<(ContentType, usize), Error> {
    let payload = record.payload;
    if out.len() < payload.len() {
        return Err(ApiMisuse::DecryptToBufferTooSmall {
            actual: out.len(),
            required: payload.len(),
        }
        .into());
    }

    let Some(ciphertext_len) = payload
        .len()
        .checked_sub(key.algorithm().tag_len())
    else {
        return Err(Error::DecryptError);
    };

    let nonce = aead::Nonce::assume_unique_for_key(Nonce::new(iv, seq).to_array()?);
    let aad = aead::Aad::from(make_tls13_aad(
        record.typ,
        record.version.version(),
        payload.len(),
    ));
    let (ciphertext, tag) = payload.split_at(ciphertext_len);
    let plain = &mut out[..ciphertext_len];
    key.open_separate_gather(nonce, aad, ciphertext, tag, plain)
        .map_err(|_| Error::DecryptError)?;

    unpad_tls13_plaintext(record.typ, plain)
}

struct GcmRecordEncrypter {
    enc_key: aead::TlsRecordSealingKey,
    iv: Iv,
}

impl RecordEncrypter for GcmRecordEncrypter {
    fn encrypt(
        &mut self,
        msg: Record<OutboundPlain<'_>>,
        seq: u64,
        out: &mut dyn TlsOutputBuffer,
    ) -> Result<(), Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());

        let typ = ContentType::ApplicationData;
        let nonce = aead::Nonce::assume_unique_for_key(Nonce::new(&self.iv, seq).to_array()?);
        let aad = aead::Aad::from(make_tls13_aad(typ, msg.version.encode(), total_len));

        let header = encode_record_header(typ, msg.version, total_len as u16);
        out.reserve(header.len() + total_len);
        out.extend_from_slice(&header);
        let start = out.len();

        match msg.payload.single_chunk() {
            // Contiguous plaintext is sealed out-of-place, straight from the borrowed
            // input and the inner content type byte is specified as `extra_in`.
            Some(plain) => {
                let (ciphertext, typ_and_tag) = out
                    .grow(total_len)
                    .split_at_mut(plain.len());
                self.enc_key
                    .seal_out_of_place_scatter(
                        nonce,
                        aad,
                        plain,
                        ciphertext,
                        &msg.typ.to_array(),
                        typ_and_tag,
                    )
                    .map_err(|_| Error::EncryptError)?;
            }
            // Fragmented plaintext is gathered into `out` and then sealed in place.
            // We can't use the out-of-place seal as it requires contiguous input.
            None => {
                msg.payload.copy_to(out);
                out.extend_from_slice(&msg.typ.to_array());

                let tag = self
                    .enc_key
                    .seal_in_place_separate_tag(nonce, aad, out.tail_mut(start))
                    .map_err(|_| Error::EncryptError)?;
                out.extend_from_slice(tag.as_ref());
            }
        }

        Ok(())
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + self.enc_key.algorithm().tag_len()
    }
}

struct GcmRecordDecrypter {
    dec_key: aead::TlsRecordOpeningKey,
    /// The same key, as one that can open from one buffer into another, for
    /// `decrypt_to()`. `None` under FIPS.
    gather_key: Option<aead::LessSafeKey>,
    iv: Iv,
}

impl RecordDecrypter for GcmRecordDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut record: Record<InboundOpaque<'a>>,
        seq: u64,
    ) -> Result<Record<&'a [u8]>, Error> {
        let payload = &mut record.payload;
        if payload.len() < self.dec_key.algorithm().tag_len() {
            return Err(Error::DecryptError);
        }

        let nonce = aead::Nonce::assume_unique_for_key(Nonce::new(&self.iv, seq).to_array()?);
        let aad = aead::Aad::from(make_tls13_aad(
            record.typ,
            record.version.version(),
            payload.len(),
        ));
        let plain_len = self
            .dec_key
            .open_in_place(nonce, aad, payload)
            .map_err(|_| Error::DecryptError)?
            .len();

        payload.truncate(plain_len);
        record.into_tls13_unpadded_record()
    }

    fn decrypt_to(
        &mut self,
        record: Record<&[u8]>,
        seq: u64,
        out: &mut [u8],
    ) -> Result<(ContentType, usize), Error> {
        match &self.gather_key {
            Some(key) => open_tls13_to(key, &self.iv, record, seq, out),
            None => decrypt_to_by_in_place_copy(self, record, seq, out),
        }
    }
}

struct AwsLcHkdf(hkdf::Algorithm, hmac::Algorithm);

impl Hkdf for AwsLcHkdf {
    fn extract_from_zero_ikm(&self, salt: Option<&[u8]>) -> Box<dyn HkdfExpander> {
        let zeroes = [0u8; OkmBlock::MAX_LEN];
        let salt = match salt {
            Some(salt) => salt,
            None => &zeroes[..self.0.len()],
        };
        Box::new(AwsLcHkdfExpander {
            alg: self.0,
            prk: hkdf::Salt::new(self.0, salt).extract(&zeroes[..self.0.len()]),
        })
    }

    fn extract_from_secret(&self, salt: Option<&[u8]>, secret: &[u8]) -> Box<dyn HkdfExpander> {
        let zeroes = [0u8; OkmBlock::MAX_LEN];
        let salt = match salt {
            Some(salt) => salt,
            None => &zeroes[..self.0.len()],
        };
        Box::new(AwsLcHkdfExpander {
            alg: self.0,
            prk: hkdf::Salt::new(self.0, salt).extract(secret),
        })
    }

    fn expander_for_okm(&self, okm: &OkmBlock) -> Box<dyn HkdfExpander> {
        Box::new(AwsLcHkdfExpander {
            alg: self.0,
            prk: hkdf::Prk::new_less_safe(self.0, okm.as_ref()),
        })
    }

    fn hmac_sign(&self, key: &OkmBlock, message: &[u8]) -> crypto::hmac::Tag {
        crypto::hmac::Tag::new(hmac::sign(&hmac::Key::new(self.1, key.as_ref()), message).as_ref())
    }

    fn fips(&self) -> FipsStatus {
        super::fips()
    }
}

struct AwsLcHkdfExpander {
    alg: hkdf::Algorithm,
    prk: hkdf::Prk,
}

impl HkdfExpander for AwsLcHkdfExpander {
    fn expand_slice(&self, info: &[&[u8]], output: &mut [u8]) -> Result<(), OutputLengthError> {
        self.prk
            .expand(info, Len(output.len()))
            .and_then(|okm| okm.fill(output))
            .map_err(|_| OutputLengthError)
    }

    fn expand_block(&self, info: &[&[u8]]) -> OkmBlock {
        let mut buf = [0u8; OkmBlock::MAX_LEN];
        let output = &mut buf[..self.hash_len()];
        self.prk
            .expand(info, Len(output.len()))
            .and_then(|okm| okm.fill(output))
            .unwrap();
        OkmBlock::new(output)
    }

    fn hash_len(&self) -> usize {
        self.alg.len()
    }
}

struct Len(usize);

impl KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use std::vec;
    use std::vec::Vec;

    use rustls::crypto::cipher::{EncodableVersion, InboundOpaque};
    use rustls::enums::ProtocolVersion;

    use super::*;

    /// Test that contiguous plaintext and fragmented plaintext are handled identically.
    #[test]
    fn out_of_place_sealing_matches_in_place() {
        let plain = b"the quick brown fox jumps over the lazy dog";
        let chunks = [&plain[..3], &plain[3..27], &plain[27..]];

        for suite in ALL_TLS13_CIPHER_SUITES {
            // Different `fill` values prove both paths leave existing output alone.
            let contiguous = seal(suite, OutboundPlain::from(plain), 0x00);
            let fragmented = seal(suite, OutboundPlain::new(&chunks), 0xff);
            assert_eq!(contiguous, fragmented, "{:?}", suite.common.suite);
        }
    }

    /// Sealed records must open through the corresponding decrypter.
    #[test]
    fn sealed_records_open() {
        for suite in ALL_TLS13_CIPHER_SUITES {
            for plain in [&b""[..], b"hello"] {
                let mut sealed = seal(suite, OutboundPlain::from(plain), 0x00);
                let record = Record::new(
                    ContentType::ApplicationData,
                    EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                    InboundOpaque(&mut sealed),
                );
                let mut decrypter = suite
                    .aead_alg
                    .decrypter(test_key(suite.aead_alg.key_len()), Iv::from(TEST_IV));
                let opened = decrypter
                    .decrypt(record, TEST_SEQ)
                    .unwrap();
                assert_eq!(opened.typ, ContentType::ApplicationData);
                assert_eq!(opened.payload, plain, "{:?}", suite.common.suite);
            }
        }
    }

    /// Opening a record into another buffer gives what opening it in place does, for
    /// every suite and every kind of inner plaintext, and leaves the record alone.
    #[test]
    fn decrypt_to_matches_decrypt_and_leaves_the_record_alone() {
        for suite in ALL_TLS13_CIPHER_SUITES {
            let mut inners: Vec<Vec<u8>> = vec![
                [b"" as &[u8], &[23]].concat(),
                [b"hello" as &[u8], &[23]].concat(),
                [&[0x5a; 16384][..], &[23]].concat(),
                // padding after the inner content type
                [b"data" as &[u8], &[22], &[0; 10]].concat(),
                [b"alert" as &[u8], &[21], &[0; 300]].concat(),
                // all padding: no content type
                vec![0; 20],
                // one byte past the largest record, with and without padding
                [&[0x5a; 16385][..], &[23]].concat(),
                [&[0x5a; 16384][..], &[23], &[0]].concat(),
                // a protected change_cipher_spec
                [&[1u8] as &[u8], &[20]].concat(),
            ];
            inners.push(Vec::new());

            for inner in &inners {
                let sealed = seal_inner(suite, inner);
                check_decrypt_to(suite, &sealed, inner);
            }
        }
    }

    /// A record that does not authenticate is an error, and the record is untouched.
    #[test]
    fn decrypt_to_rejects_tampering() {
        for suite in ALL_TLS13_CIPHER_SUITES {
            let mut sealed = seal_inner(suite, b"hello");
            let last = sealed.len() - 1;
            sealed[last] ^= 1;
            let before = sealed.clone();
            let mut out = vec![0; sealed.len()];
            let result = decrypter(suite).decrypt_to(record(&sealed), TEST_SEQ, &mut out);
            assert_eq!(result, Err(Error::DecryptError), "{:?}", suite.common.suite);
            assert_eq!(sealed, before);

            // and a record too short to hold a tag
            let result = decrypter(suite).decrypt_to(record(&sealed[..8]), TEST_SEQ, &mut out);
            assert_eq!(result, Err(Error::DecryptError));
        }
    }

    #[test]
    fn decrypt_to_needs_room_for_the_ciphertext() {
        for suite in ALL_TLS13_CIPHER_SUITES {
            let sealed = seal_inner(suite, b"hello");
            let mut out = vec![0; sealed.len() - 1];
            let result = decrypter(suite).decrypt_to(record(&sealed), TEST_SEQ, &mut out);
            assert_eq!(
                result,
                Err(ApiMisuse::DecryptToBufferTooSmall {
                    actual: sealed.len() - 1,
                    required: sealed.len(),
                }
                .into())
            );
        }
    }

    /// Without its gather key, as under FIPS, the GCM decrypter falls back to the
    /// copying default, with the same results.
    #[test]
    fn gcm_decrypt_to_without_a_gather_key() {
        for suite in [TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384] {
            let algorithm = match suite.common.suite {
                CipherSuite::TLS13_AES_128_GCM_SHA256 => &aead::AES_128_GCM,
                _ => &aead::AES_256_GCM,
            };
            let key = test_key(suite.aead_alg.key_len());
            let mut fallback = GcmRecordDecrypter {
                dec_key: aead::TlsRecordOpeningKey::new(
                    algorithm,
                    aead::TlsProtocolId::TLS13,
                    key.as_ref(),
                )
                .unwrap(),
                gather_key: None,
                iv: Iv::from(TEST_IV),
            };
            for inner in [&b"hello"[..], b"data  ", &[0; 4]] {
                let sealed = seal_inner(suite, inner);
                let mut out = vec![0xaa; sealed.len()];
                let got = fallback.decrypt_to(record(&sealed), TEST_SEQ, &mut out);
                let mut want_out = vec![0xaa; sealed.len()];
                let want = decrypter(suite).decrypt_to(record(&sealed), TEST_SEQ, &mut want_out);
                assert_eq!(got, want, "{:?}", suite.common.suite);
                if let Ok((_, len)) = got {
                    assert_eq!(out[..len], want_out[..len]);
                }
            }
        }
    }

    /// `decrypt_to()` and `decrypt()` agree on `sealed`, whose inner plaintext is
    /// `inner`, and `decrypt_to()` leaves `sealed` as it was.
    fn check_decrypt_to(suite: &Tls13CipherSuite, sealed: &[u8], inner: &[u8]) {
        let name = suite.common.suite;
        let mut in_place = sealed.to_vec();
        let want = decrypter(suite)
            .decrypt(
                Record::new(
                    ContentType::ApplicationData,
                    EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                    InboundOpaque(&mut in_place),
                ),
                TEST_SEQ,
            )
            .map(|plain| (plain.typ, plain.payload.to_vec()));

        // Prefilled, so that bytes the decrypter failed to write would show.
        let mut out = vec![0xaa; sealed.len() + 7];
        let got = decrypter(suite)
            .decrypt_to(record(sealed), TEST_SEQ, &mut out)
            .map(|(typ, len)| (typ, out[..len].to_vec()));

        assert_eq!(got, want, "{name:?}, inner of {} bytes", inner.len());
        assert_eq!(
            sealed,
            &seal_inner(suite, inner)[..],
            "{name:?}: record changed"
        );
    }

    fn record(sealed: &[u8]) -> Record<&[u8]> {
        Record::new(
            ContentType::ApplicationData,
            EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
            sealed,
        )
    }

    fn decrypter(suite: &Tls13CipherSuite) -> Box<dyn RecordDecrypter> {
        suite
            .aead_alg
            .decrypter(test_key(suite.aead_alg.key_len()), Iv::from(TEST_IV))
    }

    /// Seal `inner` as a TLS1.3 record's `TLSInnerPlaintext` as it is, padding and
    /// content type included, which the suites' encrypters cannot be made to do.
    fn seal_inner(suite: &Tls13CipherSuite, inner: &[u8]) -> Vec<u8> {
        let algorithm = match suite.common.suite {
            CipherSuite::TLS13_AES_128_GCM_SHA256 => &aead::AES_128_GCM,
            CipherSuite::TLS13_AES_256_GCM_SHA384 => &aead::AES_256_GCM,
            _ => &aead::CHACHA20_POLY1305,
        };
        let key = aead::LessSafeKey::new(
            aead::UnboundKey::new(algorithm, test_key(suite.aead_alg.key_len()).as_ref()).unwrap(),
        );
        let nonce = aead::Nonce::assume_unique_for_key(
            Nonce::new(&Iv::from(TEST_IV), TEST_SEQ)
                .to_array()
                .unwrap(),
        );
        let aad = aead::Aad::from(make_tls13_aad(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            inner.len() + algorithm.tag_len(),
        ));
        let mut sealed = inner.to_vec();
        key.seal_in_place_append_tag(nonce, aad, &mut sealed)
            .unwrap();
        sealed
    }

    fn seal(suite: &Tls13CipherSuite, payload: OutboundPlain<'_>, fill: u8) -> Vec<u8> {
        let mut encrypter = suite
            .aead_alg
            .encrypter(test_key(suite.aead_alg.key_len()), Iv::from(TEST_IV));
        let record = Record::new(
            ContentType::ApplicationData,
            EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
            payload,
        );
        let payload_len = encrypter.encrypted_payload_len(record.payload.len());
        let mut out = vec![fill; PREFIX_LEN];
        encrypter
            .encrypt(record, TEST_SEQ, &mut out)
            .unwrap();
        assert_eq!(out[..PREFIX_LEN], [fill; PREFIX_LEN]);
        assert_eq!(out.len(), PREFIX_LEN + HEADER_LEN + payload_len);
        out.split_off(PREFIX_LEN + HEADER_LEN)
    }

    fn test_key(len: usize) -> AeadKey {
        match len {
            16 => AeadKey::from([0x22; 16]),
            _ => AeadKey::from([0x22; 32]),
        }
    }

    const TEST_IV: [u8; 12] = [0x55; 12];
    const TEST_SEQ: u64 = 7;
    const PREFIX_LEN: usize = 3;
    const HEADER_LEN: usize = 5;
}
