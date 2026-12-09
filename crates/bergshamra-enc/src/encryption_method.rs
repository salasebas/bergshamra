#![forbid(unsafe_code)]

//! Validation of `<EncryptionMethod>` children.

use bergshamra_core::{algorithm, ns, Error};
use uppsala::{Document, NodeId};

enum Parameters {
    Cipher { key_bits: usize },
    RsaPkcs1,
    RsaOaep,
}

impl Parameters {
    fn of(enc_uri: &str) -> Option<Self> {
        match enc_uri {
            algorithm::RSA_PKCS1 => Some(Self::RsaPkcs1),
            algorithm::RSA_OAEP | algorithm::RSA_OAEP_ENC11 => Some(Self::RsaOaep),
            _ => bergshamra_crypto::cipher::from_uri(enc_uri)
                .map(|cipher| cipher.key_size())
                .or_else(|_| bergshamra_crypto::keywrap::from_uri(enc_uri).map(|kw| kw.kek_size()))
                .ok()
                .map(|key_bytes| Self::Cipher {
                    key_bits: key_bytes * 8,
                }),
        }
    }
}

/// Reject an `EncryptionMethod` child that the algorithm does not permit, or a
/// `KeySize` that does not match the algorithm's key size.
///
/// XML Encryption 1.1 §3.2 makes both an error. An algorithm Bergshamra does
/// not support is left to the caller, which reports it as unsupported.
pub(crate) fn check_children(
    doc: &Document<'_>,
    enc_method_id: NodeId,
    enc_uri: &str,
) -> Result<(), Error> {
    let Some(parameters) = Parameters::of(enc_uri) else {
        return Ok(());
    };
    for child_id in doc.children(enc_method_id) {
        let Some(child) = doc.element(child_id) else {
            continue;
        };
        let child_ns = child.name.namespace_uri.as_deref().unwrap_or("");
        let local = &*child.name.local_name;
        match (child_ns, local, &parameters) {
            (ns::ENC, ns::node::KEY_SIZE, _) => {
                check_key_size(doc.text_content_deep(child_id).trim(), enc_uri, &parameters)?
            }
            // xmlsec1 also reads xenc11:MGF under rsa-oaep-mgf1p, and its
            // interop vectors use it there.
            (ns::DSIG, ns::node::DIGEST_METHOD, Parameters::RsaOaep)
            | (ns::ENC, ns::node::RSA_OAEP_PARAMS, Parameters::RsaOaep)
            | (ns::ENC11, ns::node::RSA_MGF, Parameters::RsaOaep) => {}
            _ => {
                return Err(Error::XmlStructure(format!(
                    "{{{child_ns}}}{local} is not permitted in EncryptionMethod {enc_uri}"
                )))
            }
        }
    }
    Ok(())
}

fn check_key_size(text: &str, enc_uri: &str, parameters: &Parameters) -> Result<(), Error> {
    let bits: usize = text
        .parse()
        .map_err(|_| Error::XmlStructure(format!("KeySize {text:?} is not an integer")))?;
    match parameters {
        Parameters::Cipher { key_bits } if bits != *key_bits => Err(Error::XmlStructure(format!(
            "KeySize {bits} does not match the {key_bits}-bit key of {enc_uri}"
        ))),
        Parameters::Cipher { .. } | Parameters::RsaPkcs1 | Parameters::RsaOaep => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use crate::{decrypt::decrypt, EncContext};
    use bergshamra_core::Error;
    use bergshamra_keys::{loader, KeysManager};
    use std::path::PathBuf;

    const DATA_METHOD: &str =
        r#"<EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/>"#;
    const KEY_METHOD_DIGEST: &str =
        r#"<ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/>"#;
    const FOREIGN_CHILD: &str = r#"<other:Hint xmlns:other="urn:example:other"/>"#;

    fn test_data(relative: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-data")
            .join(relative)
    }

    /// An aes256-cbc `EncryptedData` whose key is an `EncryptedKey` under
    /// rsa-oaep-mgf1p with a `ds:DigestMethod` child.
    fn vector() -> String {
        std::fs::read_to_string(test_data(
            "aleksey-xmlenc-01/enc-aes256-kt-rsa_oaep_sha1.xml",
        ))
        .unwrap()
    }

    fn context() -> EncContext {
        let mut keys = KeysManager::new();
        keys.add_key(
            loader::load_key_file(&test_data("keys/rsa/rsa-4096-key.pem"))
                .unwrap()
                .with_name("TestKeyName-rsa-4096"),
        );
        EncContext::new(keys)
    }

    fn with_data_method_child(child: &str) -> String {
        let xml = vector();
        let method = DATA_METHOD.replacen("/>", &format!(">{child}</EncryptionMethod>"), 1);
        let changed = xml.replacen(DATA_METHOD, &method, 1);
        assert_ne!(changed, xml, "the vector should contain {DATA_METHOD}");
        changed
    }

    fn with_key_method_child(child: &str) -> String {
        let xml = vector();
        let changed = xml.replacen(KEY_METHOD_DIGEST, &format!("{KEY_METHOD_DIGEST}{child}"), 1);
        assert_ne!(
            changed, xml,
            "the vector should contain {KEY_METHOD_DIGEST}"
        );
        changed
    }

    #[test]
    fn key_size_matching_the_algorithm_decrypts() {
        let xml = with_data_method_child("<KeySize>256</KeySize>");

        let plaintext = decrypt(&context(), &xml).unwrap();

        assert!(plaintext.contains("4019 2445 0277 5567"), "{plaintext}");
    }

    #[test]
    fn key_size_inconsistent_with_the_algorithm_is_rejected() {
        let xml = with_data_method_child("<KeySize>128</KeySize>");

        let error = decrypt(&context(), &xml).unwrap_err();

        assert!(matches!(error, Error::XmlStructure(_)), "{error}");
    }

    #[test]
    fn child_the_algorithm_does_not_permit_is_rejected() {
        let cases = [
            (
                "OAEPparams under aes256-cbc",
                with_data_method_child("<OAEPparams>AAECAw==</OAEPparams>"),
            ),
            (
                "foreign child under aes256-cbc",
                with_data_method_child(FOREIGN_CHILD),
            ),
            (
                "foreign child under rsa-oaep-mgf1p in EncryptedKey",
                with_key_method_child(FOREIGN_CHILD),
            ),
        ];
        for (case, xml) in cases {
            let error = decrypt(&context(), &xml).unwrap_err();

            assert!(matches!(error, Error::XmlStructure(_)), "{case}: {error}");
        }
    }
}
