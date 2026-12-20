use bergshamra_enc::{
    decrypt::{decrypt, decrypt_with_carried_key},
    EncContext,
};
use bergshamra_keys::{Key, KeyData, KeyUsage, KeysManager};
use kryptering::KeyAlgorithm;

fn context() -> EncContext {
    let mut jed = Key::new(
        KeyData::from_symmetric_bytes(KeyAlgorithm::Aes, b"abcdefghijklmnopqrstuvwxyz012345")
            .unwrap(),
        KeyUsage::Any,
    );
    jed.name = Some("jed".into());
    let mut keys = KeysManager::new();
    keys.add_key(jed);
    EncContext::new(keys)
}

const MERLIN: &str = include_str!(
    "../../../test-data/merlin-xmlenc-five/encrypt-element-aes256-cbc-carried-kw-aes256.xml"
);

fn document(ids: &[&str]) -> String {
    let methods: String = ids.iter().map(|id| format!(
        r##"<RetrievalMethod Type="http://www.w3.org/2001/04/xmlenc#EncryptedKey" URI="#{id}"/>"##
    )).collect();
    MERLIN
        .replace("<KeyName>Foo Key</KeyName>", &methods)
        .replace("<CarriedKeyName>Foo Key</CarriedKeyName>", "")
        .replace(
            "Recipient=\"someone else\"",
            "Id=\"ek-ned\" Recipient=\"someone else\"",
        )
        .replace("Recipient=\"you\"", "Id=\"ek-jed\" Recipient=\"you\"")
}

#[test]
fn decrypt_tries_each_retrieval_method_encrypted_key() {
    let plaintext = decrypt(&context(), &document(&["ek-ned", "ek-jed"])).unwrap();
    assert!(
        plaintext.contains("<Number>1234 567890 12345</Number>"),
        "{plaintext}"
    );
}

#[test]
fn rejects_ambiguous_or_transformed_references() {
    let xml = document(&["ek-ned", "ek-jed"]);
    for invalid in [
        xml.replace("<Items>", "<Items Id=\"ek-jed\">"),
        xml.replace(
            r#"Id="ek-ned""#,
            r#"xmlns:p="urn:test" p:Id="other" Id="ek-ned""#,
        ),
        xml.replace(
            "<Items>",
            r#"<Items xmlns:p="urn:test" p:Id="other" Id="ek-jed">"#,
        ),
        xml.replace(
            "URI=\"#ek-jed\"/>",
            "URI=\"#ek-jed\"><Transforms/></RetrievalMethod>",
        ),
        xml.replace("#EncryptedKey\"", "#EncryptedKeySuffix\""),
    ] {
        assert!(matches!(
            decrypt(&context(), &invalid),
            Err(bergshamra_core::Error::InvalidUri(_))
        ));
    }
}

#[test]
fn failed_retrieval_does_not_use_a_raw_key() {
    let xml = document(&["ek-ned"]).replacen("</KeyInfo>", "<KeyName>jed</KeyName></KeyInfo>", 1);
    assert!(matches!(
        decrypt(&context(), &xml),
        Err(bergshamra_core::Error::Crypto(_))
    ));
}

#[test]
fn bounds_distinct_retrievals() {
    let mut ids = vec!["ek-ned"; 17];
    ids.push("ek-jed");
    let ctx = context();
    assert!(decrypt(&ctx, &document(&ids)).is_ok());

    for count in [15, 16] {
        let names: Vec<_> = (0..count).map(|i| format!("ned-{i}")).collect();
        let mut ids: Vec<_> = names.iter().map(String::as_str).collect();
        ids.push("ek-jed");
        let xml = document(&ids);
        let start = xml.find("<EncryptedKey ").unwrap();
        let end = xml.find("</EncryptedKey>").unwrap() + "</EncryptedKey>".len();
        let ned = &xml[start..end];
        let keys: String = names
            .iter()
            .map(|name| ned.replace("ek-ned", name))
            .collect();
        let result = decrypt(&ctx, &xml.replace(ned, &keys));
        if count == 15 {
            assert!(result.is_ok(), "{result:?}");
        } else {
            assert!(matches!(result, Err(bergshamra_core::Error::Key(_))));
        }
    }
}

#[test]
fn rejects_mixed_direct_ml_kem_recipients_in_either_order() {
    for ids in [["ek-ned", "ek-jed"], ["ek-jed", "ek-ned"]] {
        let xml = document(&ids).replacen(
            "http://www.w3.org/2001/04/xmlenc#kw-aes256",
            bergshamra_core::algorithm::ML_KEM_768,
            1,
        );
        assert!(matches!(
            decrypt(&context(), &xml),
            Err(bergshamra_core::Error::Crypto(message)) if message.contains("multi-recipient")
        ));
    }
}

#[test]
fn selects_one_merlin_recipient_only_when_requested() {
    let ctx = context();
    assert!(decrypt(&ctx, MERLIN).is_err());
    let plaintext = decrypt_with_carried_key(&ctx, MERLIN, &["alias", "you"]).unwrap();
    assert!(String::from_utf8(plaintext)
        .unwrap()
        .contains("<Number>1234 567890 12345</Number>"));
    for recipients in [&[][..], &["other"], &["you", "someone else"]] {
        assert!(matches!(
            decrypt_with_carried_key(&ctx, MERLIN, recipients),
            Err(bergshamra_core::Error::Key(_))
        ));
    }
}

#[test]
fn binds_sibling_keys_to_the_authenticated_wrapper_and_data() {
    let xml = MERLIN
        .replace(
            "  <KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\n    <EncryptedKey",
            "  <EncryptedKey",
        )
        .replace("  </KeyInfo>\n</PurchaseOrder>", "</PurchaseOrder>")
        .replace("<EncryptedData ", "<EncryptedData Id=\"data\" ")
        .replace(
            "<CarriedKeyName>",
            r##"<ReferenceList><DataReference URI="#data"/></ReferenceList><CarriedKeyName>"##,
        );
    let ctx = context();
    let decrypt = |input: &str| decrypt_with_carried_key(&ctx, input, &["you"]);
    assert!(decrypt(&xml).is_ok());
    for invalid in [
        xml.replace("#data", "#other"),
        xml.replace("#data", "https://example.org/#data"),
        xml.replace("<Items>", "<Items ID=\"data\">"),
        xml.replace("Id=\"data\"", "xmlns:p=\"urn:test\" p:Id=\"data\""),
        xml.replace("<EncryptedKey ", "<Other><EncryptedKey ")
            .replace("</EncryptedKey>", "</EncryptedKey></Other>"),
        xml.replace(
            "<Items>",
            "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\"/><Items>",
        ),
    ] {
        assert!(decrypt(&invalid).is_err(), "{invalid}");
    }
}

#[test]
fn rejects_ambiguous_or_unmatched_carried_keys() {
    let ctx = context();
    for invalid in [
        MERLIN.replace("Recipient=\"you\"", ""),
        MERLIN.replace(
            "Recipient=\"you\"",
            "xmlns:p=\"urn:test\" p:Recipient=\"you\"",
        ),
        MERLIN.replace("someone else", "you"),
        MERLIN.replace("<KeyName>Foo Key", "<KeyName> Foo Key"),
        MERLIN.replace("Foo Key", " "),
        MERLIN.replace(
            "<CarriedKeyName>",
            "<CarriedKeyName>other</CarriedKeyName><CarriedKeyName>",
        ),
        MERLIN.replace("<KeyName>Foo Key", "<KeyName>jed</KeyName><KeyName>Foo Key"),
        MERLIN.replace("<KeyName>Foo Key", "<KeyName><nested>Foo</nested> Key"),
        MERLIN.replace(
            "<KeyName>Foo Key",
            "<RetrievalMethod URI=\"#key\"/><KeyName>Foo Key",
        ),
    ] {
        assert!(
            matches!(
                decrypt_with_carried_key(&ctx, &invalid, &["you"]),
                Err(bergshamra_core::Error::Key(_))
            ),
            "{invalid}"
        );
    }
}
