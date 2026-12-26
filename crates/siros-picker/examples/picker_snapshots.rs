// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Generate synthetic registrations for `make measure-picker`.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use siros_picker::{Format, Group, PickerLabels, Reference, encode, encode_localized};
use std::{hint::black_box, time::Instant};

const SELECTED: Reference = Reference::new([1; 16]);

fn main() -> Result<(), siros_picker::Error> {
    for count in [1_u128, 10, 100, 1000] {
        let others: Vec<_> = (1..count)
            .map(|id| Reference::new(id.to_be_bytes()))
            .collect();
        let mut groups = vec![Group {
            format: Format::Mdoc,
            types: &["org.iso.18013.5.1.mDL"],
            title: "Driving Licence",
            issuer: Some("Transportstyrelsen"),
            icon: &[0x1a; 1024],
            shape: None,
            fields: vec![],
            references: &[SELECTED],
        }];
        if !others.is_empty() {
            groups.push(Group {
                format: Format::Mdoc,
                types: &["eu.europa.ec.eudi.pid.1"],
                title: "Personal identification",
                issuer: Some("Test Authority"),
                icon: &[0x2b; 1024],
                shape: None,
                fields: vec![],
                references: &others,
            });
        }
        let snapshot = encode(&groups)?;
        let mut samples = [0; 101];
        for elapsed in &mut samples {
            let start = Instant::now();
            let bytes = encode(black_box(&groups))?;
            *elapsed = start.elapsed().as_nanos();
            assert_eq!(snapshot, bytes);
        }
        samples.sort_unstable();
        println!("{count} {} {}", samples[50], STANDARD.encode(snapshot));
    }
    let labels = PickerLabels {
        title: "Proof".into(),
        age: "Age".into(),
        pseudonym: "Pseudonym".into(),
        review: "Review in wallet".into(),
    };
    let bank = encode_localized(
        &[Group {
            format: Format::SdJwt,
            types: &["bank"],
            title: "Test account",
            issuer: Some("Test Bank"),
            icon: &[0x1a; 1024],
            shape: None,
            fields: vec![(r#"["iban"]"#.into(), Some("IBAN".into()))],
            references: &[SELECTED],
        }],
        Some(labels),
    )?;
    println!("payment 0 {}", STANDARD.encode(bank));
    Ok(())
}
