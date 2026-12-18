//! Every content string is reached, and nothing else changes.

use super::fixtures::{
    CANARY, GROUP_B, SITES, assert_identity_kept, config, dump, exposed_strings, maximal, run,
    token,
};
use crate::tokenization::{Slot, TokenFamily, is_slot_char};

#[test]
fn all_families_leave_no_canary_and_keep_identity() {
    let input = maximal();
    for observation in &input {
        assert!(dump(observation).contains(CANARY));
    }
    let tokenized = run(&input, &config(&TokenFamily::ALL, true, &[]));
    assert_eq!(tokenized.observations.len(), input.len());
    let mut emitted = 0;
    for (index, (before, after)) in input.iter().zip(&tokenized.observations).enumerate() {
        let text = dump(after);
        assert!(!text.contains(CANARY), "observation {index} keeps a canary");
        for value in GROUP_B {
            assert_eq!(
                dump(before).matches(value).count(),
                text.matches(value).count(),
                "group-B value changed in observation {index}"
            );
        }
        assert_identity_kept(before, after);
        assert!(after.retained_byte_len() < before.retained_byte_len());
        let report = tokenized.report.observation(index).unwrap();
        assert!(tokenized.report.emitted(index, Slot::API_KEY));
        assert!(!report.incomplete());
        for family in TokenFamily::ALL {
            emitted += report.count(family, Slot::API_KEY);
        }
        // Every slot character in the output is one the report counts.
        let written: usize = exposed_strings(after)
            .iter()
            .map(|text| text.chars().filter(|c| is_slot_char(*c)).count())
            .sum();
        let counted: u64 = TokenFamily::ALL
            .iter()
            .map(|family| report.count(*family, Slot::API_KEY))
            .sum();
        assert_eq!(written as u64, counted);
    }
    assert_eq!(emitted, SITES.len() as u64);
}

#[test]
fn one_family_changes_only_its_own_strings() {
    let input = maximal();
    for family in TokenFamily::ALL {
        let tokenized = run(&input, &config(&[family], true, &[]));
        let after: String = tokenized.observations.iter().map(dump).collect();
        for (tag, site_family) in SITES {
            assert_eq!(
                after.contains(&token(tag)),
                site_family != family,
                "site {tag} under {family:?}"
            );
        }
        for (index, (before, output)) in input.iter().zip(&tokenized.observations).enumerate() {
            assert_identity_kept(before, output);
            let report = tokenized.report.observation(index).unwrap();
            for other in TokenFamily::ALL
                .into_iter()
                .filter(|other| *other != family)
            {
                assert_eq!(report.count(other, Slot::API_KEY), 0);
            }
            // A string that changed held a canary of this family; every
            // other string is byte-identical.
            let (old, new) = (exposed_strings(before), exposed_strings(output));
            assert_eq!(old.len(), new.len());
            for (old, new) in old.iter().zip(&new) {
                if old != new {
                    assert!(
                        SITES
                            .iter()
                            .any(|(tag, site)| *site == family && old.contains(&token(tag))),
                        "a string outside {family:?} changed"
                    );
                }
            }
        }
        let expected = SITES.iter().filter(|(_, site)| *site == family).count() as u64;
        let counted: u64 = (0..input.len())
            .map(|index| {
                tokenized
                    .report
                    .observation(index)
                    .unwrap()
                    .count(family, Slot::API_KEY)
            })
            .sum();
        assert_eq!(counted, expected, "{family:?}");
    }
}

#[test]
fn the_bearer_value_is_replaced_and_the_word_kept() {
    let value = format!("{}{}", "AbCdEfGhIjKlMnOp", "QrStUvWxYz0123");
    let input = [super::fixtures::text_message(&format!(
        "Authorization: Bearer  {value}"
    ))];
    let tokenized = run(&input, &config(&[TokenFamily::Message], true, &[]));
    let crate::observation::ObservationBody::Message(message) = tokenized.observations[0].body()
    else {
        unreachable!()
    };
    assert_eq!(
        message.content(),
        Some(&crate::observation::JsonValue::String(format!(
            "Authorization: Bearer  {}",
            Slot::API_KEY.character()
        )))
    );
}
