//! Message ids that differ only in how they encode a character.

use super::*;

/// Two ids that are written alike are reported as one, so only the one in the form that
/// is reported is a message's own. Which of them that is, one read tells as another does,
/// though it sees one of the two alone.
#[test]
fn ids_that_are_written_alike_are_two_messages() {
    let (composed, decomposed) = ("msg-\u{e9}", "msg-e\u{301}");
    for (first, second) in [(composed, decomposed), (decomposed, composed)] {
        let store = store();
        damage(&store, &format!("id = '{first}'"));
        store.message(second, 9, T0 + 3 * HOUR, user("later", T0));
        let identities = |from| {
            let batch = read(&store, from).unwrap();
            assert_eq!(unit(&batch).1, "unusable_record_id");
            let rows = batch.observations.iter();
            let rows = rows.filter(|item| {
                let id = item.source().native_id().unwrap();
                !["msg_1", "msg_3", "msg_4"].contains(&id)
            });
            rows.map(|item| {
                let id = item.source().native_id().unwrap().to_owned();
                (item.observation_id().to_owned(), id)
            })
            .collect::<Vec<_>>()
        };
        let both = identities(None);
        let [one, other] = &both[..] else {
            panic!("{both:?}")
        };
        assert_ne!(one.0, other.0);
        let own = |id: &&(String, String)| id.1 == composed;
        assert_eq!(both.iter().filter(own).count(), 1);

        // The same where a read sees one of them.
        for (alone, gone) in [(first, second), (second, first)] {
            let store = self::store();
            damage(&store, &format!("id = '{alone}'"));
            let batch = read(&store, None).unwrap();
            let rows = batch.observations.iter();
            let ids = rows.map(|item| item.observation_id().to_owned());
            let ids = ids.collect::<Vec<_>>();
            assert_eq!(
                both.iter().filter(|id| ids.contains(&id.0)).count(),
                1,
                "{gone}"
            );
            assert_eq!(batch.quarantined.is_empty(), alone == composed);
        }
    }
}
