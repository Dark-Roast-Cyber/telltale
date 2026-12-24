use super::*;

fn at(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + Duration::seconds(seconds)
}

/// Every download is checked against every stage in turn: what the lookup by
/// name must answer.
fn reference(
    pending: &mut Vec<(String, OffsetDateTime, usize, usize)>,
    commands: &[Vec<String>],
    observation: usize,
    time: OffsetDateTime,
) -> Option<(usize, usize)> {
    pending.retain(|(_, start, _, _)| {
        time - *start <= Duration::seconds(ACTION_CHAIN_WINDOW_SECONDS as i64)
    });
    let found = pending
        .iter()
        .enumerate()
        .find_map(|(position, (file, _, from, stage))| {
            let start = if *from == observation { stage + 1 } else { 0 };
            commands
                .iter()
                .enumerate()
                .skip(start)
                .find(|(_, tokens)| match tokens.as_slice() {
                    [shell, script] if shell == "bash" => {
                        script.trim_start_matches("./") == file.as_str()
                    }
                    [program] => {
                        program.contains('/') && program.trim_start_matches("./") == file.as_str()
                    }
                    _ => false,
                })
                .map(|(stage, _)| (position, stage))
        });
    found.map(|(position, stage)| (pending.remove(position).2, stage))
}

#[test]
fn a_lookup_by_name_links_what_checking_every_download_links() {
    let mut state = 11u64;
    let mut next = |bound: u64| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (state >> 33) % bound
    };
    let mut linked = 0;
    for _ in 0..300 {
        let mut downloads = Downloads::default();
        let mut pending = Vec::new();
        let mut budget = RetentionBudget::new();
        let mut seconds = 0;
        for observation in 0..40 {
            seconds += [0, 1, 200, 500][next(4) as usize];
            let time = at(seconds);
            let mut commands = Vec::<Vec<String>>::new();
            let mut last = None;
            for stage in 0..next(4) as usize {
                let file = format!("dir/f{}", next(4));
                commands.push(match next(4) {
                    0 | 1 => {
                        let (keys, at) = (vec![file.clone()], (observation, stage));
                        downloads.add(Some(file.clone()), keys, at, time);
                        // Two readings of one stage are one download.
                        if last.as_ref() != Some(&file) {
                            pending.push((file.clone(), time, observation, stage));
                        }
                        last = Some(file.clone());
                        vec!["curl".into(), "-o".into(), file]
                    }
                    2 => vec!["bash".into(), file],
                    _ => vec![format!("./{file}")],
                });
            }
            let expected = reference(&mut pending, &commands, observation, time);
            let runs = Names::read(&commands, "", &[], observation, &mut budget)
                .and_then(|mut names| names.runs(&[], &mut budget))
                .unwrap();
            let found = downloads
                .executed(&runs, (observation, time), &mut budget)
                .unwrap();
            if let Some(found) = &found {
                downloads.take(found);
                linked += 1;
            }
            assert_eq!(
                found.map(|found| (found.observation, found.stage)),
                expected
            );
        }
    }
    assert!(linked > 1_000);
}
