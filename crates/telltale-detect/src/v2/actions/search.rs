//! Lookups in what the stages of a command are sorted by.

/// Whether one of `places`, which ascend, is from `from` on and before `to`.
pub(super) fn any_between(places: &[usize], from: usize, to: usize) -> bool {
    let first = places.partition_point(|place| {
        looked();
        *place < from
    });
    places.get(first).is_some_and(|place| *place < to)
}

/// Counts what a lookup looks at.
fn looked() {
    #[cfg(test)]
    tests::LOOKS.with(|looks| looks.set(looks.get() + 1));
}

#[cfg(test)]
mod tests;
