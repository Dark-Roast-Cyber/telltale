//! Lookups in what the stages of a command are sorted by.

/// Whether one of `places`, which ascend, is from `from` on and before `to`.
pub(super) fn any_between(places: &[usize], from: usize, to: usize) -> bool {
    let first = places.partition_point(|place| {
        looked();
        *place < from
    });
    places.get(first).is_some_and(|place| *place < to)
}

/// The spans inside `outer` but itself, of `spans` in the order they start in.
pub(super) fn inside(
    spans: &[(usize, usize)],
    outer: (usize, usize),
) -> impl Iterator<Item = (usize, usize)> + '_ {
    let first = spans.partition_point(|span| {
        looked();
        span.0 < outer.0
    });
    let near = spans[first..].iter().copied().take_while(move |span| {
        looked();
        span.0 <= outer.1
    });
    near.filter(move |span| span.1 <= outer.1 && *span != outer)
}

/// Counts what a lookup looks at.
fn looked() {
    #[cfg(test)]
    tests::LOOKS.with(|looks| looks.set(looks.get() + 1));
}

#[cfg(test)]
mod tests;
