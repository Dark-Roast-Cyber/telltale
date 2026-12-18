//! The subset of CPython's `random.Random` (MT19937 seeded from an integer)
//! that regenerates a prior synthetic input set exactly.

const N: usize = 624;
const M: usize = 397;

pub(super) struct PyRandom {
    mt: [u32; N],
    index: usize,
}

impl PyRandom {
    /// `random.Random(seed)` for a non-negative seed below 2^32.
    pub(super) fn new(seed: u32) -> Self {
        let mut mt = [0u32; N];
        mt[0] = 19_650_218;
        for i in 1..N {
            mt[i] = 1_812_433_253u32
                .wrapping_mul(mt[i - 1] ^ (mt[i - 1] >> 30))
                .wrapping_add(i as u32);
        }
        let key = [seed];
        let (mut i, mut j) = (1usize, 0usize);
        for _ in 0..N.max(key.len()) {
            mt[i] = (mt[i] ^ (mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_mul(1_664_525))
                .wrapping_add(key[j])
                .wrapping_add(j as u32);
            i += 1;
            j += 1;
            if i >= N {
                mt[0] = mt[N - 1];
                i = 1;
            }
            if j >= key.len() {
                j = 0;
            }
        }
        for _ in 0..N - 1 {
            mt[i] = (mt[i] ^ (mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_mul(1_566_083_941))
                .wrapping_sub(i as u32);
            i += 1;
            if i >= N {
                mt[0] = mt[N - 1];
                i = 1;
            }
        }
        mt[0] = 0x8000_0000;
        Self { mt, index: N }
    }

    fn next_u32(&mut self) -> u32 {
        if self.index >= N {
            for k in 0..N {
                let y = (self.mt[k] & 0x8000_0000) | (self.mt[(k + 1) % N] & 0x7fff_ffff);
                let mag = if y & 1 == 0 { 0 } else { 0x9908_b0df };
                self.mt[k] = self.mt[(k + M) % N] ^ (y >> 1) ^ mag;
            }
            self.index = 0;
        }
        let mut y = self.mt[self.index];
        self.index += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9d2c_5680;
        y ^= (y << 15) & 0xefc6_0000;
        y ^ (y >> 18)
    }

    /// `random()`: 53 random bits in [0, 1).
    pub(super) fn random(&mut self) -> f64 {
        let a = f64::from(self.next_u32() >> 5);
        let b = f64::from(self.next_u32() >> 6);
        (a * 67_108_864.0 + b) * (1.0 / 9_007_199_254_740_992.0)
    }

    /// `_randbelow(n)` for 0 < n < 2^32, by rejection on `getrandbits`.
    fn below(&mut self, n: usize) -> usize {
        let bits = usize::BITS - n.leading_zeros();
        loop {
            let value = (self.next_u32() >> (32 - bits)) as usize;
            if value < n {
                return value;
            }
        }
    }

    /// `randrange(n)`.
    pub(super) fn randrange(&mut self, n: usize) -> usize {
        self.below(n)
    }

    /// `choice(items)`.
    pub(super) fn choice<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    /// `choices(items, k=k)` without weights.
    pub(super) fn choices<T: Clone>(&mut self, items: &[T], k: usize) -> Vec<T> {
        let n = items.len() as f64;
        (0..k)
            .map(|_| items[(self.random() * n).floor() as usize].clone())
            .collect()
    }
}

#[test]
fn matches_cpython_for_a_known_seed() {
    // CPython 3: r = random.Random(481641); [r.getrandbits(32) for _ in
    // range(3)], r.random(), r.randrange(7), r.choice("abcdefghijk"),
    // r.choices("abcde", k=4).
    let mut random = PyRandom::new(481_641);
    let first = [random.next_u32(), random.next_u32(), random.next_u32()];
    assert_eq!(first, [571_872_813, 776_460_187, 553_158_865]);
    assert_eq!(random.random(), 0.565_730_454_799_885_8);
    assert_eq!(random.randrange(7), 6);
    let letters: Vec<char> = "abcdefghijk".chars().collect();
    assert_eq!(*random.choice(&letters), 'd');
    let five: Vec<char> = "abcde".chars().collect();
    assert_eq!(random.choices(&five, 4), ['d', 'd', 'a', 'b']);
}
