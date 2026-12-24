//! Byte-level primitives of the route search.

const LOW_BITS: u64 = 0x0101_0101_0101_0101;
const HIGH_BITS: u64 = 0x8080_8080_8080_8080;

macro_rules! load {
    ($ty:ty, $bytes:expr, $at:expr) => {{
        let (bytes, at): (&[u8], usize) = ($bytes, $at);
        debug_assert!(at + size_of::<$ty>() <= bytes.len());
        // SAFETY: every caller checks that the whole integer lies inside the slice.
        <$ty>::from_le(unsafe { bytes.as_ptr().add(at).cast::<$ty>().read_unaligned() })
    }};
}

/// Returns `true` if both slices are equal.
#[inline(always)]
pub(crate) fn eq(a: &[u8], b: &[u8]) -> bool {
    let len = a.len();
    if len != b.len() {
        return false;
    }

    // Two loads that may overlap cover every length between one and two integers.
    match len {
        0 => true,
        1 => a[0] == b[0],
        2..=3 => load!(u16, a, 0) == load!(u16, b, 0) && load!(u16, a, len - 2) == load!(u16, b, len - 2),
        4..=7 => load!(u32, a, 0) == load!(u32, b, 0) && load!(u32, a, len - 4) == load!(u32, b, len - 4),
        8..=32 => {
            let mut i = 0;
            while i + 8 < len {
                if load!(u64, a, i) != load!(u64, b, i) {
                    return false;
                }
                i += 8;
            }
            load!(u64, a, len - 8) == load!(u64, b, len - 8)
        },
        _ => a == b,
    }
}

/// Returns the position of the first `/`.
#[inline(always)]
pub(crate) fn find_slash(bytes: &[u8]) -> Option<usize> {
    // Marks the first byte equal to `/`; only bytes after it can be marked by mistake.
    #[inline(always)]
    fn mark(word: u64) -> u64 {
        let zeroed = word ^ (LOW_BITS * b'/' as u64);
        zeroed.wrapping_sub(LOW_BITS) & !zeroed & HIGH_BITS
    }

    let len = bytes.len();
    if len < 8 {
        return bytes.iter().position(|&b| b == b'/');
    }

    let mut i = 0;
    while i + 8 < len {
        let found = mark(load!(u64, bytes, i));
        if found != 0 {
            return Some(i + (found.trailing_zeros() / 8) as usize);
        }
        i += 8;
    }
    let found = mark(load!(u64, bytes, len - 8));
    (found != 0).then(|| len - 8 + (found.trailing_zeros() / 8) as usize)
}

/// A set of ASCII bytes that knows the rank of each member.
#[derive(Clone, Copy, Default)]
pub(crate) struct AsciiSet {
    words: [u32; 4],
    // The number of members in the words before each one.
    before: [u8; 4],
}

impl AsciiSet {
    pub(crate) fn insert(&mut self, byte: u8) {
        if byte < 128 {
            self.words[(byte >> 5) as usize] |= 1 << (byte & 31);
            self.count();
        }
    }

    pub(crate) fn remove(&mut self, byte: u8) {
        if byte < 128 {
            self.words[(byte >> 5) as usize] &= !(1 << (byte & 31));
            self.count();
        }
    }

    fn count(&mut self) {
        let mut total = 0;
        for (before, word) in self.before.iter_mut().zip(self.words) {
            *before = total;
            total += word.count_ones() as u8;
        }
    }

    /// Returns how many members are smaller than an ASCII `byte`, if it is a member.
    #[inline(always)]
    pub(crate) fn rank(&self, byte: u8) -> Option<usize> {
        let i = (byte >> 5) as usize & 3;
        let word = self.words[i];
        let bit = 1u32 << (byte & 31);
        if word & bit == 0 {
            return None;
        }
        Some(self.before[i] as usize + (word & (bit - 1)).count_ones() as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eq_detects_a_difference_at_every_position() {
        for len in 0..70 {
            let a: Vec<u8> = (0..len as u8).collect();
            assert!(eq(&a, &a.clone()));
            assert!(!eq(&a, &[a.as_slice(), b"x"].concat()));
            for i in 0..len {
                let mut b = a.clone();
                b[i] ^= 0x80;
                assert!(!eq(&a, &b), "len {len}, position {i}");
            }
        }
    }

    #[test]
    fn find_slash_returns_the_first_one() {
        for fill in [b'a', b'.', b'0', 0x00, 0xAF, 0xFF] {
            for len in 0..40 {
                let mut bytes = vec![fill; len];
                assert_eq!(find_slash(&bytes), None);
                for i in (0..len).rev() {
                    bytes[i] = b'/';
                    assert_eq!(find_slash(&bytes), Some(i), "fill {fill}, len {len}");
                }
            }
        }
    }

    #[test]
    fn ascii_set_ranks_members() {
        let mut set = AsciiSet::default();
        let members = [0, b'-', b'/', b'0', 63, 64, b'a', b'z', 127];
        for &byte in members.iter().rev() {
            set.insert(byte);
        }
        for (i, &byte) in members.iter().enumerate() {
            assert_eq!(set.rank(byte), Some(i));
        }
        assert_eq!(set.rank(b'b'), None);

        set.remove(b'/');
        assert_eq!(set.rank(b'/'), None);
        assert_eq!(set.rank(b'a'), Some(5));
    }
}
