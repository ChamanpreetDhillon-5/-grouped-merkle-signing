//! Controls the stack position at which timed code runs.

/// Number of 16-byte steps in one 4096-byte page.
pub const SLOTS: usize = 256;

/// Calls `f` after `depth` nested calls, which moves the stack position of `f`.
#[inline(never)]
pub fn nested(depth: usize, f: &mut dyn FnMut()) {
    let pad = std::hint::black_box([0u8; 16]);
    if depth == 0 {
        f()
    } else {
        nested(depth - 1, f)
    }
    std::hint::black_box(&pad);
}

/// The running time of the vector code depends on the stack address, which
/// Windows chooses at random when a program starts. `Stack` therefore spreads
/// the repetitions evenly over all 256 possible positions in a page, so that no
/// case profits from a lucky address.
pub struct Stack {
    depth_of: Vec<usize>,
}

impl Stack {
    pub fn new() -> Stack {
        let slot = |d: usize| {
            let mut at = 0;
            nested(d, &mut || {
                let x = 0u8;
                at = std::hint::black_box(&x) as *const u8 as usize % 4096 / 16;
            });
            at
        };
        let first = slot(0);
        let mut depth_of = vec![usize::MAX; SLOTS];
        for d in 0..SLOTS {
            depth_of[(first + SLOTS - slot(d)) % SLOTS] = d;
        }
        assert!(depth_of.iter().all(|d| *d < SLOTS), "some stack positions are not reachable");
        Stack { depth_of }
    }

    /// Runs `f` at the position with number `i` of an evenly spread sequence.
    pub fn at<T>(&self, i: usize, f: impl FnOnce() -> T) -> T {
        let (mut f, mut out) = (Some(f), None);
        // 159/256 is close to the golden ratio, and 159 is odd.
        nested(self.depth_of[i * 159 % SLOTS], &mut || out = Some(f.take().unwrap()()));
        out.unwrap()
    }
}
