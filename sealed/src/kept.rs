//! A value of any type in the memory of a secret.

use std::marker::PhantomData;
use std::mem::{align_of, size_of};

use shrouded::{ExposeMut, ShroudedBytes};

use crate::{secret_memory, Error};

/// A `T` in memory from [`secret_memory`]. It is for the state of a hash, a cipher or
/// a decompressor that has to last from one piece of work to the next.
pub(crate) struct Kept<T> {
    memory: ShroudedBytes,
    of: PhantomData<T>,
}

impl<T> Kept<T> {
    /// `start` comes over the ordinary stack, so it must hold no secret yet.
    pub(crate) fn new(start: T) -> Result<Self, Error> {
        // Room to start at a multiple of the alignment, wherever it is.
        let len = size_of::<T>().saturating_add(align_of::<T>());
        let mut kept = Self {
            memory: secret_memory(|policy| ShroudedBytes::new_with_policy(len, policy, |_| {}))?,
            of: PhantomData,
        };
        let at = kept.place();
        // SAFETY: `place` is aligned and has room for a `T`. Zeros are there,
        // which need no drop.
        unsafe { at.write(start) };
        Ok(kept)
    }

    /// Where the value is. The memory does not move, so this stays the same.
    fn place(&mut self) -> *mut T {
        let start = self.memory.expose_mut().as_mut_ptr();
        // `new` asked for enough memory to skip this many bytes.
        start.wrapping_add(start.align_offset(align_of::<T>())).cast()
    }

    /// The value. Read and change what is secret in it in
    /// [`run_and_wipe`](crate::backend::run_and_wipe) only.
    pub(crate) fn get(&mut self) -> &mut T {
        let at = self.place();
        // SAFETY: `new` put a `T` there, and the borrow is as long as that
        // of `self`.
        unsafe { &mut *at }
    }
}

impl<T> Drop for Kept<T> {
    fn drop(&mut self) {
        // SAFETY: `new` put a `T` there, and nothing uses it after this. The
        // memory itself is wiped next.
        unsafe { self.place().drop_in_place() };
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::rc::Rc;
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    #[repr(align(64))]
    struct Wide(u8, Rc<()>);

    #[test]
    fn a_kept_value_is_aligned_and_dropped_once() {
        let count = Rc::new(());
        let mut kept: Vec<_> = (0..3)
            .map(|i| Kept::new(Wide(i, count.clone())).unwrap())
            .collect();
        for (i, kept) in (0..).zip(&mut kept) {
            assert_eq!(std::ptr::from_ref(kept.get()).align_offset(64), 0);
            assert_eq!(kept.get().0, i);
            kept.get().0 = 9;
            assert_eq!((kept.get().0, Rc::strong_count(&kept.get().1)), (9, 4));
        }
        drop(kept);
        assert_eq!(Rc::strong_count(&count), 1);
    }
}
