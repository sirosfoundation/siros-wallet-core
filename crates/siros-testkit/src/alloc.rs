//! The counting global allocator of the test binaries that bound a reading's heap. A binary
//! installs [`Counting`] as its `#[global_allocator]`, and [`measured`] counts what one run asks
//! for on the calling thread.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

/// The heap a thread asked for while [`measured`] ran: the bytes of every allocation and
/// reallocation, the largest request, and the number of requests. An allocator that never frees
/// would hold these bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Heap {
    /// The bytes asked for.
    pub bytes: usize,
    /// The largest request's bytes.
    pub largest: usize,
    /// The requests.
    pub calls: usize,
}

/// The system allocator. While [`measured`] runs, it counts each request of the calling thread.
/// A request that takes the run past the limit's bytes or calls fails, and the failed allocation
/// aborts the test binary.
#[derive(Debug)]
pub struct Counting {
    limit: Heap,
}

impl Counting {
    /// The allocator without a limit.
    #[must_use]
    pub const fn new() -> Self {
        Self::limited(Heap {
            bytes: usize::MAX,
            largest: usize::MAX,
            calls: usize::MAX,
        })
    }

    /// The allocator that fails a measured run's request past `limit`'s bytes or calls.
    #[must_use]
    pub const fn limited(limit: Heap) -> Self {
        Self { limit }
    }

    /// Counts a request for `size` bytes; `false` when it takes a measured run past the limit. A
    /// thread outside [`measured`], or whose locals are gone, counts nothing.
    fn count(&self, size: usize) -> bool {
        if !MEASURING.try_with(Cell::get).unwrap_or(false) {
            return true;
        }
        HEAP.try_with(|heap| {
            let before = heap.get();
            let now = Heap {
                bytes: before.bytes.saturating_add(size),
                largest: before.largest.max(size),
                calls: before.calls.saturating_add(1),
            };
            heap.set(now);
            now.bytes <= self.limit.bytes && now.calls <= self.limit.calls
        })
        .unwrap_or(true)
    }
}

impl Default for Counting {
    fn default() -> Self {
        Self::new()
    }
}

thread_local! {
    static HEAP: Cell<Heap> = const { Cell::new(Heap { bytes: 0, largest: 0, calls: 0 }) };
    static MEASURING: Cell<bool> = const { Cell::new(false) };
}

// SAFETY: each method counts, then forwards its arguments to the system allocator unchanged, or
// reports a failed allocation with a null pointer.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !self.count(layout.size()) {
            return std::ptr::null_mut();
        }
        // SAFETY: the caller's contract for `alloc` holds for `System.alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if !self.count(layout.size()) {
            return std::ptr::null_mut();
        }
        // SAFETY: the caller's contract for `alloc_zeroed` holds for `System.alloc_zeroed`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if !self.count(new_size) {
            return std::ptr::null_mut();
        }
        // SAFETY: `ptr` came from this allocator, which is the system allocator's.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from this allocator, which is the system allocator's.
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// What `run` returns, and the heap it asked for on the calling thread.
pub fn measured<T>(run: impl FnOnce() -> T) -> (T, Heap) {
    HEAP.set(Heap::default());
    MEASURING.set(true);
    let out = run();
    MEASURING.set(false);
    (out, HEAP.get())
}
