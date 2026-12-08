use crate::range_list_allocator::MINIMUM_ALLOCATABLE_BYTES;
use core::alloc::Layout;
use core::cmp::max;
use core::cmp::min;
use core::fmt;

use crate::pr_debug;
use intrusive_linked_list::IntrusiveLinkedList;

// Assumes that MAX_ALLOCATABLE_BYTES is a power of 2.
pub(crate) struct BuddyAllocator<const MAX_ALLOCATABLE_BYTES: usize, const LEVELS: usize> {
    free_list: [IntrusiveLinkedList; LEVELS],
    total_size: usize,
    allocated: usize,
}

impl<const MAX_ALLOCATABLE_BYTES: usize, const LEVELS: usize> fmt::Debug
    for BuddyAllocator<MAX_ALLOCATABLE_BYTES, LEVELS>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BuddyAllocator")
            .field("free_list", &self.free_list)
            .field("total_size", &self.total_size)
            .field("allocated", &self.allocated)
            .finish()
    }
}

impl<const MAX_ALLOCATABLE_BYTES: usize, const LEVELS: usize>
    BuddyAllocator<MAX_ALLOCATABLE_BYTES, LEVELS>
{
    const MINIMUM_ALLOCATABLE_BYTES_LEVELS: usize =
        MINIMUM_ALLOCATABLE_BYTES.trailing_zeros() as usize;

    /// Rejects parameter combinations the level arithmetic cannot handle.
    /// Evaluated when `new` is instantiated, so a mismatch fails the build
    /// instead of indexing `free_list` out of bounds at run time.
    const VALID_PARAMETERS: () = assert!(
        MAX_ALLOCATABLE_BYTES.is_power_of_two()
            && MAX_ALLOCATABLE_BYTES >= MINIMUM_ALLOCATABLE_BYTES
            && LEVELS == crate::levels_value(MAX_ALLOCATABLE_BYTES),
        "MAX_ALLOCATABLE_BYTES must be a power of two no smaller than \
         MINIMUM_ALLOCATABLE_BYTES, and LEVELS must equal levels!(MAX_ALLOCATABLE_BYTES)"
    );

    fn required_size(layout: Layout) -> usize {
        max(layout.size(), layout.align()).max(MINIMUM_ALLOCATABLE_BYTES)
    }

    fn level2size(level: usize) -> usize {
        1 << (level + Self::MINIMUM_ALLOCATABLE_BYTES_LEVELS)
    }

    fn size2level_next_power(size: usize) -> usize {
        Self::size2level(size.next_power_of_two())
    }

    // Assumes that size is a power of 2.
    fn size2level(size: usize) -> usize {
        size.trailing_zeros() as usize - Self::MINIMUM_ALLOCATABLE_BYTES_LEVELS
    }

    pub(crate) fn new() -> Self {
        let () = Self::VALID_PARAMETERS;
        pr_debug!("buddy_allocator: init");
        Self {
            free_list: core::array::from_fn(|_| IntrusiveLinkedList::new()),
            total_size: 0,
            allocated: 0,
        }
    }

    // Assumes that the size is a multiple of MAX_ALLOCATABLE_BYTES and the alignment is MAX_ALLOCATABLE_BYTES.
    pub(crate) fn set_memory(&mut self, ptr: usize, size: usize) {
        pr_debug!(
            "buddy_allocator: set memory: 0x{:x} size: 0x{:x}",
            ptr,
            size
        );
        self.total_size += size;
        let mut ptr = ptr;
        for _ in 0..size >> MAX_ALLOCATABLE_BYTES.trailing_zeros() {
            unsafe { self.free_list[LEVELS - 1].push_back(ptr) };
            ptr += MAX_ALLOCATABLE_BYTES;
        }
    }

    // Sizes and alignments greater than MAX_ALLOCATABLE_BYTES are rejected.
    // According to the Layout specification, align must be greater than 0 and a power of 2.
    pub(crate) fn alloc(
        &mut self,
        layout: Layout,
        alloc_heap: Option<&dyn Fn() -> Option<(usize, usize)>>,
    ) -> Result<usize, &'static str> {
        pr_debug!("buddy_allocator: alloc before: {:#?}", self);
        let required_size = Self::required_size(layout);
        if required_size > MAX_ALLOCATABLE_BYTES {
            return Err("allocation exceeds buddy block size");
        }
        let level = Self::size2level_next_power(required_size);

        let mut free_level = level;
        while free_level < LEVELS && self.free_list[free_level].is_empty() {
            free_level += 1;
        }

        if free_level == LEVELS {
            if let Some(allocator) = alloc_heap {
                let (new_heap, size) = allocator().ok_or("failed to allocate memory from heap")?;
                self.set_memory(new_heap, size);
                // After adding memory, we should have a block at the highest level
                free_level = LEVELS - 1;
            } else {
                return Err("out of memory");
            }
        }

        for i in (level + 1..=free_level).rev() {
            let block = self.free_list[i].pop().unwrap();
            let lower_level_size = Self::level2size(i - 1);
            unsafe {
                self.free_list[i - 1].push(block + lower_level_size);
                self.free_list[i - 1].push(block);
            }
            pr_debug!("buddy_allocator: split: {:#?}", self);
        }

        let ptr = self.free_list[level].pop().unwrap();
        self.allocated += required_size.next_power_of_two();
        pr_debug!("buddy_allocator: alloc after: {:#?}", self);
        Ok(ptr)
    }

    // If a block of MAX_ALLOCATABLE_BYTES size is created, it is added to the end of the linked list.
    // Otherwise, it is merged using add_with_sort.
    pub(crate) fn dealloc(&mut self, ptr: usize, layout: Layout) {
        pr_debug!("buddy_allocator: dealloc before: {:#?}", self);
        pr_debug!(
            "buddy_allocator: dealloc ptr: 0x{:x}, size: 0x{:x}, align: 0x{:x}",
            ptr,
            layout.size(),
            layout.align()
        );
        let mut ptr = ptr;
        let required_size = Self::required_size(layout);
        let mut level = Self::size2level_next_power(required_size);

        self.allocated = self
            .allocated
            .saturating_sub(required_size.next_power_of_two());

        while level + 1 < LEVELS {
            let block_size = Self::level2size(level);
            let buddy_addr = if ptr.is_multiple_of(Self::level2size(level + 1)) {
                ptr + block_size
            } else {
                ptr - block_size
            };
            pr_debug!("buddy_allocator: dealloc buddy: 0x{:x}", buddy_addr);
            if self.free_list[level].remove_if(buddy_addr) {
                ptr = min(ptr, buddy_addr);
                level += 1;
            } else {
                unsafe { self.free_list[level].add_with_sort(ptr) };
                pr_debug!("buddy_allocator: dealloc after: {:#?}", self);
                return;
            }
        }
        unsafe { self.free_list[level].push_back(ptr) };
        pr_debug!("buddy_allocator: dealloc after: {:#?}", self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::levels;
    use core::alloc::Layout;

    const MAX_ALLOC: usize = 4096; // 4KB
    const HEAP_SIZE: usize = MAX_ALLOC * 4; // 16KB
    type TestAlloc<const MAX: usize> = BuddyAllocator<MAX, { levels!(MAX) }>;
    #[repr(align(4096))]
    struct AlignedHeap([u8; HEAP_SIZE]);

    #[test]
    fn test_new() {
        let allocator = TestAlloc::<MAX_ALLOC>::new();
        for i in 0..levels!(MAX_ALLOC) {
            assert!(allocator.free_list[i].is_empty());
        }
        assert_eq!(allocator.total_size, 0);
        assert_eq!(allocator.allocated, 0);
    }

    #[test]
    fn test_set_memory_detailed() {
        const HEAP_SIZE: usize = MAX_ALLOC * 4; // 16KB
        #[repr(align(4096))]
        struct AlignedHeap([u8; HEAP_SIZE]);
        let mut heap = AlignedHeap([0; HEAP_SIZE]);
        let heap_addr = &raw mut heap.0 as usize;

        let mut allocator = TestAlloc::<MAX_ALLOC>::new();
        allocator.set_memory(heap_addr, HEAP_SIZE);
        let top_level = levels!(MAX_ALLOC) - 1;
        for i in 0..top_level {
            assert_eq!(allocator.free_list[i].len(), 0);
        }
        assert_eq!(allocator.free_list[top_level].len(), HEAP_SIZE / MAX_ALLOC);
        let mut current = allocator.free_list[top_level].next();
        for i in 0..(HEAP_SIZE / MAX_ALLOC) {
            let node = current.expect("Node should exist");
            assert_eq!(node.as_ptr() as usize, heap_addr + i * MAX_ALLOC);
            current = unsafe { node.as_ref().next() };
        }
    }

    #[test]
    fn test_alloc_dealloc_simple() {
        const HEAP_SIZE: usize = MAX_ALLOC * 4;
        #[repr(align(4096))]
        struct AlignedHeap([u8; HEAP_SIZE]);
        let mut heap = AlignedHeap([0; HEAP_SIZE]);
        let heap_addr = &raw mut heap.0 as usize;

        let mut allocator = TestAlloc::<MAX_ALLOC>::new();
        allocator.set_memory(heap_addr, HEAP_SIZE);

        let layout = Layout::from_size_align(128, 8).unwrap();
        let ptr = allocator.alloc(layout, None).unwrap();

        assert!(ptr != 0);
        let level = TestAlloc::<MAX_ALLOC>::size2level_next_power(128);
        assert_eq!(
            allocator.allocated,
            TestAlloc::<MAX_ALLOC>::level2size(level)
        );

        allocator.dealloc(ptr, layout);
        assert_eq!(allocator.allocated, 0);
    }

    #[test]
    fn test_buddy_merge() {
        const SMALL_HEAP_SIZE: usize = 256;
        const MAX_SMALL_ALLOC: usize = 128;
        #[repr(align(128))]
        struct AlignedHeap([u8; SMALL_HEAP_SIZE]);
        let mut heap = AlignedHeap([0; SMALL_HEAP_SIZE]);
        let heap_addr = &raw mut heap.0 as usize;

        let mut allocator = TestAlloc::<MAX_SMALL_ALLOC>::new();
        allocator.set_memory(heap_addr, SMALL_HEAP_SIZE);

        let layout1 = Layout::from_size_align(32, 32).unwrap();
        let ptr1 = allocator.alloc(layout1, None).unwrap();

        let layout2 = Layout::from_size_align(32, 32).unwrap();
        let ptr2 = allocator.alloc(layout2, None).unwrap();

        let layout3 = Layout::from_size_align(64, 64).unwrap();
        let ptr3 = allocator.alloc(layout3, None).unwrap();

        allocator.dealloc(ptr1, layout1);
        allocator.dealloc(ptr2, layout2);
        allocator.dealloc(ptr3, layout3);

        assert_eq!(allocator.allocated, 0);
        let top_level = levels!(MAX_SMALL_ALLOC) - 1;
        let mut count = 0;
        let mut current = allocator.free_list[top_level].next();
        while let Some(node) = current {
            count += 1;
            current = unsafe { node.as_ref().next() };
        }
        assert_eq!(count, 2);
    }

    #[test]
    fn test_buddy_merge_step_by_step() {
        const SMALL_HEAP_SIZE: usize = 256;
        const MAX_SMALL_ALLOC: usize = 128;
        #[repr(align(128))]
        struct AlignedHeap([u8; SMALL_HEAP_SIZE]);
        let mut heap = AlignedHeap([0; SMALL_HEAP_SIZE]);
        let heap_start = &raw mut heap.0 as usize;

        let mut allocator = TestAlloc::<MAX_SMALL_ALLOC>::new();
        allocator.set_memory(heap_start, SMALL_HEAP_SIZE);

        let top_level = levels!(MAX_SMALL_ALLOC) - 1;
        let level_64 = top_level - 1;
        let level_32 = top_level - 2;

        assert_eq!(allocator.free_list[top_level].len(), 2);

        let layout32 = Layout::from_size_align(32, 32).unwrap();
        let layout64 = Layout::from_size_align(64, 64).unwrap();

        let ptr1 = allocator.alloc(layout32, None).unwrap();
        let ptr2 = allocator.alloc(layout32, None).unwrap();
        let ptr3 = allocator.alloc(layout64, None).unwrap();

        assert_eq!(ptr1, heap_start);
        assert_eq!(ptr2, heap_start + 32);
        assert_eq!(ptr3, heap_start + 64);

        allocator.dealloc(ptr1, layout32);
        allocator.dealloc(ptr2, layout32);
        assert_eq!(
            allocator.free_list[level_64].len(),
            1,
            "After merging 2x32, a 64 block should exist"
        );

        allocator.dealloc(ptr3, layout64);

        assert_eq!(allocator.allocated, 0);
        assert_eq!(allocator.free_list[level_32].len(), 0);
        assert_eq!(
            allocator.free_list[level_64].len(),
            0,
            "After final merge, level 64 should be empty"
        );
        assert_eq!(allocator.free_list[top_level].len(), 2);
    }

    #[test]
    fn test_alloc_dealloc_split_and_merge() {
        #[repr(align(4096))]
        struct AlignedHeap([u8; MAX_ALLOC]);
        let mut heap = AlignedHeap([0; MAX_ALLOC]);
        let heap_addr = &raw mut heap.0 as usize;

        let mut allocator = TestAlloc::<MAX_ALLOC>::new();
        pr_debug!("heap address: 0x{:x}", heap_addr);
        allocator.set_memory(heap_addr, MAX_ALLOC);
        pr_debug!("tmp{:#?}", allocator);

        let top_level = levels!(MAX_ALLOC) - 1;
        let level_2048 = top_level - 1;
        let level_1024 = top_level - 2;
        let level_512 = top_level - 3;

        let layout = Layout::from_size_align(512, 8).unwrap();
        let ptr = allocator.alloc(layout, None).unwrap();

        assert_eq!(ptr, heap_addr);
        assert_eq!(allocator.allocated, 512);
        assert_eq!(allocator.free_list[top_level].len(), 0);
        assert_eq!(allocator.free_list[level_2048].len(), 1);
        assert_eq!(allocator.free_list[level_1024].len(), 1);
        assert_eq!(allocator.free_list[level_512].len(), 1);

        allocator.dealloc(ptr, layout);

        assert_eq!(allocator.allocated, 0);
        assert_eq!(allocator.free_list[level_512].len(), 0);
        assert_eq!(allocator.free_list[level_1024].len(), 0);
        assert_eq!(allocator.free_list[level_2048].len(), 0);
        assert_eq!(allocator.free_list[top_level].len(), 1);
        for i in 0..top_level {
            assert_eq!(allocator.free_list[i].len(), 0);
        }
    }
    #[test]
    fn test_out_of_memory() {
        use std::sync::atomic::AtomicBool;
        use std::sync::atomic::Ordering;
        // Test the case where the external allocator is called but returns None.
        static EXTERNAL_HEAP_CALLED: AtomicBool = AtomicBool::new(false);
        static HEAP_ALLOCATOR: fn() -> Option<(usize, usize)> = || {
            EXTERNAL_HEAP_CALLED.store(true, Ordering::SeqCst);
            None // Simulate always returning None.
        };

        let mut allocator = TestAlloc::<MAX_ALLOC>::new();

        // Set up the heap.
        #[repr(align(4096))]
        struct AlignedHeap([u8; MAX_ALLOC]);
        let mut heap = AlignedHeap([0; MAX_ALLOC]);
        let heap_addr = &raw mut heap.0 as usize;
        allocator.set_memory(heap_addr, MAX_ALLOC);

        // The first allocation should succeed.
        let layout = Layout::from_size_align(MAX_ALLOC, 8).unwrap();
        let ptr = allocator.alloc(layout, Some(&HEAP_ALLOCATOR));
        assert!(ptr.is_ok());
        assert!(!EXTERNAL_HEAP_CALLED.load(Ordering::SeqCst)); // Not called at this point.

        // The second allocation will fail because there is no memory and the external allocator will return None.
        let layout2 = Layout::from_size_align(8, 8).unwrap();
        let ptr2 = allocator.alloc(layout2, Some(&HEAP_ALLOCATOR));
        assert!(ptr2.is_err());
        assert!(EXTERNAL_HEAP_CALLED.load(Ordering::SeqCst)); // Verify that the external allocator was called.
    }

    #[test]
    fn test_too_large_allocation() {
        const HEAP_SIZE: usize = MAX_ALLOC * 4;
        #[repr(align(4096))]
        struct AlignedHeap([u8; HEAP_SIZE]);
        let mut heap = AlignedHeap([0; HEAP_SIZE]);
        let heap_addr = &raw mut heap.0 as usize;

        let mut allocator = TestAlloc::<MAX_ALLOC>::new();
        allocator.set_memory(heap_addr, HEAP_SIZE);

        let layout = Layout::from_size_align(MAX_ALLOC + 1, 8).unwrap();
        let result = allocator.alloc(layout, None);
        assert!(result.is_err());
    }

    #[test]
    fn test_too_large_allocation_does_not_refill() {
        static HEAP_ALLOCATOR: fn() -> Option<(usize, usize)> =
            || panic!("oversized requests must not refill the buddy allocator");

        let mut allocator = TestAlloc::<MAX_ALLOC>::new();
        let layout = Layout::from_size_align(MAX_ALLOC + 1, 8).unwrap();
        assert_eq!(
            allocator.alloc(layout, Some(&HEAP_ALLOCATOR)),
            Err("allocation exceeds buddy block size")
        );
        let layout = Layout::from_size_align(8, MAX_ALLOC * 2).unwrap();
        assert_eq!(
            allocator.alloc(layout, Some(&HEAP_ALLOCATOR)),
            Err("allocation exceeds buddy block size")
        );
    }

    #[test]
    fn test_alloc_max_size() {
        const HEAP_SIZE: usize = MAX_ALLOC * 4;
        #[repr(align(4096))]
        struct AlignedHeap([u8; HEAP_SIZE]);
        let mut heap = AlignedHeap([0; HEAP_SIZE]);
        let heap_addr = &raw mut heap.0 as usize;

        let mut allocator = TestAlloc::<MAX_ALLOC>::new();
        allocator.set_memory(heap_addr, HEAP_SIZE);

        let layout = Layout::from_size_align(MAX_ALLOC, MAX_ALLOC).unwrap();
        let ptr = allocator.alloc(layout, None).unwrap();
        assert!(ptr != 0);
        assert_eq!(allocator.allocated, MAX_ALLOC);
        allocator.dealloc(ptr, layout);
        assert_eq!(allocator.allocated, 0);
    }

    #[test]
    fn test_alloc_zero_size() {
        const HEAP_SIZE: usize = MAX_ALLOC * 4;
        #[repr(align(4096))]
        struct AlignedHeap([u8; HEAP_SIZE]);
        let mut heap = AlignedHeap([0; HEAP_SIZE]);
        let heap_addr = &raw mut heap.0 as usize;

        let mut allocator = TestAlloc::<MAX_ALLOC>::new();
        allocator.set_memory(heap_addr, HEAP_SIZE);

        let layout = Layout::from_size_align(0, 1).unwrap();
        let ptr = allocator.alloc(layout, None).unwrap();
        assert!(ptr != 0);
        assert_eq!(allocator.allocated, MINIMUM_ALLOCATABLE_BYTES);
        allocator.dealloc(ptr, layout);
        assert_eq!(allocator.allocated, 0);
    }

    #[test]
    fn test_alloc_dealloc_alignment_greater_than_size() {
        const HEAP_SIZE: usize = MAX_ALLOC * 4;
        #[repr(align(4096))]
        struct AlignedHeap([u8; HEAP_SIZE]);
        let mut heap = AlignedHeap([0; HEAP_SIZE]);
        let heap_addr = &raw mut heap.0 as usize;

        let mut allocator = TestAlloc::<MAX_ALLOC>::new();
        allocator.set_memory(heap_addr, HEAP_SIZE);

        let layout = Layout::from_size_align(1, 64).unwrap();
        let ptr = allocator.alloc(layout, None).expect("allocation failed");
        assert!(ptr != 0);
        allocator.dealloc(ptr, layout);

        assert_eq!(allocator.allocated, 0);
        let top_level = levels!(MAX_ALLOC) - 1;
        assert_eq!(
            allocator.free_list[top_level].len(),
            HEAP_SIZE / MAX_ALLOC,
            "all blocks should return to the top-level free list"
        );
    }
}
