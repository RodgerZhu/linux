// SPDX-License-Identifier: GPL-2.0
/*
 * Convert pinned user pages between private (encrypted) and shared
 * (decrypted) in a confidential computing guest, so a device that is not
 * allowed to access private memory can DMA into user buffers.
 *
 * Both the kernel direct map and every user PTE mapping the page must
 * agree on the page state: a CPU access through a private mapping after the
 * page has been converted to shared is fatal in a TDX guest.
 */
#include <linux/mm.h>
#include <linux/cc_platform.h>
#include <linux/export.h>
#include <linux/huge_mm.h>
#include <linux/mm_cc.h>
#include <linux/mmu_notifier.h>
#include <linux/pgtable.h>
#include <linux/rmap.h>
#include <linux/set_memory.h>
#include <asm/tlbflush.h>

struct cc_rmap_arg {
	unsigned long pfn;
	bool shared;
	int ret;
};

static pte_t cc_pte_set_shared(pte_t pte, bool shared)
{
	pgprot_t prot = __pgprot(pte_val(pte));

	prot = shared ? pgprot_decrypted(prot) : pgprot_encrypted(prot);
	return __pte(pgprot_val(prot));
}

/* Does the kernel direct map of @page need converting to reach @shared? */
static bool cc_direct_map_needs_conversion(struct page *page, bool shared)
{
#ifdef CONFIG_X86
	unsigned int level;
	pte_t *kpte = lookup_address((unsigned long)page_address(page), &level);
	pgprot_t prot;

	if (WARN_ON_ONCE(!kpte))
		return true;
	prot = __pgprot(pte_val(*kpte));
	return (pgprot_val(pgprot_decrypted(prot)) == pgprot_val(prot)) != shared;
#else
	return true;
#endif
}

static bool cc_rmap_one(struct folio *folio, struct vm_area_struct *vma,
			unsigned long address, void *arg)
{
	struct cc_rmap_arg *a = arg;
	DEFINE_FOLIO_VMA_WALK(pvmw, folio, vma, address, PVMW_SYNC);
	struct mmu_notifier_range range;
	bool split = false;

	mmu_notifier_range_init(&range, MMU_NOTIFY_PROTECTION_PAGE, 0,
				vma->vm_mm, max(address & PMD_MASK, vma->vm_start),
				min(ALIGN(address + folio_size(folio), PMD_SIZE),
				    vma->vm_end));
	mmu_notifier_invalidate_range_start(&range);

	while (page_vma_mapped_walk(&pvmw)) {
		pte_t old, new;

		if (!pvmw.pte) {
			/* PMD-mapped THP: give the target page its own PTE. */
			if (WARN_ON_ONCE(split)) {
				page_vma_mapped_walk_done(&pvmw);
				a->ret = -EBUSY;
				break;
			}
			split_huge_pmd_locked(vma, pvmw.address, pvmw.pmd, false);
			split = true;
			page_vma_mapped_walk_restart(&pvmw);
			continue;
		}

		old = ptep_get(pvmw.pte);
		if (!pte_present(old) || pte_pfn(old) != a->pfn)
			continue;

		old = ptep_modify_prot_start(vma, pvmw.address, pvmw.pte);
		new = cc_pte_set_shared(old, a->shared);
		ptep_modify_prot_commit(vma, pvmw.address, pvmw.pte, old, new);
		flush_tlb_page(vma, pvmw.address);
	}

	mmu_notifier_invalidate_range_end(&range);
	return !a->ret;
}

static int cc_rmap_set_shared(struct folio *folio, struct page *page,
			      bool shared)
{
	struct cc_rmap_arg arg = {
		.pfn = page_to_pfn(page),
		.shared = shared,
	};
	struct rmap_walk_control rwc = {
		.rmap_one = cc_rmap_one,
		.arg = &arg,
	};

	if (folio_mapped(folio))
		rmap_walk(folio, &rwc);
	return arg.ret;
}

/*
 * Converting a TDX page does not preserve its content, bounce it through
 * @tmp (a private kernel page).
 */
static int cc_direct_map_convert(struct page *page, void *tmp, bool shared)
{
	void *addr = page_address(page);
	int ret;

	memcpy(tmp, addr, PAGE_SIZE);
	if (shared)
		ret = set_memory_decrypted((unsigned long)addr, 1);
	else
		ret = set_memory_encrypted((unsigned long)addr, 1);
	if (ret)
		return ret;
	memcpy(addr, tmp, PAGE_SIZE);
	return 0;
}

static int cc_set_page_shared(struct page *page, void *tmp, bool shared)
{
	struct folio *folio = page_folio(page);
	bool convert;
	int ret;

	if (is_zero_page(page) || is_huge_zero_folio(folio) ||
	    is_zone_device_page(page) || folio_test_ksm(folio) ||
	    folio_test_hugetlb(folio))
		return -EINVAL;

	folio_lock(folio);
	convert = cc_direct_map_needs_conversion(page, shared);
	if (shared) {
		/*
		 * Switch the user PTEs first: a racing CPU access then hits a
		 * shared GPA that is not converted yet (recoverable), rather
		 * than a private GPA that has been released (fatal).
		 */
		ret = cc_rmap_set_shared(folio, page, true);
		if (!ret && convert)
			ret = cc_direct_map_convert(page, tmp, true);
		if (ret)
			cc_rmap_set_shared(folio, page, false);
	} else {
		ret = convert ? cc_direct_map_convert(page, tmp, false) : 0;
		if (!ret)
			ret = cc_rmap_set_shared(folio, page, false);
	}
	folio_unlock(folio);

	WARN_ONCE(ret, "mm_cc: failed to make pfn %#lx %s: %d\n",
		  page_to_pfn(page), shared ? "shared" : "private", ret);
	return ret;
}

/**
 * mm_cc_set_pages_shared - convert pinned pages to shared or back to private
 * @pages: pages pinned with FOLL_LONGTERM
 * @nr_pages: number of entries in @pages
 * @shared: true to make the pages shared, false to make them private again
 *
 * The kernel direct map and all user mappings of each page are converted and
 * the page content is preserved. The caller must keep the pages pinned until
 * they are made private again, and CPU accesses to the pages must not race
 * with the conversion.
 *
 * When making pages shared and an error occurs, the pages already converted
 * are made private again. When making pages private, all pages are tried and
 * the first error is returned.
 *
 * Return: 0 on success, negative errno on failure.
 */
int mm_cc_set_pages_shared(struct page **pages, unsigned long nr_pages,
			   bool shared)
{
	struct page *tmp;
	unsigned long i;
	int ret = 0, err;

	if (!cc_platform_has(CC_ATTR_GUEST_MEM_ENCRYPT))
		return 0;

	might_sleep();
	tmp = alloc_page(GFP_KERNEL);
	if (!tmp)
		return -ENOMEM;

	for (i = 0; i < nr_pages; i++) {
		err = cc_set_page_shared(pages[i], page_address(tmp), shared);
		if (err && !ret)
			ret = err;
		if (err && shared)
			break;
		cond_resched();
	}

	if (ret && shared) {
		while (i--)
			cc_set_page_shared(pages[i], page_address(tmp), false);
	}

	__free_page(tmp);
	return ret;
}
EXPORT_SYMBOL_GPL(mm_cc_set_pages_shared);
