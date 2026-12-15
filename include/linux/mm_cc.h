/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_MM_CC_H
#define _LINUX_MM_CC_H

#include <linux/types.h>

struct page;

#ifdef CONFIG_ARCH_HAS_CC_PLATFORM
int mm_cc_set_pages_shared(struct page **pages, unsigned long nr_pages,
			   bool shared);
#else
static inline int mm_cc_set_pages_shared(struct page **pages,
					 unsigned long nr_pages, bool shared)
{
	return 0;
}
#endif

#endif /* _LINUX_MM_CC_H */
