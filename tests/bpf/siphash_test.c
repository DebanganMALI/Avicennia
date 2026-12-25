/* SPDX-License-Identifier: (GPL-2.0 OR MIT) */
/* Checks SipHash-2-4 against the vectors published by its authors. */
#define AV_USERSPACE
#include <stdio.h>

#include "../../bpf/siphash.h"

int main(void)
{
	/* Input is 0,1,2,... and the key is 00..0f. */
	static const struct {
		__u32 len;
		__u64 want;
	} v[] = {
		{0, 0x726fdb47dd0e0e31ULL},
		{1, 0x74f839c593dc67fdULL},
		{8, 0x93f5f5799a932462ULL},
		{15, 0xa129ca6149be45e5ULL},
	};
	__u8 key[16], in[AV_SIP_MAXLEN];
	int fails = 0, n = sizeof(v) / sizeof(v[0]);

	for (int i = 0; i < 16; i++)
		key[i] = i;
	for (int i = 0; i < AV_SIP_MAXLEN; i++)
		in[i] = i;
	for (int i = 0; i < n; i++) {
		__u64 got = av_siphash24(key, in, v[i].len);
		if (got != v[i].want) {
			fails++;
			printf("  FAIL: len %u gave %016llx\n", v[i].len, (unsigned long long)got);
		}
	}
	printf("%s: %d checks, %d failures\n", fails ? "FAIL" : "PASS", n, fails);
	return fails ? 1 : 0;
}
