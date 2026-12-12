// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Form 1 of issue 5104 without Kani: two one-byte rows in one array. The pointers are built the
// way Kani builds them: `base` as `(row *)&v` (`as_mut_ptr` of the array as a slice), and
// `base.add(1)` through a byte pointer, `(u8 *)base + 1`. A symbolic choice between the two row
// pointers, then a read through the chosen one.
// Expected by the source: verifies. Predicted with CBMC 6.11.0 defaults: the assertion fails
// with c = 1 (the read gives v[1][0] = 2).
#include <assert.h>

_Bool nondet_bool(void);

int main(void) {
  unsigned char v[2][1] = {{1}, {2}};
  unsigned char (*base)[1] = (unsigned char (*)[1])&v;
  unsigned char (*second)[1] = (unsigned char (*)[1])((unsigned char *)base + 1);
  _Bool c = nondet_bool();
  unsigned char (*s)[1];
  if (c)
    s = base;
  else
    s = second;
  unsigned char got = (*s)[0];
  assert(got == (c ? 1 : 2));
  return 0;
}
