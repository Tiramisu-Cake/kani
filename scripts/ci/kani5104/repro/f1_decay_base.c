// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

// As f1_byte_offset.c, but `base` is `v`, that is `&v[0]`, in place of `(row *)&v`. This is the
// only change. Predicted: fails with CBMC 6.11.0 defaults and also with --no-simplify, which
// verifies f1_byte_offset.c.
#include <assert.h>

_Bool nondet_bool(void);

int main(void) {
  unsigned char v[2][1] = {{1}, {2}};
  unsigned char (*base)[1] = v;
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
