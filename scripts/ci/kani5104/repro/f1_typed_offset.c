// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Control for f1_byte_offset.c: the second row pointer is the typed `base + 1`, no byte pointer.
// This is the only change. Predicted: verifies.
#include <assert.h>

_Bool nondet_bool(void);

int main(void) {
  unsigned char v[2][1] = {{1}, {2}};
  unsigned char (*base)[1] = (unsigned char (*)[1])&v;
  unsigned char (*second)[1] = base + 1;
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
