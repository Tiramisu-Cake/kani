// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Form 1 of issue 5104 without Kani, third attempt. As f1_split_cast.c, but the cast to a byte
// pointer, the byte offset and the cast back are in separate functions, as Kani's `add` calls
// `wrapping_byte_offset` and `wrapping_add`. Expected by the source: verifies. Predicted with
// CBMC 6.11.0 defaults: the assertion fails with c = 1.
#include <assert.h>

typedef unsigned char row[1];

_Bool nondet_bool(void);

static unsigned char *to_bytes(row *p) { return (unsigned char *)p; }
static unsigned char *byte_add(unsigned char *p, unsigned long n) { return p + n; }
static row *from_bytes(unsigned char *p) { return (row *)p; }
static row *row_add(row *p, unsigned long n) {
  return from_bytes(byte_add(to_bytes(p), n * sizeof(row)));
}

int main(void) {
  unsigned char v[2][1] = {{1}, {2}};
  row *base = (row *)&v;
  row *second = row_add(base, 1);
  _Bool c = nondet_bool();
  row *s = c ? base : second;
  unsigned char got = (*s)[0];
  assert(got == (c ? 1 : 2));
  return 0;
}
