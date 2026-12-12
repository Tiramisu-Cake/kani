// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Form 1 of issue 5104 in C. Each row is a struct around a one-byte array, the way Kani lays out
// a Rust array, and the read copies the whole selected row.
#include <assert.h>

struct row {
  unsigned char bytes[1];
};

_Bool nondet_bool(void);

int main(void) {
  struct row v[2] = {{{1}}, {{2}}};
  _Bool c = nondet_bool();
  struct row *base = v;
  struct row *s = c ? base : base + 1;
  struct row got = *s;
  assert(got.bytes[0] == (c ? 1 : 2));
  return 0;
}
