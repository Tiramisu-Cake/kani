// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Probe: as m_root_first.c with the branches swapped. The entry for b is numbered first, so the
// entry for a[1].y is the outer case of the dereference and its guard decides: same_object on
// CBMC 6.11.0, a comparison with the address at the entry's offset with cbmc#9388.
// Expected by the source: verifies.
#include <assert.h>

struct pair {
  int x;
  int y;
};

int nondet_int(void);
_Bool nondet_bool(void);

int main(void) {
  struct pair a[2];
  a[0].x = nondet_int();
  a[0].y = nondet_int();
  a[1].x = nondet_int();
  a[1].y = nondet_int();
  int b = nondet_int();
  _Bool c = nondet_bool();
  int *p;
  if (c)
    p = &b;
  else
    p = &a[1].y;
  int got = *p;
  assert(got == (c ? b : a[1].y));
  return 0;
}
