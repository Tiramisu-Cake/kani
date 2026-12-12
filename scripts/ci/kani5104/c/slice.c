// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Form 3 of issue 5104 in C: a pointer to the first entry of one row of a `uint64_t [2][2]`,
// chosen by a symbolic `_Bool`, then entry 1 of that row.
#include <assert.h>
#include <stdint.h>

_Bool nondet_bool(void);

int main(void) {
  uint64_t rows[2][2] = {{2, 1}, {1, 2}};
  _Bool c = nondet_bool();
  const uint64_t *row = c ? rows[0] : rows[1];
  assert(row[1] == (c ? 1 : 2));
  return 0;
}
