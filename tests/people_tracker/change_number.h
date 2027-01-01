#pragma once

// For numbers.py only. Run the same rooms with one setting changed, in the
// order in which the numbers are declared in people_tracker.h.
#include <array>
#include <bit>
#include <cstdio>
#include <cstdlib>

#include "people_tracker.h"

struct Change {
  using Numbers = esphome::aqara_fp2_people_tracker::Numbers;
  static constexpr int COUNT = sizeof(Numbers) / sizeof(float);
  int index = -1;
  float factor = 1;

  bool read(const char *number, const char *scale) {
    index = atoi(number);
    factor = strtof(scale, nullptr);
    if (index >= 0 && index < COUNT)
      return true;
    printf("there are %d numbers\n", COUNT);
    return false;
  }

  void apply(Numbers &k) const {
    if (index < 0)
      return;
    auto values = std::bit_cast<std::array<float, COUNT>>(k);
    values[index] *= factor;
    k = std::bit_cast<Numbers>(values);
  }
};
