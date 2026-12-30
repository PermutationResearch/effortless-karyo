#pragma once

#include <karyo/pe_image.hpp>

namespace karyo::win64 {

// Check the runtime-function table as serialized, before using the loader's sorted index.
void check_directory(const PEImage& image);
void check_unwind(const PEImage& image, const PDataEntry& row, VA stack_probe = 0);

}  // namespace karyo::win64
