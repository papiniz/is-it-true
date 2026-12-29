#pragma once

#include <cstdint>
#include <cstddef>

namespace isittrue {

struct InlineHookCheckResult {
    bool modified = false;
    bool is_detour_opcode = false;
    uintptr_t detour_target = 0;
};

InlineHookCheckResult AnalyzePrologueBytes(
    const uint8_t* mem_bytes,
    const uint8_t* disk_bytes,
    size_t len,
    uintptr_t mem_func_addr);

} // namespace isittrue
