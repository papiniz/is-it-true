#pragma once

#include "core/evidence.hpp"

namespace isittrue {

class AnomalyEngine {
public:
    static void Evaluate(ScanReport& report);
};

} // namespace isittrue
