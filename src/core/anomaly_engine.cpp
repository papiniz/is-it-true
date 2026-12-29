#include "core/anomaly_engine.hpp"
#include <algorithm>
#include <array>
#include <cmath>

namespace isittrue {

namespace {

double LayerImportance(LayerId id) {
    switch (id) {
        case LayerId::EFI:            return 1.25;
        case LayerId::BIOS:           return 1.25;
        case LayerId::KERNEL:         return 1.35;
        case LayerId::STORAGE:        return 1.20;
        case LayerId::NETWORK:        return 1.00;
        case LayerId::TPM:            return 1.15;
        case LayerId::PERIPHERALS:    return 0.75;
        case LayerId::TELEMETRY:      return 0.90;
        case LayerId::DEEP_FORENSICS: return 1.10;
        case LayerId::COUNT:          break;
    }
    return 1.0;
}

} // namespace

void AnomalyEngine::Evaluate(ScanReport& report) {
    const size_t kLayerCount = static_cast<size_t>(LayerId::COUNT);
    std::array<LayerSummary, static_cast<size_t>(LayerId::COUNT)> summaries{};
    std::array<double, static_cast<size_t>(LayerId::COUNT)> prod_clean{};
    std::array<double, static_cast<size_t>(LayerId::COUNT)> max_single_signal{};

    for (size_t i = 0; i < kLayerCount; ++i) {
        summaries[i].layer = static_cast<LayerId>(i);
        prod_clean[i] = 1.0;
        max_single_signal[i] = 0.0;
    }

    int total_evaluated = 0;
    int total_possible = 0;

    for (const auto& item : report.items) {
        size_t idx = static_cast<size_t>(item.layer);
        if (idx >= kLayerCount) continue;

        auto& sum = summaries[idx];
        sum.checks_total++;
        total_possible++;

        switch (item.status) {
            case CheckStatus::PASS:
                sum.checks_passed++;
                total_evaluated++;
                break;
            case CheckStatus::MANUAL_PASS:
                sum.checks_manual_passed++;
                total_evaluated++;
                break;
            case CheckStatus::INFO:
                sum.checks_info++;
                total_evaluated++;
                break;
            case CheckStatus::SUPPRESSED:
                sum.checks_suppressed++;
                total_evaluated++;
                break;
            case CheckStatus::SKIPPED:
                sum.checks_skipped++;
                break;
            case CheckStatus::ERR:
                sum.checks_errors++;
                break;
            case CheckStatus::ANOMALY: {
                sum.checks_anomalies++;
                total_evaluated++;
                double eff = std::clamp(item.weight * item.confidence * item.env_multiplier, 0.0, 0.99);
                prod_clean[idx] *= (1.0 - eff);
                if (eff > max_single_signal[idx]) {
                    max_single_signal[idx] = eff;
                }
                break;
            }
        }
    }

    int converging_layers = 0;
    double weighted_layer_sum = 0.0;
    double total_layer_weight = 0.0;
    double max_smoking_gun = 0.0;

    for (size_t i = 0; i < kLayerCount; ++i) {
        auto& sum = summaries[i];
        int active_checks = sum.checks_total - sum.checks_skipped - sum.checks_errors;
        if (sum.checks_total > 0) {
            sum.coverage_pct = 100.0 * static_cast<double>(active_checks) / static_cast<double>(sum.checks_total);
        } else {
            sum.coverage_pct = 0.0;
        }

        double raw_layer_score = 1.0 - prod_clean[i];
        sum.anomaly_ratio_pct = std::clamp(raw_layer_score * 100.0, 0.0, 100.0);

        if (raw_layer_score >= 0.25) {
            converging_layers++;
        }
        if (max_single_signal[i] > max_smoking_gun) {
            max_smoking_gun = max_single_signal[i];
        }

        if (active_checks > 0) {
            double imp = LayerImportance(static_cast<LayerId>(i));
            weighted_layer_sum += raw_layer_score * imp;
            total_layer_weight += imp;
        }
    }

    report.layer_summaries.assign(summaries.begin(), summaries.end());
    report.converging_layers = converging_layers;
    report.overall_coverage_pct = (total_possible > 0)
        ? (100.0 * static_cast<double>(total_evaluated) / static_cast<double>(total_possible))
        : 0.0;

    // Combine Noisy-OR across layers + weighted mean for balanced calibration
    double prod_all_layers = 1.0;
    for (size_t i = 0; i < kLayerCount; ++i) {
        double ls = summaries[i].anomaly_ratio_pct / 100.0;
        prod_all_layers *= (1.0 - ls * 0.65);
    }
    double noisy_or_global = 1.0 - prod_all_layers;
    double weighted_mean = (total_layer_weight > 0.0) ? (weighted_layer_sum / total_layer_weight) : 0.0;
    double base_global = 0.60 * noisy_or_global + 0.40 * weighted_mean;

    // Multi-Layer Convergence Rule (Minimum False Positive Guarantee):
    // A single isolated layer quirk cannot trigger a "SPOOFED" verdict unless there is an indisputable smoking gun (>= 0.90).
    double conv = 1.0;
    if (converging_layers == 0) {
        conv = 0.65;
    } else if (converging_layers == 1) {
        conv = (max_smoking_gun >= 0.90) ? 0.95 : 0.48;
    } else if (converging_layers == 2) {
        conv = 1.05;
    } else {
        conv = std::min(1.30, 1.05 + 0.08 * static_cast<double>(converging_layers - 2));
    }

    report.convergence_multiplier = conv;
    double final_pct = std::clamp(base_global * conv * 100.0, 0.0, 100.0);

    // Hard cap when only 1 layer flagged and no critical smoking gun
    if (converging_layers <= 1 && max_smoking_gun < 0.90) {
        final_pct = std::min(final_pct, 36.0);
    }

    report.global_anomaly_ratio_pct = final_pct;

    if (final_pct < 12.0) {
        report.verdict = Verdict::CLEAN;
    } else if (final_pct < 38.0) {
        report.verdict = Verdict::LOW_ANOMALY;
    } else if (final_pct < 68.0) {
        report.verdict = Verdict::SUSPICIOUS;
    } else {
        report.verdict = Verdict::HIGH_CONFIDENCE_SPOOFED;
    }
}

} // namespace isittrue
