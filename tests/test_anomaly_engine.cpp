#include "doctest/doctest.h"
#include "core/anomaly_engine.hpp"
#include "core/config.hpp"
#include "core/utils.hpp"

using namespace isittrue;

TEST_CASE("AnomalyEngine: Single-layer isolated anomaly never triggers SPOOFED verdict") {
    ScanReport rep;
    EvidenceItem pass1;
    pass1.id = "P1"; pass1.layer = LayerId::BIOS; pass1.status = CheckStatus::PASS;
    EvidenceItem pass2;
    pass2.id = "P2"; pass2.layer = LayerId::STORAGE; pass2.status = CheckStatus::PASS;
    EvidenceItem pass3;
    pass3.id = "P3"; pass3.layer = LayerId::KERNEL; pass3.status = CheckStatus::PASS;

    EvidenceItem single_anom;
    single_anom.id = "SINGLE_QUIRK";
    single_anom.layer = LayerId::TELEMETRY;
    single_anom.status = CheckStatus::ANOMALY;
    single_anom.weight = 0.72;
    single_anom.confidence = 0.85;

    rep.items = {pass1, pass2, pass3, single_anom};
    AnomalyEngine::Evaluate(rep);

    CHECK(rep.converging_layers == 1);
    CHECK(rep.global_anomaly_ratio_pct <= 36.0);
    CHECK(rep.verdict != Verdict::HIGH_CONFIDENCE_SPOOFED);
    CHECK(rep.verdict != Verdict::SUSPICIOUS);
}

TEST_CASE("AnomalyEngine: Multi-layer convergent tampering yields HIGH_CONFIDENCE_SPOOFED") {
    ScanReport rep;
    EvidenceItem b;
    b.id = "B"; b.layer = LayerId::BIOS; b.status = CheckStatus::ANOMALY; b.weight = 0.85; b.confidence = 0.92;
    EvidenceItem s;
    s.id = "S"; s.layer = LayerId::STORAGE; s.status = CheckStatus::ANOMALY; s.weight = 0.92; s.confidence = 0.95;
    EvidenceItem k;
    k.id = "K"; k.layer = LayerId::KERNEL; k.status = CheckStatus::ANOMALY; k.weight = 0.85; k.confidence = 0.90;
    EvidenceItem n;
    n.id = "N"; n.layer = LayerId::NETWORK; n.status = CheckStatus::ANOMALY; n.weight = 0.78; n.confidence = 0.90;

    rep.items = {b, s, k, n};
    AnomalyEngine::Evaluate(rep);

    CHECK(rep.converging_layers == 4);
    CHECK(rep.global_anomaly_ratio_pct >= 68.0);
    CHECK(rep.verdict == Verdict::HIGH_CONFIDENCE_SPOOFED);
}

TEST_CASE("AnomalyEngine: Suppressed and Skipped items do not inflate anomaly ratio") {
    ScanReport rep;
    EvidenceItem sup;
    sup.id = "VM_MAC"; sup.layer = LayerId::NETWORK; sup.status = CheckStatus::SUPPRESSED;
    sup.weight = 0.80; sup.confidence = 0.90;
    EvidenceItem sk;
    sk.id = "DRV"; sk.layer = LayerId::KERNEL; sk.status = CheckStatus::SKIPPED;
    EvidenceItem ok;
    ok.id = "OK"; ok.layer = LayerId::BIOS; ok.status = CheckStatus::PASS;

    rep.items = {sup, sk, ok};
    AnomalyEngine::Evaluate(rep);

    CHECK(rep.global_anomaly_ratio_pct == doctest::Approx(0.0));
    CHECK(rep.overall_coverage_pct == doctest::Approx(66.666).epsilon(0.1));
    CHECK(rep.verdict == Verdict::CLEAN);
}

TEST_CASE("DriverNameHeuristic: catches random names while allowing legitimate drivers") {
    CHECK(AnalyzeDriverNameSuspicion("xk9m2qpt.sys").is_suspicious);
    CHECK(AnalyzeDriverNameSuspicion("a8f4c91b.sys").is_suspicious);
    CHECK(AnalyzeDriverNameSuspicion("qz7vbn4k.sys").is_suspicious);

    CHECK_FALSE(AnalyzeDriverNameSuspicion("stornvme.sys").is_suspicious);
    CHECK_FALSE(AnalyzeDriverNameSuspicion("nvlddmkm.sys").is_suspicious);
    CHECK_FALSE(AnalyzeDriverNameSuspicion("e1d68x64.sys").is_suspicious);
    CHECK_FALSE(AnalyzeDriverNameSuspicion("kbdclass.sys").is_suspicious);
    CHECK_FALSE(AnalyzeDriverNameSuspicion("ntoskrnl.exe").is_suspicious);
}

TEST_CASE("ScanConfig: presets and custom check toggling") {
    ScanConfig cfg;
    cfg.ApplyPreset(ScanPreset::Medium);
    CHECK(cfg.preset == ScanPreset::Medium);
    CHECK_FALSE(cfg.checks.deep_bsod_minidumps);
    CHECK(cfg.checks.bios_smbios_cross_check);

    cfg.ApplyPreset(ScanPreset::Deep);
    CHECK(cfg.preset == ScanPreset::Deep);
    CHECK(cfg.checks.deep_bsod_minidumps);
    CHECK(cfg.checks.deep_full_event_logs);

    CHECK(cfg.SetCheckByName("deep_bsod", false));
    CHECK(cfg.preset == ScanPreset::Custom);
    CHECK_FALSE(cfg.SetCheckByName("nonexistent_flag", true));
}
