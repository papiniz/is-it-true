#include "core/evidence.hpp"

namespace isittrue {

const char* LayerName(LayerId layer, Language lang) {
    switch (layer) {
        case LayerId::EFI:            return Tr(lang, "EFI / Boot", "EFI / Önyükleme");
        case LayerId::BIOS:           return Tr(lang, "BIOS / SMBIOS & ACPI", "BIOS / SMBIOS & ACPI");
        case LayerId::KERNEL:         return Tr(lang, "Kernel & Drivers", "Kernel & Sürücüler");
        case LayerId::STORAGE:        return Tr(lang, "Storage / NVMe", "Depolama / NVMe");
        case LayerId::NETWORK:        return Tr(lang, "Network / NDIS", "Ağ / NDIS & MAC");
        case LayerId::TPM:            return Tr(lang, "TPM / Attestation", "TPM / Doğrulama");
        case LayerId::PERIPHERALS:    return Tr(lang, "GPU / EDID / USB", "GPU / Monitör / USB");
        case LayerId::TELEMETRY:      return Tr(lang, "Registry & Telemetry", "Kayıt Defteri & Telemetri");
        case LayerId::DEEP_FORENSICS: return Tr(lang, "Deep Forensics (BSOD/Logs)", "Derin Adli Analiz (BSOD/Log)");
        case LayerId::COUNT:          break;
    }
    return "Unknown";
}

const char* StatusName(CheckStatus st, Language lang) {
    switch (st) {
        case CheckStatus::PASS:        return Tr(lang, "PASS", "GEÇTİ");
        case CheckStatus::MANUAL_PASS: return Tr(lang, "MANUAL PASS", "MANUEL GEÇİLDİ");
        case CheckStatus::INFO:        return Tr(lang, "INFO", "BİLGİ");
        case CheckStatus::ANOMALY:     return Tr(lang, "ANOMALY", "ANOMALİ");
        case CheckStatus::SUPPRESSED:  return Tr(lang, "SUPPRESSED", "BASTIRILDI");
        case CheckStatus::SKIPPED:     return Tr(lang, "SKIPPED", "ATLANDI");
        case CheckStatus::ERR:         return Tr(lang, "ERROR", "HATA");
    }
    return "INFO";
}

const char* SeverityName(Severity sev, Language lang) {
    switch (sev) {
        case Severity::NONE:     return Tr(lang, "None", "Yok");
        case Severity::LOW:      return Tr(lang, "Low", "Düşük");
        case Severity::MEDIUM:   return Tr(lang, "Medium", "Orta");
        case Severity::HIGH:     return Tr(lang, "High", "Yüksek");
        case Severity::CRITICAL: return Tr(lang, "Critical", "Kritik");
    }
    return "None";
}

const char* VerdictName(Verdict v, Language lang) {
    switch (v) {
        case Verdict::CLEAN:
            return Tr(lang, "CLEAN (No Spoof Indicators)", "TEMİZ (Spoof Belirtisi Yok)");
        case Verdict::LOW_ANOMALY:
            return Tr(lang, "LOW ANOMALY (Minor/Isolated Quirk - Likely Benign)", "DÜŞÜK TUHAFLIK (Tekil/İzole Sapma - Muhtemelen Masum)");
        case Verdict::SUSPICIOUS:
            return Tr(lang, "SUSPICIOUS (Multi-Signal Inconsistencies)", "ŞÜPHELİ (Çoklu Sinyal Tutarsızlığı)");
        case Verdict::HIGH_CONFIDENCE_SPOOFED:
            return Tr(lang, "HIGH CONFIDENCE SPOOFED (Convergent Cross-Layer Tampering)", "YÜKSEK OLASILIKLA SPOOFED (Çok Katmanlı Yakınsak Müdahale)");
    }
    return "CLEAN";
}

} // namespace isittrue
