#include "scanners/scanners.hpp"
#include "core/utils.hpp"

#include <windows.h>
#include <tbs.h>
#include <ncrypt.h>
#include <cstring>
#include <sstream>
#include <vector>

namespace isittrue {

namespace {

bool ReadTpm2Property(TBS_HCONTEXT hCtx, uint32_t prop_id, uint32_t& out_val) {
    // TPM2_GetCapability (0x0000017A) for TPM_CAP_TPM_PROPERTIES (0x00000006)
    uint8_t cmd[22] = {
        0x80, 0x01,             // TPM_ST_NO_SESSIONS
        0x00, 0x00, 0x00, 0x16, // commandSize = 22
        0x00, 0x00, 0x01, 0x7A, // TPM_CC_GetCapability
        0x00, 0x00, 0x00, 0x06, // capability = TPM_CAP_TPM_PROPERTIES
        0x00, 0x00, 0x00, 0x00, // property (filled below)
        0x00, 0x00, 0x00, 0x01  // propertyCount = 1
    };
    cmd[14] = static_cast<uint8_t>((prop_id >> 24) & 0xFF);
    cmd[15] = static_cast<uint8_t>((prop_id >> 16) & 0xFF);
    cmd[16] = static_cast<uint8_t>((prop_id >> 8) & 0xFF);
    cmd[17] = static_cast<uint8_t>(prop_id & 0xFF);

    uint8_t resp[256]{};
    UINT32 resp_len = sizeof(resp);
    if (Tbsip_Submit_Command(hCtx, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL,
                             cmd, sizeof(cmd), resp, &resp_len) != TBS_SUCCESS) {
        return false;
    }
    if (resp_len < 27) return false;
    uint32_t rc = (resp[6] << 24) | (resp[7] << 16) | (resp[8] << 8) | resp[9];
    if (rc != 0) return false;

    // Response: header(10) + moreData(1) + capability(4) + count(4) + prop(4) + value(4) = 27
    out_val = (resp[23] << 24) | (resp[24] << 16) | (resp[25] << 8) | resp[26];
    return true;
}

bool ReadTpm2Pcr0(TBS_HCONTEXT hCtx, std::string& out_hex) {
    // TPM2_PCR_Read (0x0000017E) for SHA-256 PCR[0]
    uint8_t cmd[20] = {
        0x80, 0x01,
        0x00, 0x00, 0x00, 0x14, // 20 bytes
        0x00, 0x00, 0x01, 0x7E, // TPM_CC_PCR_Read
        0x00, 0x00, 0x00, 0x01, // pcrSelectionIn.count = 1
        0x00, 0x0B,             // hashAlg = SHA256 (0x000B)
        0x03,                   // sizeofSelect = 3
        0x01, 0x00, 0x00        // PCR 0 selected
    };
    uint8_t resp[256]{};
    UINT32 resp_len = sizeof(resp);
    if (Tbsip_Submit_Command(hCtx, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL,
                             cmd, sizeof(cmd), resp, &resp_len) != TBS_SUCCESS) {
        return false;
    }
    if (resp_len < 50) return false;
    uint32_t rc = (resp[6] << 24) | (resp[7] << 16) | (resp[8] << 8) | resp[9];
    if (rc != 0) return false;

    // Last 32 bytes contain the SHA-256 PCR[0] digest when count=1
    out_hex = HexEncode(resp + resp_len - 32, 32);
    return true;
}

} // namespace

void RunTpmScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out) {
    if (cfg.checks.tpm_capabilities_pcr) {
        TBS_CONTEXT_PARAMS2 params{};
        params.version = TBS_CONTEXT_VERSION_TWO;
        params.includeTpm20 = 1;
        params.includeTpm12 = 1;

        TBS_HCONTEXT hCtx = nullptr;
        TBS_RESULT tr = Tbsi_Context_Create(reinterpret_cast<PCTBS_CONTEXT_PARAMS>(&params), &hCtx);
        if (tr != TBS_SUCCESS) {
            EvidenceItem item;
            item.id = "TPM_NOT_ACCESSIBLE";
            item.layer = LayerId::TPM;
            item.status = base.is_vm ? CheckStatus::SUPPRESSED : CheckStatus::INFO;
            item.title_en = "TPM 2.0 TBS context unavailable";
            item.title_tr = "TPM 2.0 TBS bağlamına erişilemedi";
            item.detail_en = "Hardware TPM may be disabled in BIOS or absent on this platform.";
            item.detail_tr = "Donanım TPM BIOS'ta kapalı olabilir veya bu platformda mevcut olmayabilir.";
            if (base.is_vm) {
                item.suppression_reason_en = "Virtual machine without vTPM.";
                item.suppression_reason_tr = "vTPM bulunmayan sanal makine.";
            }
            out.push_back(item);
        } else {
            uint32_t mfg_raw = 0, fw1 = 0;
            bool ok_mfg = ReadTpm2Property(hCtx, 0x00000105, mfg_raw);
            ReadTpm2Property(hCtx, 0x0000010B, fw1);

            char mfg_str[5]{};
            if (ok_mfg) {
                mfg_str[0] = static_cast<char>((mfg_raw >> 24) & 0xFF);
                mfg_str[1] = static_cast<char>((mfg_raw >> 16) & 0xFF);
                mfg_str[2] = static_cast<char>((mfg_raw >> 8) & 0xFF);
                mfg_str[3] = static_cast<char>(mfg_raw & 0xFF);
            }

            std::string pcr0_hex;
            bool got_pcr0 = ReadTpm2Pcr0(hCtx, pcr0_hex);
            Tbsip_Context_Close(hCtx);

            if (got_pcr0 && pcr0_hex == std::string(64, '0')) {
                EvidenceItem pcr;
                pcr.id = "TPM_PCR0_ZERO";
                pcr.layer = LayerId::TPM;
                pcr.status = CheckStatus::ANOMALY;
                pcr.severity = Severity::MEDIUM;
                pcr.title_en = "TPM PCR[0] is all-zeros on active TPM";
                pcr.title_tr = "Aktif TPM üzerinde PCR[0] tamamen sıfır";
                pcr.detail_en = "Manufacturer=" + std::string(mfg_str) + ", PCR[0]=" + pcr0_hex;
                pcr.detail_tr = "Üretici=" + std::string(mfg_str) + ", PCR[0]=" + pcr0_hex;
                pcr.weight = 0.50;
                pcr.confidence = 0.78;
                out.push_back(pcr);
            } else {
                EvidenceItem pass;
                pass.id = "TPM_CAPS_VERIFIED";
                pass.layer = LayerId::TPM;
                pass.status = CheckStatus::PASS;
                pass.title_en = "TPM 2.0 device and PCR measurements active";
                pass.title_tr = "TPM 2.0 cihazı ve PCR ölçümleri aktif";
                std::ostringstream oss;
                oss << "Manufacturer='" << Trim(mfg_str) << "', FW=" << ((fw1 >> 16) & 0xFFFF) << "." << (fw1 & 0xFFFF);
                if (got_pcr0) oss << ", PCR[0]=" << pcr0_hex.substr(0, 16) << "...";
                pass.detail_en = oss.str();
                pass.detail_tr = oss.str();
                out.push_back(pass);
            }
        }
    }

    if (cfg.checks.tpm_ek_certificate) {
        NCRYPT_PROV_HANDLE hProv = 0;
        SECURITY_STATUS ss = NCryptOpenStorageProvider(&hProv, MS_PLATFORM_CRYPTO_PROVIDER, 0);
        if (ss == ERROR_SUCCESS && hProv) {
            DWORD cert_sz = 0;
            SECURITY_STATUS ek_ss = NCryptGetProperty(hProv, L"EKPubCert", nullptr, 0, &cert_sz, 0);
            NCryptFreeObject(hProv);

            EvidenceItem ek;
            ek.id = "TPM_EK_PROVIDER";
            ek.layer = LayerId::TPM;
            ek.status = CheckStatus::PASS;
            ek.title_en = "Platform Crypto Provider (TPM EK) accessible";
            ek.title_tr = "Platform Crypto Provider (TPM EK) erişilebilir";
            ek.detail_en = (ek_ss == ERROR_SUCCESS && cert_sz > 0)
                ? ("Hardware Endorsement Key Certificate present (" + std::to_string(cert_sz) + " bytes).")
                : "Platform Crypto Provider active (EK certificate query returned no cached cert).";
            ek.detail_tr = (ek_ss == ERROR_SUCCESS && cert_sz > 0)
                ? ("Donanım Endorsement Key Sertifikası mevcut (" + std::to_string(cert_sz) + " bayt).")
                : "Platform Crypto Provider aktif (önbellek EK sertifikası bulunamadı).";
            out.push_back(ek);
        } else {
            EvidenceItem ek;
            ek.id = "TPM_EK_UNAVAILABLE";
            ek.layer = LayerId::TPM;
            ek.status = CheckStatus::INFO;
            ek.title_en = "Microsoft Platform Crypto Provider unavailable";
            ek.title_tr = "Microsoft Platform Crypto Provider kullanılamıyor";
            out.push_back(ek);
        }
    }
}

} // namespace isittrue
