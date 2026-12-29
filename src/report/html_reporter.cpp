#include "report/reporters.hpp"
#include "core/utils.hpp"
#include "resource.h"

#include <windows.h>
#include <wincrypt.h>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <vector>

namespace isittrue {

namespace {

std::string HtmlEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (char c : s) {
        switch (c) {
            case '&':  out += "&amp;"; break;
            case '<':  out += "&lt;"; break;
            case '>':  out += "&gt;"; break;
            case '"':  out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

std::string Base64Encode(const uint8_t* data, size_t len) {
    if (!data || len == 0) return {};
    DWORD out_len = 0;
    if (!CryptBinaryToStringA(data, static_cast<DWORD>(len), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &out_len)) {
        return {};
    }
    std::string out(out_len, '\0');
    if (!CryptBinaryToStringA(data, static_cast<DWORD>(len), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, out.data(), &out_len)) {
        return {};
    }
    while (!out.empty() && out.back() == '\0') out.pop_back();
    return out;
}

std::string LoadLogoBase64() {
    HRSRC hRes = FindResourceW(nullptr, MAKEINTRESOURCEW(IDR_LOGO_PNG), RT_RCDATA);
    if (hRes) {
        HGLOBAL hMem = LoadResource(nullptr, hRes);
        if (hMem) {
            DWORD sz = SizeofResource(nullptr, hRes);
            const void* ptr = LockResource(hMem);
            if (ptr && sz > 0) {
                return Base64Encode(static_cast<const uint8_t*>(ptr), sz);
            }
        }
    }
    std::vector<uint8_t> disk;
    if (ReadFileBytes(L"Assets\\logo.png", disk)) {
        return Base64Encode(disk.data(), disk.size());
    }
    return {};
}

const char* VerdictHexColor(Verdict v) {
    switch (v) {
        case Verdict::CLEAN:                   return "#2ea043";
        case Verdict::LOW_ANOMALY:             return "#d29922";
        case Verdict::SUSPICIOUS:              return "#db6d28";
        case Verdict::HIGH_CONFIDENCE_SPOOFED: return "#f85149";
    }
    return "#58a6ff";
}

} // namespace

std::string BuildHtmlReport(const ScanReport& report, Language lang) {
    const std::string logo_b64 = LoadLogoBase64();
    const char* vcol = VerdictHexColor(report.verdict);

    std::ostringstream o;
    o << std::fixed << std::setprecision(1);
    o << "<!DOCTYPE html>\n<html lang=\"" << LanguageCode(lang) << "\">\n<head>\n"
      << "<meta charset=\"UTF-8\">\n"
      << "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
      << "<title>Is It True? — Forensic HWID Report</title>\n"
      << "<style>\n"
      << ":root{--bg:#0d1117;--card:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;--accent:#4f6df5;}\n"
      << "*{box-sizing:border-box;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;}\n"
      << "body{margin:0;background:var(--bg);color:var(--text);padding:28px;}\n"
      << ".wrap{max-width:1240px;margin:0 auto;}\n"
      << ".header{display:flex;align-items:center;justify-content:space-between;background:var(--card);border:1px solid var(--border);border-radius:14px;padding:18px 24px;margin-bottom:20px;}\n"
      << ".brand{display:flex;align-items:center;gap:14px;}\n"
      << ".brand img{width:46px;height:46px;object-fit:contain;}\n"
      << ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:16px;margin-bottom:20px;}\n"
      << ".card{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:18px;}\n"
      << ".metric{font-size:34px;font-weight:700;margin:8px 0;}\n"
      << ".pill{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--border);margin-right:6px;}\n"
      << ".bar-bg{height:10px;background:#21262d;border-radius:99px;overflow:hidden;margin-top:6px;}\n"
      << ".bar-fg{height:100%;border-radius:99px;}\n"
      << "table{width:100%;border-collapse:collapse;font-size:13px;}\n"
      << "th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--border);vertical-align:top;}\n"
      << "th{color:var(--muted);font-weight:600;}\n"
      << ".st-ANOMALY,.st-ANOMALİ{color:#ff7b72;font-weight:700;}\n"
      << ".st-PASS,.st-GEÇTİ,.st-MANUAL\\ PASS,.st-MANUEL\\ GEÇİLDİ{color:#3fb950;font-weight:700;}\n"
      << ".st-SUPPRESSED,.st-BASTIRILDI{color:#d29922;font-weight:700;}\n"
      << ".st-SKIPPED,.st-ATLANDI{color:#8b949e;}\n"
      << ".filters button{background:#21262d;color:var(--text);border:1px solid var(--border);padding:6px 12px;border-radius:8px;cursor:pointer;margin-right:6px;}\n"
      << ".filters button.active{background:var(--accent);border-color:var(--accent);}\n"
      << "</style>\n</head>\n<body>\n<div class=\"wrap\">\n";

    o << "<div class=\"header\"><div class=\"brand\">";
    if (!logo_b64.empty()) {
        o << "<img src=\"data:image/png;base64," << logo_b64 << "\" alt=\"Is It True? Logo\">";
    }
    o << "<div><h2 style=\"margin:0\">Is It True?</h2>"
      << "<div style=\"color:var(--muted);font-size:13px\">"
      << Tr(lang, "Multi-Layer HWID Spoofer Forensic Report", "Çok Katmanlı HWID Spoofer Adli Analiz Raporu")
      << "</div></div></div>"
      << "<div style=\"text-align:right;font-size:13px;color:var(--muted)\">"
      << HtmlEscape(report.hostname) << " | " << HtmlEscape(report.timestamp_utc)
      << "<br>" << Tr(lang, "Preset: ", "Ön Ayar: ") << HtmlEscape(PresetName(report.preset, lang))
      << " (" << report.duration_ms << " ms)</div></div>\n";

    o << "<div class=\"grid\">"
      << "<div class=\"card\"><div style=\"color:var(--muted);font-size:13px\">"
      << Tr(lang, "Global Anomaly Ratio", "Genel Tuhaflık Oranı") << "</div>"
      << "<div class=\"metric\" style=\"color:" << vcol << "\">" << report.global_anomaly_ratio_pct << "%</div>"
      << "<div style=\"font-size:13px;color:" << vcol << "\">" << HtmlEscape(VerdictName(report.verdict, lang)) << "</div></div>"
      << "<div class=\"card\"><div style=\"color:var(--muted);font-size:13px\">"
      << Tr(lang, "Cross-Layer Convergence", "Katman Yakınsaması") << "</div>"
      << "<div class=\"metric\">" << report.converging_layers << "</div>"
      << "<div style=\"font-size:13px;color:var(--muted)\">"
      << Tr(lang, "Coverage: ", "Kapsam: ") << report.overall_coverage_pct << "%</div></div>"
      << "<div class=\"card\"><div style=\"color:var(--muted);font-size:13px\">"
      << Tr(lang, "Environment Baseline", "Ortam Profili") << "</div><div style=\"margin-top:10px\">"
      << "<span class=\"pill\">Admin: " << (report.baseline.is_elevated_admin ? "YES" : "NO") << "</span>"
      << "<span class=\"pill\">VM: " << (report.baseline.is_vm ? HtmlEscape(report.baseline.vm_vendor) : "Physical") << "</span>"
      << "<span class=\"pill\">SecureBoot: " << (report.baseline.secure_boot_enabled ? "ON" : "OFF") << "</span>"
      << "<span class=\"pill\">HVCI: " << (report.baseline.vbs_hvci_enabled ? "ON" : "OFF") << "</span>"
      << "<span class=\"pill\">Driver: " << (report.baseline.kernel_driver_loaded ? "Loaded" : "User-Mode") << "</span>"
      << "</div></div></div>\n";

    o << "<div class=\"card\" style=\"margin-bottom:20px\"><h3 style=\"margin-top:0\">"
      << Tr(lang, "Layer Anomaly Breakdown", "Katman Bazlı Tuhaflık Oranları") << "</h3>\n<div class=\"grid\">\n";
    for (const auto& l : report.layer_summaries) {
        if (l.checks_total == 0) continue;
        const char* lc = (l.anomaly_ratio_pct >= 50.0) ? "#f85149" : ((l.anomaly_ratio_pct >= 20.0) ? "#d29922" : "#2ea043");
        o << "<div><div style=\"display:flex;justify-content:space-between;font-size:13px\"><span>"
          << HtmlEscape(LayerName(l.layer, lang)) << "</span><strong>" << l.anomaly_ratio_pct << "%</strong></div>"
          << "<div class=\"bar-bg\"><div class=\"bar-fg\" style=\"width:" << l.anomaly_ratio_pct << "%;background:" << lc << "\"></div></div>"
          << "<div style=\"font-size:11px;color:var(--muted);margin-top:4px\">Pass=" << l.checks_passed
          << " | ManPass=" << l.checks_manual_passed
          << " | Anom=" << l.checks_anomalies << " | Sup=" << l.checks_suppressed << " | Skip=" << l.checks_skipped << "</div></div>\n";
    }
    o << "</div></div>\n";

    o << "<div class=\"card\"><div style=\"display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px\">"
      << "<h3 style=\"margin:0\">" << Tr(lang, "Detailed Forensic Evidence", "Detaylı Adli Kanıtlar") << "</h3>"
      << "<div class=\"filters\">"
      << "<button class=\"active\" onclick=\"flt('ALL',this)\">All</button>"
      << "<button onclick=\"flt('ANOMALY',this)\">Anomalies</button>"
      << "<button onclick=\"flt('SUPPRESSED',this)\">Suppressed</button>"
      << "<button onclick=\"flt('PASS',this)\">Pass</button>"
      << "</div></div>\n"
      << "<table id=\"evtbl\"><thead><tr><th>Status</th><th>Layer</th><th>Finding</th><th>Details</th></tr></thead><tbody>\n";

    for (const auto& it : report.items) {
        std::string st_en = StatusName(it.status, Language::EN);
        std::string st_loc = StatusName(it.status, lang);
        std::string title = TrStr(lang, it.title_en, it.title_tr);
        std::string det = TrStr(lang, it.detail_en, it.detail_tr);
        std::string sup = TrStr(lang, it.suppression_reason_en, it.suppression_reason_tr);
        o << "<tr data-st=\"" << HtmlEscape(st_en) << "\">"
          << "<td class=\"st-" << HtmlEscape(st_loc) << "\">" << HtmlEscape(st_loc) << "</td>"
          << "<td>" << HtmlEscape(LayerName(it.layer, lang)) << "</td>"
          << "<td><strong>" << HtmlEscape(title) << "</strong></td>"
          << "<td>" << HtmlEscape(det);
        if (!sup.empty()) {
            o << "<br><span style=\"color:#d29922\">(" << HtmlEscape(sup) << ")</span>";
        }
        o << "</td></tr>\n";
    }
    o << "</tbody></table></div>\n";

    if (report.fingerprints.generated) {
        const auto& fp = report.fingerprints;
        o << "<div class=\"card\" style=\"margin-top:20px\"><h3 style=\"margin-top:0\">"
          << Tr(lang, "System & Component Fingerprints (MD5 / SHA-1 / SHA-256 / SHA-512)",
                   "Sistem ve Parça Parmak İzleri (MD5 / SHA-1 / SHA-256 / SHA-512)") << "</h3>\n";
        auto EmitMaster = [&](const char* title, const MultiHashDigest& d) {
            o << "<div style=\"background:#0d1117;border:1px solid var(--border);border-radius:10px;padding:12px;margin-bottom:12px;font-family:Consolas,monospace;font-size:12px;word-break:break-all\">"
              << "<strong style=\"color:#58a6ff\">" << title << "</strong><br>"
              << "MD5: " << d.md5 << "<br>SHA1: " << d.sha1 << "<br>SHA256: " << d.sha256 << "<br>SHA512: " << d.sha512
              << "</div>\n";
        };
        EmitMaster(Tr(lang, "ONE FINGERPRINT — HARDWARE ONLY (OS-Invariant)", "TEK PARMAK İZİ — YALNIZCA DONANIM"), fp.master_hardware);
        EmitMaster(Tr(lang, "ONE FINGERPRINT — FULL SYSTEM", "TEK PARMAK İZİ — TAM SİSTEM"), fp.master_full_system);

        o << "<table><thead><tr><th>Component</th><th>Summary</th><th>Digests (MD5 / SHA1 / SHA256 / SHA512)</th></tr></thead><tbody>\n";
        for (const auto& c : fp.components) {
            o << "<tr><td><strong>" << HtmlEscape(TrStr(lang, c.name_en, c.name_tr)) << "</strong></td>"
              << "<td>" << HtmlEscape(c.summary) << "</td>"
              << "<td style=\"font-family:Consolas,monospace;font-size:11px;word-break:break-all\">"
              << "MD5: " << c.hashes.md5 << "<br>SHA1: " << c.hashes.sha1
              << "<br>SHA256: " << c.hashes.sha256 << "<br>SHA512: " << c.hashes.sha512 << "</td></tr>\n";
        }
        o << "</tbody></table></div>\n";
    }

    o << "<script>function flt(s,b){document.querySelectorAll('.filters button').forEach(x=>x.classList.remove('active'));b.classList.add('active');"
      << "document.querySelectorAll('#evtbl tbody tr').forEach(r=>{r.style.display=(s==='ALL'||r.dataset.st===s)?'':'none';});}</script>\n"
      << "</div></body></html>\n";
    return o.str();
}

bool WriteHtmlReport(const ScanReport& report, Language lang, const std::string& path) {
    std::ofstream f(path, std::ios::binary);
    if (!f.is_open()) return false;
    std::string content = BuildHtmlReport(report, lang);
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    return f.good();
}

} // namespace isittrue
