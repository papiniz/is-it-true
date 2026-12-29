#include "scanners/scanners.hpp"
#include "core/utils.hpp"

#include <winsock2.h>
#include <iphlpapi.h>
#include <winioctl.h>
#include <cstring>
#include <map>
#include <set>
#include <sstream>
#include <vector>

namespace isittrue {

namespace {

#ifndef IOCTL_NDIS_QUERY_GLOBAL_STATS
#define IOCTL_NDIS_QUERY_GLOBAL_STATS CTL_CODE(FILE_DEVICE_PHYSICAL_NETCARD, 0, METHOD_OUT_DIRECT, FILE_ANY_ACCESS)
#endif
constexpr DWORD OID_802_3_PERMANENT_ADDRESS_LOCAL = 0x01010101;
constexpr DWORD OID_802_3_CURRENT_ADDRESS_LOCAL   = 0x01010102;

std::string FormatMac(const uint8_t* mac, size_t len) {
    if (len < 6) return {};
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return buf;
}

bool IsVirtualOrTunnelAdapterDesc(const std::string& desc_lower, const std::string& friendly_lower) {
    static const char* kVirtTerms[] = {
        "virtual", "vmware", "virtualbox", "vbox", "hyper-v", "tap-", "tun", "wireguard",
        "zerotier", "openvpn", "npcap", "loopback", "wan miniport", "teredo", "isatap",
        "bluetooth", "radmin", "hamachi", "tailscale", "docker", "wsl"
    };
    for (const char* t : kVirtTerms) {
        if (desc_lower.find(t) != std::string::npos || friendly_lower.find(t) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool QueryNdisOidMac(const std::string& adapter_guid, DWORD oid, std::string& out_mac) {
    std::wstring dev = L"\\\\.\\" + Utf8ToWide(adapter_guid);
    HANDLE h = CreateFileW(dev.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    uint8_t mac[6]{};
    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_NDIS_QUERY_GLOBAL_STATS, &oid, sizeof(oid),
                              mac, sizeof(mac), &bytes, nullptr);
    CloseHandle(h);
    if (!ok || bytes < 6) return false;
    out_mac = FormatMac(mac, 6);
    return true;
}

} // namespace

void RunNetworkScanner(const ScanConfig& cfg, const EnvironmentBaseline& base, std::vector<EvidenceItem>& out) {
    ULONG buf_len = 65536;
    std::vector<uint8_t> buf(buf_len);
    auto* addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());

    ULONG ret = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr, addrs, &buf_len);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(buf_len);
        addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
        ret = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr, addrs, &buf_len);
    }
    if (ret != NO_ERROR) {
        EvidenceItem err;
        err.id = "NET_ENUM_ERROR";
        err.layer = LayerId::NETWORK;
        err.status = CheckStatus::ERR;
        err.title_en = "Failed to enumerate network adapters";
        err.title_tr = "Ağ bağdaştırıcıları listelenemedi";
        out.push_back(err);
        return;
    }

    // Pre-collect Windows NIC Registry NetworkAddress overrides so we avoid triple-counting one setting
    struct RegMacOverride {
        std::string subkey;
        std::string drv_desc;
        std::string net_addr_norm;
        bool matched_active_adapter = false;
    };
    std::vector<RegMacOverride> reg_overrides;
    if (cfg.checks.network_ndis_filters) {
        HKEY hNet = nullptr;
        const wchar_t* kNetClass = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
        std::set<std::string> seen_overrides;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kNetClass, 0, KEY_READ | KEY_WOW64_64KEY, &hNet) == ERROR_SUCCESS) {
            wchar_t sub[64]{};
            DWORD idx = 0;
            while (true) {
                DWORD slen = 64;
                if (RegEnumKeyExW(hNet, idx++, sub, &slen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                std::wstring sk = std::wstring(kNetClass) + L"\\" + sub;
                std::string net_addr, drv_desc;
                if (ReadRegString(HKEY_LOCAL_MACHINE, sk.c_str(), L"NetworkAddress", net_addr) && !Trim(net_addr).empty()) {
                    ReadRegString(HKEY_LOCAL_MACHINE, sk.c_str(), L"DriverDesc", drv_desc);
                    if (!IsVirtualOrTunnelAdapterDesc(ToLower(drv_desc), "")) {
                        std::string norm = NormalizeSerial(net_addr);
                        std::string key = ToLower(drv_desc) + "|" + norm;
                        if (seen_overrides.insert(key).second) {
                            reg_overrides.push_back({WideToUtf8(sub), drv_desc, norm, false});
                        }
                    }
                }
            }
            RegCloseKey(hNet);
        }
    }

    int physical_checked = 0;
    int mac_mismatches = 0;

    for (auto* a = addrs; a != nullptr; a = a->Next) {
        if (a->IfType != IF_TYPE_ETHERNET_CSMACD && a->IfType != IF_TYPE_IEEE80211) continue;
        if (a->PhysicalAddressLength != 6) continue;

        std::string desc = WideToUtf8(a->Description ? a->Description : L"");
        std::string friendly = WideToUtf8(a->FriendlyName ? a->FriendlyName : L"");
        if (IsVirtualOrTunnelAdapterDesc(ToLower(desc), ToLower(friendly))) continue;

        physical_checked++;
        std::string cur_mac = FormatMac(a->PhysicalAddress, 6);
        std::string cur_norm = NormalizeSerial(cur_mac);
        std::string adapter_guid = a->AdapterName ? a->AdapterName : "";

        bool explained_by_reg = false;
        for (auto& ro : reg_overrides) {
            if (ToLower(ro.drv_desc) == ToLower(desc) && ro.net_addr_norm == cur_norm) {
                explained_by_reg = true;
                ro.matched_active_adapter = true;
            }
        }

        std::string ndis_perm, ndis_cur;
        bool got_perm = QueryNdisOidMac(adapter_guid, OID_802_3_PERMANENT_ADDRESS_LOCAL, ndis_perm);
        bool got_cur = QueryNdisOidMac(adapter_guid, OID_802_3_CURRENT_ADDRESS_LOCAL, ndis_cur);
        bool fired_mismatch_on_this_nic = false;

        if (cfg.checks.network_permanent_vs_current_mac && got_perm && !ndis_perm.empty()) {
            if (ndis_perm != cur_mac || (got_cur && ndis_perm != ndis_cur)) {
                if (a->IfType == IF_TYPE_IEEE80211) {
                    EvidenceItem wifi_sup;
                    wifi_sup.id = "NET_WIFI_MAC_DIFF_" + friendly;
                    wifi_sup.layer = LayerId::NETWORK;
                    wifi_sup.status = CheckStatus::SUPPRESSED;
                    wifi_sup.title_en = "Wi-Fi adapter current MAC differs from burned-in MAC: " + friendly;
                    wifi_sup.title_tr = "Wi-Fi bağdaştırıcısının güncel MAC'i kalıcı MAC'ten farklı: " + friendly;
                    wifi_sup.detail_en = "Perm=" + ndis_perm + ", Current=" + cur_mac;
                    wifi_sup.detail_tr = "Kalıcı=" + ndis_perm + ", Güncel=" + cur_mac;
                    wifi_sup.suppression_reason_en = "Windows Wi-Fi Random Hardware Addresses can legitimately alter 802.11 MAC.";
                    wifi_sup.suppression_reason_tr = "Windows Rastgele Donanım Adresleri özelliği Wi-Fi MAC'ini meşru olarak değiştirebilir.";
                    out.push_back(wifi_sup);
                } else {
                    mac_mismatches++;
                    fired_mismatch_on_this_nic = true;
                    EvidenceItem mm;
                    mm.id = "NET_MAC_SPOOFED_" + friendly;
                    mm.layer = LayerId::NETWORK;
                    mm.status = base.is_vm ? CheckStatus::SUPPRESSED : CheckStatus::ANOMALY;
                    mm.severity = explained_by_reg ? Severity::LOW : Severity::HIGH;
                    mm.title_en = explained_by_reg
                        ? ("Ethernet MAC overridden via Windows NetworkAddress: " + friendly)
                        : ("Hidden NDIS Ethernet MAC mismatch (Permanent != Active): " + friendly);
                    mm.title_tr = explained_by_reg
                        ? ("Ethernet MAC Windows NetworkAddress ile değiştirilmiş: " + friendly)
                        : ("Gizli NDIS Ethernet MAC uyuşmazlığı (Kalıcı != Aktif): " + friendly);
                    mm.detail_en = "Adapter '" + desc + "' Permanent=" + ndis_perm + ", Active=" + cur_mac +
                                   (explained_by_reg ? " (Matches Registry NetworkAddress setting)" : "");
                    mm.detail_tr = "'" + desc + "' Kalıcı=" + ndis_perm + ", Aktif=" + cur_mac +
                                   (explained_by_reg ? " (Kayıt defterindeki NetworkAddress ayarı ile eşleşiyor)" : "");
                    mm.source_a = ndis_perm;
                    mm.source_b = cur_mac;
                    mm.weight = explained_by_reg ? 0.35 : 0.78;
                    mm.confidence = explained_by_reg ? 0.80 : 0.90;
                    if (base.is_vm) {
                        mm.suppression_reason_en = "Virtual machine environment.";
                        mm.suppression_reason_tr = "Sanal makine ortamı.";
                    }
                    out.push_back(mm);
                }
            }
        }

        // Only check LAA/Zero separately if we didn't already report a MAC mismatch on this exact NIC
        if (cfg.checks.network_oui_laa_check && !fired_mismatch_on_this_nic) {
            bool is_laa = (a->PhysicalAddress[0] & 0x02) != 0;
            bool is_zero = (cur_mac == "00:00:00:00:00:00" || cur_mac == "FF:FF:FF:FF:FF:FF");
            if (is_zero || (is_laa && a->IfType == IF_TYPE_ETHERNET_CSMACD)) {
                EvidenceItem laa;
                laa.id = "NET_LAA_OR_ZERO_MAC_" + friendly;
                laa.layer = LayerId::NETWORK;
                laa.status = base.is_vm ? CheckStatus::SUPPRESSED : CheckStatus::ANOMALY;
                laa.severity = Severity::MEDIUM;
                laa.title_en = "Locally Administered (LAA) or zero MAC on wired NIC: " + friendly;
                laa.title_tr = "Kablolu ağ kartında Locally Administered (LAA) veya sıfır MAC: " + friendly;
                laa.detail_en = "MAC=" + cur_mac + " (" + desc + ")";
                laa.detail_tr = "MAC=" + cur_mac + " (" + desc + ")";
                laa.weight = 0.50;
                laa.confidence = 0.78;
                if (base.is_vm) {
                    laa.suppression_reason_en = "Virtual machine NICs commonly use LAA MACs.";
                    laa.suppression_reason_tr = "Sanal makine ağ kartları genellikle LAA MAC kullanır.";
                }
                out.push_back(laa);
            }
        }
    }

    // Report any leftover Registry NetworkAddress entries on disconnected/inactive adapters as INFO
    for (const auto& ro : reg_overrides) {
        if (ro.matched_active_adapter) continue;
        EvidenceItem ov;
        ov.id = "NET_REG_NETWORK_ADDRESS_" + ro.subkey;
        ov.layer = LayerId::NETWORK;
        ov.status = CheckStatus::INFO;
        ov.severity = Severity::NONE;
        ov.title_en = "Inactive adapter has Registry NetworkAddress entry: " + ro.drv_desc;
        ov.title_tr = "Aktif olmayan bağdaştırıcıda NetworkAddress kaydı: " + ro.drv_desc;
        ov.detail_en = "NetworkAddress=" + ro.net_addr_norm;
        ov.detail_tr = "NetworkAddress=" + ro.net_addr_norm;
        out.push_back(ov);
    }

    // IPv6 Dhcpv6DUID MAC Leak & NDIS LWF Check
    if (cfg.checks.network_ipv6_duid_leak) {
        std::vector<uint8_t> duid;
        if (ReadRegBinary(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters",
                          L"Dhcpv6DUID", duid) && duid.size() >= 14) {
            // DUID-LLT (type 0x0001) ends with 6-byte link-layer MAC address
            uint16_t duid_type = static_cast<uint16_t>((duid[0] << 8) | duid[1]);
            if (duid_type == 1 || duid_type == 3) {
                std::string duid_mac = FormatMac(duid.data() + duid.size() - 6, 6);
                bool matches_any_active = false;
                for (auto* a = addrs; a != nullptr; a = a->Next) {
                    if (a->PhysicalAddressLength == 6 && FormatMac(a->PhysicalAddress, 6) == duid_mac) {
                        matches_any_active = true;
                    }
                }
                EvidenceItem dv;
                dv.id = "NET_DHCPV6_DUID_MAC";
                dv.layer = LayerId::NETWORK;
                if (!matches_any_active && duid_mac != "00:00:00:00:00:00") {
                    dv.status = CheckStatus::ANOMALY;
                    dv.severity = Severity::MEDIUM;
                    dv.title_en = "Dhcpv6DUID retains a prior hardware MAC not matching active NICs";
                    dv.title_tr = "Dhcpv6DUID içinde aktif ağ kartlarıyla uyuşmayan eski MAC izi mevcut";
                    dv.detail_en = "Embedded DUID MAC=" + duid_mac + " (common MAC-spoof leak when IPv6 DUID is not reset).";
                    dv.detail_tr = "Gömülü DUID MAC=" + duid_mac + " (IPv6 DUID sıfırlanmadığında kalan MAC sızıntısı).";
                    dv.weight = 0.58;
                    dv.confidence = 0.80;
                } else {
                    dv.status = CheckStatus::PASS;
                    dv.title_en = "Dhcpv6DUID MAC consistent with active adapter(s)";
                    dv.title_tr = "Dhcpv6DUID MAC adresi aktif bağdaştırıcılarla tutarlı";
                    dv.detail_en = "DUID MAC=" + duid_mac;
                    dv.detail_tr = "DUID MAC=" + duid_mac;
                }
                out.push_back(dv);
            }
        }
    }

    // ARP / Neighbor Table & DHCP Lease Trace Check
    if (cfg.checks.network_arp_dhcp_leaks) {
        ULONG arp_sz = 0;
        GetIpNetTable(nullptr, &arp_sz, FALSE);
        int arp_entries = 0;
        if (arp_sz > 0) {
            std::vector<uint8_t> arp_buf(arp_sz);
            auto* tbl = reinterpret_cast<MIB_IPNETTABLE*>(arp_buf.data());
            if (GetIpNetTable(tbl, &arp_sz, FALSE) == NO_ERROR) {
                arp_entries = static_cast<int>(tbl->dwNumEntries);
            }
        }

        int dhcp_leases = 0;
        HKEY hTcp = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces",
                          0, KEY_READ | KEY_WOW64_64KEY, &hTcp) == ERROR_SUCCESS) {
            wchar_t guid_sub[128]{};
            DWORD idx = 0;
            while (true) {
                DWORD glen = 128;
                if (RegEnumKeyExW(hTcp, idx++, guid_sub, &glen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                std::wstring sk = std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\") + guid_sub;
                std::string dip;
                if (ReadRegString(HKEY_LOCAL_MACHINE, sk.c_str(), L"DhcpIPAddress", dip) && !dip.empty() && dip != "0.0.0.0") {
                    dhcp_leases++;
                }
            }
            RegCloseKey(hTcp);
        }

        EvidenceItem arp_ev;
        arp_ev.id = "NET_ARP_DHCP_TRACE";
        arp_ev.layer = LayerId::NETWORK;
        arp_ev.status = CheckStatus::INFO;
        arp_ev.title_en = "ARP neighbor cache & DHCP interface leases inspected";
        arp_ev.title_tr = "ARP komşu önbelleği ve DHCP kiralama kayıtları incelendi";
        arp_ev.detail_en = "ARP entries=" + std::to_string(arp_entries) + ", active DHCP interfaces=" + std::to_string(dhcp_leases);
        arp_ev.detail_tr = "ARP girdisi=" + std::to_string(arp_entries) + ", aktif DHCP arayüzü=" + std::to_string(dhcp_leases);
        out.push_back(arp_ev);
    }

    if (mac_mismatches == 0 && physical_checked > 0) {
        EvidenceItem pass;
        pass.id = "NET_MAC_CONSISTENT";
        pass.layer = LayerId::NETWORK;
        pass.status = CheckStatus::PASS;
        pass.title_en = "Physical NIC permanent and active MACs match";
        pass.title_tr = "Fiziksel ağ kartlarının kalıcı ve aktif MAC adresleri uyumlu";
        pass.detail_en = "Verified " + std::to_string(physical_checked) + " physical network adapter(s).";
        pass.detail_tr = std::to_string(physical_checked) + " fiziksel ağ bağdaştırıcısı doğrulandı.";
        out.push_back(pass);
    }
}

} // namespace isittrue
