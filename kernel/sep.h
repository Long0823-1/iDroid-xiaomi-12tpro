// SPDX-License-Identifier: GPL-3.0-or-later

// Software virtual Secure Enclave Processor (vSEP) for ikernel.
//
// Provides persistent per-device hardware-style root keys (UID, GID, AppleKeyStore
// class-key wrapping, and RefKey master seeds) backed by /private/var/idroid/sep.key,
// clean-room SHA-256 / HMAC-SHA256 / HKDF-SHA256 / AES-128 & AES-256 (ECB, GCM, RFC 3394
// Key Wrap) / NIST P-256 (ECDSA, ECDH, RFC 6090 compact points, ECIES), ASN.1 DER
// AppleKeyStore encoding/decoding, and IOKit user-client handlers for AppleKeyStore,
// AppleSEPManager, com_apple_driver_FairPlayIOKit, and AvpFairPlay.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace idroid::sep {

// Initialize persistent virtual SEP keys in shared memory (call once before fork in PID 1).
void init();

// Deterministic seed injection for host unit tests (septest).
void init_for_test(const uint8_t seed[64]);
bool is_initialized();

// Returns true for FairPlay / Absinthe / activation daemons whose SEP IOKit/sysctl/csops
// accesses should be traced for virtual-SEP telemetry.
bool is_traced_daemon(const char* exe_path);

// Dispatch AppleKeyStore IOConnectCallMethod.
// Returns true if the selector was handled (with IOKit return code written to *ret_out,
// output scalars in oscal, inband output in obytes / *inband_out, or OOL bytes written to
// ool_addr with count in *ool_written). Returns false if caller should fall through.
bool aks_method(uint32_t conn_type, uint32_t selector, const std::vector<uint64_t>& scalars,
                const std::string& inband, uint32_t scalar_out, uint32_t* inband_out,
                uint64_t ool_addr, uint64_t ool_out, uint64_t* ool_written,
                std::vector<uint64_t>& oscal, std::vector<uint8_t>& obytes, int32_t* ret_out);

// Dispatch com_apple_driver_FairPlayIOKit / AvpFairPlay / AppleSEPManager IOConnectCallMethod.
bool fairplay_or_sep_method(const std::string& cls, uint32_t conn_type, uint32_t selector,
                            const std::vector<uint64_t>& scalars, const std::string& inband,
                            uint32_t scalar_out, uint32_t* inband_out, uint64_t ool_addr,
                            uint64_t ool_out, uint64_t* ool_written,
                            std::vector<uint64_t>& oscal, std::vector<uint8_t>& obytes,
                            int32_t* ret_out);

}  // namespace idroid::sep
