/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_ACCESSCONTROLLER_H
#define PROJECTVAULT_ACCESSCONTROLLER_H

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace ProjectVault
{
enum class SecretAction
{
    Reveal,
    Copy,
    Edit,
    Export,
    Delete,
    // Security audit "Run audit": one approval covers comparing every Standard account password.
    Audit
};

// Owned by the UI thread. Call consume only from the trusted unlock result handler.
class AccessController
{
public:
    using RequestId = std::uint64_t;

    AccessController() = default;
    AccessController(const AccessController&) = delete;
    AccessController& operator=(const AccessController&) = delete;

    [[nodiscard]] RequestId begin(std::string recordId, SecretAction action);
    [[nodiscard]] bool consume(RequestId request, std::string_view recordId, SecretAction action);
    void invalidate();

private:
    struct PendingRequest
    {
        RequestId id;
        std::string recordId;
        SecretAction action;
    };

    RequestId m_lastId = 0;
    std::optional<PendingRequest> m_pending;
};
} // namespace ProjectVault

#endif
