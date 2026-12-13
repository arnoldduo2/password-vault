/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "AccessController.h"

#include <limits>
#include <utility>

namespace ProjectVault
{
AccessController::RequestId AccessController::begin(std::string recordId, SecretAction action)
{
    invalidate();
    if (recordId.empty() || m_lastId == std::numeric_limits<RequestId>::max()) {
        return 0;
    }

    m_pending = PendingRequest{++m_lastId, std::move(recordId), action};
    return m_pending->id;
}

bool AccessController::consume(RequestId request, std::string_view recordId, SecretAction action)
{
    if (!m_pending || m_pending->id != request || m_pending->recordId != recordId || m_pending->action != action) {
        return false;
    }

    invalidate();
    return true;
}

void AccessController::invalidate()
{
    m_pending.reset();
}
} // namespace ProjectVault
