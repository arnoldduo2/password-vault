/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_TESTS_FAKEHELLO_H
#define PROJECTVAULT_TESTS_FAKEHELLO_H

#include "projectvault/HelloProtection.h"

#include <QCryptographicHash>

#include <functional>

// Stands in for Windows Hello: tests never raise a real prompt or create a real credential.
class FakeHello final : public ProjectVault::HelloProvider
{
public:
    QString unavailableReason() override
    {
        return reason;
    }
    QByteArray sign(const QByteArray& challenge, bool create, QString& error, bool* cancelled) override
    {
        ++prompts;
        if (onPrompt) {
            onPrompt();
        }
        if (cancelled) {
            *cancelled = cancel;
        }
        if (cancel || !failure.isEmpty() || (!create && !hasKey)) {
            error = cancel               ? QStringLiteral("Windows Hello was cancelled.")
                    : !failure.isEmpty() ? failure
                                         : QStringLiteral("Windows Hello has no key.");
            return {};
        }
        hasKey = true;
        auto signature = QCryptographicHash::hash(seed + challenge, QCryptographicHash::Sha256);
        if (unstable) {
            signature += QByteArray::number(prompts);
        }
        return signature;
    }

    // Runs while the prompt would be on screen, such as to act out the focus change of the real one.
    std::function<void()> onPrompt;
    QByteArray seed = QByteArrayLiteral("fake credential");
    QString reason;
    // Makes every signature fail with this text, as when Windows Hello could not verify the user.
    QString failure;
    bool hasKey = false;
    bool cancel = false;
    bool unstable = false;
    int prompts = 0;
};

#endif
