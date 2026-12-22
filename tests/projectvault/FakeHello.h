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
    QByteArray sign(const QByteArray& challenge, bool create, QString& error) override
    {
        ++prompts;
        if (onPrompt) {
            onPrompt();
        }
        if (cancel || (!create && !hasKey)) {
            error = QStringLiteral("Windows Hello was cancelled.");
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
    bool hasKey = false;
    bool cancel = false;
    bool unstable = false;
    int prompts = 0;
};

#endif
