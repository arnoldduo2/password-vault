/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_RUNNINGINSTANCE_H
#define PROJECTVAULT_RUNNINGINSTANCE_H

#include <QLocalServer>
#include <QObject>
#include <QString>

namespace ProjectVault
{
// Vaultwerk can run with its window hidden, so starting it again for the same data directory shows that window.
// The two talk over a pipe that carries nothing but the wish itself.
class RunningInstance final : public QObject
{
    Q_OBJECT

public:
    explicit RunningInstance(const QString& directory, QObject* parent = nullptr);
    bool listen();
    // Asks the Vaultwerk that already uses `directory`; false when none answers.
    static bool show(const QString& directory);

signals:
    void showRequested();

private:
    QString m_name;
    QLocalServer m_server;
};
} // namespace ProjectVault

#endif
