/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_BROWSERACCESS_H
#define PROJECTVAULT_BROWSERACCESS_H

#include <QByteArray>
#include <QDate>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QUuid>
#include <QVector>

#include <optional>

// What the catalog keeps for the browser connection (see CatalogStore::browserAccess): the Vaultwerk PIN, the paired
// browsers and the sites whose passwords are never saved. Data only. Each "with" function returns a changed copy and
// leaves everything it does not know as it was.
namespace ProjectVault
{
// Why `pin` can't be the Vaultwerk PIN; empty when acceptable.
QString pinProblem(const QString& pin);
// Stores a salted Argon2id hash; nothing when it could not be made.
std::optional<QJsonObject> withPin(QJsonObject access, const QString& pin);
// The browser connection is on while there is a PIN.
bool hasPin(const QJsonObject& access);
bool pinMatches(const QJsonObject& access, const QString& pin);

// "browsers" lists {id, name, added, token}, where token is the SHA-256 of what the browser presents.
QJsonObject withBrowser(QJsonObject access, const QString& name, const QByteArray& token);
QJsonObject withoutBrowser(QJsonObject access, const QUuid& id);
bool knowsToken(const QJsonObject& access, const QByteArray& token);
struct PairedBrowser
{
    QUuid id;
    QString name;
    QDate added;
};
QVector<PairedBrowser> pairedBrowsers(const QJsonObject& access);

QJsonObject withNever(QJsonObject access, const QString& host, bool never);
bool isNever(const QJsonObject& access, const QString& host);
// Sorted by name.
QStringList neverSites(const QJsonObject& access);

// Turned off: without the PIN and the paired browsers. The sites stay, for when it is turned on again.
QJsonObject withoutConnection(QJsonObject access);
} // namespace ProjectVault

#endif
