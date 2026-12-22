/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_NAVIGATION_H
#define PROJECTVAULT_NAVIGATION_H

#include "CatalogStore.h"

#include <QMap>
#include <QString>
#include <QVector>

namespace ProjectVault
{
enum class Page
{
    Overview,
    List,
    Audit,
    Generator,
    Settings
};

enum class Category
{
    All,
    Logins,
    ApiKeys,
    SshCerts,
    EnvBundles,
    RecoveryCodes,
    Notes,
    Payments,
    Project,
    App
};

struct NavSelection
{
    Page page = Page::List;
    Category category = Category::All;
    // Project or app name when category is Project or App.
    QString tag;
};

// True when the record is listed under the selected category, project or app.
bool inSelection(const CatalogRecord& record, const NavSelection& selection);
// Indexes of the records in the selection that match the query (empty query matches all).
// The query searches name, username, service (bank or provider), last four digits, network, variable, environment,
// project/app tags and type, all catalog metadata; never notes, and never an encrypted field.
QVector<int> itemsFor(const QVector<CatalogRecord>& records, const NavSelection& selection, const QString& query);

struct NavCounts
{
    QMap<Category, int> categories;
    QMap<QString, int> projects;
    QMap<QString, int> apps;
};

NavCounts countRecords(const QVector<CatalogRecord>& records);
} // namespace ProjectVault

#endif
