/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "Navigation.h"

#include <QStringList>

#include <algorithm>

namespace ProjectVault
{
namespace
{
// Category that lists a developer secret of this type, or All when the type has no dedicated category.
Category categoryForType(const QString& type)
{
    const auto is = [&type](const char* name) { return type.compare(QLatin1String(name), Qt::CaseInsensitive) == 0; };
    if (is("API key") || is("OAuth token")) {
        return Category::ApiKeys;
    }
    if (is("SSH private key") || is("Certificate") || is("Encryption key")) {
        return Category::SshCerts;
    }
    if (is("Config (JSON)") || is("Env file")) {
        return Category::EnvBundles;
    }
    if (is("Recovery codes") || is("OTP seed")) {
        return Category::RecoveryCodes;
    }
    if (is("Secure note")) {
        return Category::Notes;
    }
    // Legacy type "Password" on a developer secret has no secrets category of its own; it is listed
    // under Logins (and All) so that no record is orphaned from the sidebar.
    if (is("Password")) {
        return Category::Logins;
    }
    return Category::All;
}
} // namespace

bool inSelection(const CatalogRecord& record, const NavSelection& selection)
{
    switch (selection.category) {
    case Category::All:
        return true;
    case Category::Logins:
        return record.isAccount || categoryForType(record.type) == Category::Logins;
    case Category::Project:
        return !record.isAccount && record.projects.contains(selection.tag, Qt::CaseInsensitive);
    case Category::App:
        return !record.isAccount && record.apps.contains(selection.tag, Qt::CaseInsensitive);
    default:
        return !record.isAccount && categoryForType(record.type) == selection.category;
    }
}

QVector<int> itemsFor(const QVector<CatalogRecord>& records, const NavSelection& selection, const QString& query)
{
    QVector<int> matches;
    const auto term = query.trimmed();
    for (qsizetype i = 0; i < records.size(); ++i) {
        const auto& record = records[i];
        if (!inSelection(record, selection)) {
            continue;
        }
        if (!term.isEmpty()) {
            const QStringList searchable{record.name,
                                         record.username,
                                         record.service,
                                         record.variable,
                                         record.environment,
                                         record.projects.join(QLatin1Char(' ')),
                                         record.apps.join(QLatin1Char(' ')),
                                         record.type};
            const bool found = std::any_of(searchable.cbegin(), searchable.cend(), [&term](const QString& field) {
                return field.contains(term, Qt::CaseInsensitive);
            });
            if (!found) {
                continue;
            }
        }
        matches.append(static_cast<int>(i));
    }
    return matches;
}

NavCounts countRecords(const QVector<CatalogRecord>& records)
{
    NavCounts counts;
    const auto addOnce = [](QMap<QString, int>& map, const QStringList& tags) {
        // A record counts once per distinct tag, matched case-insensitively; the first spelling names the entry.
        QStringList seen;
        for (const auto& tag : tags) {
            if (tag.isEmpty() || seen.contains(tag, Qt::CaseInsensitive)) {
                continue;
            }
            seen.append(tag);
            const auto existing = std::find_if(map.keyBegin(), map.keyEnd(), [&tag](const QString& key) {
                return key.compare(tag, Qt::CaseInsensitive) == 0;
            });
            map[existing == map.keyEnd() ? tag : *existing] += 1;
        }
    };
    for (const auto& record : records) {
        counts.categories[Category::All] += 1;
        if (record.isAccount) {
            counts.categories[Category::Logins] += 1;
            continue;
        }
        const auto category = categoryForType(record.type);
        if (category != Category::All) {
            counts.categories[category] += 1;
        }
        addOnce(counts.projects, record.projects);
        addOnce(counts.apps, record.apps);
    }
    return counts;
}
} // namespace ProjectVault
