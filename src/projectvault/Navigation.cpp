/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "Navigation.h"
#include "ItemTypes.h"

#include <QStringList>

#include <algorithm>

namespace ProjectVault
{
bool inSelection(const CatalogRecord& record, const NavSelection& selection)
{
    switch (selection.category) {
    case Category::All:
        return true;
    case Category::Logins:
        return record.isAccount || itemType(record.type).category == Category::Logins;
    case Category::Project:
        return !record.isAccount && record.projects.contains(selection.tag, Qt::CaseInsensitive);
    case Category::App:
        return !record.isAccount && record.apps.contains(selection.tag, Qt::CaseInsensitive);
    default:
        return !record.isAccount && itemType(record.type).category == selection.category;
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
                                         record.lastFour,
                                         record.network,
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
        const auto category = itemType(record.type).category;
        if (category != Category::All) {
            counts.categories[category] += 1;
        }
        addOnce(counts.projects, record.projects);
        addOnce(counts.apps, record.apps);
    }
    return counts;
}
} // namespace ProjectVault
