/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_ITEMLISTPANE_H
#define PROJECTVAULT_ITEMLISTPANE_H

#include "CatalogStore.h"
#include "Navigation.h"

#include <QUuid>
#include <QVector>
#include <QWidget>

class QButtonGroup;
class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;

namespace ProjectVault
{
enum class NavIcon;

// The icon for a record's type (shared by the list rows and the inspector header).
NavIcon recordIcon(const CatalogRecord& record);

// Pane 2: title, "New secret", search (Ctrl+K), filter pills on All items, and two-line rows.
// Rows show metadata only (name, username or variable, environment); never a secret value.
class ItemListPane final : public QWidget
{
    Q_OBJECT

public:
    explicit ItemListPane(QWidget* parent = nullptr);

    // Rebuilds the rows for records[indexes]. Keeps the current record selected when it is still listed,
    // otherwise selects the first row, then emits recordSelected once (null id when the list is empty).
    void setItems(const QString& title, const QVector<CatalogRecord>& records, const QVector<int>& indexes);
    // Selects the row of this record if it is listed; emits recordSelected.
    void selectRecord(const QUuid& id);
    QUuid currentRecord() const;
    QString query() const;
    // Clears the search text without emitting queryChanged.
    void clearQuery();
    void focusSearch();
    // Filter pills are shown only on All items.
    void setFiltersVisible(bool visible);
    // Resets the pills to "All" without emitting filterChanged.
    void resetFilter();
    void setDarkMode(bool dark);

signals:
    void recordSelected(const QUuid& id);
    void queryChanged(const QString& query);
    void filterChanged(ProjectVault::Category category);
    void newSecretRequested();

private:
    void updateRowStates();
    void refreshIcons();

    bool m_dark = false;
    QLabel* m_title = nullptr;
    QPushButton* m_newSecret = nullptr;
    QLineEdit* m_search = nullptr;
    QWidget* m_filters = nullptr;
    QButtonGroup* m_filterGroup = nullptr;
    QListWidget* m_rows = nullptr;
};
} // namespace ProjectVault

#endif
