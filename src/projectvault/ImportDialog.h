/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_IMPORTDIALOG_H
#define PROJECTVAULT_IMPORTDIALOG_H

#include "CatalogStore.h"
#include "ImportParsers.h"

#include <QDialog>

class QCheckBox;
class QComboBox;
class QLabel;
class QPushButton;

namespace ProjectVault
{
// Source, file and preview of an import. It only reads the file; the controller saves. Values are never shown.
class ImportDialog final : public QDialog
{
public:
    ImportDialog(QWidget* parent, const QVector<CatalogRecord>& records);
    ~ImportDialog() override;

    void loadFile(const QString& path);
    // The items to save (repeats within the file left out unless asked for). The caller wipes them.
    QVector<ImportItem> takeItems();
    bool includeDuplicates() const;
    // What takeItems left out as repeats.
    int repeated() const;
    // One line for each kind of content in the file that cannot be imported; empty when there is none.
    QStringList leftOut() const;
    const QString& sourcePath() const;
    // SHA-256 of the bytes that were read, so only that very file is ever offered for deletion.
    const QByteArray& sourceDigest() const;

private:
    ImportFormat format() const;
    void fillMapping();
    void parse();
    void preview();
    void wipe();

    QVector<CatalogRecord> m_records;
    QByteArray m_data;
    QByteArray m_digest;
    QString m_path;
    ImportResult m_result;
    int m_repeated = 0;
    QComboBox* m_source = nullptr;
    QLabel* m_file = nullptr;
    QWidget* m_mapping = nullptr;
    QVector<QComboBox*> m_columns;
    QCheckBox* m_duplicates = nullptr;
    QLabel* m_preview = nullptr;
    QPushButton* m_import = nullptr;
};
} // namespace ProjectVault

#endif
