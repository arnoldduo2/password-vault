/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ImportDialog.h"
#include "ImportService.h"

#include <QCheckBox>
#include <QComboBox>
#include <QCryptographicHash>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QLabel>
#include <QPointer>
#include <QPushButton>
#include <QVBoxLayout>

namespace ProjectVault
{
namespace
{
QLabel* plainLabel(const QString& text, const QString& role = {})
{
    auto* label = new QLabel(text);
    label->setObjectName(role);
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    return label;
}
} // namespace

ImportDialog::ImportDialog(QWidget* parent, const QVector<CatalogRecord>& records)
    : QDialog(parent)
    , m_records(records)
{
    setObjectName(QStringLiteral("importDialog"));
    setWindowTitle(tr("Import passwords"));
    auto* layout = new QVBoxLayout(this);
    layout->addWidget(plainLabel(
        tr("Choose where the export came from, then the file. Everything is saved in the Standard tier."),
        QStringLiteral("muted")));

    auto* form = new QFormLayout();
    m_source = new QComboBox();
    m_source->setObjectName(QStringLiteral("importSource"));
    m_source->setAccessibleName(tr("Source"));
    const auto source = [this](const QString& text, ImportFormat format) {
        m_source->addItem(text, static_cast<int>(format));
    };
    source(tr("Google Password Manager, Chrome or Edge (CSV)"), ImportFormat::BrowserCsv);
    source(tr("Bitwarden (JSON)"), ImportFormat::BitwardenJson);
    source(tr("Bitwarden (CSV)"), ImportFormat::BitwardenCsv);
    source(tr("LastPass (CSV)"), ImportFormat::LastPassCsv);
    source(tr("1Password (CSV)"), ImportFormat::OnePasswordCsv);
    source(tr("Other CSV (choose the columns)"), ImportFormat::GenericCsv);
    form->addRow(tr("Source"), m_source);
    auto* choose = new QPushButton(tr("Choose file"));
    form->addRow(tr("File"), choose);
    m_file = plainLabel(tr("No file chosen."), QStringLiteral("muted"));
    form->addRow(QString(), m_file);
    layout->addLayout(form);

    m_mapping = new QWidget();
    auto* columns = new QFormLayout(m_mapping);
    columns->setContentsMargins(0, 0, 0, 0);
    for (const auto& field : {tr("Name"), tr("Website"), tr("Username"), tr("Password"), tr("2FA seed"), tr("Notes")}) {
        auto* combo = new QComboBox();
        combo->setAccessibleName(tr("Column for %1").arg(field));
        columns->addRow(field, combo);
        m_columns.append(combo);
        connect(combo, &QComboBox::activated, this, [this] { parse(); });
    }
    m_mapping->hide();
    layout->addWidget(m_mapping);

    m_preview = plainLabel({});
    m_preview->setObjectName(QStringLiteral("importPreview"));
    layout->addWidget(m_preview);
    m_duplicates = new QCheckBox(tr("Also import duplicates"));
    m_duplicates->hide();
    layout->addWidget(m_duplicates);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel);
    m_import = buttons->addButton(tr("Import"), QDialogButtonBox::AcceptRole);
    m_import->setObjectName(QStringLiteral("primary"));
    m_import->setEnabled(false);
    layout->addWidget(buttons);

    connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(m_duplicates, &QCheckBox::toggled, this, [this] { preview(); });
    connect(m_source, &QComboBox::currentIndexChanged, this, [this] {
        fillMapping();
        parse();
    });
    connect(choose, &QPushButton::clicked, this, [this] {
        const QPointer<ImportDialog> self(this);
        const auto path = QFileDialog::getOpenFileName(this, tr("Choose the exported file"), {},
                                                       tr("Exports (*.csv *.json);;All files (*)"));
        // A lock while the file picker was open has already closed this dialog.
        if (self && isVisible() && !path.isEmpty()) {
            loadFile(path);
        }
    });
}

ImportDialog::~ImportDialog()
{
    wipe();
}

void ImportDialog::wipe()
{
    m_data.fill('\0');
    m_data.clear();
    wipeImport(m_result.items);
}

void ImportDialog::loadFile(const QString& path)
{
    wipe();
    m_result = {};
    m_path.clear();
    m_digest.clear();
    QFile file(path);
    const QFileInfo info(path);
    if (!info.isFile() || info.size() > MaxImportBytes || !file.open(QIODevice::ReadOnly)) {
        m_file->setText(tr("Choose a readable file of at most 10 MB."));
        preview();
        return;
    }
    m_data = file.read(MaxImportBytes + 1);
    m_digest = QCryptographicHash::hash(m_data, QCryptographicHash::Sha256);
    m_path = info.absoluteFilePath();
    m_file->setText(info.fileName());
    if (info.suffix().compare(QStringLiteral("json"), Qt::CaseInsensitive) == 0) {
        const QSignalBlocker blocker(m_source);
        m_source->setCurrentIndex(m_source->findData(static_cast<int>(ImportFormat::BitwardenJson)));
    }
    fillMapping();
    parse();
}

ImportFormat ImportDialog::format() const
{
    return static_cast<ImportFormat>(m_source->currentData().toInt());
}

// Offers the file's header cells and preselects the ones with a familiar name.
void ImportDialog::fillMapping()
{
    const bool generic = format() == ImportFormat::GenericCsv;
    m_mapping->setVisible(generic);
    if (!generic) {
        return;
    }
    QString error;
    const auto headers = m_data.isEmpty() ? QStringList() : importCsvHeaders(m_data, error);
    const QStringList guesses[] = {{QStringLiteral("name"), QStringLiteral("title")},
                                   {QStringLiteral("url"), QStringLiteral("website"), QStringLiteral("uri")},
                                   {QStringLiteral("username"), QStringLiteral("user"), QStringLiteral("email"),
                                    QStringLiteral("login")},
                                   {QStringLiteral("password")},
                                   {QStringLiteral("totp"), QStringLiteral("otpauth"), QStringLiteral("2fa")},
                                   {QStringLiteral("notes"), QStringLiteral("note"), QStringLiteral("extra")}};
    for (int i = 0; i < m_columns.size(); ++i) {
        auto* combo = m_columns[i];
        combo->clear();
        combo->addItem(tr("(none)"));
        for (int column = 0; column < headers.size(); ++column) {
            combo->addItem(headers.at(column).left(40));
            if (combo->currentIndex() == 0 && guesses[i].contains(headers.at(column).trimmed().toLower())) {
                combo->setCurrentIndex(column + 1);
            }
        }
    }
}

void ImportDialog::parse()
{
    wipeImport(m_result.items);
    m_result = {};
    if (!m_path.isEmpty()) {
        ImportMapping mapping;
        if (format() == ImportFormat::GenericCsv) {
            int* targets[] = {&mapping.name, &mapping.url, &mapping.username,
                              &mapping.password, &mapping.totp, &mapping.notes};
            for (int i = 0; i < m_columns.size(); ++i) {
                *targets[i] = m_columns[i]->currentIndex() - 1;
            }
        }
        m_result = parseImport(format(), m_data, mapping);
    }
    preview();
}

void ImportDialog::preview()
{
    const auto repeats = importDuplicates(m_result.items);
    const bool all = m_duplicates->isChecked();
    QVector<ImportItem> chosen;
    for (int i = 0; i < m_result.items.size(); ++i) {
        if (all || !repeats.contains(i)) {
            chosen.append(m_result.items.at(i));
        }
    }
    const auto saved = importPossibleDuplicates(chosen, m_records).size();
    QString text = m_result.error;
    if (text.isEmpty() && !m_path.isEmpty()) {
        text = importSummaryText(summarizeImport(chosen));
        if (!repeats.isEmpty()) {
            text += QLatin1Char('\n')
                    + (all ? tr("Repeated in the file, included: %1.") : tr("Repeated in the file, skipped: %1."))
                          .arg(repeats.size());
        }
        if (saved > 0) {
            text += QLatin1Char('\n')
                    + (all ? tr("May already be saved, imported again: %1.")
                           : tr("May already be saved: %1. Identical ones are skipped once you enter the catalog "
                                "password; changed ones are imported."))
                          .arg(saved);
        }
        for (const auto& line : leftOut()) {
            text += QLatin1Char('\n') + line;
        }
    }
    m_preview->setText(text);
    m_duplicates->setVisible(!repeats.isEmpty() || saved > 0);
    m_import->setEnabled(m_result.error.isEmpty() && !chosen.isEmpty());
}

QVector<ImportItem> ImportDialog::takeItems()
{
    const auto repeats = includeDuplicates() ? QSet<int>() : importDuplicates(m_result.items);
    QVector<ImportItem> items;
    for (int i = 0; i < m_result.items.size(); ++i) {
        if (!repeats.contains(i)) {
            items.append(m_result.items.at(i));
        }
    }
    m_repeated = repeats.size();
    // The returned items share the text, so only this list and the file bytes are released here.
    m_result.items.clear();
    m_data.fill('\0');
    m_data.clear();
    return items;
}

bool ImportDialog::includeDuplicates() const
{
    return m_duplicates->isChecked();
}

int ImportDialog::repeated() const
{
    return m_repeated;
}

QStringList ImportDialog::leftOut() const
{
    QStringList lines;
    const auto add = [&lines](const QString& text, int count) {
        if (count > 0) {
            lines.append(text.arg(count));
        }
    };
    add(tr("Passkeys, left out: %1. Their logins are imported."), m_result.passkeys);
    add(tr("Earlier passwords of logins, left out: %1."), m_result.oldPasswords);
    add(tr("Not supported yet (such as identities), left out: %1."), m_result.unsupported);
    add(tr("Entries with nothing to save, left out: %1."), m_result.dropped);
    add(tr("Values that could not be read, left out: %1."), m_result.unreadable);
    return lines;
}

const QString& ImportDialog::sourcePath() const
{
    return m_path;
}

const QByteArray& ImportDialog::sourceDigest() const
{
    return m_digest;
}
} // namespace ProjectVault
