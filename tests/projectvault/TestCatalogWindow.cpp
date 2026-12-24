/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "FakeHello.h"
#include "core/PassphraseGenerator.h"
#include "projectvault/AuditEngine.h"
#include "projectvault/Authenticator.h"
#include "projectvault/AuditPage.h"
#include "projectvault/BackupService.h"
#include "projectvault/BrowserAccess.h"
#include "projectvault/BrowserBroker.h"
#include "projectvault/BrowserPrompt.h"
#include "projectvault/BrowserRegistration.h"
#include "projectvault/GeneratorPage.h"
#include "projectvault/ImportDialog.h"
#include "projectvault/InspectorPane.h"
#include "projectvault/Navigation.h"
#include "projectvault/OverviewPage.h"
#include "projectvault/PayloadStore.h"
#include "projectvault/ProjectVaultWidget.h"
#include "projectvault/RecordDialog.h"
#include "projectvault/RunningInstance.h"
#include "projectvault/UpdateService.h"
#include "projectvault/UpdateSigning.h"
#include "projectvault/VaultFonts.h"
#include "projectvault/VaultSession.h"
#include "core/CustomData.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/EntryAttachments.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "core/Totp.h"
#include "crypto/Crypto.h"
#include "format/KeePass2Reader.h"
#include "format/KeePass2Writer.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QDate>
#include <QComboBox>
#include <QDateEdit>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QFontDatabase>
#include <QInputDialog>
#include <QKeyEvent>
#include <QLabel>
#include <QLayout>
#include <QLocale>
#include <QLineEdit>
#include <QListWidget>
#include <QMenuBar>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QRegularExpression>
#include <QSettings>
#include <QFile>
#include <QEventLoop>
#include <QFileDialog>
#include <QMenu>
#include <QStandardPaths>
#include <QUrl>
#include <QUuid>
#include <QSystemTrayIcon>
#include <QTemporaryDir>
#include <QTest>
#include <QThread>
#include <QTimer>

#include <QSet>
#include <QShortcut>
#include <QSpinBox>

#include <algorithm>
#include <cmath>
#include <functional>

namespace ProjectVault
{
// Friend of ProjectVaultWidget: lets the test replace the protected clipboard.
class ProjectVaultWidgetTestAccess
{
public:
    static void setUpdates(ProjectVaultWidget& widget, std::unique_ptr<UpdateService> updates)
    {
        widget.setUpdateService(std::move(updates));
    }
    // Every test that reaches a Windows Hello action uses a fake; the widget then never talks to Windows.
    static FakeHello* useFakeHello(ProjectVaultWidget& widget)
    {
        auto fake = std::make_unique<FakeHello>();
        auto* raw = fake.get();
        widget.m_hello = std::move(fake);
        return raw;
    }
    // Enrolls as of a minute ago, so that the current code is still unused.
    static void enrollAuthenticator(ProjectVaultWidget& widget, const QString& seed, const QString& recovery,
                                    const QString& code, qint64 then)
    {
        QString error;
        if (!Authenticator::enroll(*widget.m_store, seed, recovery, {}, code, then, error)) {
            qFatal("Test enrollment failed: %s", qPrintable(error));
        }
    }
    static void restoreFrom(ProjectVaultWidget& widget, const QString& source)
    {
        widget.restoreBackupFrom(source);
    }
    // Turns the browser connection on as the Settings page will: by giving the vault a PIN.
    static void turnBrowserOn(ProjectVaultWidget& widget)
    {
        QString error;
        const auto access = withPin(widget.m_store->browserAccess(), QStringLiteral("402718"));
        if (!access || !widget.m_store->saveBrowserAccess(*access, error)) {
            qFatal("Test PIN failed: %s", qPrintable(error));
        }
        // Where no browser is ever registered, and never the real place.
        useProgram(widget, QStringLiteral("Software\\VaultwerkTest-none"), widget.m_programFolder.path());
        widget.m_session->setEnabled(true);
    }
    // Registers browsers under a private registry path, for a program in `folder`.
    static void useProgram(ProjectVaultWidget& widget, const QString& registryRoot, const QString& folder)
    {
        widget.m_registryRoot = registryRoot;
        widget.m_programFolder.setPath(folder);
        widget.m_browserAllowed = true;
    }
    // Not allowed is what a copy with another data directory gets.
    static void allowBrowsers(ProjectVaultWidget& widget, bool allowed)
    {
        widget.m_browserAllowed = allowed;
    }
    static void setFolderOpener(ProjectVaultWidget& widget, std::function<void(const QUrl&)> opener)
    {
        widget.m_openFolder = std::move(opener);
    }
    // Acts as if Windows had a notification area; `exits` counts how often the application would end.
    static void useTray(ProjectVaultWidget& widget, int* exits)
    {
        widget.m_trayAvailable = [] { return true; };
        widget.m_exit = [exits] { ++*exits; };
    }
    static QSystemTrayIcon* tray(const ProjectVaultWidget& widget)
    {
        return widget.m_tray.get();
    }
    static CatalogStore& store(ProjectVaultWidget& widget)
    {
        return *widget.m_store;
    }
    static bool isProtected(const ProjectVaultWidget& widget)
    {
        return widget.m_store->isProtected();
    }
    static void setPublisher(ProjectVaultWidget& widget, std::function<bool(const QString&)> publisher)
    {
        widget.m_publishOverride = std::move(publisher);
    }
    static const QVector<CatalogRecord>& records(const ProjectVaultWidget& widget)
    {
        return widget.m_records;
    }
    // Saves metadata straight to the catalog (bypassing the dialog's checks) and shows the result.
    static void saveRecord(ProjectVaultWidget& widget, CatalogRecord record)
    {
        QString error;
        if (!widget.m_store->saveRecord(record, error)) {
            qFatal("Test record save failed: %s", qPrintable(error));
        }
        widget.m_records = widget.m_store->records();
        widget.showSelected();
    }
    // Whether the shared (Standard) vault still holds the record's entry.
    static bool sharedEntryExists(ProjectVaultWidget& widget, const CatalogRecord& record, const QString& password)
    {
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(password));
        return verifySharedEntry(widget.m_payloadDirectory, widget.m_store->sharedVault(), payloadForRecord(record).entryId, key);
    }
    static QString sharedValue(ProjectVaultWidget& widget, const CatalogRecord& record, const QString& password)
    {
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(password));
        return readSharedPassword(widget.m_payloadDirectory, widget.m_store->sharedVault(), payloadForRecord(record).entryId, key)
            .value_or(QString());
    }
};
} // namespace ProjectVault

namespace
{
// A visible button whose text or accessible name (icon-only buttons) matches, or nullptr.
QPushButton* findButton(QWidget& parent, const QString& text)
{
    for (auto* candidate : parent.findChildren<QPushButton*>()) {
        if (candidate->isVisible() && (candidate->text() == text || candidate->accessibleName() == text)) {
            return candidate;
        }
    }
    return nullptr;
}

QPushButton* button(QWidget& parent, const QString& text)
{
    auto* found = findButton(parent, text);
    if (!found) {
        qFatal("Visible button missing: %s", qPrintable(text));
    }
    return found;
}

QLineEdit* passwordField(QWidget& parent, const QString& name)
{
    for (auto* candidate : parent.findChildren<QLineEdit*>()) {
        if (candidate->isVisible() && candidate->accessibleName() == name) {
            return candidate;
        }
    }
    qFatal("Visible password field missing: %s", qPrintable(name));
    return nullptr;
}

QListWidget* credentials(QWidget& parent)
{
    for (auto* candidate : parent.findChildren<QListWidget*>()) {
        if (candidate->accessibleName() == QStringLiteral("Credentials")) {
            return candidate;
        }
    }
    qFatal("Credential list missing");
    return nullptr;
}

QString rowName(QListWidget* list, int row)
{
    return list->item(row)->data(Qt::AccessibleTextRole).toString();
}

QSet<QString> listedNames(QWidget& parent)
{
    QSet<QString> names;
    auto* list = credentials(parent);
    for (int row = 0; row < list->count(); ++row) {
        names.insert(rowName(list, row));
    }
    return names;
}

QString rowSubtitle(QListWidget* list, int row)
{
    auto* widget = list->itemWidget(list->item(row));
    auto* subtitle = widget ? widget->findChild<QLabel*>(QStringLiteral("itemSubtitle")) : nullptr;
    // The label may elide; its accessible name holds the full subtitle.
    return subtitle ? subtitle->accessibleName() : QString();
}

// A sidebar category entry (Overview, All items, API keys, Security audit ...) by its accessible name.
QPushButton* navEntry(QWidget& parent, const QString& name)
{
    for (auto* candidate : parent.findChildren<QPushButton*>()) {
        if (candidate->isVisible() && candidate->objectName() == QStringLiteral("navItem")
            && candidate->accessibleName() == name) {
            return candidate;
        }
    }
    qFatal("Sidebar entry missing: %s", qPrintable(name));
    return nullptr;
}

// A sidebar project or app entry: kind is "projectName" or "appName".
QPushButton* tagEntry(QWidget& parent, const char* kind, const QString& name)
{
    for (auto* candidate : parent.findChildren<QPushButton*>()) {
        if (candidate->isVisible() && candidate->objectName() == QStringLiteral("navSubItem")
            && candidate->property(kind).toString() == name) {
            return candidate;
        }
    }
    qFatal("Sidebar tag entry missing: %s", qPrintable(name));
    return nullptr;
}

int navCount(QPushButton* entry)
{
    auto* count = entry->findChild<QLabel*>(QStringLiteral("navCount"));
    if (!count) {
        qFatal("Sidebar entry has no count: %s", qPrintable(entry->accessibleName()));
    }
    return count->text().toInt();
}

QWidget* pane(QWidget& parent, const QString& objectName)
{
    auto* widget = parent.findChild<QWidget*>(objectName);
    if (!widget) {
        qFatal("Pane missing: %s", qPrintable(objectName));
    }
    return widget;
}

// The open add/edit dialog.
QDialog* recordDialog()
{
    auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
    if (!dialog || dialog->objectName() != QStringLiteral("recordDialog")) {
        qFatal("Record dialog did not open");
    }
    return dialog;
}

template <typename T> T* field(QWidget* dialog, const char* name)
{
    auto* widget = dialog->findChild<T*>(QString::fromLatin1(name));
    if (!widget) {
        qFatal("Record dialog field missing: %s", name);
    }
    return widget;
}

// Adds a project ("project") or app ("app") tag through the dialog's picker.
void addTag(QWidget* dialog, const char* kind, const QString& tag)
{
    const bool project = qstrcmp(kind, "project") == 0;
    field<QComboBox>(dialog, project ? "recordProjectInput" : "recordAppInput")->setEditText(tag);
    field<QPushButton>(dialog, project ? "recordProjectAdd" : "recordAppAdd")->click();
}

// The tags of one kind shown as chips, in order.
QStringList chips(QWidget* dialog, const char* kind)
{
    QStringList tags;
    for (auto* chip : dialog->findChildren<QPushButton*>(QStringLiteral("tagChip"))) {
        if (chip->property("tagKind").toString() == QString::fromLatin1(kind)) {
            tags.append(chip->property("tag").toString());
        }
    }
    return tags;
}

// The visible form error of the record dialog, or an empty string.
QString formError(QWidget* dialog)
{
    for (auto* candidate : dialog->findChildren<QLabel*>()) {
        if (candidate->accessibleName() == QStringLiteral("Form error")) {
            return candidate->isVisible() ? candidate->text() : QString();
        }
    }
    qFatal("Record dialog has no form error label");
    return {};
}

void saveDialog(QWidget* dialog)
{
    dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Save)->click();
}

// Fills the add dialog as a developer secret. tier: -1 keeps the default (Standard), 0 Standard, 1 Independent vault.
// A non-empty value is saved in the same dialog; the password prompt that follows is answered by answerStore().
void fillMetadata(const QString& name, const QString& type, const QString& environmentName, int tier,
                  const QString& projectName = QStringLiteral("New project"), const QString& variableName = {},
                  const QString& value = {})
{
    auto* dialog = recordDialog();
    button(*dialog, QStringLiteral("Developer secret"))->click();
    field<QLineEdit>(dialog, "recordName")->setText(name);
    if (!projectName.isEmpty()) {
        addTag(dialog, "project", projectName);
    }
    field<QLineEdit>(dialog, "recordService")->setText(QStringLiteral("New service"));
    auto* environment = field<QComboBox>(dialog, "recordEnvironment");
    auto* typeBox = field<QComboBox>(dialog, "recordType");
    auto* tierBox = field<QComboBox>(dialog, "recordTier");
    if (!environment->isEditable() || typeBox->accessibleName() != QStringLiteral("Type") || typeBox->findText(type) < 0) {
        qFatal("Missing metadata fields or type %s", qPrintable(type));
    }
    if (!environmentName.isEmpty()) {
        environment->setCurrentText(environmentName);
    }
    typeBox->setCurrentText(type);
    if (tier >= 0) {
        tierBox->setCurrentIndex(tier);
    }
    if (!variableName.isEmpty()) {
        field<QLineEdit>(dialog, "recordVariable")->setText(variableName);
    }
    field<QPlainTextEdit>(dialog, "recordNotes")->setPlainText(QStringLiteral("Synthetic note"));
    if (!value.isEmpty()) {
        field<QPlainTextEdit>(dialog, "recordValue")->setPlainText(value);
    }
    saveDialog(dialog);
}

// Polls from inside nested event loops (menus, dialogs) and runs action on the first match.
void whenShown(const std::function<QWidget*()>& find, const std::function<void(QWidget*)>& action)
{
    auto* poll = new QTimer();
    poll->setInterval(5);
    QObject::connect(poll, &QTimer::timeout, [poll, find, action] {
        if (auto* widget = find()) {
            poll->stop();
            poll->deleteLater();
            action(widget);
        }
    });
    poll->start();
}

std::function<QWidget*()> modal(const QString& title)
{
    return [title]() -> QWidget* {
        auto* widget = QApplication::activeModalWidget();
        return widget && widget->isVisible() && widget->windowTitle() == title ? widget : nullptr;
    };
}

bool isStorePrompt(QWidget* widget)
{
    return widget && widget->isVisible()
           && (widget->windowTitle() == QStringLiteral("Store credential value")
               || widget->windowTitle() == QStringLiteral("Replace credential value"));
}

// Answers the password prompt that follows saving a value: one catalog password (Standard), or a password and
// its confirmation (new Independent vault).
void answerStore(const QStringList& passwords)
{
    whenShown(
        [] {
            auto* widget = QApplication::activeModalWidget();
            return isStorePrompt(widget) ? widget : nullptr;
        },
        [passwords](QWidget* dialog) {
            QList<QLineEdit*> inputs;
            for (auto* input : dialog->findChildren<QLineEdit*>()) {
                if (input->isVisible()) {
                    inputs.append(input);
                }
            }
            if (inputs.size() != passwords.size()) {
                qFatal("Store prompt has %d password fields, expected %d", int(inputs.size()), int(passwords.size()));
            }
            if (dialog->findChild<QPlainTextEdit*>()) {
                qFatal("Store prompt still asks for the value");
            }
            for (int i = 0; i < inputs.size(); ++i) {
                inputs[i]->setText(passwords[i]);
            }
            dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Save)->click();
        });
}

// Opens Settings > Automatic backups from the sidebar, then hands the resulting window to action.
void openAutomaticBackups(QWidget& window, const std::function<void(QWidget*)>& action)
{
    button(window, QStringLiteral("Settings"))->click();
    whenShown(modal(QStringLiteral("Automatic backups")), action);
    button(window, QStringLiteral("Automatic backups"))->click();
}

// A visible label with exactly this text, or nullptr.
QLabel* labelWithText(QWidget& parent, const QString& text)
{
    for (auto* candidate : parent.findChildren<QLabel*>()) {
        if (candidate->isVisible() && candidate->text() == text) {
            return candidate;
        }
    }
    return nullptr;
}

// Visible labels with this object name, in layout (top to bottom) order.
QStringList labelTexts(QWidget& parent, const QString& objectName)
{
    QVector<QLabel*> found;
    for (auto* candidate : parent.findChildren<QLabel*>(objectName)) {
        if (candidate->isVisible()) {
            found.append(candidate);
        }
    }
    std::sort(found.begin(), found.end(), [](QLabel* a, QLabel* b) {
        return a->mapTo(a->window(), QPoint()).y() < b->mapTo(b->window(), QPoint()).y();
    });
    QStringList texts;
    for (auto* label : found) {
        texts.append(label->text());
    }
    return texts;
}

QString dateText(const QDate& date)
{
    return QLocale::c().toString(date, QStringLiteral("MMM d, yyyy"));
}

// ---- Overview page ----

QString overviewCardValue(QWidget& page, const QString& title)
{
    for (auto* card : page.findChildren<QFrame*>(QStringLiteral("metricCard"))) {
        if (card->accessibleName() == title) {
            auto* value = card->findChild<QLabel*>(QStringLiteral("metricValue"));
            return value ? value->text() : QString();
        }
    }
    qFatal("Overview card missing: %s", qPrintable(title));
    return {};
}

QString overviewCardDetail(QWidget& page, const QString& title)
{
    for (auto* card : page.findChildren<QFrame*>(QStringLiteral("metricCard"))) {
        if (card->accessibleName() == title) {
            auto* detail = card->findChild<QLabel*>(QStringLiteral("metricDetail"));
            return detail ? detail->text() : QString();
        }
    }
    return {};
}

// Rows of the "due" or "recent" section as "name|detail", in order.
QStringList overviewRows(QWidget& page, const char* kind)
{
    QStringList rows;
    for (auto* section : page.findChildren<QFrame*>(QStringLiteral("overviewSection"))) {
        if (section->property("kind").toString() != QString::fromLatin1(kind)) {
            continue;
        }
        for (auto* row : section->findChildren<QPushButton*>(QStringLiteral("overviewRow"))) {
            const auto* name = row->findChild<QLabel*>(QStringLiteral("overviewRowName"));
            const auto* detail = row->findChild<QLabel*>(QStringLiteral("overviewRowDetail"));
            rows.append(name->accessibleName() + QLatin1Char('|') + detail->text());
        }
    }
    return rows;
}

QString overviewSectionText(QWidget& page, const char* kind)
{
    for (auto* section : page.findChildren<QFrame*>(QStringLiteral("overviewSection"))) {
        if (section->property("kind").toString() == QString::fromLatin1(kind)) {
            QStringList texts;
            for (auto* label : section->findChildren<QLabel*>(QStringLiteral("overviewEmptyRow"))) {
                texts.append(label->text());
            }
            return texts.join(QLatin1Char(' '));
        }
    }
    return {};
}

QPushButton* overviewTile(QWidget& page, const QString& name)
{
    for (auto* tile : page.findChildren<QPushButton*>(QStringLiteral("categoryTile"))) {
        if (tile->accessibleName() == name) {
            return tile;
        }
    }
    qFatal("Overview tile missing: %s", qPrintable(name));
    return nullptr;
}

bool anyLabelContains(QWidget& page, const QString& text)
{
    for (auto* label : page.findChildren<QLabel*>()) {
        if (label->text().contains(text) || label->accessibleName().contains(text)) {
            return true;
        }
    }
    for (auto* row : page.findChildren<QPushButton*>()) {
        if (row->accessibleName().contains(text)) {
            return true;
        }
    }
    return false;
}

// ---- Security audit page ----

struct AuditRow
{
    QString kind;
    QString name;
    QString detail;
    QString action;
};

QVector<AuditRow> auditRows(QWidget& page)
{
    QVector<QFrame*> frames;
    for (auto* frame : page.findChildren<QFrame*>(QStringLiteral("auditRow"))) {
        if (frame->isVisible()) {
            frames.append(frame);
        }
    }
    std::sort(frames.begin(), frames.end(), [](QFrame* a, QFrame* b) {
        return a->mapTo(a->window(), QPoint()).y() < b->mapTo(b->window(), QPoint()).y();
    });
    QVector<AuditRow> rows;
    for (auto* frame : frames) {
        rows.append({frame->property("kind").toString(),
                     frame->findChild<QPushButton*>(QStringLiteral("auditRowName"))->accessibleName(),
                     frame->findChild<QLabel*>(QStringLiteral("auditRowDetail"))->accessibleName(),
                     frame->findChild<QPushButton*>(QStringLiteral("auditAction"))->text()});
    }
    return rows;
}

QPushButton* auditTab(QWidget& page, const QString& name)
{
    for (auto* tab : page.findChildren<QPushButton*>(QStringLiteral("auditTab"))) {
        if (tab->isVisible() && tab->accessibleName() == name) {
            return tab;
        }
    }
    qFatal("Audit tab missing: %s", qPrintable(name));
    return nullptr;
}

// The visible row control ("auditRowName" or "auditAction") of the named record and finding kind.
QPushButton* auditRowControl(QWidget& page, const QString& name, const QString& kind, const char* control)
{
    for (auto* frame : page.findChildren<QFrame*>(QStringLiteral("auditRow"))) {
        if (frame->isVisible() && frame->property("kind").toString() == kind
            && frame->findChild<QPushButton*>(QStringLiteral("auditRowName"))->accessibleName() == name) {
            return frame->findChild<QPushButton*>(QString::fromLatin1(control));
        }
    }
    qFatal("Audit row missing: %s (%s)", qPrintable(name), qPrintable(kind));
    return nullptr;
}

// Every text a user or assistive technology can reach in the widget tree.
bool widgetTreeContains(QWidget& root, const QString& text)
{
    for (auto* widget : root.findChildren<QWidget*>()) {
        QStringList texts{widget->accessibleName(), widget->accessibleDescription(), widget->toolTip()};
        if (auto* label = qobject_cast<QLabel*>(widget)) {
            texts.append(label->text());
        } else if (auto* pushButton = qobject_cast<QPushButton*>(widget)) {
            texts.append(pushButton->text());
        } else if (auto* edit = qobject_cast<QLineEdit*>(widget)) {
            texts.append(edit->text());
        } else if (auto* plain = qobject_cast<QPlainTextEdit*>(widget)) {
            texts.append(plain->toPlainText());
        }
        for (const auto& candidate : texts) {
            if (candidate.contains(text)) {
                return true;
            }
        }
    }
    return false;
}

void testAuditPage()
{
    using ProjectVault::AuditPage;
    using ProjectVault::CatalogRecord;
    using ProjectVault::FindingKind;
    const auto today = QDate::currentDate();
    const auto secret = [&today](const QString& name, int interval, int rotatedAgo) {
        CatalogRecord record;
        record.id = QUuid::createUuid();
        record.name = name;
        record.type = QStringLiteral("API key");
        record.projects = {QStringLiteral("Audit project")};
        record.rotationDays = interval;
        record.rotated = today.addDays(-rotatedAgo).toString(Qt::ISODate);
        return record;
    };
    const auto account = [](const QString& name) {
        CatalogRecord record;
        record.id = QUuid::createUuid();
        record.name = name;
        record.type = QStringLiteral("Password");
        record.isAccount = true;
        record.hasPayload = true;
        record.payloadShared = true;
        return record;
    };
    const auto overdue = secret(QStringLiteral("Overdue key"), 30, 40);
    const auto soon = secret(QStringLiteral("Soon key"), 30, 25);
    const auto clean = secret(QStringLiteral("Clean key"), 0, 1);
    const auto alpha = account(QStringLiteral("Account alpha"));
    const auto beta = account(QStringLiteral("Account beta"));
    const QVector<CatalogRecord> records{overdue, soon, clean, alpha, beta};
    const auto unchecked = ProjectVault::auditRecords(records, today);
    const auto checked = ProjectVault::auditRecords(records, today, {{alpha.id, beta.id}});

    AuditPage page;
    page.resize(1100, 900);
    page.show();
    QApplication::processEvents();
    if (!page.findChildren<QDateEdit*>().isEmpty()) {
        qFatal("The audit page contains a date picker");
    }

    // Before a run: "Run audit to check", no Reused count, and the Reused tab explains why it is empty.
    page.refresh(records, unchecked, false);
    QApplication::processEvents();
    if (overviewCardValue(page, QStringLiteral("Reused passwords")) != QStringLiteral("Run audit to check")
        || auditTab(page, QStringLiteral("Reused passwords"))->property("count").toInt() != -1
        || overviewCardValue(page, QStringLiteral("Health score"))
               != QStringLiteral("%1%").arg(ProjectVault::healthScore(records, unchecked))) {
        qFatal("Audit page before a run: wrong cards or tab count");
    }
    auditTab(page, QStringLiteral("Reused passwords"))->click();
    QApplication::processEvents();
    if (!auditRows(page).isEmpty() || !anyLabelContains(page, QStringLiteral("Run audit to compare"))) {
        qFatal("Unchecked Reused tab should be empty and say Run audit");
    }

    // After a run: tab counts match the engine; each tab lists only its kinds.
    page.setTab(AuditPage::Tab::All);
    page.refresh(records, checked, true);
    QApplication::processEvents();
    const auto count = [&checked](std::initializer_list<FindingKind> kinds) {
        return static_cast<int>(std::count_if(checked.cbegin(), checked.cend(), [kinds](const ProjectVault::Finding& f) {
            return std::find(kinds.begin(), kinds.end(), f.kind) != kinds.end();
        }));
    };
    const QVector<std::pair<QString, int>> expectedTabs{
        {QStringLiteral("All"), static_cast<int>(checked.size())},
        {QStringLiteral("Rotation"), count({FindingKind::RotationOverdue, FindingKind::RotationSoon})},
        {QStringLiteral("Reused passwords"), count({FindingKind::Reused})},
        {QStringLiteral("No 2FA"), count({FindingKind::NoTwoFactor})}};
    for (const auto& [name, expected] : expectedTabs) {
        auto* tab = auditTab(page, name);
        if (tab->property("count").toInt() != expected || tab->text() != QStringLiteral("%1 (%2)").arg(name).arg(expected)) {
            qFatal("Tab %s shows %s, engine says %d", qPrintable(name), qPrintable(tab->text()), expected);
        }
        tab->click();
        QApplication::processEvents();
        const auto rows = auditRows(page);
        if (rows.size() != expected) {
            qFatal("Tab %s lists %d rows, expected %d", qPrintable(name), int(rows.size()), expected);
        }
        for (const auto& row : rows) {
            const bool fits = name == QStringLiteral("All")
                              || (name == QStringLiteral("Rotation") && (row.kind == QStringLiteral("overdue") || row.kind == QStringLiteral("soon")))
                              || (name == QStringLiteral("Reused passwords") && row.kind == QStringLiteral("reused"))
                              || (name == QStringLiteral("No 2FA") && row.kind == QStringLiteral("noTwoFactor"));
            if (!fits) {
                qFatal("Tab %s lists a %s finding", qPrintable(name), qPrintable(row.kind));
            }
        }
    }
    if (expectedTabs[0].second != 6 || overviewCardValue(page, QStringLiteral("Reused passwords")) != QStringLiteral("2")
        || overviewCardDetail(page, QStringLiteral("Reused passwords")) != QStringLiteral("2 accounts share a password")
        || overviewCardValue(page, QStringLiteral("Needs attention")) != QStringLiteral("4")
        || overviewCardDetail(page, QStringLiteral("Needs attention")) != QStringLiteral("Findings across 4 items")
        || overviewCardValue(page, QStringLiteral("Health score")) != QStringLiteral("20%")) {
        qFatal("Audit cards after a run do not match the engine");
    }

    // Rows: what is wrong, and one action per kind; most urgent first.
    auditTab(page, QStringLiteral("All"))->click();
    QApplication::processEvents();
    const auto rows = auditRows(page);
    const QVector<AuditRow> expectedRows{
        {QStringLiteral("overdue"), overdue.name, QStringLiteral("Overdue by 10 days"), QStringLiteral("Rotate key")},
        {QStringLiteral("reused"), alpha.name, QStringLiteral("Same password as Account beta"), QStringLiteral("Generate unique")},
        {QStringLiteral("reused"), beta.name, QStringLiteral("Same password as Account alpha"), QStringLiteral("Generate unique")},
        {QStringLiteral("noTwoFactor"), alpha.name, QStringLiteral("No 2FA"), QStringLiteral("Add 2FA")},
        {QStringLiteral("noTwoFactor"), beta.name, QStringLiteral("No 2FA"), QStringLiteral("Add 2FA")},
        {QStringLiteral("soon"), soon.name, QStringLiteral("Due in 5 days"), QStringLiteral("Rotate key")}};
    for (int i = 0; i < expectedRows.size(); ++i) {
        const auto& got = rows.value(i);
        const auto& want = expectedRows[i];
        if (got.kind != want.kind || got.name != want.name || got.detail != want.detail || got.action != want.action) {
            qFatal("Audit row %d: %s|%s|%s|%s", i, qPrintable(got.kind), qPrintable(got.name), qPrintable(got.detail),
                   qPrintable(got.action));
        }
    }

    // Each button emits its own signal with the record id; the name opens the record.
    QVector<std::pair<QString, QUuid>> emitted;
    QObject::connect(&page, &AuditPage::rotate, [&emitted](const QUuid& id) { emitted.append({QStringLiteral("rotate"), id}); });
    QObject::connect(&page, &AuditPage::generateUnique,
                     [&emitted](const QUuid& id) { emitted.append({QStringLiteral("generate"), id}); });
    QObject::connect(&page, &AuditPage::addTwoFactor, [&emitted](const QUuid& id) { emitted.append({QStringLiteral("2fa"), id}); });
    QObject::connect(&page, &AuditPage::openRecord, [&emitted](const QUuid& id) { emitted.append({QStringLiteral("open"), id}); });
    bool runEmitted = false;
    QObject::connect(&page, &AuditPage::runRequested, [&runEmitted] { runEmitted = true; });
    auditRowControl(page, overdue.name, QStringLiteral("overdue"), "auditAction")->click();
    auditRowControl(page, soon.name, QStringLiteral("soon"), "auditAction")->click();
    auditRowControl(page, alpha.name, QStringLiteral("reused"), "auditAction")->click();
    auditRowControl(page, beta.name, QStringLiteral("noTwoFactor"), "auditAction")->click();
    auditRowControl(page, alpha.name, QStringLiteral("noTwoFactor"), "auditRowName")->click();
    button(page, QStringLiteral("Run audit"))->click();
    const QVector<std::pair<QString, QUuid>> expectedSignals{{QStringLiteral("rotate"), overdue.id},
                                                             {QStringLiteral("rotate"), soon.id},
                                                             {QStringLiteral("generate"), alpha.id},
                                                             {QStringLiteral("2fa"), beta.id},
                                                             {QStringLiteral("open"), alpha.id}};
    if (emitted != expectedSignals || !runEmitted) {
        qFatal("Audit buttons emitted the wrong signals (%d)", int(emitted.size()));
    }

    // A long name elides; the accessible name keeps it.
    auto longAccount = account(QStringLiteral("L").repeated(300));
    page.refresh({longAccount}, ProjectVault::auditRecords({longAccount}, today), true);
    QApplication::processEvents();
    auto* longName = page.findChild<QLabel*>(QStringLiteral("auditRowNameText"));
    if (!longName || longName->text() == longName->accessibleName() || page.width() > 1100) {
        qFatal("A long record name did not elide on the audit page");
    }

    // Clear (lock) drops every name.
    page.refresh(records, checked, true);
    page.clear();
    QApplication::processEvents();
    for (const auto& record : records) {
        if (anyLabelContains(page, record.name)) {
            qFatal("Clearing the audit page left a record name: %s", qPrintable(record.name));
        }
    }
    if (overviewCardValue(page, QStringLiteral("Reused passwords")) != QStringLiteral("Run audit to check")) {
        qFatal("Clearing the audit page kept reuse results");
    }
}

void testOverviewPage()
{
    using ProjectVault::CatalogRecord;
    const auto today = QDate::currentDate();
    const auto iso = [&today](int offset) { return today.addDays(offset).toString(Qt::ISODate); };
    const auto secret = [&iso](const QString& name, int days, int rotatedAgo, int updatedAgo) {
        CatalogRecord record;
        record.id = QUuid::createUuid();
        record.name = name;
        record.type = QStringLiteral("API key");
        record.rotationDays = days;
        record.rotated = iso(-rotatedAgo);
        record.updated = iso(-updatedAgo);
        return record;
    };
    const auto account = [&iso](const QString& name, int updatedAgo) {
        CatalogRecord record;
        record.id = QUuid::createUuid();
        record.name = name;
        record.type = QStringLiteral("Password");
        record.isAccount = true;
        record.updated = iso(-updatedAgo);
        return record;
    };
    QVector<CatalogRecord> records;
    records.append(account(QStringLiteral("Alpha login"), 1));
    records.append(account(QStringLiteral("Beta login"), 9));
    CatalogRecord seed;
    seed.id = QUuid::createUuid();
    seed.name = QStringLiteral("Alpha 2FA seed");
    seed.type = QStringLiteral("OTP seed");
    seed.linkedId = records[0].id;
    seed.hasPayload = true;
    seed.updated = iso(-8);
    records.append(seed);
    records.append(secret(QStringLiteral("Key later"), 90, 10, 4));
    records.append(secret(QStringLiteral("Key overdue"), 30, 40, 2));
    records.append(secret(QStringLiteral("Key soon"), 30, 25, 3));
    records.append(secret(QStringLiteral("Key mid"), 60, 30, 5));
    records.append(secret(QStringLiteral("Key far"), 365, 1, 6));
    records.append(secret(QStringLiteral("Key farthest"), 730, 0, 7));
    records.append(secret(QStringLiteral("Overdue most"), 7, 20, 10));

    const auto counts = ProjectVault::countRecords(records);
    const auto findings = ProjectVault::auditRecords(records, today);
    ProjectVault::OverviewPage page;
    QVector<ProjectVault::NavSelection> navigations;
    QVector<QUuid> opened;
    int newSecrets = 0;
    QObject::connect(&page, &ProjectVault::OverviewPage::navigate,
                     [&navigations](const ProjectVault::NavSelection& selection) { navigations.append(selection); });
    QObject::connect(&page, &ProjectVault::OverviewPage::openRecord, [&opened](const QUuid& id) { opened.append(id); });
    QObject::connect(&page, &ProjectVault::OverviewPage::newSecretRequested, [&newSecrets] { ++newSecrets; });
    page.resize(1000, 800);
    page.show();
    page.refresh(records, counts, findings);
    QApplication::processEvents();

    // Four findings (no 2FA on Beta; overdue x2; due soon) on 4 of 10 records.
    if (findings.size() != 4 || overviewCardValue(page, QStringLiteral("Health score")) != QStringLiteral("60%")
        || overviewCardValue(page, QStringLiteral("Needs attention")) != QStringLiteral("4")
        || !overviewCardDetail(page, QStringLiteral("Needs attention")).contains(QStringLiteral("4 items"))
        || overviewCardValue(page, QStringLiteral("Accounts with 2FA")) != QStringLiteral("1 / 2 accounts with 2FA")) {
        qFatal("Overview cards wrong: %s / %s / %s", qPrintable(overviewCardValue(page, QStringLiteral("Health score"))),
               qPrintable(overviewCardValue(page, QStringLiteral("Needs attention"))),
               qPrintable(overviewCardValue(page, QStringLiteral("Accounts with 2FA"))));
    }

    // Next five rotations, overdue first; the sixth and seventh are left out; accounts never appear.
    const QStringList expectedDue{QStringLiteral("Overdue most|Overdue by 13 days"), QStringLiteral("Key overdue|Overdue by 10 days"),
                                  QStringLiteral("Key soon|Due in 5 days"), QStringLiteral("Key mid|Due in 30 days"),
                                  QStringLiteral("Key later|Due in 80 days")};
    if (overviewRows(page, "due") != expectedDue) {
        qFatal("Due for rotation wrong: %s", qPrintable(overviewRows(page, "due").join(QStringLiteral(" ; "))));
    }

    // Last five changes, newest first.
    const QStringList expectedRecent{QStringLiteral("Alpha login|Updated ") + iso(-1), QStringLiteral("Key overdue|Updated ") + iso(-2),
                                     QStringLiteral("Key soon|Updated ") + iso(-3), QStringLiteral("Key later|Updated ") + iso(-4),
                                     QStringLiteral("Key mid|Updated ") + iso(-5)};
    if (overviewRows(page, "recent") != expectedRecent) {
        qFatal("Recently changed wrong: %s", qPrintable(overviewRows(page, "recent").join(QStringLiteral(" ; "))));
    }

    // Category tiles carry the sidebar names and counts, and navigate on click.
    for (const auto& name : {QStringLiteral("Logins"), QStringLiteral("API keys"), QStringLiteral("SSH & certs"),
                             QStringLiteral("Env bundles"), QStringLiteral("Recovery codes"), QStringLiteral("Secure notes")}) {
        overviewTile(page, name);
    }
    if (overviewTile(page, QStringLiteral("API keys"))->findChild<QLabel*>(QStringLiteral("tileCount"))->text()
        != QString::number(counts.categories.value(ProjectVault::Category::ApiKeys))) {
        qFatal("Tile count differs from the sidebar count");
    }
    overviewTile(page, QStringLiteral("API keys"))->click();
    if (navigations.size() != 1 || navigations[0].page != ProjectVault::Page::List
        || navigations[0].category != ProjectVault::Category::ApiKeys) {
        qFatal("Clicking a tile did not navigate to its category");
    }

    // Rows open their record.
    for (auto* section : page.findChildren<QFrame*>(QStringLiteral("overviewSection"))) {
        if (section->property("kind").toString() == QStringLiteral("due")) {
            section->findChildren<QPushButton*>(QStringLiteral("overviewRow")).first()->click();
        }
    }
    if (opened.size() != 1 || opened[0] != records[9].id) {
        qFatal("Clicking a due row did not open its record");
    }

    // Empty sections say so instead of disappearing.
    page.refresh({records[0], records[1]}, ProjectVault::countRecords({records[0], records[1]}), {});
    QApplication::processEvents();
    if (overviewSectionText(page, "due") != QStringLiteral("Nothing due")
        || overviewCardValue(page, QStringLiteral("Health score")) != QStringLiteral("100%")) {
        qFatal("Empty due section or clean score wrong");
    }
    // No accounts: no ratio.
    page.refresh({records[3]}, ProjectVault::countRecords({records[3]}), {});
    if (overviewCardValue(page, QStringLiteral("Accounts with 2FA")) != QStringLiteral("No accounts yet")) {
        qFatal("No accounts should read 'No accounts yet'");
    }

    // A very long name elides to its row and keeps the full text for assistive technology.
    auto longRecord = secret(QString(240, QLatin1Char('N')), 30, 40, 0);
    page.refresh({longRecord}, ProjectVault::countRecords({longRecord}), ProjectVault::auditRecords({longRecord}, today));
    page.resize(900, 700);
    QApplication::processEvents();
    bool elided = false;
    for (auto* name : page.findChildren<QLabel*>(QStringLiteral("overviewRowName"))) {
        elided = elided || (name->text() != name->accessibleName() && name->accessibleName() == longRecord.name
                            && name->text().endsWith(QChar(0x2026)) && name->width() < page.width());
    }
    if (!elided) {
        qFatal("A long record name was not elided");
    }

    // Empty vault: one friendly prompt with one New secret button, no metric clutter.
    page.refresh({}, {}, {});
    QApplication::processEvents();
    int prompts = 0;
    for (auto* candidate : page.findChildren<QPushButton*>()) {
        prompts += candidate->isVisible() && candidate->text() == QStringLiteral("New secret") ? 1 : 0;
    }
    if (prompts != 1 || !page.findChildren<QFrame*>(QStringLiteral("metricCard")).isEmpty()
        || !page.findChildren<QPushButton*>(QStringLiteral("categoryTile")).isEmpty()) {
        qFatal("Empty vault should show one New secret prompt and no metrics");
    }
    button(page, QStringLiteral("New secret"))->click();
    if (newSecrets != 1) {
        qFatal("New secret prompt did not request a new secret");
    }

    // A legacy record with only a past `due` date (no interval) is listed as overdue, in step with the audit.
    {
        CatalogRecord legacy = secret(QStringLiteral("Legacy due"), 0, 0, 1);
        legacy.rotated.clear();
        legacy.due = iso(-3);
        CatalogRecord today0 = secret(QStringLiteral("Due today key"), 30, 30, 2);
        CatalogRecord future = secret(QStringLiteral("Future rotated"), 30, -10, 3);
        const QVector<CatalogRecord> set{legacy, today0, future};
        const auto setFindings = ProjectVault::auditRecords(set, today);
        page.refresh(set, ProjectVault::countRecords(set), setFindings);
        QApplication::processEvents();
        const QStringList expected{QStringLiteral("Legacy due|Overdue by 3 days"), QStringLiteral("Due today key|Due today"),
                                   QStringLiteral("Future rotated|Due in 40 days")};
        if (overviewRows(page, "due") != expected) {
            qFatal("Legacy/today/future due rows wrong: %s", qPrintable(overviewRows(page, "due").join(QStringLiteral(" ; "))));
        }
        int overdue = 0;
        for (const auto& finding : setFindings) {
            overdue += finding.kind == ProjectVault::FindingKind::RotationOverdue ? 1 : 0;
        }
        if (overdue != 2) {
            qFatal("The audit and the due list disagree about overdue records (%d)", overdue);
        }

        // One record with two findings counts once.
        const QVector<ProjectVault::Finding> two{{legacy.id, ProjectVault::FindingKind::RotationOverdue, 3},
                                                 {legacy.id, ProjectVault::FindingKind::Reused, 0}};
        page.refresh({legacy}, ProjectVault::countRecords({legacy}), two);
        if (overviewCardValue(page, QStringLiteral("Needs attention")) != QStringLiteral("1")
            || overviewCardDetail(page, QStringLiteral("Needs attention")) != QStringLiteral("Findings across 1 item")) {
            qFatal("Needs attention should count flagged records, not findings");
        }

        // An orphan OTP seed is not 2FA coverage and is not a due or recent entry.
        CatalogRecord loginAccount = account(QStringLiteral("Solo login"), 0);
        CatalogRecord orphan;
        orphan.id = QUuid::createUuid();
        orphan.name = QStringLiteral("Orphan seed");
        orphan.type = QStringLiteral("OTP seed");
        orphan.linkedId = QUuid::createUuid();
        orphan.updated = iso(0);
        orphan.due = iso(-1);
        const QVector<CatalogRecord> seeds{loginAccount, orphan};
        page.refresh(seeds, ProjectVault::countRecords(seeds), ProjectVault::auditRecords(seeds, today));
        QApplication::processEvents();
        if (overviewCardValue(page, QStringLiteral("Accounts with 2FA")) != QStringLiteral("0 / 1 accounts with 2FA")
            || anyLabelContains(page, QStringLiteral("Orphan seed"))) {
            qFatal("An orphan OTP seed was counted or listed");
        }

        // A linked seed record without a stored value is not 2FA: not counted, and the account keeps No 2FA.
        CatalogRecord emptySeed = orphan;
        emptySeed.name = QStringLiteral("Empty seed");
        emptySeed.linkedId = loginAccount.id;
        emptySeed.hasPayload = false;
        const QVector<CatalogRecord> emptySeeds{loginAccount, emptySeed};
        const auto emptyFindings = ProjectVault::auditRecords(emptySeeds, today);
        page.refresh(emptySeeds, ProjectVault::countRecords(emptySeeds), emptyFindings);
        QApplication::processEvents();
        const bool noTwoFactor = std::any_of(emptyFindings.cbegin(), emptyFindings.cend(), [&](const ProjectVault::Finding& f) {
            return f.record == loginAccount.id && f.kind == ProjectVault::FindingKind::NoTwoFactor;
        });
        if (overviewCardValue(page, QStringLiteral("Accounts with 2FA")) != QStringLiteral("0 / 1 accounts with 2FA") || !noTwoFactor) {
            qFatal("A linked seed with no stored value counted as 2FA");
        }
    }

    // clear() drops every record name.
    page.refresh(records, counts, findings);
    page.clear();
    QApplication::processEvents();
    if (anyLabelContains(page, QStringLiteral("Alpha login")) || anyLabelContains(page, QStringLiteral("Key overdue"))) {
        qFatal("clear() left record names on the page");
    }
}

void testInspectorLayouts()
{
    const auto today = QDate::currentDate();
    ProjectVault::InspectorPane pane;
    pane.setSampleMode(true);
    pane.resize(560, 820);
    pane.show();
    QApplication::processEvents();

    ProjectVault::CatalogRecord record;
    record.id = QUuid::createUuid();
    record.name = QStringLiteral("Synthetic API key");
    record.type = QStringLiteral("API key");
    record.environment = QStringLiteral("Production");
    record.variable = QStringLiteral("SYNTHETIC_API_KEY");
    record.hasPayload = true;
    record.rotationDays = 90;
    // `rotated` and the newest history entry differ: the header age and Next due both follow `rotated`.
    record.history = {today.addDays(-30).toString(Qt::ISODate), today.addDays(-102).toString(Qt::ISODate)};
    record.rotated = today.addDays(-12).toString(Qt::ISODate);
    pane.showRecord(record, {});
    QApplication::processEvents();

    // Header: environment pill and the age of the last rotation.
    if (!labelWithText(pane, QStringLiteral("Production")) || !labelWithText(pane, QStringLiteral("Rotated 12 days ago"))) {
        qFatal("Inspector header lacks the environment pill or the rotation age");
    }
    // Rotation policy card and "Copy as .env" with a variable name.
    const auto due = ProjectVault::nextDue(record);
    if (!labelWithText(pane, QStringLiteral("Every 90 days \u00B7 Next due %1").arg(dateText(due)))) {
        qFatal("Rotation policy card text is wrong");
    }
    if (!findButton(pane, QStringLiteral("Copy as .env"))) {
        qFatal("Copy as .env missing for a record with a variable name");
    }
    int envRequests = 0;
    QObject::connect(&pane, &ProjectVault::InspectorPane::copyEnvRequested, [&envRequests] { ++envRequests; });
    button(pane, QStringLiteral("Copy as .env"))->click();
    if (envRequests != 1) {
        qFatal("Copy as .env did not emit copyEnvRequested");
    }

    // Rotation history tab: newest first.
    pane.showRotationTab();
    QApplication::processEvents();
    const auto rows = labelTexts(pane, QStringLiteral("historyRow"));
    if (rows != QStringList{dateText(today.addDays(-30)), dateText(today.addDays(-102))}) {
        qFatal("Rotation history rows are wrong: %s", qPrintable(rows.join(QLatin1Char('|'))));
    }

    // Without `rotated`, the newest history entry drives both the age and Next due.
    ProjectVault::CatalogRecord fallback = record;
    fallback.rotated.clear();
    fallback.rotationDays = 1;
    fallback.history = {today.addDays(-1).toString(Qt::ISODate)};
    pane.showRecord(fallback, {});
    QApplication::processEvents();
    if (!labelWithText(pane, QStringLiteral("Rotated 1 day ago"))
        || !labelWithText(pane, QStringLiteral("Every day \u00B7 Next due %1").arg(dateText(today)))) {
        qFatal("History fallback or the one-day policy text is wrong");
    }
    // A future rotation date is "scheduled", never "Rotated today".
    ProjectVault::CatalogRecord future = record;
    future.rotated = today.addDays(5).toString(Qt::ISODate);
    pane.showRecord(future, {});
    QApplication::processEvents();
    if (!labelWithText(pane, QStringLiteral("Rotation scheduled")) || labelWithText(pane, QStringLiteral("Rotated today"))) {
        qFatal("A future rotation date should read Rotation scheduled");
    }
    // Copy as .env needs a valid variable name and a single-value type.
    for (const auto& bad : {QStringLiteral("HAS SPACE"), QStringLiteral("A=B"), QStringLiteral("X=1\nEVIL")}) {
        ProjectVault::CatalogRecord invalid = record;
        invalid.variable = bad;
        pane.showRecord(invalid, {});
        QApplication::processEvents();
        if (findButton(pane, QStringLiteral("Copy as .env"))) {
            qFatal("Copy as .env shown for an invalid variable name");
        }
    }
    for (const auto* type : {"Env file", "Config (JSON)", "OTP seed"}) {
        ProjectVault::CatalogRecord multi = record;
        multi.type = QString::fromLatin1(type);
        pane.showRecord(multi, {});
        QApplication::processEvents();
        if (findButton(pane, QStringLiteral("Copy as .env"))) {
            qFatal("Copy as .env shown for %s", type);
        }
    }
    // Emptying the pane clears the spec cards too.
    pane.showEmpty();
    for (auto* candidate : pane.findChildren<QLabel*>()) {
        if (candidate->objectName() == QStringLiteral("specValue") && !candidate->text().isEmpty()) {
            qFatal("showEmpty left spec card text behind");
        }
    }

    // No interval, no variable, no history.
    ProjectVault::CatalogRecord plain;
    plain.id = QUuid::createUuid();
    plain.name = QStringLiteral("Synthetic login");
    plain.type = QStringLiteral("Password");
    pane.showRecord(plain, {});
    QApplication::processEvents();
    if (!labelWithText(pane, QStringLiteral("No rotation")) || !labelWithText(pane, QStringLiteral("Never rotated"))) {
        qFatal("Inspector should read No rotation and Never rotated for a plain record");
    }
    if (findButton(pane, QStringLiteral("Copy as .env"))) {
        qFatal("Copy as .env shown without a variable name");
    }
    pane.showRotationTab();
    QApplication::processEvents();
    if (!labelWithText(pane, QStringLiteral("No rotations recorded yet"))) {
        qFatal("Empty rotation history message missing");
    }

    // SSH record: spec cards for Algorithm and File name.
    ProjectVault::CatalogRecord ssh;
    ssh.id = QUuid::createUuid();
    ssh.name = QStringLiteral("Synthetic deploy key");
    ssh.type = QStringLiteral("SSH private key");
    ssh.algorithm = QStringLiteral("Ed25519");
    ssh.protection = QStringLiteral("Independent vault");
    ssh.hasPayload = true;
    pane.showRecord(ssh, {});
    QApplication::processEvents();
    if (!labelWithText(pane, QStringLiteral("Algorithm")) || !labelWithText(pane, QStringLiteral("Ed25519"))
        || !labelWithText(pane, QStringLiteral("File name")) || !findButton(pane, QStringLiteral("Reveal"))) {
        qFatal("SSH record lacks its Algorithm or File name card, or the Reveal key button");
    }
}

void testRecordDialog()
{
    using ProjectVault::Category;
    using ProjectVault::NavSelection;
    int line = 0;
    if (ProjectVault::validateJson(QStringLiteral("{\n\"a\":,\n}"), line) || line != 2) {
        qFatal("validateJson should fail on line 2, got %d", line);
    }
    if (!ProjectVault::validateJson(QStringLiteral("{\"a\": [1, 2]}"), line)) {
        qFatal("validateJson rejected valid JSON");
    }

    // A value save sets `rotated` and puts the date first in `history` (newest first, at most 20).
    {
        ProjectVault::CatalogRecord record;
        record.history = {QStringLiteral("2026-01-01")};
        ProjectVault::markRotated(record, QDate(2026, 12, 18));
        if (record.rotated != QStringLiteral("2026-12-18")
            || record.history != QStringList{QStringLiteral("2026-12-18"), QStringLiteral("2026-01-01")}) {
            qFatal("markRotated did not set rotated and prepend history");
        }
        for (int day = 1; day <= 25; ++day) {
            ProjectVault::markRotated(record, QDate(2027, 1, day));
        }
        if (record.history.size() != 20 || record.history.first() != QStringLiteral("2027-01-25")) {
            qFatal("History should keep the 20 newest dates");
        }
    }

    const QStringList projects{QStringLiteral("Website"), QStringLiteral("Mobile app")};
    const QStringList apps{QStringLiteral("OpenCode")};
    const auto seed = QStringLiteral("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");

    // New from Logins opens the account form; an account saves without project, service or environment.
    {
        QTimer::singleShot(0, [&seed] {
            auto* dialog = recordDialog();
            if (!button(*dialog, QStringLiteral("Account"))->isChecked() || !field<QLineEdit>(dialog, "recordUsername")->isVisible()
                || field<QComboBox>(dialog, "recordType")->isVisible() || field<QSpinBox>(dialog, "recordRotation")->isVisible()
                || field<QComboBox>(dialog, "recordProjectInput")->isVisible()) {
                qFatal("New from Logins did not open the account form");
            }
            if (!dialog->findChildren<QDateEdit*>().isEmpty()) {
                qFatal("The record dialog contains a date picker");
            }
            auto* value = field<QPlainTextEdit>(dialog, "recordValue");
            if (value->isUndoRedoEnabled()) {
                qFatal("The value editor keeps undo history");
            }
            field<QLineEdit>(dialog, "recordName")->setText(QStringLiteral("Synthetic account"));
            field<QLineEdit>(dialog, "recordUsername")->setText(QStringLiteral("someone@example.test"));
            value->setPlainText(QStringLiteral("dummy account password"));
            field<QComboBox>(dialog, "recordSeedChoice")->setCurrentIndex(1);
            field<QLineEdit>(dialog, "recordOtpSeed")->setText(seed);
            saveDialog(dialog);
        });
        NavSelection logins;
        logins.category = Category::Logins;
        auto draft = ProjectVault::editRecord(nullptr, nullptr, logins, projects, apps);
        if (!draft || !draft->record.isAccount || !draft->record.projects.isEmpty() || !draft->record.apps.isEmpty()
            || !draft->record.service.isEmpty() || draft->record.username != QStringLiteral("someone@example.test")
            || draft->value != QStringLiteral("dummy account password") || draft->otpSeed != seed
            || draft->record.protection != QStringLiteral("Standard")) {
            qFatal("Account draft is wrong");
        }
        ProjectVault::wipeDraft(*draft);
        if (!draft->value.isEmpty() || !draft->otpSeed.isEmpty()) {
            qFatal("wipeDraft left the secrets");
        }
    }

    // New from a project preselects its tag; rotation is a day count without a date picker.
    {
        QTimer::singleShot(0, [] {
            auto* dialog = recordDialog();
            if (!button(*dialog, QStringLiteral("Developer secret"))->isChecked()
                || chips(dialog, "project") != QStringList{QStringLiteral("Website")} || !chips(dialog, "app").isEmpty()) {
                qFatal("New from a project did not preselect its tag");
            }
            auto* rotation = field<QSpinBox>(dialog, "recordRotation");
            if (rotation->minimum() != 0 || rotation->maximum() != 3650 || rotation->suffix() != QStringLiteral(" days")
                || rotation->specialValueText() != QStringLiteral("No rotation") || rotation->value() != 0
                || rotation->text() != QStringLiteral("No rotation")) {
                qFatal("Rotation field is not a 0-3650 day count with No rotation at 0");
            }
            rotation->setValue(90);
            field<QLineEdit>(dialog, "recordName")->setText(QStringLiteral("Synthetic project key"));
            saveDialog(dialog);
        });
        NavSelection project;
        project.category = Category::Project;
        project.tag = QStringLiteral("Website");
        const auto draft = ProjectVault::editRecord(nullptr, nullptr, project, projects, apps);
        if (!draft || draft->record.isAccount || draft->record.projects != QStringList{QStringLiteral("Website")}
            || draft->record.rotationDays != 90 || !draft->record.rotated.isEmpty() || !draft->record.history.isEmpty()
            || draft->record.protection != QStringLiteral("Standard")) {
            qFatal("Project draft is wrong");
        }
    }

    // New from an app preselects the app tag; API keys and SSH & certs preselect the type.
    {
        QTimer::singleShot(0, [] {
            auto* dialog = recordDialog();
            if (chips(dialog, "app") != QStringList{QStringLiteral("OpenCode")} || !chips(dialog, "project").isEmpty()) {
                qFatal("New from an app did not preselect its tag");
            }
            field<QLineEdit>(dialog, "recordName")->setText(QStringLiteral("Synthetic app key"));
            saveDialog(dialog);
        });
        NavSelection app;
        app.category = Category::App;
        app.tag = QStringLiteral("OpenCode");
        const auto draft = ProjectVault::editRecord(nullptr, nullptr, app, projects, apps);
        if (!draft || draft->record.apps != QStringList{QStringLiteral("OpenCode")} || !draft->record.projects.isEmpty()) {
            qFatal("App draft is wrong");
        }
        const QList<QPair<Category, QString>> presets{{Category::ApiKeys, QStringLiteral("API key")},
                                                      {Category::SshCerts, QStringLiteral("SSH private key")},
                                                      {Category::EnvBundles, QStringLiteral("Env file")}};
        for (const auto& preset : presets) {
            QTimer::singleShot(0, [&preset] {
                auto* dialog = recordDialog();
                if (field<QComboBox>(dialog, "recordType")->currentText() != preset.second) {
                    qFatal("Category did not preselect type %s", qPrintable(preset.second));
                }
                dialog->reject();
            });
            NavSelection category;
            category.category = preset.first;
            if (ProjectVault::editRecord(nullptr, nullptr, category, projects, apps)) {
                qFatal("A cancelled dialog returned a draft");
            }
        }
    }

    // A developer secret without a tag, with an invalid variable name or with invalid Config (JSON) is refused
    // with a visible message.
    {
        bool checked = false;
        QTimer::singleShot(0, [&checked] {
            auto* dialog = recordDialog();
            field<QLineEdit>(dialog, "recordName")->setText(QStringLiteral("Untagged secret"));
            saveDialog(dialog);
            if (!dialog->isVisible() || !formError(dialog).contains(QStringLiteral("project or app tag"))) {
                qFatal("Untagged developer secret was not refused visibly: %s", qPrintable(formError(dialog)));
            }
            addTag(dialog, "project", QStringLiteral("Brand new project"));
            field<QLineEdit>(dialog, "recordVariable")->setText(QStringLiteral("X=1 EVIL"));
            saveDialog(dialog);
            if (!dialog->isVisible() || !formError(dialog).contains(QStringLiteral("variable name"))) {
                qFatal("Invalid variable name was not refused: %s", qPrintable(formError(dialog)));
            }
            field<QLineEdit>(dialog, "recordVariable")->clear();
            field<QComboBox>(dialog, "recordType")->setCurrentText(QStringLiteral("Config (JSON)"));
            field<QPlainTextEdit>(dialog, "recordValue")->setPlainText(QStringLiteral("{\n\"a\":,\n}"));
            saveDialog(dialog);
            if (!dialog->isVisible() || !formError(dialog).contains(QStringLiteral("line 2"))) {
                qFatal("Invalid JSON was not refused with its line: %s", qPrintable(formError(dialog)));
            }
            checked = true;
            dialog->reject();
        });
        if (ProjectVault::editRecord(nullptr, nullptr, NavSelection{}, projects, apps) || !checked) {
            qFatal("Refused developer secret returned a draft");
        }
    }

    // Imports: text files load as one value; non-UTF-8, CR or NUL content stays a file; over 16 MiB is refused;
    // a record holding text refuses a file.
    {
        QTemporaryDir files;
        const auto write = [&files](const QString& name, const QByteArray& bytes) {
            QFile file(files.filePath(name));
            if (!file.open(QIODevice::WriteOnly) || file.write(bytes) != bytes.size()) {
                qFatal("Could not write test import file");
            }
            return file.fileName();
        };
        using Kind = ProjectVault::ImportedFile::Kind;
        auto json = ProjectVault::readImportFile(write(QStringLiteral("config.json"), "{\"a\": 1}\n"), false, false);
        if (json.kind != Kind::Text || json.text != QStringLiteral("{\"a\": 1}\n")) {
            qFatal("A JSON file did not import as one text value");
        }
        if (ProjectVault::readImportFile(write(QStringLiteral("legacy.txt"), QByteArray("\xff\xfe\x41", 3)), false, false).kind
            != Kind::File) {
            qFatal("A non-UTF-8 text file was not kept as a file");
        }
        if (ProjectVault::readImportFile(write(QStringLiteral(".env"), "A=1\r\nB=2\r\n"), false, false).kind != Kind::File) {
            qFatal("A CRLF .env file was not kept byte-exact as a file");
        }
        if (ProjectVault::readImportFile(write(QStringLiteral("blob.bin"), QByteArray("\x00\x01", 2)), false, true).kind
            != Kind::Refused) {
            qFatal("A file was accepted for a record that holds text");
        }
        QFile large(files.filePath(QStringLiteral("large.json")));
        if (!large.open(QIODevice::WriteOnly) || !large.resize(16 * 1024 * 1024 + 1)) {
            qFatal("Could not create the large import file");
        }
        large.close();
        if (ProjectVault::readImportFile(large.fileName(), false, false).kind != Kind::Refused) {
            qFatal("A file over 16 MiB was not refused");
        }
        // Characters the editor would change or lose keep the file byte-exact.
        for (const auto* bytes : {"\xEF\xBB\xBF{}", "a\xC2\xA0""b", "a\xE2\x80\xA8""b", "a\xE2\x80\xA9""b"}) {
            if (ProjectVault::readImportFile(write(QStringLiteral("exact.txt"), bytes), false, false).kind != Kind::File) {
                qFatal("A file the editor would change was imported as text");
            }
        }
    }

    // Editing keeps a developer secret's username and link; only a type change drops them.
    {
        const auto edit = [&projects, &apps](const ProjectVault::CatalogRecord& existing, const QString& newType) {
            QTimer::singleShot(0, [&newType] {
                auto* dialog = recordDialog();
                if (!newType.isEmpty()) {
                    field<QComboBox>(dialog, "recordType")->setCurrentText(newType);
                }
                saveDialog(dialog);
            });
            const auto draft = ProjectVault::editRecord(nullptr, &existing, NavSelection{}, projects, apps);
            if (!draft) {
                qFatal("The edit was not saved");
            }
            return draft->record;
        };
        ProjectVault::CatalogRecord secret;
        secret.id = QUuid::createUuid();
        secret.name = QStringLiteral("Synthetic service key");
        secret.type = QStringLiteral("API key");
        secret.username = QStringLiteral("service@example.test");
        secret.linkedId = QUuid::createUuid();
        secret.projects = projects;
        auto saved = edit(secret, {});
        if (saved.username != secret.username || saved.linkedId != secret.linkedId) {
            qFatal("Editing a developer secret cleared its username or link");
        }
        saved = edit(secret, QStringLiteral("OAuth token"));
        if (saved.username != secret.username || !saved.linkedId.isNull()) {
            qFatal("A type change kept the link or cleared the username");
        }
        secret.type = QStringLiteral("Recovery codes");
        saved = edit(secret, {});
        if (saved.username != secret.username || saved.linkedId != secret.linkedId) {
            qFatal("Editing recovery codes cleared their username or link");
        }
        saved = edit(secret, QStringLiteral("API key"));
        if (!saved.username.isEmpty() || !saved.linkedId.isNull()) {
            qFatal("Former recovery codes kept their username or link");
        }
    }

    // Tier: Standard by default; a new production SSH key, encryption key or recovery codes item starts as
    // Independent vault until the user picks a tier.
    {
        QTimer::singleShot(0, [] {
            auto* dialog = recordDialog();
            auto* tier = field<QComboBox>(dialog, "recordTier");
            if (tier->currentIndex() != 0) {
                qFatal("New developer secret should default to Standard");
            }
            field<QComboBox>(dialog, "recordEnvironment")->setCurrentText(QStringLiteral("Production"));
            field<QComboBox>(dialog, "recordType")->setCurrentText(QStringLiteral("SSH private key"));
            if (tier->currentIndex() != 1) {
                qFatal("Production SSH key did not preselect Independent vault");
            }
            field<QComboBox>(dialog, "recordType")->setCurrentText(QStringLiteral("API key"));
            if (tier->currentIndex() != 0) {
                qFatal("Tier did not follow the default back to Standard");
            }
            field<QComboBox>(dialog, "recordType")->setCurrentText(QStringLiteral("Recovery codes"));
            tier->setCurrentIndex(0);
            emit tier->activated(0);
            field<QComboBox>(dialog, "recordType")->setCurrentText(QStringLiteral("Encryption key"));
            if (tier->currentIndex() != 0) {
                qFatal("A tier the user picked was overridden");
            }
            dialog->reject();
        });
        ProjectVault::editRecord(nullptr, nullptr, NavSelection{}, projects, apps);
    }

    // The value editor is cleared when the dialog closes, also after a refused save.
    {
        QString lastText = QStringLiteral("unset");
        QTimer::singleShot(0, [&lastText] {
            auto* dialog = recordDialog();
            auto* value = field<QPlainTextEdit>(dialog, "recordValue");
            QObject::connect(value, &QPlainTextEdit::textChanged, [value, &lastText] { lastText = value->toPlainText(); });
            value->setPlainText(QStringLiteral("dummy rejected value"));
            dialog->reject();
        });
        ProjectVault::editRecord(nullptr, nullptr, NavSelection{}, projects, apps);
        if (!lastText.isEmpty()) {
            qFatal("Rejecting left the value in the editor");
        }
        lastText = QStringLiteral("unset");
        QTimer::singleShot(0, [&lastText] {
            auto* dialog = recordDialog();
            auto* value = field<QPlainTextEdit>(dialog, "recordValue");
            QObject::connect(value, &QPlainTextEdit::textChanged, [value, &lastText] { lastText = value->toPlainText(); });
            value->setPlainText(QStringLiteral("dummy refused value"));
            saveDialog(dialog); // refused: no tag
            if (formError(dialog).isEmpty() || lastText != QStringLiteral("dummy refused value")) {
                qFatal("A refused save should keep the typed value for correction");
            }
            dialog->reject();
        });
        ProjectVault::editRecord(nullptr, nullptr, NavSelection{}, projects, apps);
        if (!lastText.isEmpty()) {
            qFatal("Closing after a refused save left the value in the editor");
        }
    }

    // A linked 2FA seed is edited without a tag.
    {
        ProjectVault::CatalogRecord seedRecord;
        seedRecord.id = QUuid::createUuid();
        seedRecord.name = QStringLiteral("Synthetic seed");
        seedRecord.type = QStringLiteral("OTP seed");
        seedRecord.linkedId = QUuid::createUuid();
        QTimer::singleShot(0, [] {
            auto* dialog = recordDialog();
            field<QLineEdit>(dialog, "recordName")->setText(QStringLiteral("Renamed seed"));
            saveDialog(dialog);
        });
        const auto draft = ProjectVault::editRecord(nullptr, &seedRecord, NavSelection{}, projects, apps);
        if (!draft || draft->record.name != QStringLiteral("Renamed seed") || draft->record.linkedId != seedRecord.linkedId) {
            qFatal("A linked seed could not be edited without a tag");
        }
    }

    // Editing: a metadata-only change leaves the value and rotation alone; "Mark as rotated today" records one.
    {
        ProjectVault::CatalogRecord existing;
        existing.id = QUuid::createUuid();
        existing.name = QStringLiteral("Synthetic stored key");
        existing.type = QStringLiteral("API key");
        existing.projects = {QStringLiteral("Website")};
        existing.protection = QStringLiteral("Standard");
        existing.hasPayload = true;
        existing.payloadShared = true;
        existing.rotated = QStringLiteral("2026-01-01");
        existing.history = {QStringLiteral("2026-01-01")};
        QTimer::singleShot(0, [] {
            auto* dialog = recordDialog();
            if (!field<QPlainTextEdit>(dialog, "recordValue")->toPlainText().isEmpty()
                || field<QComboBox>(dialog, "recordTier")->isEnabled()
                || button(*dialog, QStringLiteral("Account"))->isEnabled()
                || button(*dialog, QStringLiteral("Developer secret"))->isEnabled()) {
                qFatal("Edit dialog shows a value, lets a stored value change tier, or lets the kind change");
            }
            field<QLineEdit>(dialog, "recordName")->setText(QStringLiteral("Renamed stored key"));
            saveDialog(dialog);
        });
        auto draft = ProjectVault::editRecord(nullptr, &existing, NavSelection{}, projects, apps);
        if (!draft || draft->record.id != existing.id || draft->record.name != QStringLiteral("Renamed stored key")
            || !draft->value.isEmpty() || draft->record.rotated != existing.rotated || draft->record.history != existing.history
            || !draft->record.hasPayload) {
            qFatal("Metadata-only edit changed the value or the rotation");
        }
        QTimer::singleShot(0, [] {
            auto* dialog = recordDialog();
            field<QCheckBox>(dialog, "recordMarkRotated")->setChecked(true);
            saveDialog(dialog);
        });
        draft = ProjectVault::editRecord(nullptr, &existing, NavSelection{}, projects, apps);
        const auto today = QDate::currentDate().toString(Qt::ISODate);
        if (!draft || draft->record.rotated != today || draft->record.history != QStringList{today, QStringLiteral("2026-01-01")}) {
            qFatal("Mark as rotated today did not record a rotation");
        }
    }
}
} // namespace

QCheckBox* generatorBox(QWidget& page, const char* name)
{
    auto* box = page.findChild<QCheckBox*>(QString::fromLatin1(name));
    if (!box) {
        qFatal("Generator option missing: %s", name);
    }
    return box;
}

QString generatorOutput(QWidget& page)
{
    auto* label = page.findChild<QLabel*>(QStringLiteral("generatorOutput"));
    if (!label) {
        qFatal("Generator output missing");
    }
    return label->text();
}

QString generatorStrength(QWidget& page)
{
    return page.findChild<QLabel*>(QStringLiteral("generatorStrength"))->text();
}

// Key generator page on its own: defaults, length, passphrase word count, the one-class rule and the entropy text.
void testGeneratorPage()
{
    ProjectVault::GeneratorPage page;
    page.resize(900, 800);
    page.show();
    QApplication::processEvents();
    if (!generatorOutput(page).isEmpty() || button(page, QStringLiteral("Copy"))->isEnabled()) {
        qFatal("The generator shows a value before it is opened");
    }
    page.regenerate();
    if (generatorOutput(page).size() != 32 || page.value() != generatorOutput(page)) {
        qFatal("Default generated password is not 32 characters");
    }
    auto* length = page.findChild<QSpinBox*>(QStringLiteral("generatorLength"));
    // Lowercase, uppercase, numbers and the six symbol groups need nine characters to hold one of each.
    if (!length || length->value() != 32 || length->minimum() != 9 || length->maximum() != 128) {
        qFatal("Generator length control is wrong");
    }
    if (page.findChild<QLabel*>(QStringLiteral("generatorOutput"))->textInteractionFlags() != Qt::NoTextInteraction) {
        qFatal("The generated value can be selected or copied outside the Copy button");
    }
    length->setValue(length->minimum());
    if (generatorOutput(page).size() != 9 || page.value().size() != 9) {
        qFatal("The minimum length did not produce a value of exactly that length");
    }
    length->setValue(32);
    const auto bitsAt32 = generatorStrength(page);
    length->setValue(48);
    if (generatorOutput(page).size() != 48) {
        qFatal("Changing the length did not change the output");
    }
    if (generatorStrength(page) == bitsAt32 || !generatorStrength(page).contains(QStringLiteral("bits"))) {
        qFatal("Entropy text did not follow the length: %s", qPrintable(generatorStrength(page)));
    }
    // Lower bound: one character from each of the nine groups, the other 39 from the 94-character pool.
    {
        const double expected = 39 * std::log2(94.0) + std::log2(26.0) * 2 + std::log2(10.0) + std::log2(6.0)
                                + std::log2(4.0) + 1 + std::log2(5.0) + std::log2(7.0) + 3;
        if (!generatorStrength(page).contains(QStringLiteral("~%1 bits").arg(qRound(expected)))
            || expected >= 48 * std::log2(94.0)) {
            qFatal("Unexpected entropy text: %s", qPrintable(generatorStrength(page)));
        }
    }

    // At least one class stays on: switching off the last one switches it back on.
    for (const char* name : {"generatorLower", "generatorUpper", "generatorNumbers"}) {
        generatorBox(page, name)->setChecked(false);
    }
    auto* symbols = generatorBox(page, "generatorSymbols");
    symbols->setChecked(false);
    if (!symbols->isChecked()) {
        qFatal("The last character class could be switched off");
    }
    // Symbols alone are six groups: the floor of eight still applies, the generator needs only six.
    if (length->minimum() != 8) {
        qFatal("Minimum length did not follow the enabled classes");
    }
    const auto symbolsOnly = generatorOutput(page);
    for (const auto ch : symbolsOnly) {
        if (ch.isLetterOrNumber()) {
            qFatal("Symbols-only output holds a letter or digit");
        }
    }
    generatorBox(page, "generatorLower")->setChecked(true);
    generatorBox(page, "generatorUpper")->setChecked(true);
    generatorBox(page, "generatorNumbers")->setChecked(true);
    if (length->minimum() != 9) {
        qFatal("Minimum length did not rise with the enabled classes");
    }
    generatorBox(page, "generatorLookAlike")->setChecked(true);
    for (int i = 0; i < 20; ++i) {
        page.regenerate();
        for (const auto ch : generatorOutput(page)) {
            if (QStringLiteral("lBGIO016 8|").contains(ch) && ch != QLatin1Char(' ')) {
                qFatal("Look-alike character in the output: %c", ch.toLatin1());
            }
        }
    }

    // Passphrase: the chosen number of words, split by the separator.
    button(page, QStringLiteral("Passphrase"))->click();
    auto* words = page.findChild<QSpinBox*>(QStringLiteral("generatorWords"));
    auto* separator = page.findChild<QComboBox*>(QStringLiteral("generatorSeparator"));
    if (!words || !separator || words->value() != 6 || words->minimum() != 3 || words->maximum() != 20) {
        qFatal("Generator passphrase controls are wrong");
    }
    separator->setCurrentIndex(separator->findText(QStringLiteral("Space")));
    if (generatorOutput(page).split(QLatin1Char(' ')).size() != 6) {
        qFatal("Default passphrase is not six words: %s", "(hidden)");
    }
    words->setValue(9);
    if (generatorOutput(page).split(QLatin1Char(' ')).size() != 9) {
        qFatal("Changing the word count did not change the passphrase");
    }
    // Entropy comes from the real word list size.
    PassphraseGenerator reference;
    if (!generatorStrength(page).contains(QStringLiteral("~%1 bits").arg(qRound(reference.estimateEntropy(9))))) {
        qFatal("Unexpected passphrase entropy: %s", qPrintable(generatorStrength(page)));
    }
    generatorBox(page, "generatorCapitalise")->setChecked(true);
    for (const auto& word : generatorOutput(page).split(QLatin1Char(' '))) {
        if (word.isEmpty() || !word.at(0).isUpper()) {
            qFatal("Capitalise words left a lower-case word");
        }
    }
    page.clear();
    if (!generatorOutput(page).isEmpty() || !page.value().isEmpty() || button(page, QStringLiteral("Copy"))->isEnabled()) {
        qFatal("Clearing the generator left a value behind");
    }
    if (!page.findChildren<QDateEdit*>().isEmpty()) {
        qFatal("The generator page contains a date picker");
    }
}

// Generator inside the window: opening generates, leaving or locking wipes it, Copy goes through the protected
// clipboard and publishes exactly the displayed value.
void testGeneratorInWindow()
{
    using Access = ProjectVault::ProjectVaultWidgetTestAccess;
    QTemporaryDir directory;
    if (!directory.isValid()) {
        qFatal("Generator test directory creation failed");
    }
    ProjectVault::ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    window.resize(1220, 820);
    window.show();
    QApplication::processEvents();
    button(window, QStringLiteral("Open sample vault"))->click();
    QApplication::processEvents();
    QStringList published;
    Access::setPublisher(window, [&published](const QString& text) {
        published.append(text);
        return true;
    });
    auto* page = window.findChild<ProjectVault::GeneratorPage*>();
    if (!page) {
        qFatal("Generator page missing");
    }
    navEntry(window, QStringLiteral("Key generator"))->click();
    QApplication::processEvents();
    if (!page->isVisible() || generatorOutput(*page).size() != 32) {
        qFatal("Opening the Key generator did not show a 32 character password");
    }
    button(*page, QStringLiteral("Copy"))->click();
    if (published.size() != 1 || published.first() != generatorOutput(*page)) {
        qFatal("Copy did not publish the displayed value");
    }
    if (page->findChild<QLabel*>(QStringLiteral("generatorStatus"))->text()
        != QStringLiteral("Copied - clears in 20 s or when you leave this page")) {
        qFatal("Copy status text is wrong");
    }
    const auto before = generatorOutput(*page);
    button(*page, QStringLiteral("Regenerate"))->click();
    if (generatorOutput(*page) == before || generatorOutput(*page).size() != 32) {
        qFatal("Regenerate did not produce a new value");
    }
    navEntry(window, QStringLiteral("Overview"))->click();
    QApplication::processEvents();
    if (!generatorOutput(*page).isEmpty() || !page->value().isEmpty()) {
        qFatal("Leaving the Key generator kept the value");
    }
    navEntry(window, QStringLiteral("Key generator"))->click();
    QApplication::processEvents();
    if (generatorOutput(*page).size() != 32) {
        qFatal("Reopening the Key generator did not generate a value");
    }
    // Minimizing the window or the app going to the background wipes the value too.
    window.setWindowState(Qt::WindowMinimized);
    QApplication::processEvents();
    if (!generatorOutput(*page).isEmpty() || !page->value().isEmpty()) {
        qFatal("Minimizing kept the generated value");
    }
    window.setWindowState(Qt::WindowNoState);
    navEntry(window, QStringLiteral("Overview"))->click();
    navEntry(window, QStringLiteral("Key generator"))->click();
    QApplication::processEvents();
    if (generatorOutput(*page).size() != 32) {
        qFatal("Reopening the Key generator after minimize did not generate a value");
    }
    QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                              Q_ARG(Qt::ApplicationState, Qt::ApplicationInactive));
    if (!generatorOutput(*page).isEmpty() || !page->value().isEmpty()) {
        qFatal("Deactivating the app kept the generated value");
    }
    navEntry(window, QStringLiteral("Overview"))->click();
    navEntry(window, QStringLiteral("Key generator"))->click();
    QApplication::processEvents();
    button(window, QStringLiteral("Lock vault"))->click();
    QApplication::processEvents();
    if (!generatorOutput(*page).isEmpty() || !page->value().isEmpty()) {
        qFatal("Lock kept the generated value");
    }
}

// Run audit on a real catalog: wrong password reads nothing, the right one finds two Standard accounts that share a
// password (names only), Independent records stay unopened, and lock or a value change forgets the result.
void testAuditRun()
{
    using Access = ProjectVault::ProjectVaultWidgetTestAccess;
    QTemporaryDir directory;
    if (!directory.isValid()) {
        qFatal("Audit test directory creation failed");
    }
    const auto password = QStringLiteral("dummy-audit-catalog-password");
    const auto ownPassword = QStringLiteral("dummy-audit-independent-password");
    const auto shared = QStringLiteral("dummy shared audit value 7Q");
    ProjectVault::ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    window.resize(1220, 820);
    window.show();
    QApplication::processEvents();
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    passwordField(window, QStringLiteral("Confirm master key"))->setText(password);
    button(window, QStringLiteral("Create encrypted vault"))->click();

    const auto addAccount = [&](const QString& name, const QString& value) {
        navEntry(window, QStringLiteral("Logins"))->click();
        answerStore({password});
        QTimer::singleShot(0, [name, value] {
            auto* dialog = recordDialog();
            field<QLineEdit>(dialog, "recordName")->setText(name);
            field<QLineEdit>(dialog, "recordUsername")->setText(QStringLiteral("audit@example.test"));
            field<QPlainTextEdit>(dialog, "recordValue")->setPlainText(value);
            saveDialog(dialog);
        });
        button(window, QStringLiteral("New secret"))->click();
    };
    const auto byName = [&](const QString& name) {
        for (const auto& record : Access::records(window)) {
            if (record.name == name) {
                return record;
            }
        }
        qFatal("Audit record missing: %s", qPrintable(name));
        return ProjectVault::CatalogRecord{};
    };
    addAccount(QStringLiteral("Audit alpha"), shared);
    addAccount(QStringLiteral("Audit beta"), shared);
    addAccount(QStringLiteral("Audit gamma"), QStringLiteral("dummy different audit value"));
    // An Independent-tier account with the same password: stored in its own vault, then marked as an account.
    navEntry(window, QStringLiteral("All items"))->click();
    answerStore({ownPassword, ownPassword});
    QTimer::singleShot(0, [&] {
        fillMetadata(QStringLiteral("Audit independent"), QStringLiteral("Password"), {}, 1, QStringLiteral("Audit project"), {},
                     shared);
    });
    button(window, QStringLiteral("New secret"))->click();
    {
        auto independent = byName(QStringLiteral("Audit independent"));
        if (!independent.hasPayload || independent.payloadShared) {
            qFatal("Independent audit record was not stored in its own vault");
        }
        independent.isAccount = true;
        Access::saveRecord(window, independent);
    }
    // A Standard developer secret overdue for rotation.
    answerStore({password});
    QTimer::singleShot(0, [&] {
        fillMetadata(QStringLiteral("Audit rotating key"), QStringLiteral("API key"), {}, -1, QStringLiteral("Audit project"), {},
                     QStringLiteral("dummy rotating audit value"));
    });
    button(window, QStringLiteral("New secret"))->click();
    {
        auto rotating = byName(QStringLiteral("Audit rotating key"));
        rotating.rotationDays = 30;
        rotating.rotated = QDate::currentDate().addDays(-40).toString(Qt::ISODate);
        Access::saveRecord(window, rotating);
    }

    navEntry(window, QStringLiteral("Security audit"))->click();
    QApplication::processEvents();
    auto* page = window.findChild<ProjectVault::AuditPage*>();
    if (!page || !page->isVisible() || !window.findChildren<QDateEdit*>().isEmpty()) {
        qFatal("Security audit page not shown, or it has a date picker");
    }
    if (overviewCardValue(*page, QStringLiteral("Reused passwords")) != QStringLiteral("Run audit to check")) {
        qFatal("Reused passwords should say Run audit to check before a run");
    }
    const auto answerAudit = [](const QString& entered, bool accept) {
        QTimer::singleShot(0, [entered, accept] {
            auto* dialog = qobject_cast<QInputDialog*>(QApplication::activeModalWidget());
            if (!dialog || dialog->windowTitle() != QStringLiteral("Run security audit")) {
                qFatal("Run audit did not ask for the catalog password");
            }
            dialog->setTextValue(entered);
            accept ? dialog->accept() : dialog->reject();
        });
    };
    // A watchdog: no Authenticator is enrolled here, so the catalog password must be the only audit prompt.
    int extraPrompts = 0;
    QTimer watchdog;
    watchdog.setInterval(5);
    QObject::connect(&watchdog, &QTimer::timeout, [&extraPrompts] {
        if (auto* modal = QApplication::activeModalWidget(); modal && modal->windowTitle() == QStringLiteral("Authenticator approval")) {
            ++extraPrompts;
            qobject_cast<QDialog*>(modal)->reject();
        }
    });
    watchdog.start();

    // Cancelled, then wrong catalog password: still unchecked, nothing found.
    answerAudit(password, false);
    button(window, QStringLiteral("Run audit"))->click();
    answerAudit(ownPassword, true);
    button(window, QStringLiteral("Run audit"))->click();
    QApplication::processEvents();
    if (overviewCardValue(*page, QStringLiteral("Reused passwords")) != QStringLiteral("Run audit to check")
        || auditTab(*page, QStringLiteral("Reused passwords"))->property("count").toInt() != -1
        || !anyLabelContains(*page, QStringLiteral("Wrong catalog password"))) {
        qFatal("A cancelled or wrong-password audit changed the reuse result");
    }

    // Correct password: the two Standard accounts sharing a password are named; values never appear.
    answerAudit(password, true);
    button(window, QStringLiteral("Run audit"))->click();
    QApplication::processEvents();
    auditTab(*page, QStringLiteral("Reused passwords"))->click();
    QApplication::processEvents();
    const auto rows = auditRows(*page);
    if (overviewCardValue(*page, QStringLiteral("Reused passwords")) != QStringLiteral("2") || rows.size() != 2
        || rows[0].name != QStringLiteral("Audit alpha") || rows[0].detail != QStringLiteral("Same password as Audit beta")
        || rows[1].name != QStringLiteral("Audit beta") || rows[1].detail != QStringLiteral("Same password as Audit alpha")) {
        qFatal("Run audit did not report the two accounts that share a password");
    }
    if (!labelWithText(window, QStringLiteral("1 Independent record not checked"))) {
        qFatal("The Independent record note is missing");
    }
    for (const auto& value : {shared, QStringLiteral("dummy different audit value"), password}) {
        if (widgetTreeContains(window, value)) {
            qFatal("A secret value reached the widget tree");
        }
    }
    // The sidebar badge and the Overview follow the same findings.
    const auto withReuse = ProjectVault::auditRecords(Access::records(window), QDate::currentDate(),
                                                      {{byName(QStringLiteral("Audit alpha")).id, byName(QStringLiteral("Audit beta")).id}});
    if (window.findChild<QLabel*>(QStringLiteral("navBadge"))->text().toInt() != withReuse.size()) {
        qFatal("The audit badge does not count reused findings");
    }

    // Actions open the edit dialog on the record: Add 2FA at the seed field, Rotate key and Generate unique at the value.
    const auto expectDialogFocus = [&](const QString& name, const QString& kind, const QString& focus) {
        navEntry(window, QStringLiteral("Security audit"))->click();
        auditTab(*page, QStringLiteral("All"))->click();
        QApplication::processEvents();
        QString focused;
        QString title;
        QTimer::singleShot(0, [&focused, &title] {
            auto* dialog = recordDialog();
            focused = dialog->focusWidget() ? dialog->focusWidget()->objectName() : QString();
            title = field<QLineEdit>(dialog, "recordName")->text();
            dialog->reject();
        });
        auditRowControl(*page, name, kind, "auditAction")->click();
        if (focused != focus || title != name) {
            qFatal("%s on %s opened %s with focus on %s", qPrintable(kind), qPrintable(name), qPrintable(title),
                   qPrintable(focused));
        }
    };
    expectDialogFocus(QStringLiteral("Audit gamma"), QStringLiteral("noTwoFactor"), QStringLiteral("recordOtpSeed"));
    expectDialogFocus(QStringLiteral("Audit rotating key"), QStringLiteral("overdue"), QStringLiteral("recordValue"));
    expectDialogFocus(QStringLiteral("Audit alpha"), QStringLiteral("reused"), QStringLiteral("recordValue"));
    // A metadata-only cancel leaves the result in place.
    navEntry(window, QStringLiteral("Security audit"))->click();
    if (overviewCardValue(*page, QStringLiteral("Reused passwords")) != QStringLiteral("2")) {
        qFatal("Cancelling an edit cleared the audit result");
    }

    // Clicking a name opens the record; replacing its value makes the result stale.
    auditTab(*page, QStringLiteral("Reused passwords"))->click();
    QApplication::processEvents();
    auditRowControl(*page, QStringLiteral("Audit beta"), QStringLiteral("reused"), "auditRowName")->click();
    if (!navEntry(window, QStringLiteral("All items"))->isChecked()
        || window.findChild<QLabel*>(QStringLiteral("recordTitle"))->text() != QStringLiteral("Audit beta")) {
        qFatal("Clicking a finding name did not open its record");
    }
    answerStore({password});
    QTimer::singleShot(0, [] {
        auto* dialog = recordDialog();
        field<QPlainTextEdit>(dialog, "recordValue")->setPlainText(QStringLiteral("dummy unique audit value"));
        saveDialog(dialog);
    });
    button(window, QStringLiteral("Edit"))->click();
    navEntry(window, QStringLiteral("Security audit"))->click();
    QApplication::processEvents();
    if (overviewCardValue(*page, QStringLiteral("Reused passwords")) != QStringLiteral("Run audit to check")) {
        qFatal("Editing a value did not invalidate the audit result");
    }
    // A new run no longer finds reuse among Standard accounts (the Independent one is never opened).
    answerAudit(password, true);
    button(window, QStringLiteral("Run audit"))->click();
    QApplication::processEvents();
    if (overviewCardValue(*page, QStringLiteral("Reused passwords")) != QStringLiteral("0")) {
        qFatal("After making the value unique the audit still reports reuse");
    }

    // Lock forgets the result and every name; unlocking starts unchecked.
    answerStore({password});
    QTimer::singleShot(0, [] {
        auto* dialog = recordDialog();
        field<QPlainTextEdit>(dialog, "recordValue")->setPlainText(QStringLiteral("dummy shared audit value 7Q"));
        saveDialog(dialog);
    });
    navEntry(window, QStringLiteral("All items"))->click();
    {
        auto* list = credentials(window);
        for (int row = 0; row < list->count(); ++row) {
            if (rowName(list, row) == QStringLiteral("Audit beta")) {
                list->setCurrentRow(row);
            }
        }
    }
    button(window, QStringLiteral("Edit"))->click();
    navEntry(window, QStringLiteral("Security audit"))->click();
    answerAudit(password, true);
    button(window, QStringLiteral("Run audit"))->click();
    QApplication::processEvents();
    if (overviewCardValue(*page, QStringLiteral("Reused passwords")) != QStringLiteral("2")) {
        qFatal("Restoring the shared value did not bring the reuse back");
    }
    button(window, QStringLiteral("Lock vault"))->click();
    QApplication::processEvents();
    if (anyLabelContains(*page, QStringLiteral("Audit alpha")) || anyLabelContains(*page, QStringLiteral("Audit beta"))) {
        qFatal("Lock left audit names on the page");
    }
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    button(window, QStringLiteral("Unlock vault"))->click();
    navEntry(window, QStringLiteral("Security audit"))->click();
    QApplication::processEvents();
    if (overviewCardValue(*page, QStringLiteral("Reused passwords")) != QStringLiteral("Run audit to check")) {
        qFatal("Lock did not clear the audit result");
    }
    watchdog.stop();
    if (extraPrompts != 0) {
        qFatal("Run audit showed %d unexpected prompts", extraPrompts);
    }
}

// Bundled fonts register once; a missing or invalid file is skipped without a crash.
void testBundledFonts()
{
    if (!ProjectVault::loadFontFiles({QStringLiteral(":/vaultwerk/fonts/missing.ttf"),
                                      QStringLiteral(":/vaultwerk/vaultwerk-light.qss"),
                                      QStringLiteral("Z:/no/such/font.ttf")})
             .isEmpty()) {
        qFatal("A missing or invalid font file registered a family");
    }
    const auto loaded = ProjectVault::loadBundledFonts();
    const auto families = QFontDatabase::families();
    for (const auto& family : {QStringLiteral("Space Grotesk"), QStringLiteral("Geist"), QStringLiteral("Geist Mono")}) {
        if (!loaded.contains(family) || !families.contains(family)) {
            qFatal("Bundled font family %s not registered (loaded: %s)", qPrintable(family),
                   qPrintable(loaded.join(QStringLiteral(", "))));
        }
    }
    if (ProjectVault::loadBundledFonts() != loaded) {
        qFatal("Loading the bundled fonts twice gave a different result");
    }
}

// Visible widgets that Tab reaches, in focus-chain order, starting at `start`.
QList<QWidget*> tabChain(QWidget* start)
{
    QList<QWidget*> chain;
    QWidget* current = start;
    do {
        if (current->isVisible() && current->isEnabled() && (current->focusPolicy() & Qt::TabFocus)) {
            chain.append(current);
        }
        current = current->nextInFocusChain();
    } while (current && current != start && chain.size() < 500);
    return chain;
}

// Unlock page (Stitch "Master Key Unlock"), show/hide key, Ctrl+L and tab order.
void testUnlockPage()
{
    QTemporaryDir directory;
    if (!directory.isValid()) {
        qFatal("Test directory creation failed");
    }
    ProjectVault::ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    window.show();
    QApplication::processEvents();

    auto* card = window.findChild<QWidget*>(QStringLiteral("unlockCard"));
    if (!card || !card->isVisible() || card->width() != 448) {
        qFatal("Unlock card should be 448 px wide: %d", card ? card->width() : -1);
    }
    for (const auto* name : {"unlockTopBar", "unlockFooter", "unlockIconTile"}) {
        if (auto* part = window.findChild<QWidget*>(QString::fromLatin1(name)); !part || !part->isVisible()) {
            qFatal("Unlock page part missing: %s", name);
        }
    }
    // The card is centred horizontally on the page.
    auto* page = window.findChild<QWidget*>(QStringLiteral("unlockPage"));
    const int left = card->mapTo(page, QPoint(0, 0)).x();
    if (std::abs(left - (page->width() - card->width() - left)) > 2) {
        qFatal("Unlock card is not centred: left %d of %d", left, page->width());
    }
    // No Windows Hello, security key, passkey or leak-check controls in this release.
    const QStringList banned{QStringLiteral("touch id"), QStringLiteral("yubikey"), QStringLiteral("passkey"),
                             QStringLiteral("windows hello"), QStringLiteral("security key"), QStringLiteral("leak")};
    for (auto* widget : page->findChildren<QWidget*>()) {
        QString text = widget->accessibleName();
        if (auto* asLabel = qobject_cast<QLabel*>(widget)) {
            text += asLabel->text();
        } else if (auto* asButton = qobject_cast<QPushButton*>(widget)) {
            text += asButton->text();
        }
        for (const auto& word : banned) {
            if (text.contains(word, Qt::CaseInsensitive)) {
                qFatal("Unlock page shows an out-of-scope item: %s", qPrintable(text));
            }
        }
    }
    // Wrapped text never squeezes the card's rows: every visible part gets at least its hinted height.
    const auto cardFits = [card](const char* when) {
        QApplication::processEvents();
        for (auto* part : card->findChildren<QWidget*>(Qt::FindDirectChildrenOnly)) {
            const int needed = part->hasHeightForWidth() ? part->heightForWidth(part->width()) : part->sizeHint().height();
            if (part->isVisible() && part->height() < needed) {
                qFatal("Unlock card squeezes %s %s (%d < %d) %s", part->metaObject()->className(),
                       qPrintable(part->objectName()), part->height(), needed, when);
            }
        }
    };
    cardFits("on first show");
    // Automatic and cloud backups stay reachable from the unlock page.
    whenShown(modal(QStringLiteral("Backup & Restore")), [](QWidget* dialog) {
        button(*dialog, QStringLiteral("Automatic backups"));
        button(*dialog, QStringLiteral("Cloud backups"));
        qobject_cast<QDialog*>(dialog)->reject();
    });
    button(window, QStringLiteral("Backup options"))->click();
    // No menu bar; Ctrl+Shift+T switches the theme.
    if (!window.findChildren<QMenuBar*>().isEmpty()) {
        qFatal("The window still has a menu bar");
    }
    {
        QSettings ui(QStringLiteral("Vaultwerk"), QStringLiteral("UI"));
        const bool hadTheme = ui.contains(QStringLiteral("darkMode"));
        const auto storedTheme = ui.value(QStringLiteral("darkMode"));
        auto* themeShortcut = window.findChild<QShortcut*>(QStringLiteral("themeShortcut"));
        const auto before = qApp->styleSheet();
        if (!themeShortcut || themeShortcut->key() != QKeySequence(QStringLiteral("Ctrl+Shift+T"))
            || !QMetaObject::invokeMethod(themeShortcut, "activated", Qt::DirectConnection)
            || qApp->styleSheet() == before) {
            qFatal("Ctrl+Shift+T did not switch the theme");
        }
        QMetaObject::invokeMethod(themeShortcut, "activated", Qt::DirectConnection);
        if (hadTheme) {
            ui.setValue(QStringLiteral("darkMode"), storedTheme);
        } else {
            ui.remove(QStringLiteral("darkMode"));
        }
    }
    button(window, QStringLiteral("Create encrypted vault"));
    button(window, QStringLiteral("Restore from backup"));
    auto* sampleButton = button(window, QStringLiteral("Open sample vault"));
    if (labelWithText(window, QStringLiteral("Create your vault")) == nullptr) {
        qFatal("Create title missing");
    }

    // Tab order on the unlock page: key, confirm, create, restore, backup options, sample, theme toggle.
    auto* key = passwordField(window, QStringLiteral("Master key"));
    auto* confirm = passwordField(window, QStringLiteral("Confirm master key"));
    {
        const auto chain = tabChain(key);
        const QList<QWidget*> expected{key,
                                       confirm,
                                       button(window, QStringLiteral("Create encrypted vault")),
                                       button(window, QStringLiteral("Restore from backup")),
                                       button(window, QStringLiteral("Backup options")),
                                       sampleButton,
                                       findButton(window, QStringLiteral("Switch to dark mode"))
                                           ? findButton(window, QStringLiteral("Switch to dark mode"))
                                           : button(window, QStringLiteral("Switch to light mode"))};
        if (chain.mid(0, expected.size()) != expected) {
            QStringList names;
            for (auto* widget : chain.mid(0, 8)) {
                names << widget->metaObject()->className() + QStringLiteral(":") + widget->accessibleName();
            }
            qFatal("Unlock page tab order wrong: %s", qPrintable(names.join(QStringLiteral(", "))));
        }
    }

    // Show/hide master key: both fields switch together; a shown key cannot be copied or cut.
    auto* showKey = window.findChild<QAction*>(QStringLiteral("showMasterKey"));
    if (!showKey || showKey->text() != QStringLiteral("Show master key") || key->echoMode() != QLineEdit::Password) {
        qFatal("Show master key action missing or key not hidden by default");
    }
    const auto dummyKey = QStringLiteral("dummy-unlock-page-key");
    key->setText(dummyKey);
    showKey->trigger();
    if (key->echoMode() != QLineEdit::Normal || confirm->echoMode() != QLineEdit::Normal
        || showKey->text() != QStringLiteral("Hide master key") || key->contextMenuPolicy() != Qt::NoContextMenu) {
        qFatal("Show master key did not show both fields");
    }
    {
        // The same key events do copy from an ordinary field, so the check below is not vacuous.
        QLineEdit probe(QStringLiteral("probe-text"));
        probe.selectAll();
        QApplication::clipboard()->setText(QStringLiteral("clipboard-before"));
        const auto combo = QKeySequence(QKeySequence::Copy)[0];
        QKeyEvent press(QEvent::KeyPress, combo.key(), combo.keyboardModifiers());
        QApplication::sendEvent(&probe, &press);
        if (QApplication::clipboard()->text() != QStringLiteral("probe-text")) {
            qFatal("Clipboard probe failed; the master key copy check would be vacuous");
        }
    }
    QApplication::clipboard()->setText(QStringLiteral("clipboard-before"));
    key->setFocus();
    key->selectAll();
    for (const auto& sequence : {QKeySequence(QKeySequence::Copy), QKeySequence(QKeySequence::Cut)}) {
        const auto combo = sequence[0];
        QKeyEvent press(QEvent::KeyPress, combo.key(), combo.keyboardModifiers());
        QApplication::sendEvent(key, &press);
    }
    if (QApplication::clipboard()->text() == dummyKey || key->text() != dummyKey) {
        qFatal("A shown master key was copied or cut");
    }
    showKey->trigger();
    if (key->echoMode() != QLineEdit::Password || confirm->echoMode() != QLineEdit::Password) {
        qFatal("Hide master key did not hide both fields");
    }
    showKey->trigger();

    // A mismatched confirmation is refused with a message; the card grows to fit it and both fields clear
    // only on a real unlock attempt.
    confirm->setText(QStringLiteral("different-dummy-key"));
    button(window, QStringLiteral("Create encrypted vault"))->click();
    if (!labelWithText(window, QStringLiteral("Enter the same non-empty master key in both fields."))) {
        qFatal("Mismatched master keys were not refused");
    }
    cardFits("after an error message");
    confirm->clear();

    // Using the page (sample vault) clears and hides the key.
    sampleButton->click();
    QApplication::processEvents();
    if (!key->text().isEmpty() || key->echoMode() != QLineEdit::Password || showKey->isChecked()) {
        qFatal("Leaving the unlock page left the master key filled or shown");
    }
    if (ProjectVault::ProjectVaultWidgetTestAccess::records(window).isEmpty()) {
        qFatal("Sample vault opened without records");
    }

    // Main window tab order: sidebar, then item list, then inspector; never back.
    navEntry(window, QStringLiteral("All items"))->click();
    credentials(window)->setCurrentRow(0);
    QApplication::processEvents();
    {
        auto* sidebar = pane(window, QStringLiteral("sidebar"));
        auto* list = pane(window, QStringLiteral("itemList"));
        auto* inspector = pane(window, QStringLiteral("inspector"));
        QWidget* first = nullptr;
        for (auto* candidate : sidebar->findChildren<QWidget*>()) {
            if (candidate->isVisible() && (candidate->focusPolicy() & Qt::TabFocus)) {
                first = candidate;
                break;
            }
        }
        const auto chain = tabChain(sidebar->isAncestorOf(first) ? first : sidebar);
        int stage = 0;
        QList<int> seen;
        for (auto* widget : chain) {
            const int area = sidebar->isAncestorOf(widget) ? 0 : list->isAncestorOf(widget) ? 1
                             : inspector->isAncestorOf(widget)                               ? 2
                                                                                             : -1;
            if (area < 0) {
                continue;
            }
            if (area < stage) {
                qFatal("Tab order goes back from pane %d to pane %d at %s %s", stage, area,
                       widget->metaObject()->className(), qPrintable(widget->accessibleName()));
            }
            stage = area;
            if (!seen.contains(area)) {
                seen.append(area);
            }
        }
        if (seen != QList<int>{0, 1, 2}) {
            qFatal("Tab does not reach sidebar, list and inspector in order (%lld panes)", static_cast<long long>(seen.size()));
        }
    }

    // Ctrl+L locks: unlock page shown, records and selection cleared, key empty.
    auto* lockShortcut = window.findChild<QShortcut*>(QStringLiteral("lockShortcut"));
    if (!lockShortcut || lockShortcut->key() != QKeySequence(QStringLiteral("Ctrl+L"))
        || !QMetaObject::invokeMethod(lockShortcut, "activated", Qt::DirectConnection)) {
        qFatal("Lock shortcut missing");
    }
    QApplication::processEvents();
    auto* recordTitle = window.findChild<QLabel*>(QStringLiteral("recordTitle"));
    if (!card->isVisible() || !ProjectVault::ProjectVaultWidgetTestAccess::records(window).isEmpty()
        || credentials(window)->count() != 0 || (recordTitle && !recordTitle->text().isEmpty()) || !key->text().isEmpty()
        || window.focusWidget() != key) {
        qFatal("Ctrl+L did not lock and clear the vault");
    }
    // Ctrl+L on the unlock page does nothing harmful.
    QMetaObject::invokeMethod(lockShortcut, "activated", Qt::DirectConnection);
    if (!card->isVisible()) {
        qFatal("Ctrl+L on the unlock page changed the page");
    }

    // 980x640: the unlock card still fits.
    window.resize(980, 640);
    QApplication::processEvents();
    if (window.width() != 980 || card->width() != 448 || card->mapTo(&window, QPoint(0, card->height())).y() > window.height()) {
        qFatal("Unlock page does not fit 980x640");
    }
    cardFits("at 980x640");
}

// The empty Overview and a long record name are never cut: every label gets the height its text needs.
void testEmptyStateGeometry()
{
    QTemporaryDir directory;
    if (!directory.isValid()) {
        qFatal("Test directory creation failed");
    }
    ProjectVault::ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    window.resize(980, 640);
    window.show();
    QApplication::processEvents();
    const auto password = QStringLiteral("dummy-geometry-password");
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    passwordField(window, QStringLiteral("Confirm master key"))->setText(password);
    button(window, QStringLiteral("Create encrypted vault"))->click();
    QApplication::processEvents();

    auto* empty = window.findChild<QFrame*>(QStringLiteral("overviewEmpty"));
    if (!empty || !empty->isVisible()) {
        qFatal("Empty Overview prompt missing");
    }
    for (auto* text : empty->findChildren<QLabel*>()) {
        const int needed = text->heightForWidth(text->width());
        const int oneLine = text->fontMetrics().horizontalAdvance(text->text());
        const int room = empty->contentsRect().width() - 64;
        if (text->height() < needed || text->width() < std::min(oneLine, room)) {
            qFatal("Empty state text is cut: \"%s\" %dx%d (needs height %d, width %d of %d)",
                   qPrintable(text->text()), text->width(), text->height(), needed, oneLine, room);
        }
    }

    // A 100-character name wraps in the inspector without losing lines.
    QTimer::singleShot(0, [] {
        fillMetadata(QStringLiteral("Very long record name ").repeated(5).left(100), QStringLiteral("API key"),
                     QStringLiteral("Production"), -1);
    });
    button(window, QStringLiteral("New secret"))->click();
    QApplication::processEvents();
    auto* title = window.findChild<QLabel*>(QStringLiteral("recordTitle"));
    if (!title || !title->isVisible() || title->height() < title->heightForWidth(title->width())
        || title->mapTo(&window, QPoint(title->width(), 0)).x() > window.width()) {
        qFatal("A long record name is cut: %dx%d needs height %d", title ? title->width() : -1,
               title ? title->height() : -1, title ? title->heightForWidth(title->width()) : -1);
    }
}

// 2FA seeds and recovery codes: created or chosen in the login form in one save, linked from either side, swapped
// and unlinked without losing anything, and never left behind half-saved.
void testLinkedItems()
{
    using Access = ProjectVault::ProjectVaultWidgetTestAccess;
    using ProjectVault::CatalogRecord;
    QTemporaryDir directory;
    if (!directory.isValid()) {
        qFatal("Test directory creation failed");
    }
    ProjectVault::ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    window.resize(1280, 800);
    window.show();
    QApplication::processEvents();
    const auto password = QStringLiteral("dummy-linking-password");
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    passwordField(window, QStringLiteral("Confirm master key"))->setText(password);
    button(window, QStringLiteral("Create encrypted vault"))->click();
    QApplication::processEvents();

    const auto byName = [&window](const QString& name) {
        for (const auto& record : Access::records(window)) {
            if (record.name == name) {
                return record;
            }
        }
        qFatal("Record missing: %s", qPrintable(name));
        return CatalogRecord{};
    };
    const auto show = [&window](const QString& name) {
        navEntry(window, QStringLiteral("All items"))->click();
        auto* list = credentials(window);
        for (int row = 0; row < list->count(); ++row) {
            if (rowName(list, row) == name) {
                list->setCurrentRow(row);
                QApplication::processEvents();
                return;
            }
        }
        qFatal("List row missing: %s", qPrintable(name));
    };
    const auto choose = [](QWidget* dialog, const char* name, const QString& text) {
        auto* box = field<QComboBox>(dialog, name);
        const auto index = box->findText(text);
        if (index < 0) {
            QStringList items;
            for (int i = 0; i < box->count(); ++i) {
                items.append(box->itemText(i));
            }
            qFatal("%s does not offer %s: %s", name, qPrintable(text), qPrintable(items.join(QLatin1Char('|'))));
        }
        box->setCurrentIndex(index);
    };
    // Runs an action that must not ask for any password.
    const auto withoutPrompt = [](const std::function<void()>& action) {
        bool prompted = false;
        QTimer guard;
        guard.setInterval(5);
        QObject::connect(&guard, &QTimer::timeout, [&prompted] {
            if (auto* widget = QApplication::activeModalWidget(); isStorePrompt(widget)) {
                prompted = true;
                qobject_cast<QDialog*>(widget)->reject();
            }
        });
        guard.start();
        action();
        if (prompted) {
            qFatal("Linking asked for a password");
        }
    };
    const auto pick = [](const QString& title, const QString& item) {
        whenShown(modal(title), [item](QWidget* shown) {
            auto* dialog = qobject_cast<QInputDialog*>(shown);
            if (!dialog || !dialog->comboBoxItems().contains(item)) {
                qFatal("The picker does not offer %s", qPrintable(item));
            }
            dialog->setTextValue(item);
            dialog->accept();
        });
    };
    const auto addItem = [&](const QString& name, const QString& type, const QString& value) {
        answerStore({password});
        QTimer::singleShot(0, [&] { fillMetadata(name, type, {}, 0, {}, {}, value); });
        button(window, QStringLiteral("New secret"))->click();
        if (!byName(name).hasPayload || !byName(name).projects.isEmpty()) {
            qFatal("%s was not saved with its value and without a tag", qPrintable(name));
        }
    };

    // One save creates the login, its 2FA seed and its codes, with one password prompt (answerStore answers one).
    answerStore({password});
    QTimer::singleShot(0, [&choose] {
        auto* dialog = recordDialog();
        button(*dialog, QStringLiteral("Account"))->click();
        auto* codes = field<QPlainTextEdit>(dialog, "recordCodes");
        if (codes->isVisible() || field<QLineEdit>(dialog, "recordOtpSeed")->isVisible()
            || !field<QComboBox>(dialog, "recordSeedChoice")->isVisible()
            || field<QComboBox>(dialog, "recordCodesChoice")->currentText() != QStringLiteral("None")
            || field<QComboBox>(dialog, "recordLogin")->isVisible()) {
            qFatal("The login form does not start with 2FA and recovery codes set to None");
        }
        // Nothing to choose from yet: the form says so.
        if (!anyLabelContains(*dialog, QStringLiteral("No saved recovery codes"))) {
            qFatal("The login form does not explain the empty choice");
        }
        field<QLineEdit>(dialog, "recordName")->setText(QStringLiteral("Mail"));
        field<QLineEdit>(dialog, "recordUsername")->setText(QStringLiteral("one@example.test"));
        field<QPlainTextEdit>(dialog, "recordValue")->setPlainText(QStringLiteral("dummy mail password"));
        choose(dialog, "recordSeedChoice", QStringLiteral("Enter a new setup key"));
        choose(dialog, "recordCodesChoice", QStringLiteral("Create new"));
        // The form scrolls to the box once it has laid it out.
        for (int i = 0; i < 100 && codes->visibleRegion().boundingRect().height() < codes->height(); ++i) {
            QThread::msleep(5);
            QApplication::processEvents();
        }
        if (codes->visibleRegion().boundingRect().height() < codes->height()) {
            qFatal("The box for new recovery codes is out of view: %d of %d px shown",
                   codes->visibleRegion().boundingRect().height(), codes->height());
        }
        saveDialog(dialog);
        if (!formError(dialog).contains(QStringLiteral("setup key"))) {
            qFatal("An empty setup key was accepted");
        }
        field<QLineEdit>(dialog, "recordOtpSeed")->setText(QStringLiteral("JBSWY3DPEHPK3PXP"));
        saveDialog(dialog);
        if (!codes->isVisible() || !formError(dialog).contains(QStringLiteral("recovery codes"))) {
            qFatal("Empty recovery codes were accepted");
        }
        codes->setPlainText(QStringLiteral("dummy-1111\ndummy-2222"));
        saveDialog(dialog);
    });
    button(window, QStringLiteral("New secret"))->click();
    const auto mail = byName(QStringLiteral("Mail"));
    const auto mailSeed = byName(QStringLiteral("Mail 2FA seed"));
    const auto mailCodes = byName(QStringLiteral("Mail recovery codes"));
    if (Access::records(window).size() != 3 || !mail.isAccount || !mail.hasPayload || mailSeed.linkedId != mail.id
        || mailCodes.linkedId != mail.id || mailCodes.username != mail.username
        || mailCodes.service != QStringLiteral("Mail") || !mailCodes.payloadShared
        || Access::sharedValue(window, mailSeed, password) != QStringLiteral("JBSWY3DPEHPK3PXP")
        || Access::sharedValue(window, mailCodes, password) != QStringLiteral("dummy-1111\ndummy-2222")) {
        qFatal("One save did not create the login with its seed and codes");
    }
    if (!labelWithText(window, QStringLiteral("Account, 2FA seed and recovery codes saved."))
        || !labelWithText(window, QStringLiteral("Mail 2FA seed")) || !labelWithText(window, QStringLiteral("Mail recovery codes"))
        || !findButton(window, QStringLiteral("Unlink Mail 2FA seed"))
        || findButton(window, QStringLiteral("Create new 2FA seed"))) {
        qFatal("The login does not list its seed and codes");
    }

    // Standalone items: their card says they are unlinked, and links from their side without a password.
    addItem(QStringLiteral("Spare seed"), QStringLiteral("OTP seed"), QStringLiteral("GEZDGNBVGY3TQOJQ"));
    addItem(QStringLiteral("Loose codes"), QStringLiteral("Recovery codes"), QStringLiteral("dummy-3333"));
    if (!labelWithText(window, QStringLiteral("Not linked to a login"))) {
        qFatal("Unlinked recovery codes show no card");
    }
    pick(QStringLiteral("Link to login"), QStringLiteral("Mail (one@example.test)"));
    withoutPrompt([&] { button(window, QStringLiteral("Link to login"))->click(); });
    if (byName(QStringLiteral("Loose codes")).linkedId != mail.id || mailCodes.linkedId != mail.id
        || !labelWithText(window, QStringLiteral("Linked to Mail"))) {
        qFatal("Recovery codes were not linked from their own side");
    }
    button(window, QStringLiteral("Unlink"))->click();
    if (!byName(QStringLiteral("Loose codes")).linkedId.isNull()) {
        qFatal("Unlink did not remove the link");
    }

    // A second seed takes the first one's place: unlinked, not deleted, and saved without any tag.
    show(QStringLiteral("Spare seed"));
    pick(QStringLiteral("Link to login"), QStringLiteral("Mail (one@example.test)"));
    withoutPrompt([&] { button(window, QStringLiteral("Link to login"))->click(); });
    if (byName(QStringLiteral("Spare seed")).linkedId != mail.id || !byName(QStringLiteral("Mail 2FA seed")).linkedId.isNull()
        || Access::sharedValue(window, mailSeed, password) != QStringLiteral("JBSWY3DPEHPK3PXP")
        || !anyLabelContains(window, QStringLiteral("unlinked, not deleted"))) {
        qFatal("Linking another seed did not unlink the previous one");
    }

    // A new login takes the existing seed and codes in its first save, without a prompt.
    withoutPrompt([&] {
        QTimer::singleShot(0, [&choose] {
            auto* dialog = recordDialog();
            button(*dialog, QStringLiteral("Account"))->click();
            field<QLineEdit>(dialog, "recordName")->setText(QStringLiteral("Mail"));
            field<QLineEdit>(dialog, "recordUsername")->setText(QStringLiteral("two@example.test"));
            // Linked items are not on offer.
            if (field<QComboBox>(dialog, "recordSeedChoice")->findText(QStringLiteral("Use existing: Spare seed")) >= 0) {
                qFatal("A linked seed is offered to another login");
            }
            choose(dialog, "recordSeedChoice", QStringLiteral("Use existing: Mail 2FA seed"));
            choose(dialog, "recordCodesChoice", QStringLiteral("Use existing: Loose codes"));
            saveDialog(dialog);
        });
        button(window, QStringLiteral("New secret"))->click();
    });
    const auto second = Access::records(window).last();
    if (!second.isAccount || second.username != QStringLiteral("two@example.test")
        || byName(QStringLiteral("Mail 2FA seed")).linkedId != second.id
        || byName(QStringLiteral("Loose codes")).linkedId != second.id
        || !labelWithText(window, QStringLiteral("Loose codes"))) {
        qFatal("A new login did not take the chosen seed and codes");
    }

    // The seed's own form: the current login is preselected, logins with one name are told apart, and choosing
    // "No login" saves a seed without any tag.
    show(QStringLiteral("Mail 2FA seed"));
    QTimer::singleShot(0, [&choose] {
        auto* dialog = recordDialog();
        auto* login = field<QComboBox>(dialog, "recordLogin");
        if (!login->isVisible() || login->currentText() != QStringLiteral("Mail (two@example.test)")) {
            qFatal("The seed form does not show its login: %s", qPrintable(login->currentText()));
        }
        choose(dialog, "recordLogin", QStringLiteral("Mail (one@example.test)"));
        if (!anyLabelContains(*dialog, QStringLiteral("\"Spare seed\" will be unlinked"))) {
            qFatal("The seed form does not warn about the seed it replaces");
        }
        choose(dialog, "recordLogin", QStringLiteral("No login"));
        saveDialog(dialog);
        if (dialog->isVisible()) {
            qFatal("An unlinked, untagged seed was refused: %s", qPrintable(formError(dialog)));
        }
    });
    button(window, QStringLiteral("Edit"))->click();
    if (!byName(QStringLiteral("Mail 2FA seed")).linkedId.isNull()) {
        qFatal("The seed form did not unlink the seed");
    }

    // Editing the login: swap the seed; the choice that is not touched stays as it is.
    show(QStringLiteral("Spare seed"));
    button(window, QStringLiteral("Open Mail"))->click();
    QTimer::singleShot(0, [&choose] {
        auto* dialog = recordDialog();
        if (field<QComboBox>(dialog, "recordSeedChoice")->currentText() != QStringLiteral("Keep Spare seed")
            || field<QComboBox>(dialog, "recordCodesChoice")->currentText() != QStringLiteral("Keep Mail recovery codes")) {
            qFatal("The login form does not name what is linked");
        }
        choose(dialog, "recordSeedChoice", QStringLiteral("Use existing: Mail 2FA seed"));
        saveDialog(dialog);
    });
    withoutPrompt([&] { button(window, QStringLiteral("Edit"))->click(); });
    if (byName(QStringLiteral("Mail 2FA seed")).linkedId != mail.id || !byName(QStringLiteral("Spare seed")).linkedId.isNull()
        || byName(QStringLiteral("Mail recovery codes")).linkedId != mail.id) {
        qFatal("The login form did not swap the seed");
    }

    // A new login with nothing to choose from: the empty choice leads to creating codes. A wrong password leaves
    // no empty record behind.
    QTimer::singleShot(0, [] {
        auto* dialog = recordDialog();
        button(*dialog, QStringLiteral("Account"))->click();
        field<QLineEdit>(dialog, "recordName")->setText(QStringLiteral("Forum"));
        saveDialog(dialog);
    });
    button(window, QStringLiteral("New secret"))->click();
    const auto createCodes = [&](const QString& typed) {
        whenShown(modal(QStringLiteral("Choose recovery codes")), [](QWidget* shown) {
            button(*shown, QStringLiteral("Create new"))->click();
        });
        whenShown(modal(QStringLiteral("New recovery codes")), [](QWidget* shown) {
            auto* edit = shown->findChild<QPlainTextEdit*>();
            edit->setPlainText(QStringLiteral("dummy-4444"));
            saveDialog(shown);
        });
        answerStore({typed});
        button(window, QStringLiteral("Choose existing recovery codes"))->click();
    };
    const auto before = Access::records(window).size();
    createCodes(QStringLiteral("not the password"));
    if (Access::records(window).size() != before
        || !labelWithText(window, QStringLiteral("Enter the catalog password. Standard credentials are stored with it. "
                                                 "Saved without the recovery codes. Edit the account to add them."))) {
        qFatal("A refused save left recovery codes behind or was not reported");
    }
    createCodes(password);
    if (byName(QStringLiteral("Forum recovery codes")).linkedId != byName(QStringLiteral("Forum")).id
        || Access::sharedValue(window, byName(QStringLiteral("Forum recovery codes")), password) != QStringLiteral("dummy-4444")) {
        qFatal("Creating codes from the empty choice failed");
    }
    // Choosing the one free seed from the card.
    pick(QStringLiteral("Choose 2FA seed"), QStringLiteral("Spare seed"));
    withoutPrompt([&] { button(window, QStringLiteral("Choose existing 2FA seed"))->click(); });
    if (byName(QStringLiteral("Spare seed")).linkedId != byName(QStringLiteral("Forum")).id) {
        qFatal("The card did not link the chosen seed");
    }

    // A seed with its own password links without it, is not overwritten from the login, and outlives the login.
    {
        auto own = byName(QStringLiteral("Spare seed"));
        own.payloadShared = false;
        own.protection = QStringLiteral("Independent vault");
        Access::saveRecord(window, own);
        show(QStringLiteral("Forum"));
        QTimer::singleShot(0, [&choose] {
            auto* dialog = recordDialog();
            choose(dialog, "recordSeedChoice", QStringLiteral("Enter a new setup key"));
            field<QLineEdit>(dialog, "recordOtpSeed")->setText(QStringLiteral("JBSWY3DPEHPK3PXP"));
            saveDialog(dialog);
            if (!dialog->isVisible() || !formError(dialog).contains(QStringLiteral("its own password"))) {
                qFatal("A new key was accepted for a seed with its own password");
            }
            dialog->reject();
        });
        button(window, QStringLiteral("Edit"))->click();
    }
    const auto remove = [&](const QString& name, const QStringList& expected) {
        show(name);
        bool warned = false;
        whenShown(modal(QStringLiteral("Delete credential")), [&](QWidget* shown) {
            auto* confirm = qobject_cast<QMessageBox*>(shown);
            warned = std::all_of(expected.cbegin(), expected.cend(),
                                 [confirm](const QString& text) { return confirm->text().contains(text); });
            whenShown([] { return qobject_cast<QInputDialog*>(QApplication::activeModalWidget()); }, [&](QWidget* prompt) {
                auto* dialog = qobject_cast<QInputDialog*>(prompt);
                dialog->setTextValue(password);
                dialog->accept();
            });
            confirm->button(QMessageBox::Yes)->click();
        });
        button(window, QStringLiteral("Delete credential"))->click();
        if (!warned) {
            qFatal("Deleting %s did not say what happens to its linked items", qPrintable(name));
        }
    };
    remove(QStringLiteral("Forum"), {QStringLiteral("\"Spare seed\" has its own password, so it is kept"),
                                     QStringLiteral("recovery codes are kept")});
    if (!byName(QStringLiteral("Spare seed")).linkedId.isNull()
        || !byName(QStringLiteral("Forum recovery codes")).linkedId.isNull()) {
        qFatal("Deleting the login did not keep and unlink its own-password seed and its codes");
    }

    // Locking closes the form and clears the codes typed in it.
    {
        auto lastText = QStringLiteral("unset");
        QTimer::singleShot(0, [&] {
            auto* dialog = recordDialog();
            button(*dialog, QStringLiteral("Account"))->click();
            choose(dialog, "recordCodesChoice", QStringLiteral("Create new"));
            auto* codes = field<QPlainTextEdit>(dialog, "recordCodes");
            QObject::connect(codes, &QPlainTextEdit::textChanged, [codes, &lastText] { lastText = codes->toPlainText(); });
            codes->setPlainText(QStringLiteral("dummy-5555"));
            QMetaObject::invokeMethod(window.findChild<QTimer*>(QStringLiteral("vaultIdleTimer")), "timeout",
                                      Qt::DirectConnection);
        });
        button(window, QStringLiteral("New secret"))->click();
        if (!lastText.isEmpty() || credentials(window)->isVisible()) {
            qFatal("Locking left typed recovery codes in the form");
        }
    }
}

// The first login can be made from an unlinked item, which it then takes; the sample vault only shows the links.
void testLinkWithoutLogins()
{
    using Access = ProjectVault::ProjectVaultWidgetTestAccess;
    QTemporaryDir directory;
    {
        ProjectVault::ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
        window.show();
        QApplication::processEvents();
        passwordField(window, QStringLiteral("Master key"))->setText(QStringLiteral("dummy-linking-password"));
        passwordField(window, QStringLiteral("Confirm master key"))->setText(QStringLiteral("dummy-linking-password"));
        button(window, QStringLiteral("Create encrypted vault"))->click();
        QTimer::singleShot(0, [] { fillMetadata(QStringLiteral("First codes"), QStringLiteral("Recovery codes"), {}, 0, {}); });
        button(window, QStringLiteral("New secret"))->click();
        whenShown(modal(QStringLiteral("Link to login")), [](QWidget* shown) {
            QTimer::singleShot(0, [] {
                auto* dialog = recordDialog();
                if (field<QComboBox>(dialog, "recordCodesChoice")->currentText()
                    != QStringLiteral("Use existing: First codes")) {
                    qFatal("The new login does not start with the codes it was made for");
                }
                field<QLineEdit>(dialog, "recordName")->setText(QStringLiteral("First login"));
                saveDialog(dialog);
            });
            button(*shown, QStringLiteral("Create login"))->click();
        });
        button(window, QStringLiteral("Link to login"))->click();
        const auto& records = Access::records(window);
        if (records.size() != 2 || !records[1].isAccount || records[0].linkedId != records[1].id) {
            qFatal("A login made from unlinked codes did not take them");
        }
    }
    ProjectVault::ProjectVaultWidget sample(directory.filePath(QStringLiteral("unused.kdbx")));
    sample.show();
    QApplication::processEvents();
    button(sample, QStringLiteral("Open sample vault"))->click();
    navEntry(sample, QStringLiteral("Recovery codes"))->click();
    credentials(sample)->setCurrentRow(0);
    QApplication::processEvents();
    if (!labelWithText(sample, QStringLiteral("Not linked to a login")) || findButton(sample, QStringLiteral("Link to login"))) {
        qFatal("The sample vault offers to change links or hides the card");
    }
    QTimer::singleShot(0, [] {
        auto* dialog = recordDialog();
        auto* login = field<QComboBox>(dialog, "recordLogin");
        login->setCurrentIndex(1);
        saveDialog(dialog);
    });
    button(sample, QStringLiteral("Edit"))->click();
    if (!labelWithText(sample, QStringLiteral("Linked to Hostinger login"))) {
        qFatal("The sample form did not link the codes");
    }
    button(sample, QStringLiteral("Open Hostinger login"))->click();
    QTimer::singleShot(0, [] {
        auto* dialog = recordDialog();
        if (field<QComboBox>(dialog, "recordSeedChoice")->isVisible() || field<QComboBox>(dialog, "recordCodesChoice")->isVisible()) {
            qFatal("The sample login form offers to store secrets");
        }
        saveDialog(dialog);
    });
    button(sample, QStringLiteral("Edit"))->click();
}

// Import from the empty Overview: preview, password, one save, then the offer to delete the plaintext file.
void testImport()
{
    using Access = ProjectVault::ProjectVaultWidgetTestAccess;
    QTemporaryDir directory;
    if (!directory.isValid()) {
        qFatal("Test directory creation failed");
    }
    const auto source = directory.filePath(QStringLiteral("made-up-export.csv"));
    {
        QFile file(source);
        if (!file.open(QIODevice::WriteOnly)
            || file.write("name,url,username,password,note\n"
                          "Synthetic shop,https://shop.example.test/,ada@example.test,made-up-value,\n") < 0) {
            qFatal("Could not write the import fixture");
        }
    }
    ProjectVault::ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    window.resize(980, 640);
    window.show();
    QApplication::processEvents();
    const auto password = QStringLiteral("dummy-import-password");
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    passwordField(window, QStringLiteral("Confirm master key"))->setText(password);
    button(window, QStringLiteral("Create encrypted vault"))->click();
    QApplication::processEvents();

    const auto run = [&window, &source](const QString& typed, const QString& expectedPreview) {
        whenShown(modal(QStringLiteral("Import passwords")), [=](QWidget* shown) {
            auto* dialog = dynamic_cast<ProjectVault::ImportDialog*>(shown);
            if (!dialog) {
                qFatal("The import dialog did not open");
            }
            dialog->loadFile(source);
            auto* preview = dialog->findChild<QLabel*>(QStringLiteral("importPreview"));
            if (!preview || !preview->text().startsWith(expectedPreview)) {
                qFatal("Unexpected preview: %s", preview ? qPrintable(preview->text()) : "none");
            }
            auto* accept = findButton(*dialog, QStringLiteral("Import"));
            if (!accept->isEnabled()) {
                dialog->reject();
                return;
            }
            whenShown([] { return qobject_cast<QInputDialog*>(QApplication::activeModalWidget()); },
                      [typed](QWidget* prompt) {
                          auto* input = qobject_cast<QInputDialog*>(prompt);
                          whenShown([] { return qobject_cast<QMessageBox*>(QApplication::activeModalWidget()); },
                                    [](QWidget* message) {
                                        auto* box = qobject_cast<QMessageBox*>(message);
                                        if (auto* remove = findButton(*box, QStringLiteral("Delete file"))) {
                                            remove->click();
                                        } else {
                                            box->accept();
                                        }
                                    });
                          input->setTextValue(typed);
                          input->accept();
                      });
            accept->click();
        });
        button(window, QStringLiteral("Import passwords"))->click();
        QApplication::processEvents();
    };

    run(QStringLiteral("not the password"), QStringLiteral("Logins: 1."));
    if (!Access::records(window).isEmpty() || !QFile::exists(source)) {
        qFatal("A wrong password imported something");
    }
    run(password, QStringLiteral("Logins: 1."));
    const auto records = Access::records(window);
    if (records.size() != 1 || !records[0].isAccount
        || Access::sharedValue(window, records[0], password) != QStringLiteral("made-up-value")) {
        qFatal("The import did not save the login");
    }
    if (QFile::exists(source)) {
        qFatal("The exported file was not deleted after confirmation");
    }
    // The same content again: nothing is imported, and a file with skipped entries is not offered for deletion.
    const auto writeSource = [&source](const QByteArray& rows) {
        QFile file(source);
        if (!file.open(QIODevice::WriteOnly) || file.write("name,url,username,password\n" + rows) < 0) {
            qFatal("Could not write the import fixture");
        }
    };
    writeSource("Shop,https://shop.example.test/,ada@example.test,made-up-value\n");
    button(window, QStringLiteral("Settings"))->click();
    QApplication::processEvents();
    run(password, QStringLiteral("Logins: 1."));
    if (Access::records(window).size() != 1 || !QFile::exists(source)) {
        qFatal("A duplicate was imported, or its file was deleted");
    }
    // Another password for the same login is not a duplicate. The empty row was dropped, so the file stays.
    writeSource("Shop,https://shop.example.test/,ada@example.test,a-newer-value\nEmpty row,,,\n");
    button(window, QStringLiteral("Settings"))->click();
    QApplication::processEvents();
    run(password, QStringLiteral("Logins: 1."));
    if (Access::records(window).size() != 2
        || Access::sharedValue(window, Access::records(window).last(), password) != QStringLiteral("a-newer-value")) {
        qFatal("A changed password was skipped as a duplicate");
    }
    if (!QFile::exists(source)) {
        qFatal("A file with dropped rows was deleted");
    }
}

// Optional visual check: with VAULTWERK_SCREENSHOT_DIR set, saves offscreen grabs of every page in both
// themes (sample vault only). Not a pass/fail check; skipped when the variable is unset.
std::function<QWidget*()> inputPrompt()
{
    return []() -> QWidget* {
        auto* widget = qobject_cast<QInputDialog*>(QApplication::activeModalWidget());
        return widget && widget->isVisible() ? widget : nullptr;
    };
}

// Answers the next text prompt; `then` runs first so it can queue the following step.
void answerPrompt(const QString& text, const std::function<void()>& then = {})
{
    whenShown(inputPrompt(), [text, then](QWidget* shown) {
        auto* dialog = qobject_cast<QInputDialog*>(shown);
        if (then) {
            then();
        }
        dialog->setTextValue(text);
        dialog->accept();
    });
}

void lockVault(QWidget& window)
{
    auto* shortcut = window.findChild<QShortcut*>(QStringLiteral("lockShortcut"));
    QMetaObject::invokeMethod(shortcut, "activated", Qt::DirectConnection);
    QApplication::processEvents();
}

// Turns Windows Hello on from Settings and returns the recovery key the dialog showed.
QString turnOnHello(ProjectVault::ProjectVaultWidget& window, const QString& password)
{
    using Access = ProjectVault::ProjectVaultWidgetTestAccess;
    QString recovery;
    button(window, QStringLiteral("Settings"))->click();
    answerPrompt(password, [&recovery, &window] {
        whenShown(modal(QStringLiteral("Turn on Windows Hello")), [&recovery, &window](QWidget* dialog) {
            auto* shown = dialog->findChild<QLabel*>(QStringLiteral("recoveryKey"));
            auto* check = dialog->findChild<QLineEdit*>(QStringLiteral("recoveryCheck"));
            if (!shown || !check) {
                qFatal("The recovery key dialog is incomplete");
            }
            recovery = shown->text();
            if (shown->textInteractionFlags() & (Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard)) {
                qFatal("The recovery key can be selected, which copies it to the unprotected clipboard");
            }
            QString copied;
            Access::setPublisher(window, [&copied](const QString& text) {
                copied = text;
                return true;
            });
            button(*dialog, QStringLiteral("Copy recovery key"))->click();
            Access::setPublisher(window, {});
            if (copied != recovery) {
                qFatal("The recovery key was not copied through the protected clipboard");
            }
            const auto group = check->property("group").toInt();
            auto* accept = button(*dialog, QStringLiteral("Turn on"));
            check->setText(QStringLiteral("00000000"));
            accept->click();
            if (!dialog->isVisible()) {
                qFatal("A wrong recovery key part was accepted");
            }
            check->setText(recovery.section(QLatin1Char(' '), group - 1, group - 1).toLower());
            accept->click();
        });
    });
    button(window, QStringLiteral("Turn on Windows Hello"))->click();
    return recovery;
}

// Hello as a second factor, end to end with a fake provider: enable, both unlock paths, disable.
void testWindowsHello()
{
    using Access = ProjectVault::ProjectVaultWidgetTestAccess;
    QTemporaryDir directory;
    if (!directory.isValid()) {
        qFatal("Test directory creation failed");
    }
    ProjectVault::ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    auto* hello = Access::useFakeHello(window);
    window.resize(1280, 800);
    window.show();
    QApplication::processEvents();
    const auto password = QStringLiteral("dummy-hello-window-password");
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    passwordField(window, QStringLiteral("Confirm master key"))->setText(password);
    button(window, QStringLiteral("Create encrypted vault"))->click();
    QApplication::processEvents();
    answerStore({password});
    QTimer::singleShot(0, [] {
        fillMetadata(QStringLiteral("Synthetic protected key"), QStringLiteral("API key"), QStringLiteral("Production"),
                     -1, QStringLiteral("New project"), {}, QStringLiteral("dummy protected value"));
    });
    button(window, QStringLiteral("New secret"))->click();

    hello->reason = QStringLiteral("No Windows Hello PIN");
    button(window, QStringLiteral("Settings"))->click();
    if (button(window, QStringLiteral("Turn on Windows Hello"))->isEnabled()
        || !anyLabelContains(window, QStringLiteral("No Windows Hello PIN"))) {
        qFatal("An unavailable Windows Hello is not explained");
    }
    hello->reason.clear();

    // A credential that does not sign the same way twice is never turned on.
    hello->unstable = true;
    bool warned = false;
    button(window, QStringLiteral("Settings"))->click();
    answerPrompt(password, [&warned] {
        whenShown(modal(QStringLiteral("Turn on Windows Hello")), [&warned](QWidget* shown) {
            warned = qobject_cast<QMessageBox*>(shown) != nullptr;
            static_cast<QDialog*>(shown)->accept();
        });
    });
    button(window, QStringLiteral("Turn on Windows Hello"))->click();
    if (!warned || Access::isProtected(window)) {
        qFatal("An unstable Windows Hello signature was accepted");
    }
    hello->unstable = false;

    const auto recovery = turnOnHello(window, password);
    if (recovery.size() != 71 || !Access::isProtected(window)
        || !findButton(window, QStringLiteral("Turn off Windows Hello"))) {
        qFatal("Windows Hello was not turned on");
    }
    if (Access::sharedValue(window, Access::records(window).first(), password) != QString()) {
        qFatal("The master key alone still opens the shared vault");
    }

    // Unlock: a cancelled prompt leaves the vault locked, then Hello opens it.
    lockVault(window);
    if (!findButton(window, QStringLiteral("Use recovery key"))) {
        qFatal("The unlock page offers no recovery key");
    }
    hello->cancel = true;
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    button(window, QStringLiteral("Unlock vault"))->click();
    QApplication::processEvents();
    if (credentials(window)->isVisible() || !anyLabelContains(window, QStringLiteral("cancelled"))) {
        qFatal("A cancelled Windows Hello prompt opened the vault");
    }
    hello->cancel = false;
    const auto prompts = hello->prompts;
    button(window, QStringLiteral("Unlock vault"))->click();
    QApplication::processEvents();
    if (!findButton(window, QStringLiteral("Lock vault")) || hello->prompts != prompts + 1
        || Access::records(window).size() != 1) {
        qFatal("Windows Hello did not unlock the vault");
    }

    // The recovery key works without Hello; a wrong one does not.
    lockVault(window);
    hello->cancel = true;
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    answerPrompt(QString(QStringLiteral("AB")).repeated(32));
    button(window, QStringLiteral("Use recovery key"))->click();
    QApplication::processEvents();
    if (findButton(window, QStringLiteral("Lock vault"))) {
        qFatal("A wrong recovery key opened the vault");
    }
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    answerPrompt(recovery);
    button(window, QStringLiteral("Use recovery key"))->click();
    QApplication::processEvents();
    if (!findButton(window, QStringLiteral("Lock vault"))) {
        qFatal("The recovery key did not unlock the vault");
    }

    // The master key alone neither turns Hello off nor replaces the vault from a backup.
    button(window, QStringLiteral("Settings"))->click();
    // Cancels the recovery key prompt and closes the refusal that follows.
    const auto refuseRecovery = [] {
        whenShown(inputPrompt(), [](QWidget* shown) {
            whenShown(modal(QStringLiteral("Turn off Windows Hello")),
                      [](QWidget* warning) { static_cast<QDialog*>(warning)->accept(); });
            static_cast<QDialog*>(shown)->reject();
        });
    };
    answerPrompt(password, refuseRecovery);
    button(window, QStringLiteral("Turn off Windows Hello"))->click();
    if (!Access::isProtected(window)) {
        qFatal("Windows Hello was turned off with the master key alone");
    }
    QString asked;
    answerPrompt(password, [&asked] {
        whenShown(inputPrompt(), [&asked](QWidget* shown) {
            asked = shown->windowTitle();
            if (asked == QStringLiteral("Recovery key")) {
                whenShown(modal(QStringLiteral("Restore from file")),
                          [](QWidget* warning) { static_cast<QDialog*>(warning)->accept(); });
            }
            static_cast<QDialog*>(shown)->reject();
        });
    });
    Access::restoreFrom(window, directory.filePath(QStringLiteral("other.vwbak")));
    if (asked != QStringLiteral("Recovery key")) {
        qFatal("Restoring over an open vault did not ask for Windows Hello, but for: %s", qPrintable(asked));
    }
    hello->cancel = false;

    // Turning it off goes back to the master key alone.
    button(window, QStringLiteral("Settings"))->click();
    answerPrompt(password);
    button(window, QStringLiteral("Turn off Windows Hello"))->click();
    if (Access::isProtected(window)
        || Access::sharedValue(window, Access::records(window).first(), password)
               != QStringLiteral("dummy protected value")) {
        qFatal("Windows Hello was not turned off");
    }
    lockVault(window);
    if (findButton(window, QStringLiteral("Use recovery key"))) {
        qFatal("A password-only vault offers a recovery key");
    }
    const auto before = hello->prompts;
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    button(window, QStringLiteral("Unlock vault"))->click();
    QApplication::processEvents();
    if (!findButton(window, QStringLiteral("Lock vault")) || hello->prompts != before) {
        qFatal("A password-only vault asked for Windows Hello");
    }
}

QCheckBox* factorBox(QWidget& window, const char* action, const char* factor)
{
    const auto name = QStringLiteral("factor_%1_%2").arg(QLatin1String(action), QLatin1String(factor));
    auto* box = window.findChild<QCheckBox*>(name);
    if (!box) {
        qFatal("Requirement box missing: %s", qPrintable(name));
    }
    return box;
}

QString currentCode(const QString& seed, qint64 now)
{
    bool valid = false;
    return Totp::generateTotp(Totp::createSettings(seed), &valid, static_cast<quint64>(now));
}

// The requirements grid: today's behaviour by default, every ticked factor asked, recovery when one is lost.
void testSignInRequirements()
{
    using Access = ProjectVault::ProjectVaultWidgetTestAccess;
    QTemporaryDir directory;
    if (!directory.isValid()) {
        qFatal("Test directory creation failed");
    }
    ProjectVault::ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    auto* hello = Access::useFakeHello(window);
    window.resize(1280, 800);
    window.show();
    QApplication::processEvents();
    const auto password = QStringLiteral("dummy-requirements-password");
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    passwordField(window, QStringLiteral("Confirm master key"))->setText(password);
    button(window, QStringLiteral("Create encrypted vault"))->click();
    QApplication::processEvents();
    answerStore({password});
    QTimer::singleShot(0, [] {
        fillMetadata(QStringLiteral("Synthetic gated key"), QStringLiteral("API key"), QStringLiteral("Production"), -1,
                     QStringLiteral("New project"), {}, QStringLiteral("dummy gated value"));
    });
    button(window, QStringLiteral("New secret"))->click();

    button(window, QStringLiteral("Settings"))->click();
    for (const auto* action : {"unlock", "reveal", "export"}) {
        auto* master = factorBox(window, action, "master");
        if (!master->isChecked() || master->isEnabled()) {
            qFatal("The master key is not always required");
        }
        if (factorBox(window, action, "hello")->isChecked() || factorBox(window, action, "authenticator")->isChecked()
            || factorBox(window, action, "authenticator")->isEnabled()) {
            qFatal("A new vault requires more than the master key");
        }
    }
    if (factorBox(window, "reveal", "hello")->isEnabled() || !factorBox(window, "unlock", "hello")->isEnabled()) {
        qFatal("Windows Hello can be ticked before it is set up");
    }

    // Ticking Hello on Unlock sets it up.
    QString recovery;
    answerPrompt(password, [&recovery] {
        whenShown(modal(QStringLiteral("Turn on Windows Hello")), [&recovery](QWidget* dialog) {
            recovery = dialog->findChild<QLabel*>(QStringLiteral("recoveryKey"))->text();
            auto* check = dialog->findChild<QLineEdit*>(QStringLiteral("recoveryCheck"));
            const auto group = check->property("group").toInt();
            check->setText(recovery.section(QLatin1Char(' '), group - 1, group - 1));
            button(*dialog, QStringLiteral("Turn on"))->click();
        });
    });
    factorBox(window, "unlock", "hello")->click();
    if (!Access::isProtected(window) || !factorBox(window, "unlock", "hello")->isChecked()) {
        qFatal("Ticking Windows Hello on Unlock did not turn it on");
    }

    // Hello is on, so changing the requirements asks for it even before any app check is ticked.
    hello->cancel = true;
    factorBox(window, "reveal", "hello")->setChecked(true);
    answerPrompt(password, [] {
        whenShown(inputPrompt(), [](QWidget* shown) {
            whenShown(modal(QStringLiteral("Sign-in requirements")),
                      [](QWidget* warning) { static_cast<QDialog*>(warning)->accept(); });
            static_cast<QDialog*>(shown)->reject();
        });
    });
    button(window, QStringLiteral("Save requirements"))->click();
    if (factorBox(window, "reveal", "hello")->isChecked()) {
        qFatal("The requirements changed without Windows Hello or the recovery key");
    }
    hello->cancel = false;

    factorBox(window, "reveal", "hello")->setChecked(true);
    factorBox(window, "export", "hello")->setChecked(true);
    auto prompts = hello->prompts;
    answerPrompt(password);
    button(window, QStringLiteral("Save requirements"))->click();
    if (!factorBox(window, "reveal", "hello")->isChecked() || hello->prompts != prompts + 1) {
        qFatal("Saving the requirements did not ask for Windows Hello");
    }

    const auto showRecordValue = [&window, &password] {
        navEntry(window, QStringLiteral("All items"))->click();
        credentials(window)->setCurrentRow(0);
        answerPrompt(password);
        button(window, QStringLiteral("Reveal"))->click();
        QApplication::processEvents();
    };
    const auto revealed = [&window] {
        return widgetTreeContains(window, QStringLiteral("dummy gated value"));
    };
    prompts = hello->prompts;
    showRecordValue();
    if (!revealed() || hello->prompts != prompts + 1) {
        qFatal("Reveal did not ask for Windows Hello");
    }
    button(window, QStringLiteral("Hide"))->click();

    // A lost or cancelled Hello falls back to the recovery key; cancelling that too refuses.
    hello->cancel = true;
    bool asked = false;
    navEntry(window, QStringLiteral("All items"))->click();
    credentials(window)->setCurrentRow(0);
    answerPrompt(password, [&asked] {
        whenShown(modal(QStringLiteral("Recovery key")), [&asked](QWidget* shown) {
            asked = true;
            static_cast<QDialog*>(shown)->reject();
        });
    });
    button(window, QStringLiteral("Reveal"))->click();
    if (!asked || revealed()) {
        qFatal("A cancelled Windows Hello check revealed the value");
    }
    answerPrompt(password, [&recovery] {
        whenShown(modal(QStringLiteral("Recovery key")), [&recovery](QWidget* shown) {
            auto* dialog = qobject_cast<QInputDialog*>(shown);
            dialog->setTextValue(recovery);
            dialog->accept();
        });
    });
    button(window, QStringLiteral("Reveal"))->click();
    if (!revealed()) {
        qFatal("The recovery key did not stand in for Windows Hello");
    }
    button(window, QStringLiteral("Hide"))->click();
    hello->cancel = false;

    // Saving a backup follows the Export row.
    QTemporaryDir exports;
    const auto target = exports.filePath(QStringLiteral("gated.vwbak"));
    button(window, QStringLiteral("Settings"))->click();
    hello->cancel = true;
    asked = false;
    whenShown([] { return qobject_cast<QFileDialog*>(QApplication::activeModalWidget()); }, [&](QWidget* shown) {
        answerPrompt(password, [&asked] {
            whenShown(modal(QStringLiteral("Recovery key")), [&asked](QWidget* prompt) {
                asked = true;
                // The refusal is then explained; close that too.
                whenShown(modal(QStringLiteral("Save encrypted backup")),
                          [](QWidget* warning) { static_cast<QDialog*>(warning)->accept(); });
                static_cast<QDialog*>(prompt)->reject();
            });
        });
        auto* dialog = qobject_cast<QFileDialog*>(shown);
        dialog->selectFile(target);
        static_cast<QDialog*>(dialog)->accept();
    });
    button(window, QStringLiteral("Save encrypted backup"))->click();
    if (!asked || QFileInfo::exists(target)) {
        qFatal("A backup was saved without the Export factors");
    }
    hello->cancel = false;

    // An enrolled authenticator guards reveal and export by default, and can be asked at unlock too.
    const auto seed = ProjectVault::Authenticator::newSeed();
    const auto code = ProjectVault::Authenticator::newRecoveryCode();
    bool inspected = false;
    button(window, QStringLiteral("Settings"))->click();
    whenShown(modal(QStringLiteral("Set up Authenticator")), [&window, &inspected](QWidget* dialog) {
        QString copied;
        Access::setPublisher(window, [&copied](const QString& text) {
            copied = text;
            return true;
        });
        auto* copy = findButton(*dialog, QStringLiteral("Copy recovery code"));
        if (copy) {
            copy->click();
        }
        Access::setPublisher(window, {});
        for (auto* shown : dialog->findChildren<QLabel*>()) {
            if (!copied.isEmpty() && shown->text() == copied) {
                inspected = !(shown->textInteractionFlags() & (Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard));
            }
        }
        static_cast<QDialog*>(dialog)->reject();
    });
    button(window, QStringLiteral("Authenticator (QR && recovery)"))->click();
    if (!inspected) {
        qFatal("The Authenticator recovery code is selectable or has no protected copy");
    }
    const auto then = QDateTime::currentSecsSinceEpoch() - 60;
    Access::enrollAuthenticator(window, seed, code, currentCode(seed, then), then);
    navEntry(window, QStringLiteral("All items"))->click();
    button(window, QStringLiteral("Settings"))->click();
    if (!factorBox(window, "reveal", "authenticator")->isChecked()
        || !factorBox(window, "export", "authenticator")->isChecked()
        || factorBox(window, "unlock", "authenticator")->isChecked()) {
        qFatal("Enrolling changed the defaults");
    }
    factorBox(window, "unlock", "authenticator")->setChecked(true);
    prompts = hello->prompts;
    // Strictest set so far: Hello, then the authenticator (its recovery code stands in for the phone).
    answerPrompt(password, [&code] { answerPrompt(code); });
    button(window, QStringLiteral("Save requirements"))->click();
    if (!factorBox(window, "unlock", "authenticator")->isChecked() || hello->prompts != prompts + 1) {
        qFatal("Changing the requirements did not ask for the strictest set");
    }

    lockVault(window);
    bool codeAsked = false;
    whenShown(modal(QStringLiteral("Authenticator approval")), [&codeAsked](QWidget* shown) {
        codeAsked = true;
        static_cast<QDialog*>(shown)->reject();
    });
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    button(window, QStringLiteral("Unlock vault"))->click();
    QApplication::processEvents();
    if (!codeAsked || findButton(window, QStringLiteral("Lock vault"))) {
        qFatal("The vault opened without its unlock code");
    }
    // The Windows Hello recovery key stands in for Hello only, never for the Authenticator.
    answerPrompt(recovery);
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    button(window, QStringLiteral("Unlock vault"))->click();
    QApplication::processEvents();
    if (findButton(window, QStringLiteral("Lock vault"))) {
        qFatal("The Windows Hello recovery key passed the unlock code");
    }
    answerPrompt(currentCode(seed, QDateTime::currentSecsSinceEpoch()));
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    button(window, QStringLiteral("Unlock vault"))->click();
    QApplication::processEvents();
    if (!findButton(window, QStringLiteral("Lock vault"))) {
        qFatal("The current code did not open the vault");
    }

    navEntry(window, QStringLiteral("All items"))->click();
    credentials(window)->setCurrentRow(0);
    bool triedRecovery = false;
    answerPrompt(password, [&recovery, &triedRecovery] {
        answerPrompt(recovery, [&triedRecovery] { triedRecovery = true; });
    });
    button(window, QStringLiteral("Reveal"))->click();
    QApplication::processEvents();
    if (!triedRecovery || revealed()) {
        qFatal("The Windows Hello recovery key passed the Authenticator");
    }

    // Turning Hello off asks for the strictest set and drops its ticks.
    button(window, QStringLiteral("Settings"))->click();
    answerPrompt(password, [&code] { answerPrompt(code); });
    button(window, QStringLiteral("Turn off Windows Hello"))->click();
    if (Access::isProtected(window) || factorBox(window, "reveal", "hello")->isChecked()
        || factorBox(window, "export", "hello")->isChecked()) {
        qFatal("Turning Windows Hello off left it required");
    }
}

// Reads the schema written in a catalog file; a non-empty `replacement` is written in its place, as an older version
// would have left it.
QString catalogSchema(const QString& path, const QString& password, const QString& replacement = {})
{
    const auto name = QStringLiteral("Vaultwerk.Catalog.Schema");
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(password));
    Database db;
    KeePass2Reader reader;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || !reader.readDatabase(&file, key, &db)) {
        qFatal("The catalog file could not be read");
    }
    file.close();
    if (!replacement.isEmpty()) {
        db.metadata()->customData()->set(name, replacement);
        KeePass2Writer writer;
        if (!file.open(QIODevice::WriteOnly) || !writer.writeDatabase(&file, &db)) {
            qFatal("The catalog file could not be written");
        }
    }
    return db.metadata()->customData()->value(name);
}

// A vault from 1.2 offers a backup once per unlock, and the backup still opens in 1.2.
void testOldVaultBackupOffer()
{
    QTemporaryDir directory;
    if (!directory.isValid()) {
        qFatal("Test directory creation failed");
    }
    const auto path = directory.filePath(QStringLiteral("catalog.kdbx"));
    const auto password = QStringLiteral("dummy-old-vault-password");
    const auto seed = ProjectVault::Authenticator::newSeed();
    const auto code = ProjectVault::Authenticator::newRecoveryCode();
    {
        // The code asked at unlock is written to the catalog, so it is the first save after opening.
        QString error;
        const auto then = QDateTime::currentSecsSinceEpoch() - 60;
        ProjectVault::CatalogStore store(path);
        if (!store.open(password, true, error)
            || !ProjectVault::Authenticator::enroll(store, seed, code, {}, currentCode(seed, then), then, error)
            || !store.saveSignInPolicy(ProjectVault::withFactor({}, ProjectVault::GatedAction::Unlock,
                                                                ProjectVault::Factor::Authenticator, true),
                                       error)) {
            qFatal("Old vault fixture failed: %s", qPrintable(error));
        }
    }
    catalogSchema(path, password, QStringLiteral("4"));

    ProjectVault::ProjectVaultWidget window(path);
    window.show();
    QApplication::processEvents();
    const auto unlock = [&](const QString& approval, const std::function<void(QMessageBox*)>& answer) {
        int offers = 0;
        whenShown(modal(QStringLiteral("Save a backup first?")), [&offers, &answer](QWidget* shown) {
            ++offers;
            auto* box = qobject_cast<QMessageBox*>(shown);
            if (!box->text().startsWith(QStringLiteral("Version 1.2 can't open this vault after your next change."))) {
                qFatal("The backup offer does not say why");
            }
            answer(box);
        });
        answerPrompt(approval);
        passwordField(window, QStringLiteral("Master key"))->setText(password);
        button(window, QStringLiteral("Unlock vault"))->click();
        QApplication::processEvents();
        if (offers != 1) {
            qFatal("A vault of an older version was not offered a backup once");
        }
    };

    // The app can lock while the offer is open.
    unlock(code, [&window](QMessageBox*) { lockVault(window); });
    if (findButton(window, QStringLiteral("Lock vault"))) {
        qFatal("The backup offer kept the vault open");
    }
    unlock(code, [&window](QMessageBox* box) { button(*box, QStringLiteral("Not now"))->click(); });
    if (!findButton(window, QStringLiteral("Lock vault")) || catalogSchema(path, password) != QStringLiteral("4")) {
        qFatal("Declining the backup did not simply open the vault");
    }
    lockVault(window);

    const auto target = directory.filePath(QStringLiteral("before.vwbak"));
    const auto recovery = QStringLiteral("dummy-old-vault-recovery");
    unlock(currentCode(seed, QDateTime::currentSecsSinceEpoch()), [&](QMessageBox* box) {
        whenShown([] { return qobject_cast<QFileDialog*>(QApplication::activeModalWidget()); }, [&](QWidget* shown) {
            answerPrompt(password, [&recovery] {
                answerPrompt(recovery, [&recovery] {
                    answerPrompt(recovery, [] {
                        whenShown(modal(QStringLiteral("Backup saved")),
                                  [](QWidget* notice) { static_cast<QDialog*>(notice)->accept(); });
                    });
                });
            });
            auto* dialog = qobject_cast<QFileDialog*>(shown);
            dialog->selectFile(target);
            static_cast<QDialog*>(dialog)->accept();
        });
        button(*box, QStringLiteral("Save backup"))->click();
    });
    if (catalogSchema(path, password) != QStringLiteral("5")) {
        qFatal("The unlock code was expected to save the catalog");
    }
    // Looked at from outside: restoring in this version would save the catalog as schema 5.
    auto archiveKey = QSharedPointer<CompositeKey>::create();
    archiveKey->addKey(QSharedPointer<PasswordKey>::create(recovery));
    Database archive;
    KeePass2Reader reader;
    QFile file(target);
    if (!file.open(QIODevice::ReadOnly) || !reader.readDatabase(&file, archiveKey, &archive)
        || archive.rootGroup()->entries().size() != 1) {
        qFatal("The offered backup can't be read");
    }
    const auto extracted = directory.filePath(QStringLiteral("extracted.kdbx"));
    const auto bytes = archive.rootGroup()->entries().first()->attachments()->value(QStringLiteral("catalog.kdbx"));
    QFile catalog(extracted);
    if (!catalog.open(QIODevice::WriteOnly) || catalog.write(bytes) != bytes.size()) {
        qFatal("The catalog in the backup could not be extracted");
    }
    catalog.close();
    if (catalogSchema(extracted, password) != QStringLiteral("4")) {
        qFatal("Version 1.2 could not open the offered backup");
    }

    // Nothing is offered again once the vault has the new schema.
    lockVault(window);
    answerPrompt(code);
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    button(window, QStringLiteral("Unlock vault"))->click();
    if (!findButton(window, QStringLiteral("Lock vault")) || QApplication::activeModalWidget()) {
        qFatal("An upgraded vault did not open quietly");
    }
}

void saveScreenshots()
{
    const auto target = qEnvironmentVariable("VAULTWERK_SCREENSHOT_DIR");
    if (target.isEmpty() || !QDir().mkpath(target)) {
        return;
    }
    QSettings ui(QStringLiteral("Vaultwerk"), QStringLiteral("UI"));
    const bool hadTheme = ui.contains(QStringLiteral("darkMode"));
    const auto storedTheme = ui.value(QStringLiteral("darkMode"));
    QTemporaryDir directory;
    ProjectVault::ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    window.resize(1280, 800);
    window.show();
    const auto toggle = [&window] {
        auto* theme = findButton(window, QStringLiteral("Switch to dark mode"));
        (theme ? theme : button(window, QStringLiteral("Switch to light mode")))->click();
        QApplication::processEvents();
    };
    const auto shoot = [&](const QString& name) {
        for (int pass = 0; pass < 2; ++pass) {
            QApplication::processEvents();
            const bool dark = findButton(window, QStringLiteral("Switch to light mode")) != nullptr;
            window.grab().save(QDir(target).filePath(name + (dark ? QStringLiteral("-dark.png") : QStringLiteral("-light.png"))));
            toggle();
        }
    };
    shoot(QStringLiteral("unlock"));
    button(window, QStringLiteral("Open sample vault"))->click();
    shoot(QStringLiteral("overview"));
    navEntry(window, QStringLiteral("All items"))->click();
    credentials(window)->setCurrentRow(0);
    shoot(QStringLiteral("list-inspector"));
    button(window, QStringLiteral("Settings"))->click();
    shoot(QStringLiteral("settings"));
    navEntry(window, QStringLiteral("Security audit"))->click();
    shoot(QStringLiteral("audit"));
    navEntry(window, QStringLiteral("Key generator"))->click();
    shoot(QStringLiteral("generator"));
    navEntry(window, QStringLiteral("All items"))->click();
    credentials(window)->setCurrentRow(0);
    for (int pass = 0; pass < 2; ++pass) {
        QTimer::singleShot(0, [&target] {
            auto* dialog = recordDialog();
            QApplication::processEvents();
            const bool dark = qApp->styleSheet().contains(QStringLiteral("Dark Theme"));
            dialog->grab().save(QDir(target).filePath(dark ? QStringLiteral("record-dialog-dark.png")
                                                          : QStringLiteral("record-dialog-light.png")));
            dialog->reject();
        });
        button(window, QStringLiteral("New secret"))->click();
        toggle();
    }
    if (hadTheme) {
        ui.setValue(QStringLiteral("darkMode"), storedTheme);
    } else {
        ui.remove(QStringLiteral("darkMode"));
    }
}

// A login keeps its earlier passwords, in the shared vault and in its own file. They are shown one at a time after the
// Reveal approval, can be restored, and are gone from the dialog when the vault locks.
void testPreviousPasswords()
{
    QTemporaryDir directory;
    if (!directory.isValid()) {
        qFatal("Test directory creation failed");
    }
    ProjectVault::ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    window.resize(1280, 800);
    window.show();
    QApplication::processEvents();
    const auto password = QStringLiteral("dummy-previous-password");
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    passwordField(window, QStringLiteral("Confirm master key"))->setText(password);
    button(window, QStringLiteral("Create encrypted vault"))->click();
    QApplication::processEvents();
    const auto title = QStringLiteral("Previous passwords");
    const auto first = QStringLiteral("dummy first value");
    const auto second = QStringLiteral("dummy second value");

    // Only a login has them.
    navEntry(window, QStringLiteral("All items"))->click();
    answerStore({password});
    QTimer::singleShot(0, [] {
        fillMetadata(QStringLiteral("Key"), QStringLiteral("API key"), {}, 0, QStringLiteral("Website"), {},
                     QStringLiteral("dummy key value"));
    });
    button(window, QStringLiteral("New secret"))->click();
    if (!findButton(window, QStringLiteral("Reveal")) || findButton(window, title)) {
        qFatal("An API key is not shown, or offers previous passwords");
    }

    for (int tier = 0; tier <= 1; ++tier) {
        const auto name = QStringLiteral("Login %1").arg(tier);
        const auto own = tier == 0 ? password : QStringLiteral("dummy-own-login-password");
        const auto select = [&window, &name] {
            navEntry(window, QStringLiteral("All items"))->click();
            auto* list = credentials(window);
            for (int row = 0; row < list->count(); ++row) {
                if (rowName(list, row) == name) {
                    list->setCurrentRow(row);
                    QApplication::processEvents();
                    return;
                }
            }
            qFatal("List row missing: %s", qPrintable(name));
        };
        const auto open = [&](const std::function<void(QDialog*)>& action) {
            bool opened = false;
            answerPrompt(own, [&] {
                whenShown(modal(title), [&opened, &action](QWidget* shown) {
                    opened = true;
                    action(qobject_cast<QDialog*>(shown));
                });
            });
            button(window, title)->click();
            QApplication::processEvents();
            if (!opened) {
                qFatal("The previous passwords did not open");
            }
        };

        // The form only makes Standard logins; one with its own file was another kind of item before.
        ProjectVault::CatalogRecord login;
        login.name = name;
        login.type = QStringLiteral("Password");
        login.isAccount = true;
        login.username = QStringLiteral("user@example.test");
        login.protection = tier == 0 ? QStringLiteral("Standard") : QStringLiteral("Independent vault");
        ProjectVault::ProjectVaultWidgetTestAccess::saveRecord(window, login);
        select();
        answerStore(tier == 0 ? QStringList{own} : QStringList{own, own});
        QTimer::singleShot(0, [&first] {
            auto* dialog = recordDialog();
            field<QPlainTextEdit>(dialog, "recordValue")->setPlainText(first);
            saveDialog(dialog);
        });
        button(window, QStringLiteral("Edit"))->click();
        answerPrompt(own);
        button(window, title)->click();
        if (!labelWithText(window, QStringLiteral("No previous passwords are stored yet."))) {
            qFatal("A new login does not say that it has no previous passwords");
        }
        answerStore({own});
        QTimer::singleShot(0, [&second] {
            auto* dialog = recordDialog();
            field<QPlainTextEdit>(dialog, "recordValue")->setPlainText(second);
            saveDialog(dialog);
        });
        button(window, QStringLiteral("Edit"))->click();

        open([&](QDialog* dialog) {
            if (widgetTreeContains(*dialog, first)) {
                qFatal("A previous password is shown before it is asked for");
            }
            button(*dialog, QStringLiteral("Show"))->click();
            if (!widgetTreeContains(*dialog, first) || findButton(*dialog, QStringLiteral("Show"))) {
                qFatal("The previous password is not shown, or is not the only one");
            }
            button(*dialog, QStringLiteral("Hide"))->click();
            if (widgetTreeContains(*dialog, first)) {
                qFatal("The previous password was not hidden");
            }
            button(*dialog, QStringLiteral("Show"))->click();
            auto* expiry = dialog->findChild<QTimer*>(QStringLiteral("previousExpiry"));
            if (!expiry || !expiry->isActive()) {
                qFatal("A shown previous password stays visible");
            }
            expiry->start(0);
            QApplication::processEvents();
            if (widgetTreeContains(*dialog, first)) {
                qFatal("The previous password was not hidden in time");
            }
            answerStore({own});
            button(*dialog, QStringLiteral("Restore"))->click();
        });
        answerPrompt(own);
        button(window, QStringLiteral("Reveal"))->click();
        if (!widgetTreeContains(window, first)) {
            qFatal("The previous password was not restored");
        }

        open([&](QDialog* dialog) {
            button(*dialog, QStringLiteral("Show"))->click();
            if (!widgetTreeContains(*dialog, second)) {
                qFatal("Restoring did not keep the password it replaced");
            }
            emit qApp->applicationStateChanged(Qt::ApplicationInactive);
            if (widgetTreeContains(*dialog, second)
                || dialog->findChild<QTimer*>(QStringLiteral("previousExpiry"))->isActive()) {
                qFatal("Leaving the app kept a previous password visible");
            }
            button(*dialog, QStringLiteral("Show"))->click();
            lockVault(window);
            if (dialog->isVisible() || widgetTreeContains(*dialog, second)) {
                qFatal("Locking left a previous password in the dialog");
            }
        });
        if (findButton(window, QStringLiteral("Lock vault"))) {
            qFatal("The vault did not lock over the previous passwords");
        }
        passwordField(window, QStringLiteral("Master key"))->setText(password);
        button(window, QStringLiteral("Unlock vault"))->click();
        QApplication::processEvents();
    }
}

// With the browser connection on, the window locks as before while the session keeps the vault for the browser.
// Always gives the PIN of turnBrowserOn().
class PinPrompt final : public ProjectVault::BrowserPrompt
{
public:
    std::optional<QString> pin(const ProjectVault::ApprovalRequest&, const QString&) override
    {
        return QStringLiteral("402718");
    }
    std::optional<QString> masterPassword(const QString&, const QString&) override
    {
        return std::nullopt;
    }
    std::optional<QString> ownPassword(const ProjectVault::ApprovalRequest&, const QString&) override
    {
        return std::nullopt;
    }
    void dismiss() override
    {
    }
};

// What the browser saves while the window is open and unlocked, with the browser connection on.
void testBrowserSaves(ProjectVault::ProjectVaultWidget& window)
{
    using Access = ProjectVault::ProjectVaultWidgetTestAccess;
    const auto check = [](bool condition, const char* context) {
        if (!condition) {
            qFatal("Browser save regression: %s", context);
        }
    };
    QString error;
    const QByteArray token("dummy-window-pairing-token");
    auto& store = Access::store(window);
    check(store.saveBrowserAccess(ProjectVault::withBrowser(store.browserAccess(), QStringLiteral("Test"), token), error),
          "pairing");
    FakeHello hello;
    PinPrompt prompt;
    ProjectVault::BrowserBroker broker(window.session(), hello, prompt);
    const auto save = [&](const QString& username, const QString& password) {
        QJsonObject answer;
        broker.handle(1,
                      {{QStringLiteral("v"), 1},
                       {QStringLiteral("id"), 1},
                       {QStringLiteral("type"), QStringLiteral("save")},
                       {QStringLiteral("token"), QString::fromLatin1(token.toBase64())},
                       {QStringLiteral("origin"), QStringLiteral("https://saved.example.com")},
                       {QStringLiteral("username"), username},
                       {QStringLiteral("password"), password}},
                      [&answer](const QJsonObject& reply) { answer = reply; });
        return answer.value(QStringLiteral("ok")).toBool() ? answer.value(QStringLiteral("result")).toString()
                                                           : answer.value(QStringLiteral("error")).toString();
    };
    const auto rows = [&window] {
        QStringList names;
        auto* list = credentials(window);
        for (int row = 0; row < list->count(); ++row) {
            names.append(rowName(list, row));
        }
        return names;
    };
    const auto title = [&window] { return window.findChild<QLabel*>(QStringLiteral("recordTitle"))->text(); };
    const auto host = QStringLiteral("saved.example.com");
    const auto user = QStringLiteral("browser user");

    navEntry(window, QStringLiteral("All items"))->click();
    const auto before = rows();
    const auto selected = title();
    check(!before.contains(host), "nothing was saved before");
    check(save(user, QStringLiteral("dummy browser value")) == QStringLiteral("saved"), "save a new login");
    check(rows().size() == before.size() + 1 && rows().contains(host), "the new login appears in the open window");
    check(title() == selected, "the selected item stays selected");

    // On another page the window stays there.
    navEntry(window, QStringLiteral("Security audit"))->click();
    check(save(QStringLiteral("second user"), QStringLiteral("dummy browser value")) == QStringLiteral("saved"),
          "save from another page");
    check(navEntry(window, QStringLiteral("Security audit"))->isChecked(), "the page stays open");
    navEntry(window, QStringLiteral("All items"))->click();
    check(rows().size() == before.size() + 2, "both are listed");

    // While the login is being edited the browser has to wait, and afterwards both changes are there.
    auto* list = credentials(window);
    for (int row = 0; row < list->count(); ++row) {
        if (rowName(list, row) == host && rowSubtitle(list, row).contains(user)) {
            list->setCurrentRow(row);
        }
    }
    check(title() == host, "select the saved login");
    QString during;
    QTimer::singleShot(0, [&] {
        auto* dialog = recordDialog();
        field<QLineEdit>(dialog, "recordName")->setText(QStringLiteral("Edited meanwhile"));
        during = save(user, QStringLiteral("dummy second value"));
        saveDialog(dialog);
    });
    button(window, QStringLiteral("Edit"))->click();
    QApplication::processEvents();
    check(during == QStringLiteral("busy"), "a save waits for an open dialog");
    check(rows().contains(QStringLiteral("Edited meanwhile")), "the edit is saved");
    check(save(user, QStringLiteral("dummy second value")) == QStringLiteral("updated"), "the save works afterwards");
    check(rows().contains(QStringLiteral("Edited meanwhile")) && title() == QStringLiteral("Edited meanwhile"),
          "the edit is kept by the save");
    for (const auto& record : Access::records(window)) {
        if (record.name == QStringLiteral("Edited meanwhile")) {
            check(record.rotated == QDate::currentDate().toString(Qt::ISODate), "the window has the updated date");
        }
    }
}

void testBrowserSession()
{
    using Access = ProjectVault::ProjectVaultWidgetTestAccess;
    QTemporaryDir directory;
    if (!directory.isValid()) {
        qFatal("Test directory creation failed");
    }
    const auto check = [](bool condition, const char* context) {
        if (!condition) {
            qFatal("Browser session regression: %s", context);
        }
    };
    const auto path = directory.filePath(QStringLiteral("catalog.kdbx"));
    ProjectVault::ProjectVaultWidget window(path);
    auto* hello = Access::useFakeHello(window);
    int exits = 0;
    Access::useTray(window, &exits);
    window.resize(1280, 800);
    window.show();
    QApplication::processEvents();
    const auto password = QStringLiteral("dummy-browser-session-password");
    auto& session = window.session();
    const auto open = [&window] { return findButton(window, QStringLiteral("Lock vault")) != nullptr; };
    const auto unlock = [&](const QString& typed) {
        passwordField(window, QStringLiteral("Master key"))->setText(typed);
        button(window, QStringLiteral("Unlock vault"))->click();
        QApplication::processEvents();
        return open();
    };
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    passwordField(window, QStringLiteral("Confirm master key"))->setText(password);
    button(window, QStringLiteral("Create encrypted vault"))->click();
    QApplication::processEvents();

    // Off: locking closes the vault, and there is no tray icon.
    check(!session.store() && !Access::tray(window), "a vault without a PIN is not for the browser");
    lockVault(window);
    check(!session.held(), "locking keeps nothing while the connection is off");
    check(unlock(password), "unlock without a kept vault");

    Access::turnBrowserOn(window);
    check(session.store() == &Access::store(window) && Access::tray(window), "the PIN turns the connection on");
    ProjectVault::CatalogRecord login;
    login.name = QStringLiteral("Example");
    login.type = QStringLiteral("Password");
    login.isAccount = true;
    Access::saveRecord(window, login);

    lockVault(window);
    check(!open() && !Access::store(window).isOpen() && Access::records(window).isEmpty(), "the window is locked");
    check(session.held() && session.store() == session.held() && session.held()->records().size() == 1,
          "the browser can still use the vault");

    // The window asks for the master password all the same.
    auto* held = session.held();
    check(!unlock(QStringLiteral("dummy-wrong-password")) && session.held() == held && held->isOpen(),
          "a wrong password leaves the kept vault alone");
    check(anyLabelContains(window, QStringLiteral("Could not unlock")), "a wrong password is reported");
    check(unlock(password) && !session.held() && session.store() == &Access::store(window)
              && Access::records(window).size() == 1,
          "the right password takes the kept vault back");
    auto record = Access::records(window).first();
    record.notes = QStringLiteral("saved after taking it back");
    Access::saveRecord(window, record);

    // The time starts at the master password; when it is over, the window goes on.
    session.limitMs = 1;
    lockVault(window);
    check(unlock(password), "unlock with a short time");
    QTest::qWait(50);
    check(!session.store() && open() && Access::store(window).isOpen(), "the window outlives the browser's time");
    lockVault(window);
    check(!session.held(), "nothing is kept after the time");
    session.limitMs = 60 * 60 * 1000;
    check(unlock(password) && session.store(), "the next unlock starts the time again");

    testBrowserSaves(window);

    // The Unlock factors count as before. A cancelled Hello or a wrong key leaves the kept vault where it is.
    const auto recovery = turnOnHello(window, password);
    lockVault(window);
    check(session.held() && session.held()->isProtected(), "a protected vault is kept too");
    hello->cancel = true;
    check(!unlock(password) && session.held(), "a cancelled Windows Hello leaves the kept vault");
    hello->cancel = false;
    check(!unlock(QStringLiteral("dummy-wrong-password")) && session.held(), "Hello does not replace the password");
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    answerPrompt(QString(QStringLiteral("AB")).repeated(32));
    button(window, QStringLiteral("Use recovery key"))->click();
    QApplication::processEvents();
    check(!open() && session.held(), "a wrong recovery key leaves the kept vault");
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    answerPrompt(recovery);
    button(window, QStringLiteral("Use recovery key"))->click();
    QApplication::processEvents();
    check(open(), "the recovery key takes the kept vault back");
    lockVault(window);
    const auto prompts = hello->prompts;
    check(unlock(password) && hello->prompts == prompts + 1, "Windows Hello takes the kept vault back");

    // The unlock code: a wrong one gives the vault back to the session, and a lock during the prompt closes it.
    const auto seed = ProjectVault::Authenticator::newSeed();
    const auto then = QDateTime::currentSecsSinceEpoch() - 60;
    const auto recoveryCode = ProjectVault::Authenticator::newRecoveryCode();
    Access::enrollAuthenticator(window, seed, recoveryCode, currentCode(seed, then), then);
    QString error;
    check(Access::store(window).saveSignInPolicy(
              ProjectVault::withFactor(Access::store(window).signInPolicy(), ProjectVault::GatedAction::Unlock,
                                       ProjectVault::Factor::Authenticator, true),
              error),
          "ask for a code at unlock");
    lockVault(window);
    answerPrompt(QStringLiteral("not a code"));
    check(!unlock(password) && session.held() && session.held()->isSealed() && !Access::store(window).isOpen(),
          "a wrong unlock code gives the vault back");
    whenShown(inputPrompt(), [&session](QWidget*) { session.lockAll(); });
    check(!unlock(password) && !session.held() && !Access::store(window).isOpen(),
          "locking the computer during the unlock code closes the vault");
    // Not the six-digit code: a slow run could reach the next one before it is checked.
    answerPrompt(recoveryCode);
    check(unlock(password), "unlock with a code");
    check(session.store(), "unlocking after everything was locked starts the time");

    // Closing the window locks and hides it. The tray menu brings it back, locks everything, or ends the application.
    check(!window.close() && window.isHidden() && session.held() && exits == 0, "closing leaves Vaultwerk in the tray");
    const auto trayAction = [&window](const QString& text) {
        for (auto* action : Access::tray(window)->contextMenu()->actions()) {
            if (action->text() == text) {
                action->trigger();
                return;
            }
        }
        qFatal("Tray action missing: %s", qPrintable(text));
    };
    trayAction(QStringLiteral("Open Vaultwerk"));
    check(window.isVisible() && !open() && session.held(), "the tray opens the locked window");
    held = session.held();
    trayAction(QStringLiteral("Lock now"));
    check(!session.held() && !session.store() && !held->isOpen() && Access::tray(window), "Lock now closes the kept vault");
    answerPrompt(recoveryCode);
    check(unlock(password), "unlock after Lock now");
    trayAction(QStringLiteral("Quit"));
    check(window.isHidden() && exits == 1 && !session.held() && !Access::store(window).isOpen(), "Quit really ends it");
}

// Settings > Browser and the guide for leaving Google, with a private registry path and data folder.
void testBrowserSettings()
{
    using namespace ProjectVault;
    using Access = ProjectVaultWidgetTestAccess;
    const auto check = [](bool condition, const char* context) {
        if (!condition) {
            qFatal("Browser settings regression: %s", context);
        }
    };
    QStandardPaths::setTestModeEnabled(true);
    const auto root = QStringLiteral("Software\\VaultwerkTest-") + QUuid::createUuid().toString(QUuid::WithoutBraces);
    const auto manifest = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation)
                          + QStringLiteral("/Vaultwerk/browser/com.vaultwerk.bridge.json");
    QFile::remove(manifest);
    const auto content = [&manifest] {
        QFile file(manifest);
        return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
    };
    const auto anyRegistered = [&root] {
        return std::any_of(std::begin(AllBrowsers), std::end(AllBrowsers),
                           [&root](Browser browser) { return isRegistered(browser, root); });
    };
    QTemporaryDir directory;
    const QDir folder(directory.path());
    const auto touch = [&folder](const QString& name) {
        QFile file(folder.filePath(name));
        if (!folder.mkpath(QFileInfo(file).absolutePath()) || !file.open(QIODevice::WriteOnly)) {
            qFatal("Test file creation failed");
        }
    };
    check(folder.mkpath(QStringLiteral("program")), "program folder");
    const auto program = folder.filePath(QStringLiteral("program"));
    const auto bridge = QDir(program).filePath(QStringLiteral("vaultwerk-bridge.exe"));
    const auto path = folder.filePath(QStringLiteral("catalog.kdbx"));
    const auto password = QStringLiteral("dummy-browser-settings-password");
    const auto pin = QStringLiteral("402718");
    ProjectVaultWidget window(path);
    Access::useFakeHello(window);
    Access::useProgram(window, root, program);
    int exits = 0;
    Access::useTray(window, &exits);
    window.show();
    window.resize(980, 640);
    QApplication::processEvents();
    // On a busy PC the steps between two unlocks can take longer than the two minutes without a key press.
    window.findChild<QTimer*>(QStringLiteral("vaultIdleTimer"))->setInterval(60 * 60 * 1000);
    auto& session = window.session();
    const auto access = [&window] { return Access::store(window).browserAccess(); };
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    passwordField(window, QStringLiteral("Confirm master key"))->setText(password);
    button(window, QStringLiteral("Create encrypted vault"))->click();
    QApplication::processEvents();
    button(window, QStringLiteral("Settings"))->click();
    auto* statusLabel = window.findChild<QLabel*>(QStringLiteral("browserStatus"));
    check(statusLabel, "the Browser card");
    auto* card = statusLabel->parentWidget();
    check(anyLabelContains(*card, QStringLiteral("While Vaultwerk is unlocked for the browser, its key stays in memory for "
                                                 "up to 4 hours. Filling a password or a card asks for the Vaultwerk PIN and Windows "
                                                 "Hello, not for the Authenticator code. Filling only a user name, or a 2FA "
                                                 "code within 60 seconds after its password, does not ask. On any payment page "
                                                 "the names, banks and last four digits of your cards can be seen before "
                                                 "that.")),
          "the card says what turning on means");
    const auto shared = QStringLiteral("Someone who uses your Windows account can change the extension's files, or load a "
                                       "false one, and collect passwords and cards you fill or type afterwards. They can't "
                                       "open the vault with that. The only full protection is a separate Windows account for them, "
                                       "without administrator rights.");
    check(anyLabelContains(*card, shared), "the card warns about people who share the Windows account");
    const auto turnOn = QStringLiteral("Turn on the browser connection");
    const auto turnOff = QStringLiteral("Turn off the browser connection");
    const auto changePin = QStringLiteral("Change PIN");
    const auto status = [statusLabel] { return statusLabel->text(); };
    const auto isOff = [&] {
        return !session.isEnabled() && !hasPin(access()) && !anyRegistered() && !QFile::exists(manifest)
               && findButton(*card, turnOn) && !findButton(*card, changePin) && !findButton(*card, QStringLiteral("Lock now"))
               && status() == QStringLiteral("Off.");
    };
    check(isOff(), "it is off by default");
    const auto expectWarning = [](const QString& title, QString* said) {
        whenShown(modal(title), [said](QWidget* shown) {
            auto* notice = qobject_cast<QMessageBox*>(shown);
            if (!notice) {
                qFatal("A message was expected");
            }
            *said = notice->text();
            notice->accept();
        });
    };

    // Without the helper there is nothing to register.
    QString said;
    expectWarning(turnOn, &said);
    button(*card, turnOn)->click();
    check(said.contains(QStringLiteral("vaultwerk-bridge.exe")) && isOff(), "a missing helper is reported");
    touch(QStringLiteral("program/vaultwerk-bridge.exe"));

    // The master password comes first.
    answerPrompt(QStringLiteral("dummy-wrong-password"), [&] { expectWarning(turnOn, &said); });
    button(*card, turnOn)->click();
    check(isOff(), "a wrong master password turns nothing on");

    // The PIN dialog says what is wrong until everything is right. `answer` fills it in and ends it.
    const auto answerPin = [&](const QString& title, const std::function<void(QDialog*)>& answer) {
        answerPrompt(password, [=] {
            whenShown(modal(title), [=](QWidget* shown) {
                if (qobject_cast<QInputDialog*>(shown)) {
                    qFatal("The PIN dialog did not open");
                }
                check(shown->width() <= 980 && shown->height() <= 640, "the dialog fits");
                for (const auto* text : shown->findChildren<QLabel*>()) {
                    check(text->height() >= text->heightForWidth(text->width()), "the dialog cuts nothing");
                }
                answer(static_cast<QDialog*>(shown));
            });
        });
    };
    const auto type = [](QDialog* dialog, const QString& first, const QString& second) {
        auto* one = field<QLineEdit>(dialog, "browserPin");
        auto* two = field<QLineEdit>(dialog, "browserPinAgain");
        if (one->echoMode() != QLineEdit::Password || two->echoMode() != QLineEdit::Password
            || one->accessibleName().isEmpty() || two->accessibleName().isEmpty()) {
            qFatal("The PIN fields are visible or have no name");
        }
        one->setText(first);
        two->setText(second);
    };
    const auto problemAfter = [](QDialog* dialog, const QString& accept) {
        button(*dialog, accept)->click();
        if (!dialog->isVisible()) {
            qFatal("The PIN dialog accepted a wrong entry");
        }
        return field<QLabel>(dialog, "browserPinProblem")->text();
    };
    const auto pick = [](QDialog* dialog, const QStringList& names) {
        for (const auto& name : names) {
            field<QCheckBox>(dialog, qPrintable(QStringLiteral("browser") + name))->setChecked(true);
        }
    };
    const auto complete = [&](QDialog* dialog) {
        type(dialog, pin, pin);
        pick(dialog, {QStringLiteral("Chrome"), QStringLiteral("Brave")});
        button(*dialog, QStringLiteral("Turn on"))->click();
    };
    answerPin(turnOn, [&](QDialog* dialog) {
        const auto accept = QStringLiteral("Turn on");
        check(anyLabelContains(*dialog, QStringLiteral("For someone who knows your Windows PIN, this PIN is the real barrier. "
                                                       "Don't use your Windows PIN or a birthday.")),
              "the PIN dialog says what the PIN is for");
        pick(dialog, {QStringLiteral("Chrome")});
        type(dialog, QStringLiteral("4027"), QStringLiteral("4027"));
        check(problemAfter(dialog, accept) == QStringLiteral("Use at least 6 digits."), "a short PIN");
        type(dialog, QStringLiteral("123456"), QStringLiteral("123456"));
        check(problemAfter(dialog, accept) == QStringLiteral("Choose digits that are not all the same or in a row."),
              "an easy PIN");
        type(dialog, pin, QStringLiteral("402719"));
        check(problemAfter(dialog, accept) == QStringLiteral("The two PINs are not the same."), "two different PINs");
        field<QCheckBox>(dialog, "browserChrome")->setChecked(false);
        type(dialog, pin, pin);
        check(problemAfter(dialog, accept) == QStringLiteral("Choose at least one browser."), "no browser");
        button(*dialog, QStringLiteral("Cancel"))->click();
    });
    button(*card, turnOn)->click();
    check(isOff(), "cancelling turns nothing on");
    // Locking closes the dialog.
    answerPin(turnOn, [&](QDialog* dialog) {
        type(dialog, pin, pin);
        lockVault(window);
        check(!dialog->isVisible() && field<QLineEdit>(dialog, "browserPin")->text().isEmpty(), "a lock ends the PIN dialog");
    });
    button(*card, turnOn)->click();
    const auto unlock = [&] {
        passwordField(window, QStringLiteral("Master key"))->setText(password);
        button(window, QStringLiteral("Unlock vault"))->click();
        QApplication::processEvents();
        button(window, QStringLiteral("Settings"))->click();
    };
    check(!session.isEnabled() && !anyRegistered(), "a lock turns nothing on");
    unlock();
    check(isOff(), "still off after the lock");

    // Nothing stays half on: Windows refuses the entry, or the vault can't be saved.
    Access::useProgram(window, QStringLiteral("Software\\") + QString(300, QLatin1Char('x')), program);
    answerPin(turnOn, [&](QDialog* dialog) {
        expectWarning(turnOn, &said);
        complete(dialog);
    });
    button(*card, turnOn)->click();
    Access::useProgram(window, root, program);
    check(said.contains(QStringLiteral("could not be registered")) && isOff(), "a refused registration");
    {
        // Open without letting others replace it.
        QFile held(path);
        check(held.open(QIODevice::ReadOnly), "hold the catalog file");
        said.clear();
        answerPin(turnOn, [&](QDialog* dialog) {
            expectWarning(turnOn, &said);
            complete(dialog);
        });
        button(*card, turnOn)->click();
        check(!said.isEmpty() && isOff(), "a vault that can't be saved");
    }

    answerPin(turnOn, complete);
    button(*card, turnOn)->click();
    check(session.isEnabled() && session.store() && pinMatches(access(), pin) && Access::tray(window), "turned on");
    check(isRegistered(Browser::Chrome, root) && !isRegistered(Browser::Edge, root) && isRegistered(Browser::Brave, root)
              && content() == hostManifest(bridge),
          "the chosen browsers are registered with this program's helper");
    check(status() == QStringLiteral("On. Registered for: Chrome, Brave.") && findButton(*card, turnOff)
              && !findButton(*card, turnOn),
          "the card shows that it is on");

    // What a browser changes appears at once.
    const QByteArray token("dummy-settings-token");
    QString error;
    const auto save = [&](const QJsonObject& next) {
        check(Access::store(window).saveBrowserAccess(next, error), "save the browser data");
        session.notifyAccessChanged();
        QApplication::processEvents();
    };
    check(anyLabelContains(*card, QStringLiteral("No browser is connected yet.")), "no browser is paired");
    save(withNever(withBrowser(withBrowser(access(), QStringLiteral("Chrome"), token), QString(400, QLatin1Char('W')),
                               QByteArray("dummy-other-token")),
                   QStringLiteral("never.example.com"), true));
    const auto removeChrome = QStringLiteral("Remove the browser Chrome");
    const auto removeSite = QStringLiteral("Remove the site never.example.com");
    check(findButton(*card, removeChrome) && findButton(*card, removeSite), "both can be removed");
    check(anyLabelContains(*card, QLocale().toString(QDate::currentDate(), QLocale::ShortFormat)), "since when it is paired");

    // At the smallest size and in both themes nothing is cut off, whatever a browser calls itself.
    touch(QStringLiteral("program/extension/manifest.json"));
    button(window, QStringLiteral("Settings"))->click();
    for (int theme = 0; theme < 2; ++theme) {
        QApplication::processEvents();
        auto* body = window.findChild<QWidget*>(QStringLiteral("settingsBody"));
        check(window.width() == 980 && body->width() <= body->parentWidget()->width(), "the page fits the window");
        for (auto* child : card->findChildren<QWidget*>()) {
            if (!child->isVisible()) {
                continue;
            }
            const QRect at(child->mapTo(card, QPoint()), child->size());
            const auto* text = qobject_cast<QLabel*>(child);
            if (!card->rect().contains(at) || (qobject_cast<QPushButton*>(child) && child->width() < child->sizeHint().width())
                || (text && text->wordWrap() && child->height() < text->heightForWidth(child->width()))) {
                qFatal("The Browser card cuts off %s", qPrintable(child->accessibleName() + child->objectName()));
            }
            if (child->focusPolicy() != Qt::NoFocus && qobject_cast<QPushButton*>(child)
                && !(child->focusPolicy() & Qt::TabFocus)) {
                qFatal("A button of the Browser card can't be reached with the keyboard");
            }
        }
        auto* toggle = findButton(window, QStringLiteral("Switch to dark mode"));
        (toggle ? toggle : button(window, QStringLiteral("Switch to light mode")))->click();
    }

    // The extension's folder.
    auto* shown = card->findChild<QLineEdit*>(QStringLiteral("extensionFolder"));
    check(shown && shown->isVisible() && shown->isReadOnly()
              && shown->text() == QDir::toNativeSeparators(QDir(program).filePath(QStringLiteral("extension"))),
          "the folder of the extension");
    check(anyLabelContains(*card, QStringLiteral("Developer mode")) && anyLabelContains(*card, QStringLiteral("Load unpacked")),
          "how to install the extension");
    QUrl opened;
    Access::setFolderOpener(window, [&opened](const QUrl& url) { opened = url; });
    button(*card, QStringLiteral("Open folder"))->click();
    check(opened == QUrl::fromLocalFile(QDir(program).filePath(QStringLiteral("extension"))), "Open folder opens it");
    check(QFile::remove(QDir(program).filePath(QStringLiteral("extension/manifest.json"))), "remove the extension");
    button(window, QStringLiteral("Settings"))->click();
    check(!shown->isVisible() && !findButton(*card, QStringLiteral("Open folder"))
              && anyLabelContains(*card, QStringLiteral("The extension is missing")),
          "a missing extension is reported");

    // Removing: the browser loses its access at once, and the focus stays in the card.
    FakeHello hello;
    PinPrompt prompt;
    BrowserBroker broker(session, hello, prompt);
    const auto ask = [&] {
        QJsonObject answer;
        broker.handle(1,
                      {{QStringLiteral("v"), 1},
                       {QStringLiteral("id"), 1},
                       {QStringLiteral("type"), QStringLiteral("find")},
                       {QStringLiteral("token"), QString::fromLatin1(token.toBase64())},
                       {QStringLiteral("origin"), QStringLiteral("https://example.com")},
                       {QStringLiteral("tab"), 1}},
                      [&answer](const QJsonObject& reply) { answer = reply; });
        return answer.value(QStringLiteral("error")).toString();
    };
    check(ask().isEmpty(), "the paired browser is answered");
    button(*card, removeChrome)->setFocus();
    button(*card, removeChrome)->click();
    QApplication::processEvents();
    check(ask() == QStringLiteral("notPaired") && pairedBrowsers(access()).size() == 1 && !findButton(*card, removeChrome),
          "the removed browser has no access");
    const auto* focused = qobject_cast<QPushButton*>(window.focusWidget());
    check(focused && card->isAncestorOf(focused) && focused->text() == QStringLiteral("Remove"),
          "the focus goes to the next Remove button");
    button(*card, removeSite)->click();
    QApplication::processEvents();
    check(neverSites(access()).isEmpty() && !findButton(*card, removeSite), "the site is removed");

    // A new PIN needs the master password.
    const auto pinTitle = QStringLiteral("Change the Vaultwerk PIN");
    const auto second = QStringLiteral("918273");
    answerPrompt(QStringLiteral("dummy-wrong-password"), [&] { expectWarning(pinTitle, &said); });
    button(*card, changePin)->click();
    check(pinMatches(access(), pin), "a wrong master password keeps the PIN");
    answerPin(pinTitle, [&](QDialog* dialog) {
        check(!dialog->findChild<QCheckBox*>(), "a new PIN asks for no browser");
        type(dialog, second, second);
        button(*dialog, QStringLiteral("Change"))->click();
    });
    button(*card, changePin)->click();
    check(pinMatches(access(), second) && !pinMatches(access(), pin) && pairedBrowsers(access()).size() == 1
              && session.isEnabled(),
          "the PIN is changed, and nothing else");

    // At the next unlock the entries name this program again, but only for the vault in the usual place.
    const auto old = QStringLiteral("C:/Old place/vaultwerk-bridge.exe");
    check(registerBrowser(Browser::Chrome, old, error, root), "an entry of the old place");
    button(*card, QStringLiteral("Lock now"))->click();
    QApplication::processEvents();
    check(!session.held() && !session.store() && findButton(window, QStringLiteral("Unlock vault")), "Lock now locks all");
    // The application's own event loop does this by itself.
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    check(pairedBrowsers(Access::store(window).browserAccess()).isEmpty()
              && !widgetTreeContains(window, QString(400, QLatin1Char('W'))),
          "the locked window shows no browser");
    // Started with --data-directory: no connection, although the vault has a PIN and a paired browser.
    Access::allowBrowsers(window, false);
    unlock();
    const auto offer = [&] { return findButton(*card, turnOn); };
    check(content() == hostManifest(old), "a copy with its own data directory leaves the entries alone");
    check(!session.isEnabled() && !session.store() && !Access::tray(window) && offer() && !offer()->isEnabled()
              && !findButton(*card, changePin) && !findButton(*card, removeChrome),
          "such a copy has no connection, and can't turn it on");
    check(status()
              == QStringLiteral("Not available here, because this Vaultwerk was started with --data-directory. Browsers "
                                "connect only to the Vaultwerk with your usual vault."),
          "it says why");
    lockVault(window);
    check(!session.held(), "such a copy keeps nothing");
    Access::allowBrowsers(window, true);
    unlock();
    check(content() == hostManifest(bridge) && !isRegistered(Browser::Edge, root), "the entries are put right");
    window.setBrowserTaken(true);
    check(status()
              == QStringLiteral("On, but another Vaultwerk has the browser connection. Quit that one, then lock and unlock "
                                "this vault."),
          "another Vaultwerk has the connection");
    window.setBrowserTaken(false);
    check(status() == QStringLiteral("On. Registered for: Chrome, Brave."), "the connection is back");

    // Other browsers, with everything else kept.
    const auto changeTitle = QStringLiteral("Change browsers");
    const auto kept = access();
    const auto ticked = [](QDialog* dialog) {
        QStringList names;
        for (const auto* box : dialog->findChildren<QCheckBox*>()) {
            if (box->isChecked()) {
                names.append(box->text());
            }
        }
        return names;
    };
    int changes = 0;
    QObject::connect(&session, &VaultSession::browsersChanged, &window, [&changes] { ++changes; });
    answerPrompt(QStringLiteral("dummy-wrong-password"), [&] { expectWarning(changeTitle, &said); });
    button(*card, changeTitle)->click();
    answerPin(changeTitle, [&](QDialog* dialog) {
        check(ticked(dialog) == QStringList({QStringLiteral("Chrome"), QStringLiteral("Brave")}), "the present browsers");
        check(!dialog->findChild<QLineEdit*>(), "no PIN is asked for");
        field<QCheckBox>(dialog, "browserChrome")->setChecked(false);
        field<QCheckBox>(dialog, "browserBrave")->setChecked(false);
        button(*dialog, QStringLiteral("Change"))->click();
        check(dialog->isVisible()
                  && field<QLabel>(dialog, "browserProblem")->text() == QStringLiteral("Choose at least one browser."),
              "one is needed");
        button(*dialog, QStringLiteral("Cancel"))->click();
    });
    button(*card, changeTitle)->click();
    check(isRegistered(Browser::Chrome, root) && isRegistered(Browser::Brave, root) && changes == 0, "cancelled");
    const auto toEdge = [&](QDialog* dialog) {
        field<QCheckBox>(dialog, "browserChrome")->setChecked(false);
        field<QCheckBox>(dialog, "browserEdge")->setChecked(true);
        button(*dialog, QStringLiteral("Change"))->click();
    };
    {
        // Open without letting others replace it.
        QFile held(manifest);
        check(held.open(QIODevice::ReadOnly), "hold the browser file");
        said.clear();
        answerPin(changeTitle, [&](QDialog* dialog) {
            expectWarning(changeTitle, &said);
            toEdge(dialog);
        });
        button(*card, changeTitle)->click();
    }
    check(said.contains(QStringLiteral("could not be written")) && isRegistered(Browser::Chrome, root)
              && !isRegistered(Browser::Edge, root) && isRegistered(Browser::Brave, root)
              && content() == hostManifest(bridge) && changes == 0,
          "a failure changes nothing");
    answerPin(changeTitle, toEdge);
    button(*card, changeTitle)->click();
    check(!isRegistered(Browser::Chrome, root) && isRegistered(Browser::Edge, root) && isRegistered(Browser::Brave, root)
              && changes == 1 && status() == QStringLiteral("On. Registered for: Edge, Brave."),
          "the browsers are changed");
    check(access() == kept && session.isEnabled(), "the PIN, the paired browsers and the sites are kept");
    for (const auto browser : {Browser::Edge, Browser::Brave}) {
        unregisterBrowser(browser, root);
    }
    button(window, QStringLiteral("Settings"))->click();
    check(status() == QStringLiteral("On, but no browser is registered. Choose one with Change browsers."), "none is left");
    check(registerBrowser(Browser::Edge, bridge, error, root), "register one again");

    // Off: everything is forgotten, after a question.
    save(withNever(access(), QStringLiteral("stays.example.com"), true));
    const auto answerOff = [&](QMessageBox::StandardButton answer) {
        whenShown(modal(turnOff), [answer](QWidget* box) { static_cast<QMessageBox*>(box)->button(answer)->click(); });
        button(*card, turnOff)->click();
        QApplication::processEvents();
    };
    answerOff(QMessageBox::No);
    check(session.isEnabled() && anyRegistered(), "No leaves it on");
    answerOff(QMessageBox::Yes);
    check(isOff() && !session.store() && !session.held() && !Access::tray(window), "it is off");
    check(pairedBrowsers(access()).isEmpty() && neverSites(access()).size() == 1, "the browsers are forgotten");
    lockVault(window);
    unlock();
    check(isOff(), "unlocking while off registers nothing");

    // Left by a restored vault, say: a turn-on that fails leaves an older entry, and one that works takes its place.
    check(registerBrowser(Browser::Edge, old, error, root), "an older entry");
    {
        QFile held(path);
        check(held.open(QIODevice::ReadOnly), "hold the catalog file");
        answerPin(turnOn, [&](QDialog* dialog) {
            check(ticked(dialog) == QStringList{QStringLiteral("Edge")}, "the older entry is ticked");
            expectWarning(turnOn, &said);
            complete(dialog);
        });
        button(*card, turnOn)->click();
    }
    check(!session.isEnabled() && isRegistered(Browser::Edge, root) && !isRegistered(Browser::Chrome, root)
              && !isRegistered(Browser::Brave, root) && content() == hostManifest(old),
          "a failed turn-on leaves the older entry as it was");
    answerPin(turnOn, [&](QDialog* dialog) {
        field<QCheckBox>(dialog, "browserEdge")->setChecked(false);
        complete(dialog);
    });
    button(*card, turnOn)->click();
    check(session.isEnabled() && !isRegistered(Browser::Edge, root) && isRegistered(Browser::Chrome, root)
              && content() == hostManifest(bridge),
          "only the chosen browsers are registered");
    answerOff(QMessageBox::Yes);
    check(isOff(), "off again");

    // The guide lists the logins that can't be filled, and has steps for cards.
    const auto add = [&window](const QString& name, const QString& address, bool account = true) {
        CatalogRecord record;
        record.name = name;
        record.type = QStringLiteral("Password");
        record.isAccount = account;
        record.projects = {QStringLiteral("Website")};
        record.username = QStringLiteral("user of ") + name;
        record.consoleUrl = address;
        Access::saveRecord(window, record);
    };
    const auto title = QStringLiteral("Leave Google Password Manager");
    const auto guide = [&](const std::function<void(QDialog*)>& look) {
        whenShown(modal(title), [&look](QWidget* dialog) {
            look(static_cast<QDialog*>(dialog));
            dialog->close();
        });
        button(window, title)->click();
    };
    add(QStringLiteral("Good"), QStringLiteral("https://good.example.com"));
    guide([&](QDialog* dialog) {
        check(anyLabelContains(*dialog, QStringLiteral("Every login has a usable address.")), "nothing to list");
    });
    add(QStringLiteral("App login"), {});
    add(QStringLiteral("A key"), {}, false);
    guide([&](QDialog* dialog) {
        auto* list = field<QListWidget>(dialog, "guideLogins");
        check(list->count() == 1 && list->item(0)->text() == QStringLiteral("App login (user of App login)")
                  && !list->accessibleName().isEmpty(),
              "the login without an address is listed");
        check(!anyLabelContains(*dialog, QStringLiteral("Cards are not moved")), "cards can be moved now");
        const auto cards = field<QLabel>(dialog, "guideCards")->text();
        auto from = -1;
        for (const auto& step : {QStringLiteral("1. Add each card in Vaultwerk"),
                                 QStringLiteral("2. Turn on \"Stop the browser saving and filling cards\""),
                                 QStringLiteral("3. Pay once with a card that Vaultwerk filled"),
                                 QStringLiteral("4. Only then delete the cards in the browser and in your Google account")}) {
            const auto at = cards.indexOf(step);
            check(at > from, "the steps for cards are in order");
            from = at;
        }
        check(anyLabelContains(*dialog, QStringLiteral("Check that filling works before you delete anything")),
              "check before deleting");
        check(anyLabelContains(*dialog, QStringLiteral("Vaultwerk does not delete anything at Google")), "who deletes");
        const auto labels = dialog->findChildren<QLabel*>();
        const auto at = [&labels](const QString& text) {
            return std::find_if(labels.cbegin(), labels.cend(),
                                [&text](const QLabel* label) { return label->text().contains(text); });
        };
        check(at(shared) != labels.cend() && (*at(shared))->y() < (*at(QStringLiteral("4. Only then delete")))->y(),
              "the warning about a shared account comes before deleting");
        if (dialog->width() > 980 || dialog->height() > 640) {
            qFatal("The guide is too large: %d x %d", dialog->width(), dialog->height());
        }
        for (auto* label : dialog->findChildren<QLabel*>()) {
            check(!label->isVisible() || label->height() >= label->heightForWidth(label->width()), "the guide cuts nothing");
        }
    });
    QSettings(QStringLiteral("HKEY_CURRENT_USER\\Software"), QSettings::NativeFormat)
        .remove(root.section(QLatin1Char('\\'), 1));
    QStandardPaths::setTestModeEnabled(false);
}

// The browser's catalog and one that the window restores or closes are never open at the same time.
void testRestoreWithKeptVault()
{
    using Access = ProjectVault::ProjectVaultWidgetTestAccess;
    QTemporaryDir directory;
    if (!directory.isValid()) {
        qFatal("Test directory creation failed");
    }
    const auto password = QStringLiteral("dummy-kept-restore-password");
    const auto recovery = QStringLiteral("dummy-kept-restore-recovery");
    const auto path = directory.filePath(QStringLiteral("catalog.kdbx"));
    const auto backup = directory.filePath(QStringLiteral("kept.vwbak"));
    ProjectVault::ProjectVaultWidget window(path, directory.path());
    window.show();
    QApplication::processEvents();
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    passwordField(window, QStringLiteral("Confirm master key"))->setText(password);
    button(window, QStringLiteral("Create encrypted vault"))->click();
    Access::turnBrowserOn(window);
    QString error;
    if (!ProjectVault::BackupService::save(backup, recovery, Access::store(window),
                                           Access::store(window).payloadDirectory(), error)) {
        qFatal("Kept vault backup failed: %s", qPrintable(error));
    }
    lockVault(window);
    auto* held = window.session().held();
    if (!held) {
        qFatal("The vault was not kept before the restore");
    }
    answerPrompt(recovery, [&password] {
        answerPrompt(password, [] {
            answerPrompt({}, [] {
                whenShown(modal(QStringLiteral("Activate restored vault")), [](QWidget* shown) {
                    qobject_cast<QMessageBox*>(shown)->button(QMessageBox::Yes)->click();
                });
            });
        });
    });
    Access::restoreFrom(window, backup);
    if (window.session().held() || held->isOpen() || window.session().isEnabled()
        || Access::store(window).path() == path) {
        qFatal("Restoring kept the replaced vault open for the browser");
    }
    passwordField(window, QStringLiteral("Master key"))->setText(password);
    button(window, QStringLiteral("Unlock vault"))->click();
    QApplication::processEvents();
    if (!findButton(window, QStringLiteral("Lock vault")) || window.session().store() != &Access::store(window)) {
        qFatal("The restored vault did not open with its browser connection");
    }
}

// Starting Vaultwerk again for the same folder shows the window that is already there.
void testRunningInstance()
{
    using ProjectVault::RunningInstance;
    QTemporaryDir directory;
    if (!directory.isValid() || RunningInstance::show(directory.path())) {
        qFatal("Nothing runs for a new folder");
    }
    RunningInstance running(directory.path());
    int shown = 0;
    QObject::connect(&running, &RunningInstance::showRequested, [&shown] { ++shown; });
    if (!running.listen()) {
        qFatal("The running instance can't be asked");
    }
    // The second start waits for the answer, so it needs its own thread here.
    const auto ask = [](const QString& path) {
        bool answered = false;
        auto* second = QThread::create([&answered, path] { answered = RunningInstance::show(path); });
        QEventLoop loop;
        QObject::connect(second, &QThread::finished, &loop, &QEventLoop::quit);
        second->start();
        loop.exec();
        second->wait();
        delete second;
        return answered;
    };
    if (!ask(directory.path()) || shown != 1 || !ask(QDir::toNativeSeparators(directory.path()).toUpper()) || shown != 2) {
        qFatal("A second start did not reach the running window");
    }
    QTemporaryDir other;
    if (ask(other.path()) || shown != 2) {
        qFatal("Another folder reached this window");
    }
}

// A found update is offered on the unlock page; installing it downloads, verifies, locks and closes.
void testUpdateInstall()
{
    namespace Update = ProjectVault::Update;
    const QByteArray passphrase("test-only passphrase");
    QString error;
    const auto key = Update::generateSigningKey(passphrase, error);
    if (!key) {
        qFatal("No test key: %s", qPrintable(error));
    }
    const QByteArray installer("not a real installer");
    const auto version = QStringLiteral("1.2.0");
    const auto manifest = Update::buildManifest({version,
                                                 Update::installerName(version),
                                                 installer.size(),
                                                 QCryptographicHash::hash(installer, QCryptographicHash::Sha256),
                                                 QStringLiteral("<b>notes stay plain</b>")});
    const auto signature = Update::signWithKey(key->encryptedPem, passphrase, manifest, error);
    if (!signature) {
        qFatal("Could not sign: %s", qPrintable(error));
    }

    QTemporaryDir directory;
    ProjectVault::UpdateService::Options options;
    options.publicKey = key->publicKey;
    options.currentVersion = QStringLiteral("1.1.0");
    options.settingsFile = directory.filePath(QStringLiteral("updates.ini"));
    options.downloadDirectory = directory.filePath(QStringLiteral("downloads"));
    options.fetch = [=, signatureBytes = signature->signature](std::shared_ptr<const std::atomic_bool>) {
        return Update::Fetch([=](const QUrl& url, qint64) {
            Update::Response response;
            response.status = 200;
            if (url.host() == QStringLiteral("api.github.com")) {
                response.body = R"([{"tag_name":"vaultwerk-v1.2.0"}])";
            } else if (url.path().endsWith(Update::ManifestName)) {
                response.body = manifest;
            } else if (url.path().endsWith(Update::SignatureName)) {
                response.body = signatureBytes;
            } else {
                response.body = installer;
            }
            return response;
        });
    };

    ProjectVault::ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    ProjectVault::ProjectVaultWidgetTestAccess::setUpdates(window,
                                                           std::make_unique<ProjectVault::UpdateService>(options));
    window.show();
    auto* offer = window.findChild<QPushButton*>(QStringLiteral("unlockUpdate"));
    if (!offer || offer->isVisible()) {
        qFatal("An update was offered before any check");
    }
    window.startUpdates();
    const auto waitFor = [](const std::function<bool()>& done, const char* what) {
        for (int i = 0; i < 500 && !done(); ++i) {
            QCoreApplication::processEvents();
            QThread::msleep(10);
        }
        if (!done()) {
            qFatal("Timed out waiting for %s", what);
        }
    };
    waitFor([&] { return offer->isVisible(); }, "the update offer");
    offer->click();
    auto* dialog = window.findChild<QDialog*>(QStringLiteral("updateDialog"));
    if (!dialog || !dialog->isVisible()) {
        qFatal("The offer did not open the update dialog");
    }
    if (dialog->findChild<QPlainTextEdit*>(QStringLiteral("updateNotes"))->toPlainText()
        != QStringLiteral("<b>notes stay plain</b>")) {
        qFatal("Release notes were not shown as plain text");
    }
    if (window.takePendingInstaller()) {
        qFatal("Something was downloaded without a click");
    }
    button(*dialog, QStringLiteral("Download and install"))->click();
    waitFor([&] { return !window.isVisible(); }, "the application to close");
    const auto staged = window.takePendingInstaller();
    if (!staged || !QFileInfo::exists(staged->path())) {
        qFatal("No verified installer was left for main() to start");
    }
}

// Pictures of the browser connection's interface at the smallest size, for a person to look at.
void saveBrowserScreenshots()
{
    using namespace ProjectVault;
    using Access = ProjectVaultWidgetTestAccess;
    const auto target = qEnvironmentVariable("VAULTWERK_SCREENSHOT_DIR");
    if (target.isEmpty() || !QDir().mkpath(target)) {
        return;
    }
    QStandardPaths::setTestModeEnabled(true);
    QSettings ui(QStringLiteral("Vaultwerk"), QStringLiteral("UI"));
    const bool hadTheme = ui.contains(QStringLiteral("darkMode"));
    const auto storedTheme = ui.value(QStringLiteral("darkMode"));
    const auto root = QStringLiteral("Software\\VaultwerkTest-") + QUuid::createUuid().toString(QUuid::WithoutBraces);
    for (int theme = 0; theme < 2; ++theme) {
        for (const auto browser : AllBrowsers) {
            unregisterBrowser(browser, root);
        }
        QTemporaryDir directory;
        const QDir folder(directory.path());
        folder.mkpath(QStringLiteral("program/extension"));
        for (const auto* name : {"program/vaultwerk-bridge.exe", "program/extension/manifest.json"}) {
            QFile file(folder.filePath(QLatin1String(name)));
            if (!file.open(QIODevice::WriteOnly)) {
                qFatal("Test file creation failed");
            }
        }
        const auto password = QStringLiteral("dummy-screenshot-password");
        const auto pin = QStringLiteral("402718");
        ProjectVaultWidget window(folder.filePath(QStringLiteral("catalog.kdbx")));
        Access::useFakeHello(window);
        Access::useProgram(window, root, folder.filePath(QStringLiteral("program")));
        window.show();
        window.resize(980, 640);
        QApplication::processEvents();
        passwordField(window, QStringLiteral("Master key"))->setText(password);
        passwordField(window, QStringLiteral("Confirm master key"))->setText(password);
        button(window, QStringLiteral("Create encrypted vault"))->click();
        QApplication::processEvents();
        const auto suffix = theme == 0 ? QStringLiteral("-light.png") : QStringLiteral("-dark.png");
        if (auto* other = findButton(window, theme == 0 ? QStringLiteral("Switch to light mode")
                                                        : QStringLiteral("Switch to dark mode"))) {
            other->click();
        }
        const auto shoot = [&](QWidget* widget, const QString& name) {
            QApplication::processEvents();
            widget->grab().save(QDir(target).filePath(QStringLiteral("browser-") + name + suffix));
        };
        button(window, QStringLiteral("Settings"))->click();
        auto* card = window.findChild<QLabel*>(QStringLiteral("browserStatus"))->parentWidget();
        auto* area = window.findChild<QScrollArea*>();
        for (auto* found : window.findChildren<QScrollArea*>()) {
            area = found->isAncestorOf(card) ? found : area;
        }
        // The card is taller than the window: its upper end, then its lower one.
        const auto shootCard = [&](const QString& name) {
            QApplication::processEvents();
            const int top = card->mapTo(area->widget(), QPoint()).y();
            area->verticalScrollBar()->setValue(top - 10);
            shoot(&window, name + QStringLiteral("-1"));
            area->verticalScrollBar()->setValue(top + card->height() + 10 - area->viewport()->height());
            shoot(&window, name + QStringLiteral("-2"));
        };
        const auto during = [&](const QString& title, const std::function<void(QDialog*)>& action) {
            answerPrompt(password, [=] {
                whenShown(modal(title), [action](QWidget* shown) { action(qobject_cast<QDialog*>(shown)); });
            });
        };
        const auto turnOn = QStringLiteral("Turn on the browser connection");
        Access::allowBrowsers(window, false);
        window.setBrowserTaken(false);
        shootCard(QStringLiteral("card-data-directory"));
        Access::allowBrowsers(window, true);
        window.setBrowserTaken(false);
        shootCard(QStringLiteral("card-off"));
        during(turnOn, [&](QDialog* dialog) {
            shoot(dialog, QStringLiteral("turn-on"));
            field<QLineEdit>(dialog, "browserPin")->setText(pin);
            field<QLineEdit>(dialog, "browserPinAgain")->setText(pin);
            button(*dialog, QStringLiteral("Turn on"))->click();
            shoot(dialog, QStringLiteral("turn-on-problem"));
            field<QCheckBox>(dialog, "browserChrome")->setChecked(true);
            field<QCheckBox>(dialog, "browserEdge")->setChecked(true);
            button(*dialog, QStringLiteral("Turn on"))->click();
        });
        button(*card, turnOn)->click();
        QString error;
        auto access = withBrowser(Access::store(window).browserAccess(), QStringLiteral("Chrome"), QByteArray("dummy-one"));
        access = withBrowser(access, QStringLiteral("Edge"), QByteArray("dummy-two"));
        access = withNever(access, QStringLiteral("bank.example.com"), true);
        if (!Access::store(window).saveBrowserAccess(access, error)) {
            qFatal("Test access failed: %s", qPrintable(error));
        }
        window.session().notifyAccessChanged();
        if (auto* dismiss = findButton(window, QStringLiteral("Dismiss"))) {
            dismiss->click();
        }
        shootCard(QStringLiteral("card-on"));
        window.setBrowserTaken(true);
        shootCard(QStringLiteral("card-taken"));
        window.setBrowserTaken(false);
        const auto change = QStringLiteral("Change browsers");
        during(change, [&](QDialog* dialog) {
            shoot(dialog, QStringLiteral("change"));
            field<QCheckBox>(dialog, "browserChrome")->setChecked(false);
            field<QCheckBox>(dialog, "browserEdge")->setChecked(false);
            button(*dialog, QStringLiteral("Change"))->click();
            shoot(dialog, QStringLiteral("change-problem"));
            dialog->reject();
        });
        button(*card, change)->click();

        BrowserPromptWindow prompt;
        const auto shootPrompt = [&](const QString& title, const QString& name) {
            whenShown(modal(title), [&shoot, name](QWidget* shown) {
                shoot(shown, name);
                static_cast<QDialog*>(shown)->reject();
            });
        };
        const ApprovalRequest request{.site = QStringLiteral("login.example.com"),
                                      .storedSite = QStringLiteral("shop.example.com"),
                                      .name = QStringLiteral("Example shop"),
                                      .account = QStringLiteral("anna@example.com")};
        shootPrompt(QStringLiteral("Fill a login"), QStringLiteral("pin"));
        prompt.pin(request, {});
        shootPrompt(QStringLiteral("Fill a login"), QStringLiteral("pin-wrong"));
        prompt.pin(request, QStringLiteral("2 wrong PINs were entered since the last right one. One more wrong PIN locks the "
                                           "vault."));
        shootPrompt(QStringLiteral("Vaultwerk"), QStringLiteral("connect"));
        FakeHello hello;
        BrowserBroker broker(window.session(), hello, prompt);
        broker.handle(1,
                      {{QStringLiteral("v"), 1},
                       {QStringLiteral("id"), 1},
                       {QStringLiteral("type"), QStringLiteral("pair")},
                       {QStringLiteral("browser"), QStringLiteral("Chrome")}},
                      [](const QJsonObject&) {});

        for (const auto* name : {"Router", "Old forum", "Printer"}) {
            CatalogRecord record;
            record.name = QLatin1String(name);
            record.type = QStringLiteral("Password");
            record.isAccount = true;
            record.projects = {QStringLiteral("Home")};
            record.username = QStringLiteral("anna");
            Access::saveRecord(window, record);
        }
        const auto guide = QStringLiteral("Leave Google Password Manager");
        whenShown(modal(guide), [&](QWidget* dialog) {
            shoot(dialog, QStringLiteral("guide"));
            dialog->close();
        });
        button(window, guide)->click();
    }
    QSettings(QStringLiteral("HKEY_CURRENT_USER\\Software"), QSettings::NativeFormat)
        .remove(root.section(QLatin1Char('\\'), 1));
    if (hadTheme) {
        ui.setValue(QStringLiteral("darkMode"), storedTheme);
    } else {
        ui.remove(QStringLiteral("darkMode"));
    }
    QStandardPaths::setTestModeEnabled(false);
}

int main(int argc, char** argv)
{
    QApplication application(argc, argv);
    if (!Crypto::init()) {
        qFatal("Cryptography initialization failed");
    }
    testBundledFonts();
    testBrowserSession();
    testBrowserSettings();
    saveBrowserScreenshots();
    testRestoreWithKeptVault();
    testRunningInstance();
    testPreviousPasswords();
    testUpdateInstall();
    testOldVaultBackupOffer();
    testUnlockPage();
    testEmptyStateGeometry();
    testLinkedItems();
    testLinkWithoutLogins();
    testImport();
    testWindowsHello();
    testSignInRequirements();
    saveScreenshots();
    testInspectorLayouts();
    testOverviewPage();
    testAuditPage();
    testGeneratorPage();
    testRecordDialog();
    testGeneratorInWindow();
    testAuditRun();
    QTemporaryDir directory;
    if (!directory.isValid()) {
        qFatal("Test directory creation failed");
    }
    const auto path = directory.filePath(QStringLiteral("catalog.kdbx"));
    const auto password = QStringLiteral("dummy-window-regression-password");
    const auto credentialPassword = QStringLiteral("dummy-payload-regression-password");
    const auto testValue = QStringLiteral("first dummy line\nsecond dummy line");
    const auto backupSettings = directory.filePath(QStringLiteral("backup-settings.ini"));
    {
        // Backup settings are not reachable from a vault that is not unlocked (sample mode).
        ProjectVault::ProjectVaultWidget sample(directory.filePath(QStringLiteral("unused-catalog.kdbx")));
        sample.show();
        application.processEvents();
        button(sample, QStringLiteral("Open sample vault"))->click();
        // The vault opens on the Overview page, not on the list.
        application.processEvents();
        {
            auto* overview = sample.findChild<QWidget*>(QStringLiteral("overviewPage"));
            const auto& sampleRecords = ProjectVault::ProjectVaultWidgetTestAccess::records(sample);
            const auto sampleFindings = ProjectVault::auditRecords(sampleRecords, QDate::currentDate());
            if (!overview || !overview->isVisible() || credentials(sample)->isVisible()
                || !navEntry(sample, QStringLiteral("Overview"))->isChecked()
                || overviewCardValue(*overview, QStringLiteral("Health score"))
                       != QStringLiteral("%1%").arg(ProjectVault::healthScore(sampleRecords, sampleFindings))
                || overviewCardValue(*overview, QStringLiteral("Needs attention")) != QString::number(sampleFindings.size())) {
                qFatal("The sample vault did not open on a consistent Overview page");
            }
            // A category tile selects that category in the sidebar and lists only its records.
            overviewTile(*overview, QStringLiteral("Logins"))->click();
            QSet<QString> expectedLogins;
            for (const auto& record : sampleRecords) {
                if (ProjectVault::inSelection(record, {ProjectVault::Page::List, ProjectVault::Category::Logins, {}})) {
                    expectedLogins.insert(record.name);
                }
            }
            if (!navEntry(sample, QStringLiteral("Logins"))->isChecked() || !credentials(sample)->isVisible()
                || overview->isVisible() || listedNames(sample) != expectedLogins) {
                qFatal("A category tile did not select its category");
            }
            // A row opens its record under All items in the inspector.
            navEntry(sample, QStringLiteral("Overview"))->click();
            const auto recentRows = overviewRows(*overview, "recent");
            if (!recentRows.isEmpty()) {
                const auto firstName = recentRows.first().section(QLatin1Char('|'), 0, 0);
                for (auto* row : overview->findChildren<QPushButton*>(QStringLiteral("overviewRow"))) {
                    if (row->findChild<QLabel*>(QStringLiteral("overviewRowName"))->accessibleName() == firstName) {
                        row->click();
                        break;
                    }
                }
                if (!navEntry(sample, QStringLiteral("All items"))->isChecked()
                    || sample.findChild<QLabel*>(QStringLiteral("recordTitle"))->text() != firstName) {
                    qFatal("An Overview row did not open its record");
                }
                navEntry(sample, QStringLiteral("Overview"))->click();
            }
        }
        bool refused = false;
        openAutomaticBackups(sample, [&refused](QWidget* shown) {
            auto* notice = qobject_cast<QMessageBox*>(shown);
            if (!notice) {
                qFatal("Automatic backup settings opened without an unlocked catalog");
            }
            refused = true;
            notice->accept();
        });
        if (!refused || QFileInfo::exists(backupSettings)) {
            qFatal("Locked vault changed automatic backup settings");
        }

        navEntry(sample, QStringLiteral("All items"))->click();

        // The sidebar's Settings entry opens a page in the content area, not a popup menu.
        button(sample, QStringLiteral("Settings"))->click();
        auto* settingsPage = sample.findChild<QWidget*>(QStringLiteral("settingsPage"));
        if (!settingsPage || !settingsPage->isVisible() || credentials(sample)->isVisible()
            || !button(sample, QStringLiteral("Settings"))->isChecked()
            || button(*settingsPage, QStringLiteral("Save encrypted backup"))->isEnabled()) {
            qFatal("Settings did not open as a page, or the sample vault can be backed up");
        }
        navEntry(sample, QStringLiteral("All items"))->click();
        if (settingsPage->isVisible() || button(sample, QStringLiteral("Settings"))->isChecked()) {
            qFatal("Leaving Settings did not leave the page");
        }

        // Three panes: sidebar 240px, item list 360px, inspector fluid.
        application.processEvents();
        if (pane(sample, QStringLiteral("sidebar"))->width() != 240 || pane(sample, QStringLiteral("itemList"))->width() != 360
            || !pane(sample, QStringLiteral("inspector"))->isVisible()) {
            qFatal("Pane widths: sidebar %d, list %d",
                   pane(sample, QStringLiteral("sidebar"))->width(),
                   pane(sample, QStringLiteral("itemList"))->width());
        }
        if (findButton(sample, QStringLiteral("Services")) || findButton(sample, QStringLiteral("Add credential"))) {
            qFatal("Removed Services view or old add button still shown");
        }
        button(sample, QStringLiteral("New secret"));
        navEntry(sample, QStringLiteral("Overview"));
        navEntry(sample, QStringLiteral("Key generator"));

        // Filter pills show only on All items.
        navEntry(sample, QStringLiteral("All items"))->click();
        if (!findButton(sample, QStringLiteral("SSH"))) {
            qFatal("Filter pills missing on All items");
        }

        // Sidebar "API keys" lists only API keys and OAuth tokens.
        navEntry(sample, QStringLiteral("API keys"))->click();
        const QSet<QString> apiKeys{QStringLiteral("Claude API key"), QStringLiteral("ElevenLabs API key"),
                                    QStringLiteral("Claude dev key"), QStringLiteral("GitHub OAuth token")};
        if (listedNames(sample) != apiKeys) {
            qFatal("API keys entry listed the wrong records: %s",
                   qPrintable(QStringList(listedNames(sample).values()).join(QStringLiteral(", "))));
        }
        if (findButton(sample, QStringLiteral("SSH"))) {
            qFatal("Filter pills shown outside All items");
        }

        // A project lists its records; an app lists its records (app-only records included).
        tagEntry(sample, "projectName", QStringLiteral("Mobile app"))->click();
        if (listedNames(sample) != QSet<QString>{QStringLiteral("ElevenLabs API key"), QStringLiteral("Claude dev key")}) {
            qFatal("Project entry listed the wrong records");
        }
        tagEntry(sample, "appName", QStringLiteral("OpenCode"))->click();
        if (listedNames(sample) != QSet<QString>{QStringLiteral("Claude dev key"), QStringLiteral("GitHub OAuth token")}) {
            qFatal("App entry listed the wrong records");
        }

        // Every sidebar count equals the number of rows its entry lists.
        for (auto* entry : sample.findChildren<QPushButton*>()) {
            const bool category = entry->objectName() == QStringLiteral("navItem") && entry->property("category").isValid();
            const bool tag = entry->objectName() == QStringLiteral("navSubItem");
            if (!entry->isVisible() || (!category && !tag)) {
                continue;
            }
            entry->click();
            if (navCount(entry) != credentials(sample)->count()) {
                qFatal("Sidebar count %d differs from %d listed rows for %s",
                       navCount(entry),
                       credentials(sample)->count(),
                       qPrintable(entry->accessibleName()));
            }
        }

        // Switching selection, sidebar entry or page while a value is revealed masks it.
        const auto revealSample = [&] {
            whenShown(modal(QStringLiteral("Reveal credential")),
                      [](QWidget* box) { button(*box, QStringLiteral("Approve sample action"))->click(); });
            button(sample, QStringLiteral("Reveal"))->click();
        };
        auto* sampleSecret = sample.findChild<QLabel*>(QStringLiteral("secret"));
        navEntry(sample, QStringLiteral("All items"))->click();
        credentials(sample)->setCurrentRow(0);
        revealSample();
        if (!sampleSecret->text().startsWith(QStringLiteral("sample-value-"))) {
            qFatal("Sample reveal did not show the value");
        }
        credentials(sample)->setCurrentRow(1);
        if (sampleSecret->text().startsWith(QStringLiteral("sample-value-"))) {
            qFatal("Changing the list selection left the value revealed");
        }
        revealSample();
        navEntry(sample, QStringLiteral("API keys"))->click();
        if (sampleSecret->text().startsWith(QStringLiteral("sample-value-"))) {
            qFatal("Changing the sidebar entry left the value revealed");
        }
        revealSample();
        navEntry(sample, QStringLiteral("Security audit"))->click();
        if (sampleSecret->text().startsWith(QStringLiteral("sample-value-"))) {
            qFatal("Changing the page left the value revealed");
        }

        // Masking on search change, filter pill and theme toggle.
        const auto revealed = [&] { return sampleSecret->text().startsWith(QStringLiteral("sample-value-")); };
        navEntry(sample, QStringLiteral("All items"))->click();
        credentials(sample)->setCurrentRow(0);
        revealSample();
        passwordField(sample, QStringLiteral("Search catalog metadata"))->setText(QStringLiteral("claude"));
        if (revealed()) {
            qFatal("Changing the search left the value revealed");
        }
        passwordField(sample, QStringLiteral("Search catalog metadata"))->clear();
        credentials(sample)->setCurrentRow(0);
        revealSample();
        QPushButton* apiPill = nullptr;
        for (auto* candidate : sample.findChildren<QPushButton*>()) {
            if (candidate->isVisible() && candidate->objectName() == QStringLiteral("filterPill")
                && candidate->text() == QStringLiteral("API keys")) {
                apiPill = candidate;
            }
        }
        if (!apiPill) {
            qFatal("API keys filter pill missing");
        }
        apiPill->click();
        if (revealed()) {
            qFatal("Changing the filter pill left the value revealed");
        }
        navEntry(sample, QStringLiteral("All items"))->click();
        revealSample();
        {
            // The toggle persists the theme; restore the user's stored preference afterwards.
            QSettings ui(QStringLiteral("Vaultwerk"), QStringLiteral("UI"));
            const bool hadTheme = ui.contains(QStringLiteral("darkMode"));
            const auto storedTheme = ui.value(QStringLiteral("darkMode"));
            auto* theme = findButton(sample, QStringLiteral("Switch to dark mode"));
            theme = theme ? theme : button(sample, QStringLiteral("Switch to light mode"));
            theme->click();
            const bool masked = !revealed();
            theme->click();
            if (hadTheme) {
                ui.setValue(QStringLiteral("darkMode"), storedTheme);
            } else {
                ui.remove(QStringLiteral("darkMode"));
            }
            if (!masked) {
                qFatal("Toggling the theme left the value revealed");
            }
        }

        // Audit badge: the sample account without a linked 2FA seed is a finding, so the badge shows.
        auto* badge = sample.findChild<QLabel*>(QStringLiteral("navBadge"));
        if (!badge || !badge->isVisible() || badge->text().toInt() <= 0) {
            qFatal("Audit badge should show a finding count above 0");
        }

        // Ctrl+K from another page opens the list and focuses search.
        navEntry(sample, QStringLiteral("Security audit"))->click();
        auto* searchShortcut = sample.findChild<QShortcut*>(QStringLiteral("searchShortcut"));
        if (!searchShortcut || !QMetaObject::invokeMethod(searchShortcut, "activated", Qt::DirectConnection)) {
            qFatal("Search shortcut missing");
        }
        auto* sampleSearch = passwordField(sample, QStringLiteral("Search catalog metadata"));
        if (sample.focusWidget() != sampleSearch || !credentials(sample)->isVisible()) {
            qFatal("Ctrl+K did not open the list and focus search");
        }

        // The window holds its 980x640 minimum: the panes fit without widening it.
        sample.resize(980, 640);
        application.processEvents();
        if (sample.width() != 980 || sample.minimumSizeHint().width() > 980) {
            qFatal("Window could not shrink to 980 px: %d (hint %d)", sample.width(), sample.minimumSizeHint().width());
        }
        sample.resize(1220, 760);
        application.processEvents();

        // Rows elide to their real width rather than a fixed guess.
        {
            auto* rows = credentials(sample);
            auto* name = rows->itemWidget(rows->item(0))->findChild<QLabel*>(QStringLiteral("itemName"));
            if (!name || name->width() < 150 || name->text() != name->accessibleName()) {
                qFatal("Row name label clipped or elided needlessly: %d", name ? name->width() : -1);
            }
        }

        // A 100-character project name: the count stays visible inside the 240 px sidebar, the list title
        // elides and New secret keeps its width.
        auto* newSecret = button(sample, QStringLiteral("New secret"));
        const auto newSecretWidth = newSecret->width();
        const auto longProject = QStringLiteral("P").repeated(100);
        QTimer::singleShot(0, [&] {
            fillMetadata(QStringLiteral("Long project record"), QStringLiteral("API key"), QStringLiteral("Production"), -1, longProject);
        });
        newSecret->click();
        application.processEvents();
        auto* sidebar = pane(sample, QStringLiteral("sidebar"));
        auto* longEntry = tagEntry(sample, "projectName", longProject);
        auto* longCount = longEntry->findChild<QLabel*>(QStringLiteral("navCount"));
        const auto countRight = longCount->mapTo(sidebar, QPoint(longCount->width(), 0)).x();
        if (sidebar->width() != 240 || !longCount->isVisible() || countRight > 240 || navCount(longEntry) != 1
            || longEntry->text().size() >= longProject.size()) {
            qFatal("Long project entry: sidebar %d, count right edge %d, text %s",
                   sidebar->width(), countRight, qPrintable(longEntry->text()));
        }
        longEntry->click();
        application.processEvents();
        auto* listTitle = sample.findChild<QLabel*>(QStringLiteral("listTitle"));
        if (listTitle->accessibleName() != longProject || listTitle->text() == longProject
            || newSecret->width() != newSecretWidth || pane(sample, QStringLiteral("itemList"))->width() != 360) {
            qFatal("Long title squeezed New secret (%d vs %d) or did not elide", newSecret->width(), newSecretWidth);
        }

        // Collapsed sidebar: 68 px, tag entries hidden; the Projects header expands it again.
        button(sample, QStringLiteral("Collapse sidebar"))->click();
        application.processEvents();
        if (sidebar->width() != 68 || longEntry->isVisible()) {
            qFatal("Collapsed sidebar is %d px or still shows tag entries", sidebar->width());
        }
        button(sample, QStringLiteral("Toggle projects list"))->click();
        application.processEvents();
        if (sidebar->width() != 240 || !tagEntry(sample, "projectName", QStringLiteral("Mobile app"))->isVisible()) {
            qFatal("Projects header did not expand the sidebar");
        }

        // Lock in sample mode clears the inspector and the Overview page.
        navEntry(sample, QStringLiteral("Overview"))->click();
        const auto lockedNames = ProjectVault::ProjectVaultWidgetTestAccess::records(sample);
        if (!anyLabelContains(*sample.findChild<QWidget*>(QStringLiteral("overviewPage")), lockedNames.first().name)) {
            qFatal("Overview did not show record names before lock");
        }
        navEntry(sample, QStringLiteral("All items"))->click();
        button(sample, QStringLiteral("Lock vault"))->click();
        application.processEvents();
        for (const auto& record : lockedNames) {
            if (anyLabelContains(*sample.findChild<QWidget*>(QStringLiteral("overviewPage")), record.name)) {
                qFatal("Locking left a record name on the Overview page: %s", qPrintable(record.name));
            }
        }
        auto* recordTitle = sample.findChild<QLabel*>(QStringLiteral("recordTitle"));
        bool metadataLeft = false;
        for (auto* candidate : sample.findChildren<QLabel*>()) {
            metadataLeft = metadataLeft
                           || ((candidate->objectName() == QStringLiteral("rotatedAge")
                                || candidate->objectName() == QStringLiteral("specValue"))
                               && !candidate->text().isEmpty());
        }
        if (!recordTitle || !recordTitle->text().isEmpty() || metadataLeft) {
            qFatal("Locking the sample vault left record details in the inspector");
        }
    }
    {
        ProjectVault::ProjectVaultWidget window(path);
        window.show();
        application.processEvents();
        passwordField(window, QStringLiteral("Master key"))->setText(password);
        passwordField(window, QStringLiteral("Confirm master key"))->setText(password);
        button(window, QStringLiteral("Create encrypted vault"))->click();
        // A new catalog opens on Overview with a single friendly prompt; New secret opens the add dialog.
        {
            auto* overview = window.findChild<QWidget*>(QStringLiteral("overviewPage"));
            int prompts = 0;
            for (auto* candidate : window.findChildren<QPushButton*>()) {
                prompts += candidate->isVisible() && candidate->text() == QStringLiteral("New secret") ? 1 : 0;
            }
            if (!overview || !overview->isVisible() || prompts != 1) {
                qFatal("An empty catalog should open on Overview with one New secret prompt (%d)", prompts);
            }
            bool dialogOpened = false;
            QTimer::singleShot(0, [&dialogOpened] {
                dialogOpened = true;
                recordDialog()->reject();
            });
            button(window, QStringLiteral("New secret"))->click();
            if (!dialogOpened) {
                qFatal("The Overview New secret prompt did not open the add dialog");
            }
        }
        navEntry(window, QStringLiteral("All items"))->click();
        if (!credentials(window)->isVisible() || credentials(window)->count() != 0) {
            qFatal("A new catalog should open empty");
        }
        if (!pane(window, QStringLiteral("emptyState"))->isVisible()) {
            qFatal("Inspector should show the empty state with nothing selected");
        }
        QTimer::singleShot(0, [] {
            fillMetadata(QStringLiteral("Synthetic catalog record"), QStringLiteral("API key"), QStringLiteral("QA sandbox"), 1);
        });
        button(window, QStringLiteral("New secret"))->click();
        if (credentials(window)->count() != 1) {
            qFatal("Saved record did not appear");
        }
        // One API key with no rotation interval and no account: no findings, so no audit badge.
        if (auto* badge = window.findChild<QLabel*>(QStringLiteral("navBadge")); !badge || badge->isVisible()) {
            qFatal("Audit badge should be hidden at 0 findings");
        }
        // The add/edit dialog replaces the separate Store value / Import file buttons.
        for (const auto* removed : {"Store value", "Replace value", "Import file", "Replace file"}) {
            if (findButton(window, QString::fromLatin1(removed))) {
                qFatal("Old %s button still shown", removed);
            }
        }
        for (auto* candidate : window.findChildren<QPushButton*>()) {
            if (candidate->isVisible()
                && (candidate->text() == QStringLiteral("Reveal") || candidate->text() == QStringLiteral("Copy"))) {
                qFatal("Real catalog exposed sample actions");
            }
        }
        // Storing a value through Edit: a new Independent vault asks for its own password twice.
        answerStore({credentialPassword, credentialPassword});
        QTimer::singleShot(0, [&] {
            auto* dialog = recordDialog();
            field<QPlainTextEdit>(dialog, "recordValue")->setPlainText(testValue);
            saveDialog(dialog);
        });
        button(window, QStringLiteral("Edit"))->click();
        {
            const auto today = QDate::currentDate().toString(Qt::ISODate);
            const auto& stored = ProjectVault::ProjectVaultWidgetTestAccess::records(window).first();
            if (!stored.hasPayload || stored.payloadShared || stored.rotated != today || stored.history != QStringList{today}
                || !labelWithText(window, QStringLiteral("Rotated today"))) {
                qFatal("Saving a value did not record today's rotation");
            }
        }
        if (!window.findChildren<QDateEdit*>().isEmpty()) {
            qFatal("The window contains a date picker");
        }
        button(window, QStringLiteral("Reveal"));
        navEntry(window, QStringLiteral("Overview"))->click();
        if (!anyLabelContains(*window.findChild<QWidget*>(QStringLiteral("overviewPage")), QStringLiteral("Synthetic catalog record"))) {
            qFatal("Overview did not refresh after saving a record");
        }
        if (!window.findChild<QWidget*>(QStringLiteral("overviewPage"))->findChildren<QFrame*>(QStringLiteral("overviewEmpty")).isEmpty()
            || window.findChild<QWidget*>(QStringLiteral("overviewPage"))->findChildren<QFrame*>(QStringLiteral("metricCard")).size() != 3) {
            qFatal("Overview still showed the empty prompt after the first save");
        }
        button(window, QStringLiteral("Lock vault"))->click();
        application.processEvents();
        if (credentials(window)->isVisible() || credentials(window)->count() != 0
            || anyLabelContains(*window.findChild<QWidget*>(QStringLiteral("overviewPage")), QStringLiteral("Synthetic catalog record"))) {
            qFatal("Lock did not purge catalog rows and Overview names");
        }
    }
    ProjectVault::ProjectVaultWidget reopened(path);
    reopened.show();
    application.processEvents();
    auto* passwordInput = passwordField(reopened, QStringLiteral("Master key"));
    passwordInput->setText(QStringLiteral("wrong-dummy-password"));
    button(reopened, QStringLiteral("Unlock vault"))->click();
    if (credentials(reopened)->isVisible()) {
        qFatal("Wrong password opened catalog");
    }
    passwordInput->setText(password);
    button(reopened, QStringLiteral("Unlock vault"))->click();
    // A real catalog opens on Overview too, showing the saved record by name (metadata only).
    {
        auto* overview = reopened.findChild<QWidget*>(QStringLiteral("overviewPage"));
        if (!overview || !overview->isVisible() || credentials(reopened)->isVisible()
            || !anyLabelContains(*overview, QStringLiteral("Synthetic catalog record"))
            || !overview->findChildren<QFrame*>(QStringLiteral("overviewEmpty")).isEmpty()
            || overviewCardValue(*overview, QStringLiteral("Accounts with 2FA")) != QStringLiteral("No accounts yet")) {
            qFatal("An unlocked catalog did not open on a populated Overview");
        }
    }
    navEntry(reopened, QStringLiteral("All items"))->click();
    auto* rows = credentials(reopened);
    if (!rows->isVisible() || rows->count() != 1 || rowName(rows, 0) != QStringLiteral("Synthetic catalog record")) {
        qFatal("Saved metadata did not survive closing and reopening Vaultwerk");
    }
    bool settingsSaved = false;
    openAutomaticBackups(reopened, [&](QWidget* shown) {
        if (qobject_cast<QMessageBox*>(shown)) {
            qFatal("Unlocked catalog could not open automatic backup settings");
        }
        QLineEdit* catalogPassword = nullptr;
        for (auto* candidate : shown->findChildren<QLineEdit*>()) {
            if (candidate->accessibleName() == QStringLiteral("Catalog password")) {
                catalogPassword = candidate;
            }
        }
        if (!catalogPassword) {
            qFatal("Automatic backup settings do not ask for the catalog password");
        }
        auto* save = shown->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Save);
        save->click();
        catalogPassword->setText(QStringLiteral("wrong-dummy-password"));
        save->click();
        if (!shown->isVisible() || QFileInfo::exists(backupSettings)) {
            qFatal("Automatic backup settings saved without the catalog password");
        }
        catalogPassword->setText(password);
        save->click();
        settingsSaved = !shown->isVisible();
    });
    if (!settingsSaved || !QFileInfo::exists(backupSettings)
        || QSettings(backupSettings, QSettings::IniFormat).value(QStringLiteral("enabled"), true).toBool()) {
        qFatal("Catalog password did not authorize the automatic backup settings change");
    }
    navEntry(reopened, QStringLiteral("All items"))->click();
    rows->setCurrentRow(0);
    const auto reveal = [&](const QString& enteredPassword) {
        QTimer::singleShot(0, [&] {
            auto* dialog = qobject_cast<QInputDialog*>(QApplication::activeModalWidget());
            if (!dialog) {
                qFatal("Reveal did not require fresh approval");
            }
            dialog->setTextValue(enteredPassword);
            dialog->accept();
        });
        button(reopened, QStringLiteral("Reveal"))->click();
    };
    auto* secret = reopened.findChild<QLabel*>(QStringLiteral("secret"));
    reveal(password);
    if (secret->text() == testValue) {
        qFatal("Catalog password opened the separate credential");
    }
    reveal(credentialPassword);
    if (secret->text() != testValue) {
        qFatal("Approved multiline value did not round-trip");
    }
    button(reopened, QStringLiteral("Hide"))->click();
    if (secret->text() == testValue) {
        qFatal("Hide left the value visible");
    }

    // Custom environment: shown in the row subtitle and searchable.
    if (!rowSubtitle(rows, 0).contains(QStringLiteral("QA sandbox"))) {
        qFatal("Custom environment missing from the workspace: %s", qPrintable(rowSubtitle(rows, 0)));
    }
    for (auto* candidate : reopened.findChildren<QComboBox*>()) {
        if (candidate->isVisible()) {
            qFatal("Service, environment or type filter combo still shown");
        }
    }
    auto* search = passwordField(reopened, QStringLiteral("Search catalog metadata"));
    search->setText(QStringLiteral("qa SANDBOX"));
    if (rows->count() != 1) {
        qFatal("Search did not match the environment");
    }
    search->setText(QStringLiteral("no such environment"));
    if (rows->count() != 0) {
        qFatal("Search matched an unrelated record");
    }
    search->clear();

    // Standard tier: the value is saved from the same dialog and stored in the shared vault after the catalog
    // password prompt; it opens with the catalog password.
    const auto storeShared = [&](const QString& name, const QString& type, const QString& enteredPassword,
                                 const QString& value, const QString& variable = {}) {
        answerStore({enteredPassword});
        QTimer::singleShot(0, [&] { fillMetadata(name, type, {}, -1, QStringLiteral("New project"), variable, value); });
        button(reopened, QStringLiteral("New secret"))->click();
    };
    // Replaces the selected record's value through Edit.
    const auto replaceValue = [&](const QString& enteredPassword, const QString& value) {
        answerStore({enteredPassword});
        QTimer::singleShot(0, [&] {
            auto* dialog = recordDialog();
            field<QPlainTextEdit>(dialog, "recordValue")->setPlainText(value);
            saveDialog(dialog);
        });
        button(reopened, QStringLiteral("Edit"))->click();
    };
    const auto sharedValue = QStringLiteral("dummy shared standard value");
    // A wrong password keeps the record but stores no value; Edit then stores it.
    storeShared(QStringLiteral("Synthetic standard record"), QStringLiteral("API key"), credentialPassword, sharedValue);
    if (findButton(reopened, QStringLiteral("Reveal"))) {
        qFatal("A value was stored with the wrong catalog password");
    }
    replaceValue(password, sharedValue);
    reveal(credentialPassword);
    if (secret->text() == sharedValue) {
        qFatal("Another password opened a Standard credential");
    }
    reveal(password);
    if (secret->text() != sharedValue) {
        qFatal("Catalog password did not open the Standard credential");
    }
    button(reopened, QStringLiteral("Hide"))->click();

    // OTP seed: an approved reveal shows the current code with a countdown.
    storeShared(QStringLiteral("Synthetic OTP record"), QStringLiteral("OTP seed"), password,
                QStringLiteral("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
    reveal(password);
    QLabel* otpCode = nullptr;
    for (auto* candidate : reopened.findChildren<QLabel*>()) {
        if (candidate->accessibleName() == QStringLiteral("Current one-time code")) {
            otpCode = candidate;
        }
    }
    if (!otpCode || !otpCode->isVisible()
        || !QRegularExpression(QStringLiteral("\\d{3} \\d{3}\\s+\\d+ s left")).match(otpCode->text()).hasMatch()) {
        qFatal("OTP reveal did not show a current code: %s", otpCode ? qPrintable(otpCode->text()) : "missing");
    }
    button(reopened, QStringLiteral("Hide"))->click();
    if (otpCode->isVisible() || !otpCode->text().isEmpty()) {
        qFatal("Hide left the one-time code visible");
    }
    // Copy as .env: same approval as Copy; denied publishes nothing, approved publishes exactly NAME=value.
    {
        QStringList published;
        ProjectVault::ProjectVaultWidgetTestAccess::setPublisher(reopened, [&published](const QString& text) {
            published.append(text);
            return true;
        });
        auto* inspectorPane = reopened.findChild<ProjectVault::InspectorPane*>();
        const auto answerApproval = [&](const QString& entered, bool accept) {
            QTimer::singleShot(0, [entered, accept] {
                auto* dialog = qobject_cast<QInputDialog*>(QApplication::activeModalWidget());
                if (!dialog) {
                    qFatal("Copy did not require fresh approval");
                }
                dialog->setTextValue(entered);
                accept ? dialog->accept() : dialog->reject();
            });
        };
        // OTP seed selected: .env falls back to copying the current code.
        answerApproval(password, true);
        QMetaObject::invokeMethod(inspectorPane, "copyEnvRequested");
        if (published.size() != 1 || !QRegularExpression(QStringLiteral("^\\d{6}$")).match(published.first()).hasMatch()) {
            qFatal("OTP record did not fall back to copying its code");
        }
        published.clear();

        storeShared(QStringLiteral("Synthetic env record"), QStringLiteral("API key"), password,
                    QStringLiteral("dummy env value"), QStringLiteral("SYNTH_ENV_KEY"));
        answerApproval(credentialPassword, true);
        QMetaObject::invokeMethod(inspectorPane, "copyEnvRequested");
        answerApproval(password, false);
        QMetaObject::invokeMethod(inspectorPane, "copyEnvRequested");
        if (!published.isEmpty()) {
            qFatal("A denied Copy as .env still published to the clipboard");
        }
        answerApproval(password, true);
        QMetaObject::invokeMethod(inspectorPane, "copyEnvRequested");
        if (published != QStringList{QStringLiteral("SYNTH_ENV_KEY='dummy env value'")}) {
            qFatal("Approved Copy as .env published %s", qPrintable(published.join(QLatin1Char('|'))));
        }
        published.clear();

        // An invalid variable name is refused before any approval prompt. The dialog refuses such names, so the
        // test writes one straight into the catalog.
        storeShared(QStringLiteral("Synthetic bad name"), QStringLiteral("API key"), password,
                    QStringLiteral("dummy bad value"), QStringLiteral("BAD_NAME"));
        {
            auto bad = ProjectVault::ProjectVaultWidgetTestAccess::records(reopened).last();
            bad.variable = QStringLiteral("X=1 EVIL");
            ProjectVault::ProjectVaultWidgetTestAccess::saveRecord(reopened, bad);
        }
        // A watchdog that is stopped before it can fire during any later dialog.
        QTimer watchdog;
        watchdog.setSingleShot(true);
        QObject::connect(&watchdog, &QTimer::timeout, [] {
            if (QApplication::activeModalWidget()) {
                qFatal("Invalid variable name still reached the approval prompt");
            }
        });
        watchdog.start(100);
        QMetaObject::invokeMethod(inspectorPane, "copyEnvRequested");
        QApplication::processEvents();
        watchdog.stop();
        if (!published.isEmpty()) {
            qFatal("Invalid variable name still published");
        }
        ProjectVault::ProjectVaultWidgetTestAccess::setPublisher(reopened, {});
    }

    // Rotation: a metadata-only edit leaves `rotated` alone; a new value sets it to today and prepends history.
    {
        const auto today = QDate::currentDate();
        const auto older = today.addDays(-30).toString(Qt::ISODate);
        ProjectVault::CatalogRecord env;
        for (const auto& record : ProjectVault::ProjectVaultWidgetTestAccess::records(reopened)) {
            if (record.name == QStringLiteral("Synthetic env record")) {
                env = record;
            }
        }
        env.rotated = older;
        env.history = {older};
        ProjectVault::ProjectVaultWidgetTestAccess::saveRecord(reopened, env);
        navEntry(reopened, QStringLiteral("All items"))->click();
        auto* list = credentials(reopened);
        for (int row = 0; row < list->count(); ++row) {
            if (rowName(list, row) == env.name) {
                list->setCurrentRow(row);
            }
        }
        const auto current = [&] {
            for (const auto& record : ProjectVault::ProjectVaultWidgetTestAccess::records(reopened)) {
                if (record.id == env.id) {
                    return record;
                }
            }
            qFatal("Env record vanished");
            return ProjectVault::CatalogRecord{};
        };
        bool storePrompted = false;
        QTimer guard;
        guard.setInterval(5);
        QObject::connect(&guard, &QTimer::timeout, [&storePrompted] {
            if (auto* widget = QApplication::activeModalWidget(); isStorePrompt(widget)) {
                storePrompted = true;
                qobject_cast<QDialog*>(widget)->reject();
            }
        });
        guard.start();
        QTimer::singleShot(0, [] {
            auto* dialog = recordDialog();
            field<QPlainTextEdit>(dialog, "recordNotes")->setPlainText(QStringLiteral("Edited synthetic note"));
            saveDialog(dialog);
        });
        button(reopened, QStringLiteral("Edit"))->click();
        guard.stop();
        if (storePrompted || current().notes != QStringLiteral("Edited synthetic note") || current().rotated != older
            || current().history != QStringList{older}) {
            qFatal("Metadata-only edit prompted for a password or changed the rotation");
        }
        replaceValue(password, QStringLiteral("dummy rotated env value"));
        const auto todayText = today.toString(Qt::ISODate);
        if (current().rotated != todayText || current().history != QStringList{todayText, older}) {
            qFatal("A new value did not set rotated to today and prepend history: %s",
                   qPrintable(current().history.join(QLatin1Char(','))));
        }
    }

    // Account from Logins: no project or service needed; the 2FA seed becomes a linked OTP seed record. One
    // catalog password prompt covers both values.
    {
        navEntry(reopened, QStringLiteral("Logins"))->click();
        answerStore({password});
        QTimer::singleShot(0, [] {
            auto* dialog = recordDialog();
            if (!button(*dialog, QStringLiteral("Account"))->isChecked()) {
                qFatal("New from Logins did not open the account form");
            }
            field<QLineEdit>(dialog, "recordName")->setText(QStringLiteral("Synthetic site login"));
            field<QLineEdit>(dialog, "recordUsername")->setText(QStringLiteral("synthetic-login@example.test"));
            field<QPlainTextEdit>(dialog, "recordValue")->setPlainText(QStringLiteral("dummy account password"));
            field<QComboBox>(dialog, "recordSeedChoice")->setCurrentIndex(1);
            field<QLineEdit>(dialog, "recordOtpSeed")->setText(QStringLiteral("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
            saveDialog(dialog);
        });
        button(reopened, QStringLiteral("New secret"))->click();
        const auto& records = ProjectVault::ProjectVaultWidgetTestAccess::records(reopened);
        const auto account = std::find_if(records.cbegin(), records.cend(), [](const ProjectVault::CatalogRecord& record) {
            return record.name == QStringLiteral("Synthetic site login");
        });
        if (account == records.cend() || !account->isAccount || !account->hasPayload || !account->payloadShared
            || !account->projects.isEmpty() || !account->service.isEmpty()) {
            qFatal("Account was not saved with its password and without project or service");
        }
        const auto seedRecord = std::find_if(records.cbegin(), records.cend(), [&account](const ProjectVault::CatalogRecord& record) {
            return record.linkedId == account->id;
        });
        if (seedRecord == records.cend() || seedRecord->type != QStringLiteral("OTP seed") || !seedRecord->hasPayload
            || seedRecord->isAccount) {
            qFatal("Account 2FA seed did not become a linked OTP seed record");
        }
        if (!labelWithText(reopened, QStringLiteral("synthetic-login@example.test"))) {
            qFatal("Account username missing from the inspector");
        }
    }

    // Account edit, 2FA seed replacement, refused seed store and cascading delete.
    {
        using ProjectVault::CatalogRecord;
        using Access = ProjectVault::ProjectVaultWidgetTestAccess;
        const auto byName = [&](const QString& name) {
            for (const auto& record : Access::records(reopened)) {
                if (record.name == name) {
                    return record;
                }
            }
            qFatal("Record missing: %s", qPrintable(name));
            return CatalogRecord{};
        };
        const auto seedsOf = [&](const QUuid& id) {
            QVector<CatalogRecord> seeds;
            for (const auto& record : Access::records(reopened)) {
                if (record.linkedId == id) {
                    seeds.append(record);
                }
            }
            return seeds;
        };
        // Edit the account: no tag or service needed.
        QTimer::singleShot(0, [] {
            auto* dialog = recordDialog();
            field<QLineEdit>(dialog, "recordName")->setText(QStringLiteral("Synthetic site login edited"));
            saveDialog(dialog);
            if (dialog->isVisible()) {
                qFatal("Account edit was refused: %s", qPrintable(formError(dialog)));
            }
        });
        button(reopened, QStringLiteral("Edit"))->click();
        const auto account = byName(QStringLiteral("Synthetic site login edited"));
        if (!account.isAccount || !account.projects.isEmpty() || !account.service.isEmpty()) {
            qFatal("Account edit changed the account kind or added tags");
        }
        const auto seed = seedsOf(account.id);
        if (seed.size() != 1) {
            qFatal("Account should have one linked seed");
        }
        // A new seed replaces the linked one (same record, new value).
        answerStore({password});
        QTimer::singleShot(0, [] {
            auto* dialog = recordDialog();
            field<QComboBox>(dialog, "recordSeedChoice")->setCurrentIndex(1);
            field<QLineEdit>(dialog, "recordOtpSeed")->setText(QStringLiteral("JBSWY3DPEHPK3PXP"));
            saveDialog(dialog);
        });
        button(reopened, QStringLiteral("Edit"))->click();
        if (seedsOf(account.id).size() != 1 || seedsOf(account.id).first().id != seed.first().id
            || Access::sharedValue(reopened, seed.first(), password) != QStringLiteral("JBSWY3DPEHPK3PXP")) {
            qFatal("A new seed did not replace the linked seed's value");
        }
        // A wrong catalog password stores nothing and asks only once.
        answerStore({credentialPassword});
        QTimer::singleShot(0, [] {
            auto* dialog = recordDialog();
            field<QComboBox>(dialog, "recordSeedChoice")->setCurrentIndex(1);
            field<QLineEdit>(dialog, "recordOtpSeed")->setText(QStringLiteral("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
            saveDialog(dialog);
        });
        button(reopened, QStringLiteral("Edit"))->click();
        if (QApplication::activeModalWidget() || seedsOf(account.id).size() != 1
            || Access::sharedValue(reopened, seed.first(), password) != QStringLiteral("JBSWY3DPEHPK3PXP")
            || !labelWithText(reopened, QStringLiteral("Enter the catalog password. Standard credentials are stored with it. "
                                                       "Saved without the 2FA seed. Edit the account to add it."))) {
            qFatal("A refused seed store changed the seed or left a prompt open");
        }
        // Deleting the account deletes its seed too, in the same shared-vault generation.
        bool named = false;
        whenShown(modal(QStringLiteral("Delete credential")), [&named, &seed](QWidget* shown) {
            auto* box = qobject_cast<QMessageBox*>(shown);
            named = box && box->text().contains(seed.first().name);
            box->button(QMessageBox::Yes)->click();
        });
        whenShown(
            [] {
                auto* widget = qobject_cast<QInputDialog*>(QApplication::activeModalWidget());
                return widget && widget->isVisible() ? widget : nullptr;
            },
            [&password](QWidget* shown) {
                auto* dialog = qobject_cast<QInputDialog*>(shown);
                dialog->setTextValue(password);
                dialog->accept();
            });
        button(reopened, QStringLiteral("Delete credential"))->click();
        for (const auto& record : Access::records(reopened)) {
            if (record.id == account.id || record.id == seed.first().id || record.linkedId == account.id) {
                qFatal("Deleting the account left it or its seed behind");
            }
        }
        if (!named || Access::sharedEntryExists(reopened, account, password)
            || Access::sharedEntryExists(reopened, seed.first(), password)) {
            qFatal("Delete prompt did not name the seed, or shared entries were not removed");
        }
    }

    // Export: a text value imported from a file is offered under its own name, a confirmed overwrite replaces the
    // file, and the toast stays when the inspector masks.
    {
        using Access = ProjectVault::ProjectVaultWidgetTestAccess;
        QTemporaryDir exports;
        const auto source = exports.filePath(QStringLiteral("synthetic.env"));
        const QByteArray contents("SYNTHETIC_A=1\nSYNTHETIC_B=two\n");
        QFile input(source);
        if (!input.open(QIODevice::WriteOnly) || input.write(contents) != contents.size()) {
            qFatal("Could not write the import fixture");
        }
        input.close();
        const auto fileDialog = [] { return qobject_cast<QFileDialog*>(QApplication::activeModalWidget()); };
        const auto chooseFile = [&](const QString& path, QString* suggested) {
            whenShown([fileDialog]() -> QWidget* { return fileDialog(); }, [path, suggested](QWidget* shown) {
                auto* dialog = qobject_cast<QFileDialog*>(shown);
                if (suggested) {
                    *suggested = QFileInfo(dialog->selectedFiles().value(0)).fileName();
                }
                dialog->selectFile(path);
                static_cast<QDialog*>(dialog)->accept();
            });
        };
        answerStore({password});
        QTimer::singleShot(0, [&] {
            auto* dialog = recordDialog();
            button(*dialog, QStringLiteral("Developer secret"))->click();
            chooseFile(source, nullptr);
            field<QPushButton>(dialog, "recordImport")->click();
            field<QLineEdit>(dialog, "recordName")->setText(QStringLiteral("Synthetic imported env"));
            addTag(dialog, "project", QStringLiteral("New project"));
            saveDialog(dialog);
        });
        button(reopened, QStringLiteral("New secret"))->click();
        const auto imported = Access::records(reopened).last();
        if (imported.originalName != QStringLiteral("synthetic.env") || imported.payloadFile || !imported.hasPayload) {
            qFatal("Importing did not keep the original file name");
        }
        const auto exportTo = [&](const QString& path, bool overwrite) {
            QString suggested;
            bool confirmed = false;
            chooseFile(path, &suggested);
            if (overwrite) {
                whenShown([] { return qobject_cast<QMessageBox*>(QApplication::activeModalWidget()); },
                          [&confirmed](QWidget* shown) {
                              confirmed = true;
                              qobject_cast<QMessageBox*>(shown)->button(QMessageBox::Yes)->click();
                          });
            }
            whenShown(
                [] {
                    auto* widget = qobject_cast<QInputDialog*>(QApplication::activeModalWidget());
                    return widget && widget->isVisible() ? widget : nullptr;
                },
                [&password](QWidget* shown) {
                    auto* dialog = qobject_cast<QInputDialog*>(shown);
                    dialog->setTextValue(password);
                    dialog->accept();
                });
            button(reopened, QStringLiteral("Export file"))->click();
            QFile exported(path);
            if (suggested != QStringLiteral("synthetic.env") || confirmed != overwrite
                || !exported.open(QIODevice::ReadOnly) || exported.readAll() != contents) {
                qFatal("Export failed: suggested %s, overwrite asked %d", qPrintable(suggested), confirmed);
            }
        };
        const auto target = exports.filePath(QStringLiteral("out.env"));
        exportTo(target, false);
        QFile stale(target);
        if (!stale.open(QIODevice::WriteOnly) || stale.write("stale") != 5) {
            qFatal("Could not write the stale export");
        }
        stale.close();
        exportTo(target, true);
        auto* toast = reopened.findChild<QFrame*>(QStringLiteral("toast"));
        auto* toastText = reopened.findChild<QLabel*>(QStringLiteral("toastText"));
        if (!toast || !toast->isVisible() || !toastText->text().contains(QStringLiteral("out.env"))
            || !findButton(*toast, QStringLiteral("Open folder"))) {
            qFatal("No export confirmation was shown");
        }
        credentials(reopened)->setCurrentRow(0);
        if (!toast->isVisible()) {
            qFatal("Masking removed the export confirmation");
        }
    }

    // Independent vault: replacing the value through Edit asks for its own password once.
    {
        navEntry(reopened, QStringLiteral("All items"))->click();
        auto* list = credentials(reopened);
        for (int row = 0; row < list->count(); ++row) {
            if (rowName(list, row) == QStringLiteral("Synthetic catalog record")) {
                list->setCurrentRow(row);
            }
        }
        replaceValue(credentialPassword, QStringLiteral("dummy replaced independent value"));
        reveal(credentialPassword);
        if (secret->text() != QStringLiteral("dummy replaced independent value")) {
            qFatal("Independent value was not replaced through Edit");
        }
        button(reopened, QStringLiteral("Hide"))->click();
    }
    navEntry(reopened, QStringLiteral("All items"))->click();
    credentials(reopened)->setCurrentRow(0);
    reveal(credentialPassword);
    auto* idle = reopened.findChild<QTimer*>(QStringLiteral("vaultIdleTimer"));
    if (!idle || !idle->isActive() || !QMetaObject::invokeMethod(idle, "timeout", Qt::DirectConnection)) {
        qFatal("Idle lock was not armed");
    }
    if (secret->text() == testValue) {
        qFatal("Lock left the value in the inspector");
    }
    if (credentials(reopened)->isVisible()) {
        qFatal("Idle timeout did not lock the catalog");
    }
    if (reopened.findChild<QFrame*>(QStringLiteral("toast"))->isVisible()) {
        qFatal("Lock left the export confirmation on screen");
    }
    return 0;
}
