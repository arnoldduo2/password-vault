/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "projectvault/AuditEngine.h"
#include "projectvault/InspectorPane.h"
#include "projectvault/ProjectVaultWidget.h"
#include "crypto/Crypto.h"

#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QDate>
#include <QComboBox>
#include <QDateEdit>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileInfo>
#include <QInputDialog>
#include <QLabel>
#include <QLocale>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSettings>
#include <QTemporaryDir>
#include <QTimer>

#include <QSet>
#include <QShortcut>

#include <algorithm>
#include <functional>

namespace ProjectVault
{
// Friend of ProjectVaultWidget: lets the test replace the protected clipboard.
class ProjectVaultWidgetTestAccess
{
public:
    static void setPublisher(ProjectVaultWidget& widget, std::function<bool(const QString&)> publisher)
    {
        widget.m_publishOverride = std::move(publisher);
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

// Fills the add-credential dialog. tier: -1 keeps the default rule, 0 Standard, 1 Independent vault.
void fillMetadata(const QString& name, int typeIndex, const QString& environmentName, int tier,
                  const QString& projectName = QStringLiteral("New project"), const QString& variableName = {})
{
    auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
    if (!dialog) {
        qFatal("Add credential dialog did not open");
    }
    dialog->findChild<QLineEdit*>(QStringLiteral("recordName"))->setText(name);
    dialog->findChild<QLineEdit*>(QStringLiteral("recordProject"))->setText(projectName);
    dialog->findChild<QLineEdit*>(QStringLiteral("recordService"))->setText(QStringLiteral("New service"));
    auto* environment = dialog->findChild<QComboBox*>(QStringLiteral("recordEnvironment"));
    auto* tierBox = dialog->findChild<QComboBox*>(QStringLiteral("recordTier"));
    auto* username = dialog->findChild<QLineEdit*>(QStringLiteral("recordUsername"));
    auto* notes = dialog->findChild<QPlainTextEdit*>(QStringLiteral("recordNotes"));
    auto* rotatedSet = dialog->findChild<QCheckBox*>(QStringLiteral("recordRotatedSet"));
    auto* rotated = dialog->findChild<QDateEdit*>(QStringLiteral("recordRotated"));
    if (!environment || !environment->isEditable() || !tierBox || !username || !notes || !rotatedSet || !rotated) {
        qFatal("Missing metadata fields");
    }
    if (!environmentName.isEmpty()) {
        environment->setCurrentText(environmentName);
    }
    for (auto* candidate : dialog->findChildren<QComboBox*>()) {
        if (candidate->accessibleName() == QStringLiteral("Type")) {
            candidate->setCurrentIndex(typeIndex);
        }
    }
    if (tier >= 0) {
        tierBox->setCurrentIndex(tier);
    }
    if (!variableName.isEmpty()) {
        dialog->findChild<QLineEdit*>(QStringLiteral("recordVariable"))->setText(variableName);
    }
    username->setText(QStringLiteral("synthetic-login@example.test"));
    notes->setPlainText(QStringLiteral("Synthetic note"));
    rotatedSet->setChecked(true);
    rotated->setDate(QDate(2026, 11, 1));
    dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Save)->click();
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

// Opens Settings > Backup & Restore > Automatic backups, then hands the resulting window to action.
void openAutomaticBackups(QWidget& window, const std::function<void(QWidget*)>& action)
{
    whenShown(
        [] { return QApplication::activePopupWidget(); },
        [](QWidget* menu) {
            for (auto* entry : menu->actions()) {
                if (entry->text() == QStringLiteral("Backup && Restore")) {
                    menu->hide();
                    entry->trigger();
                    return;
                }
            }
            qFatal("Settings menu has no Backup & Restore entry");
        });
    whenShown(modal(QStringLiteral("Backup & Restore")),
              [](QWidget* dialog) { button(*dialog, QStringLiteral("Automatic backups"))->click(); });
    whenShown(modal(QStringLiteral("Automatic backups")), action);
    for (auto* candidate : window.findChildren<QPushButton*>()) {
        if (candidate->isVisible() && candidate->accessibleName() == QStringLiteral("Settings")) {
            candidate->click();
            return;
        }
    }
    qFatal("Settings button missing");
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
} // namespace

int main(int argc, char** argv)
{
    QApplication application(argc, argv);
    if (!Crypto::init()) {
        qFatal("Cryptography initialization failed");
    }
    testInspectorLayouts();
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
        auto* searchShortcut = sample.findChild<QShortcut*>();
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
            fillMetadata(QStringLiteral("Long project record"), 0, QStringLiteral("Production"), -1, longProject);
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

        // Lock in sample mode clears the inspector.
        navEntry(sample, QStringLiteral("All items"))->click();
        button(sample, QStringLiteral("Lock vault"))->click();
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
        passwordField(window, QStringLiteral("Catalog master password"))->setText(password);
        passwordField(window, QStringLiteral("Confirm master password"))->setText(password);
        button(window, QStringLiteral("Create encrypted catalog"))->click();
        if (!credentials(window)->isVisible() || credentials(window)->count() != 0) {
            qFatal("A new catalog should open empty");
        }
        if (!pane(window, QStringLiteral("emptyState"))->isVisible()) {
            qFatal("Inspector should show the empty state with nothing selected");
        }
        QTimer::singleShot(0, [] {
            fillMetadata(QStringLiteral("Synthetic catalog record"), 0, QStringLiteral("QA sandbox"), 1);
        });
        button(window, QStringLiteral("New secret"))->click();
        if (credentials(window)->count() != 1) {
            qFatal("Saved record did not appear");
        }
        // One API key with no rotation interval and no account: no findings, so no audit badge.
        if (auto* badge = window.findChild<QLabel*>(QStringLiteral("navBadge")); !badge || badge->isVisible()) {
            qFatal("Audit badge should be hidden at 0 findings");
        }
        button(window, QStringLiteral("Import file"));
        for (auto* candidate : window.findChildren<QPushButton*>()) {
            if (candidate->isVisible()
                && (candidate->text() == QStringLiteral("Reveal") || candidate->text() == QStringLiteral("Copy"))) {
                qFatal("Real catalog exposed sample actions");
            }
        }
        QTimer::singleShot(0, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog) {
                qFatal("Store value dialog did not open");
            }
            const auto inputs = dialog->findChildren<QLineEdit*>();
            if (inputs.size() != 2) {
                qFatal("New credential should confirm its password");
            }
            for (auto* input : inputs) {
                input->setText(credentialPassword);
            }
            dialog->findChild<QPlainTextEdit*>()->setPlainText(testValue);
            dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Save)->click();
        });
        button(window, QStringLiteral("Store value"))->click();
        button(window, QStringLiteral("Reveal"));
        button(window, QStringLiteral("Lock vault"))->click();
        if (credentials(window)->isVisible() || credentials(window)->count() != 0) {
            qFatal("Lock did not purge catalog rows");
        }
    }
    ProjectVault::ProjectVaultWidget reopened(path);
    reopened.show();
    application.processEvents();
    auto* passwordInput = passwordField(reopened, QStringLiteral("Catalog master password"));
    passwordInput->setText(QStringLiteral("wrong-dummy-password"));
    button(reopened, QStringLiteral("Unlock catalog"))->click();
    if (credentials(reopened)->isVisible()) {
        qFatal("Wrong password opened catalog");
    }
    passwordInput->setText(password);
    button(reopened, QStringLiteral("Unlock catalog"))->click();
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

    // Username and custom environment: shown in the inspector and the row subtitle, and searchable.
    bool usernameShown = false;
    for (auto* candidate : reopened.findChildren<QLabel*>()) {
        usernameShown = usernameShown || candidate->text() == QStringLiteral("synthetic-login@example.test");
    }
    if (!usernameShown || !rowSubtitle(rows, 0).contains(QStringLiteral("QA sandbox"))) {
        qFatal("Username or custom environment missing from the workspace: %s", qPrintable(rowSubtitle(rows, 0)));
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

    // Standard tier: stored in the shared vault and opened with the catalog password.
    const auto storeShared = [&](const QString& name, int typeIndex, const QString& enteredPassword, const QString& value) {
        QTimer::singleShot(0, [&] { fillMetadata(name, typeIndex, {}, -1); });
        button(reopened, QStringLiteral("New secret"))->click();
        QTimer::singleShot(0, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog || dialog->findChildren<QLineEdit*>().size() != 1) {
                qFatal("Standard store dialog should ask only for the catalog password");
            }
            dialog->findChild<QLineEdit*>()->setText(enteredPassword);
            dialog->findChild<QPlainTextEdit*>()->setPlainText(value);
            dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Save)->click();
        });
        button(reopened, QStringLiteral("Store value"))->click();
    };
    const auto sharedValue = QStringLiteral("dummy shared standard value");
    storeShared(QStringLiteral("Synthetic standard record"), 0, credentialPassword, sharedValue);
    button(reopened, QStringLiteral("Store value"));
    QTimer::singleShot(0, [&] {
        auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
        dialog->findChild<QLineEdit*>()->setText(password);
        dialog->findChild<QPlainTextEdit*>()->setPlainText(sharedValue);
        dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Save)->click();
    });
    button(reopened, QStringLiteral("Store value"))->click();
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
    storeShared(QStringLiteral("Synthetic OTP record"), 5, password, QStringLiteral("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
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

        QTimer::singleShot(0, [&] { fillMetadata(QStringLiteral("Synthetic env record"), 0, {}, -1,
                                                 QStringLiteral("New project"), QStringLiteral("SYNTH_ENV_KEY")); });
        button(reopened, QStringLiteral("New secret"))->click();
        QTimer::singleShot(0, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            dialog->findChild<QLineEdit*>()->setText(password);
            dialog->findChild<QPlainTextEdit*>()->setPlainText(QStringLiteral("dummy env value"));
            dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Save)->click();
        });
        button(reopened, QStringLiteral("Store value"))->click();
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

        // An invalid variable name is refused before any approval prompt.
        QTimer::singleShot(0, [&] { fillMetadata(QStringLiteral("Synthetic bad name"), 0, {}, -1,
                                                 QStringLiteral("New project"), QStringLiteral("X=1 EVIL")); });
        button(reopened, QStringLiteral("New secret"))->click();
        QTimer::singleShot(0, [&] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            dialog->findChild<QLineEdit*>()->setText(password);
            dialog->findChild<QPlainTextEdit*>()->setPlainText(QStringLiteral("dummy bad value"));
            dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Save)->click();
        });
        button(reopened, QStringLiteral("Store value"))->click();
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
    return 0;
}
