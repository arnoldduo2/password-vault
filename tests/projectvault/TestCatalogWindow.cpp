/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "projectvault/ProjectVaultWidget.h"
#include "crypto/Crypto.h"

#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDateEdit>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileInfo>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSettings>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QTimer>

#include <functional>

namespace
{
QPushButton* button(QWidget& parent, const QString& text)
{
    for (auto* candidate : parent.findChildren<QPushButton*>()) {
        if (candidate->isVisible() && candidate->text() == text) {
            return candidate;
        }
    }
    qFatal("Visible button missing: %s", qPrintable(text));
    return nullptr;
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

QTableWidget* credentials(QWidget& parent)
{
    for (auto* candidate : parent.findChildren<QTableWidget*>()) {
        if (candidate->accessibleName() == QStringLiteral("Credentials")) {
            return candidate;
        }
    }
    qFatal("Credential table missing");
    return nullptr;
}

// Fills the add-credential dialog. tier: -1 keeps the default rule, 0 Standard, 1 Independent vault.
void fillMetadata(const QString& name, int typeIndex, const QString& environmentName, int tier)
{
    auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
    if (!dialog) {
        qFatal("Add credential dialog did not open");
    }
    dialog->findChild<QLineEdit*>(QStringLiteral("recordName"))->setText(name);
    dialog->findChild<QLineEdit*>(QStringLiteral("recordProject"))->setText(QStringLiteral("New project"));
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
} // namespace

int main(int argc, char** argv)
{
    QApplication application(argc, argv);
    if (!Crypto::init()) {
        qFatal("Cryptography initialization failed");
    }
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
    }
    {
        ProjectVault::ProjectVaultWidget window(path);
        window.show();
        application.processEvents();
        passwordField(window, QStringLiteral("Catalog master password"))->setText(password);
        passwordField(window, QStringLiteral("Confirm master password"))->setText(password);
        button(window, QStringLiteral("Create encrypted catalog"))->click();
        if (!credentials(window)->isVisible() || credentials(window)->rowCount() != 0) {
            qFatal("A new catalog should open empty");
        }
        QTimer::singleShot(0, [] {
            fillMetadata(QStringLiteral("Synthetic catalog record"), 0, QStringLiteral("QA sandbox"), 1);
        });
        button(window, QStringLiteral("Add credential"))->click();
        if (credentials(window)->rowCount() != 1) {
            qFatal("Saved record did not appear");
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
        if (credentials(window)->isVisible() || credentials(window)->rowCount() != 0) {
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
    if (!rows->isVisible() || rows->rowCount() != 1
        || rows->item(0, 0)->text() != QStringLiteral("Synthetic catalog record")) {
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

    // Username, custom environment, and the environment filter list.
    bool usernameShown = false;
    for (auto* candidate : reopened.findChildren<QLabel*>()) {
        usernameShown = usernameShown || candidate->text().contains(QStringLiteral("Username   synthetic-login@example.test"));
    }
    QComboBox* environmentFilter = nullptr;
    for (auto* candidate : reopened.findChildren<QComboBox*>()) {
        if (candidate->accessibleName() == QStringLiteral("Environment")) {
            environmentFilter = candidate;
        }
    }
    if (!usernameShown || !environmentFilter || environmentFilter->findText(QStringLiteral("QA sandbox")) < 0
        || environmentFilter->findText(QStringLiteral("Production")) < 0) {
        qFatal("Username or custom environment missing from the workspace");
    }

    // Standard tier: stored in the shared vault and opened with the catalog password.
    const auto storeShared = [&](const QString& name, int typeIndex, const QString& enteredPassword, const QString& value) {
        QTimer::singleShot(0, [&] { fillMetadata(name, typeIndex, {}, -1); });
        button(reopened, QStringLiteral("Add credential"))->click();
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
    credentials(reopened)->setCurrentCell(0, 0);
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
