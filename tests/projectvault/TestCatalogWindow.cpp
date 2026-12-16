/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "projectvault/ProjectVaultWidget.h"
#include "crypto/Crypto.h"

#include <QApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QTimer>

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
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog) {
                qFatal("Add credential dialog did not open");
            }
            auto* name = dialog->findChild<QLineEdit*>(QStringLiteral("recordName"));
            auto* project = dialog->findChild<QLineEdit*>(QStringLiteral("recordProject"));
            auto* service = dialog->findChild<QLineEdit*>(QStringLiteral("recordService"));
            if (!name || !project || !service) {
                qFatal("Missing metadata fields");
            }
            name->setText(QStringLiteral("Synthetic catalog record"));
            project->setText(QStringLiteral("New project"));
            service->setText(QStringLiteral("New service"));
            dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Save)->click();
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
