/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "SettingsPage.h"

#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QScrollArea>
#include <QVBoxLayout>

namespace ProjectVault
{
namespace
{
QLabel* plainLabel(const QString& text, const QString& role)
{
    auto* label = new QLabel(text);
    label->setObjectName(role);
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    return label;
}
} // namespace

SettingsPage::SettingsPage(QWidget* parent)
    : QWidget(parent)
{
    setObjectName(QStringLiteral("settingsPage"));
    setAttribute(Qt::WA_StyledBackground, true);
    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    auto* scroll = new QScrollArea();
    scroll->setObjectName(QStringLiteral("settingsScroll"));
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    auto* body = new QWidget();
    body->setObjectName(QStringLiteral("settingsBody"));
    m_sections = new QVBoxLayout(body);
    m_sections->setContentsMargins(32, 32, 32, 32);
    m_sections->setSpacing(16);
    m_sections->addWidget(plainLabel(tr("Settings"), QStringLiteral("heading")));
    m_sections->addStretch(1);
    scroll->setWidget(body);
    outer->addWidget(scroll);

    auto* backup = addSection(tr("Backup and restore"),
                              tr("Encrypted copies of the whole vault, saved to a folder or a cloud account."));
    m_saveBackup = addButton(backup, tr("Save encrypted backup"));
    connect(m_saveBackup, &QPushButton::clicked, this, &SettingsPage::saveBackupRequested);
    connect(addButton(backup, tr("Automatic backups")), &QPushButton::clicked, this,
            &SettingsPage::automaticBackupsRequested);
    connect(addButton(backup, tr("Restore from file")), &QPushButton::clicked, this, &SettingsPage::restoreRequested);
    connect(addButton(backup, tr("Cloud backups")), &QPushButton::clicked, this, &SettingsPage::cloudBackupsRequested);

    auto* import =
        addSection(tr("Import"), tr("Bring in logins and notes from a browser or another password manager."));
    m_import = addButton(import, tr("Import passwords"));
    m_import->setObjectName(QStringLiteral("settingsImport"));
    connect(m_import, &QPushButton::clicked, this, &SettingsPage::importRequested);

    auto* authenticator =
        addSection(tr("Authenticator"),
                   tr("Ask for a six-digit code before a stored value is revealed, copied, changed, exported or deleted."));
    connect(addButton(authenticator, tr("Authenticator (QR && recovery)")), &QPushButton::clicked, this,
            &SettingsPage::authenticatorRequested);

    auto* hello = addSection(
        tr("Windows Hello"),
        tr("A second key in the encryption, next to your master key. Windows asks for your face, fingerprint or PIN; "
           "the app cannot choose which. Backups and older copies made before you turn it on still open with the "
           "master key alone. Vaultwerk 1.0.0 cannot open a protected vault."));
    m_helloStatus = plainLabel({}, QStringLiteral("muted"));
    hello->addWidget(m_helloStatus);
    m_hello = addButton(hello, tr("Turn on Windows Hello"));
    m_hello->setObjectName(QStringLiteral("settingsHello"));
    connect(m_hello, &QPushButton::clicked, this, &SettingsPage::helloToggleRequested);

    auto* appearance = addSection(tr("Appearance"), tr("Ctrl+Shift+T switches between the light and dark theme."));
    m_theme = addButton(appearance, tr("Switch to dark mode"));
    connect(m_theme, &QPushButton::clicked, this, &SettingsPage::themeToggleRequested);

    setVaultOpen(false);
}

QVBoxLayout* SettingsPage::addSection(const QString& title, const QString& description)
{
    auto* frame = new QFrame();
    frame->setObjectName(QStringLiteral("settingsSection"));
    auto* layout = new QVBoxLayout(frame);
    layout->setContentsMargins(16, 16, 16, 16);
    layout->setSpacing(8);
    layout->addWidget(plainLabel(title, QStringLiteral("overviewSectionTitle")));
    layout->addWidget(plainLabel(description, QStringLiteral("muted")));
    m_sections->insertWidget(m_sections->count() - 1, frame);
    return layout;
}

QPushButton* SettingsPage::addButton(QVBoxLayout* section, const QString& text)
{
    auto* button = new QPushButton(text);
    button->setCursor(Qt::PointingHandCursor);
    section->addWidget(button, 0, Qt::AlignLeft);
    return button;
}

void SettingsPage::setVaultOpen(bool open)
{
    m_saveBackup->setEnabled(open);
    m_import->setEnabled(open);
}

void SettingsPage::setHello(bool vaultOpen, bool enabled, const QString& unavailable)
{
    m_hello->setText(enabled ? tr("Turn off Windows Hello") : tr("Turn on Windows Hello"));
    m_hello->setEnabled(vaultOpen && (enabled || unavailable.isEmpty()));
    m_helloStatus->setText(!vaultOpen             ? tr("Unlock your vault to change this.")
                           : enabled              ? tr("On. Unlocking needs your master key and Windows Hello, "
                                                       "or the recovery key.")
                           : unavailable.isEmpty() ? tr("Off.")
                                                   : unavailable);
}

void SettingsPage::setDarkMode(bool dark)
{
    m_theme->setText(dark ? tr("Switch to light mode") : tr("Switch to dark mode"));
}
} // namespace ProjectVault
