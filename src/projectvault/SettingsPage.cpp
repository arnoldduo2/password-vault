/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "SettingsPage.h"
#include "ElidedLabel.h"

#include <QCheckBox>
#include <QDir>
#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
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

    addRequirementsSection();
    addBrowserSection();

    auto* appearance = addSection(tr("Appearance"), tr("Ctrl+Shift+T switches between the light and dark theme."));
    m_theme = addButton(appearance, tr("Switch to dark mode"));
    connect(m_theme, &QPushButton::clicked, this, &SettingsPage::themeToggleRequested);

    auto* updates = addSection(tr("Updates"),
                               tr("Checking asks GitHub which version is newest. Nothing is downloaded or installed "
                                  "until you choose it, and only updates signed by Vaultwerk are accepted."));
    m_updateStatus = plainLabel({}, QStringLiteral("muted"));
    m_updateStatus->setObjectName(QStringLiteral("updateStatusLabel"));
    updates->addWidget(m_updateStatus);
    m_updateAutomatic = new QCheckBox(tr("Check automatically at start, at most once a day"));
    m_updateAutomatic->setObjectName(QStringLiteral("updatesAutomatic"));
    updates->addWidget(m_updateAutomatic);
    connect(m_updateAutomatic, &QCheckBox::clicked, this, &SettingsPage::automaticUpdatesToggled);
    m_updateCheck = addButton(updates, tr("Check for updates"));
    m_updateCheck->setObjectName(QStringLiteral("updatesCheck"));
    connect(m_updateCheck, &QPushButton::clicked, this, &SettingsPage::updateCheckRequested);
    m_updateView = addButton(updates, tr("View update"));
    m_updateView->setObjectName(QStringLiteral("updatesView"));
    m_updateView->hide();
    connect(m_updateView, &QPushButton::clicked, this, &SettingsPage::updateViewRequested);

    setVaultOpen(false);
}

void SettingsPage::addRequirementsSection()
{
    auto* section = addSection(
        tr("Sign-in requirements"),
        tr("Every ticked factor is required. Windows Hello on Unlock is part of the encryption; everything else is "
           "checked by the app, so someone with your master key and a modified program could skip it. The recovery "
           "key stands in for Windows Hello, and the Authenticator recovery code for the Authenticator; neither "
           "stands in for the other."));
    auto* grid = new QGridLayout();
    grid->setHorizontalSpacing(24);
    grid->setVerticalSpacing(8);
    const QString columns[] = {tr("Master key"), tr("Windows Hello"), tr("Authenticator code")};
    const QString rows[] = {tr("Unlock"), tr("Reveal and copy"), tr("Export and backup")};
    int column = 1;
    for (const auto& title : columns) {
        grid->addWidget(plainLabel(title, QStringLiteral("muted")), 0, column++);
    }
    const auto box = [](const char* action, const char* factor, const QString& accessible) {
        auto* check = new QCheckBox();
        check->setObjectName(QStringLiteral("factor_%1_%2").arg(QLatin1String(action), QLatin1String(factor)));
        check->setAccessibleName(accessible);
        return check;
    };
    int row = 0;
    for (const auto action : AllGatedActions) {
        grid->addWidget(plainLabel(rows[row], QStringLiteral("muted")), row + 1, 0);
        auto* master = box(actionName(action), "master", tr("%1: %2").arg(rows[row], columns[0]));
        master->setChecked(true);
        master->setEnabled(false);
        grid->addWidget(master, row + 1, 1);
        int index = 0;
        for (const auto factor : AllFactors) {
            auto* check = box(actionName(action), factorName(factor), tr("%1: %2").arg(rows[row], columns[index + 1]));
            m_factors[row][index] = check;
            grid->addWidget(check, row + 1, index + 2);
            ++index;
        }
        ++row;
    }
    grid->setColumnStretch(column, 1);
    section->addLayout(grid);
    // Ticking Hello on Unlock is turning it on: it re-keys the vault, so it runs at once.
    connect(m_factors[0][0], &QCheckBox::clicked, this, &SettingsPage::helloToggleRequested);
    section->addWidget(plainLabel(tr("Security audit follows Reveal and copy. Once you save a choice here, saving or "
                                     "uploading a backup also asks for what is ticked under Export. Automatic backups "
                                     "run without asking."),
                                  QStringLiteral("muted")));
    m_saveRequirements = addButton(section, tr("Save requirements"));
    connect(m_saveRequirements, &QPushButton::clicked, this, [this] {
        auto policy = m_policy;
        for (std::size_t r = 0; r < std::size(AllGatedActions); ++r) {
            for (std::size_t f = 0; f < std::size(AllFactors); ++f) {
                // Hello on Unlock lives in the encryption key, not in the policy.
                if (m_factors[r][f]->isEnabled()
                    && !(AllGatedActions[r] == GatedAction::Unlock && AllFactors[f] == Factor::Hello)) {
                    policy = withFactor(policy, AllGatedActions[r], AllFactors[f], m_factors[r][f]->isChecked());
                }
            }
        }
        emit requirementsSaveRequested(policy);
    });
}

void SettingsPage::addBrowserSection()
{
    m_browser = addSection(
        tr("Browser"),
        tr("While Vaultwerk is unlocked for the browser, its key stays in memory for up to 4 hours. Filling a password "
           "or a card asks for the Vaultwerk PIN and Windows Hello, not for the Authenticator code. Filling only a user "
           "name, or a 2FA code within 60 seconds after its password, does not ask. On any payment page the names, banks "
           "and last four digits of your cards can be seen before that."));
    m_browser->addWidget(plainLabel(sharedAccountWarning(), QStringLiteral("browserWarning")));
    m_browserStatus = plainLabel({}, QStringLiteral("browserStatus"));
    m_browser->addWidget(m_browserStatus);
    m_browserToggle = addButton(m_browser, tr("Turn on the browser connection"));
    connect(m_browserToggle, &QPushButton::clicked, this, &SettingsPage::browserToggleRequested);

    m_browserDetails = new QWidget();
    m_browserDetails->setObjectName(QStringLiteral("browserDetails"));
    auto* details = new QVBoxLayout(m_browserDetails);
    details->setContentsMargins(0, 0, 0, 0);
    details->setSpacing(8);
    connect(addButton(details, tr("Change PIN")), &QPushButton::clicked, this, &SettingsPage::browserPinRequested);
    connect(addButton(details, tr("Change browsers")), &QPushButton::clicked, this,
            &SettingsPage::browsersChangeRequested);
    connect(addButton(details, tr("Lock now")), &QPushButton::clicked, this, &SettingsPage::browserLockRequested);
    m_browserRows = new QWidget();
    details->addWidget(m_browserRows);
    m_extensionSteps = plainLabel({}, QStringLiteral("muted"));
    details->addWidget(m_extensionSteps);
    m_extensionFolder = new QLineEdit();
    m_extensionFolder->setObjectName(QStringLiteral("extensionFolder"));
    m_extensionFolder->setAccessibleName(tr("Folder of the extension"));
    m_extensionFolder->setReadOnly(true);
    details->addWidget(m_extensionFolder);
    m_openExtension = addButton(details, tr("Open folder"));
    connect(m_openExtension, &QPushButton::clicked, this, &SettingsPage::extensionFolderRequested);
    m_browser->addWidget(m_browserDetails);

    m_leaveGoogle = addButton(m_browser, tr("Leave Google Password Manager"));
    connect(m_leaveGoogle, &QPushButton::clicked, this, &SettingsPage::leaveGoogleRequested);
    setBrowserConnection({});
}

QString SettingsPage::sharedAccountWarning()
{
    return tr("Someone who uses your Windows account can change the extension's files, or load a false one, and collect "
              "passwords and cards you fill or type afterwards. They can't open the vault with that. The only full "
              "protection is a separate Windows account for them, without administrator rights.");
}

void SettingsPage::addBrowserRow(QVBoxLayout* rows,
                                 const QString& name,
                                 const QString& detail,
                                 const QString& accessible,
                                 const std::function<void()>& remove)
{
    auto* row = new QHBoxLayout();
    row->setSpacing(12);
    auto* shown = new ElidedLabel(QStringLiteral("browserRow"));
    shown->setFullText(name);
    row->addWidget(shown, 1);
    if (!detail.isEmpty()) {
        auto* more = plainLabel(detail, QStringLiteral("muted"));
        more->setWordWrap(false);
        row->addWidget(more);
    }
    auto* button = new QPushButton(tr("Remove"));
    button->setCursor(Qt::PointingHandCursor);
    button->setAccessibleName(accessible);
    connect(button, &QPushButton::clicked, this, remove);
    row->addWidget(button);
    rows->addLayout(row);
}

void SettingsPage::setBrowserConnection(const BrowserConnection& connection)
{
    const bool on = connection.vaultOpen && connection.on;
    m_browserStatus->setText(!connection.vaultOpen              ? tr("Unlock your vault to change this.")
                             : !connection.allowed              ? tr("Not available here, because this Vaultwerk was started "
                                                                    "with --data-directory. Browsers connect only to the "
                                                                    "Vaultwerk with your usual vault.")
                             : !on                             ? tr("Off.")
                             : connection.taken                 ? tr("On, but another Vaultwerk has the browser connection. "
                                                                    "Quit that one, then lock and unlock this vault.")
                             : connection.registered.isEmpty() ? tr("On, but no browser is registered. Choose one "
                                                                    "with Change browsers.")
                                                                : tr("On. Registered for: %1.")
                                                                      .arg(connection.registered.join(QStringLiteral(", "))));
    m_browserToggle->setText(on ? tr("Turn off the browser connection") : tr("Turn on the browser connection"));
    m_browserToggle->setEnabled(connection.vaultOpen && connection.allowed);
    m_leaveGoogle->setEnabled(connection.vaultOpen);

    auto* before = m_browserRows;
    const auto* focused = window()->focusWidget();
    const bool hadFocus = focused && before->isAncestorOf(focused);
    m_browserRows = new QWidget();
    m_browserRows->setObjectName(QStringLiteral("browserRows"));
    auto* rows = new QVBoxLayout(m_browserRows);
    rows->setContentsMargins(0, 0, 0, 0);
    rows->setSpacing(8);
    if (on) {
        rows->addWidget(plainLabel(connection.paired.isEmpty() ? tr("No browser is connected yet.") : tr("Connected browsers"),
                                   QStringLiteral("muted")));
        for (const auto& browser : connection.paired) {
            addBrowserRow(rows, browser.name,
                          tr("Since %1").arg(QLocale().toString(browser.added, QLocale::ShortFormat)),
                          tr("Remove the browser %1").arg(browser.name),
                          [this, id = browser.id] { emit browserRemoveRequested(id); });
        }
        if (!connection.neverSites.isEmpty()) {
            rows->addWidget(plainLabel(tr("Passwords are never saved for these sites"), QStringLiteral("muted")));
            for (const auto& host : connection.neverSites) {
                addBrowserRow(rows, host, {}, tr("Remove the site %1").arg(host),
                              [this, host] { emit neverSiteRemoveRequested(host); });
            }
        }
    }
    delete m_browserDetails->layout()->replaceWidget(before, m_browserRows);
    // Not at once: this can run from the click on one of its buttons.
    before->hide();
    before->deleteLater();
    m_browserRows->show();
    m_browserDetails->setVisible(on);
    if (hadFocus) {
        auto* next = m_browserRows->findChild<QPushButton*>();
        (next && on ? next : m_browserToggle)->setFocus();
    }

    const bool found = !connection.extensionFolder.isEmpty();
    m_extensionSteps->setText(
        found ? tr("To install the extension:\n"
                   "1. In the browser, open chrome://extensions, edge://extensions or brave://extensions.\n"
                   "2. Turn on Developer mode.\n"
                   "3. Choose Load unpacked and pick this folder. The browser goes on using it, so leave it there.\n"
                   "4. Open Vaultwerk from the browser's toolbar and choose Connect this browser.")
              : tr("The extension is missing. It belongs in the folder \"extension\" next to Vaultwerk; install "
                   "Vaultwerk again to get it."));
    m_extensionFolder->setText(QDir::toNativeSeparators(connection.extensionFolder));
    m_extensionFolder->setCursorPosition(0);
    m_extensionFolder->setVisible(found);
    m_openExtension->setVisible(found);
}

void SettingsPage::setRequirements(bool vaultOpen,
                                   const QJsonObject& policy,
                                   bool helloOn,
                                   bool authenticatorEnrolled)
{
    m_policy = policy;
    for (std::size_t r = 0; r < std::size(AllGatedActions); ++r) {
        for (std::size_t f = 0; f < std::size(AllFactors); ++f) {
            const auto action = AllGatedActions[r];
            const auto factor = AllFactors[f];
            auto* check = m_factors[r][f];
            const bool unlockHello = action == GatedAction::Unlock && factor == Factor::Hello;
            const bool setUp = factor == Factor::Hello ? helloOn || unlockHello : authenticatorEnrolled;
            check->setChecked(unlockHello ? helloOn
                                          : factorRequired(policy, action, factor, authenticatorEnrolled)
                                                && (factor != Factor::Hello || helloOn));
            check->setEnabled(vaultOpen && setUp);
            check->setToolTip(!vaultOpen || setUp ? QString()
                              : factor == Factor::Hello ? tr("Turn on Windows Hello first.")
                                                        : tr("Set up the Authenticator first."));
        }
    }
    m_saveRequirements->setEnabled(vaultOpen);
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
    if (!m_hello->isEnabled()) {
        m_factors[0][0]->setEnabled(false);
    }
    m_helloStatus->setText(!vaultOpen             ? tr("Unlock your vault to change this.")
                           : enabled              ? tr("On. Unlocking needs your master key and Windows Hello, "
                                                       "or the recovery key.")
                           : unavailable.isEmpty() ? tr("Off.")
                                                   : unavailable);
}

void SettingsPage::setUpdates(bool enabled, bool busy, bool automatic, bool available, const QString& status)
{
    m_updateStatus->setText(status);
    m_updateAutomatic->setChecked(enabled && automatic);
    m_updateAutomatic->setEnabled(enabled);
    m_updateCheck->setEnabled(enabled && !busy);
    m_updateView->setVisible(available);
}

void SettingsPage::setDarkMode(bool dark)
{
    m_theme->setText(dark ? tr("Switch to light mode") : tr("Switch to dark mode"));
}
} // namespace ProjectVault
