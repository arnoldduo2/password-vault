/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ProjectVaultWidget.h"
#include "Authenticator.h"
#include "BackupService.h"
#include "BrowserAccess.h"
#include "CloudBackup.h"
#include "AuditEngine.h"
#include "AuditPage.h"
#include "GeneratorPage.h"
#include "ImportDialog.h"
#include "ImportService.h"
#include "DeviceProtection.h"
#include "EnvLine.h"
#include "InspectorPane.h"
#include "ItemListPane.h"
#include "ItemTypes.h"
#include "Navigation.h"
#include "OverviewPage.h"
#include "PaymentData.h"
#include "PayloadStore.h"
#include "RecordDialog.h"
#include "SettingsPage.h"
#include "Sidebar.h"
#include "SiteMatch.h"
#include "Toast.h"
#include "UpdateDialog.h"
#include "UpdateService.h"
#include "VaultFonts.h"
#include "VaultIcons.h"
#include "VaultSession.h"
#include "gui/osutils/ScreenLockListener.h"
#include "core/PasswordGenerator.h"
#include "crypto/Random.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QCheckBox>
#include <QCloseEvent>
#include <QCryptographicHash>
#include <QDate>
#include <QDesktopServices>
#include <QDialog>
#include <QDialogButtonBox>
#include <QEasingCurve>
#include <QFontMetrics>
#include <QFormLayout>
#include <QFrame>
#include <QFileInfo>
#include <QFileDialog>
#include <QGraphicsOpacityEffect>
#include <QGuiApplication>
#include <QKeyEvent>
#include <QKeySequence>
#include <QLabel>
#include <QInputDialog>
#include <QLineEdit>
#include <QListWidget>
#include <QLocale>
#include <QMenu>
#include <QMessageBox>
#include <QPainter>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QPropertyAnimation>
#include <QPushButton>
#include <QScreen>
#include <QSequentialAnimationGroup>
#include <QShortcut>
#include <QScrollArea>
#include <QScopedValueRollback>
#include <QScopeGuard>
#include <QSaveFile>
#include <QSettings>
#include <QSignalBlocker>
#include <QStackedWidget>
#include <QStyle>
#include <QStyleHints>
#include <QSystemTrayIcon>
#include <QThread>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>

#ifdef Q_OS_WIN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <dwmapi.h>
#endif

#include <algorithm>
#include <utility>

namespace ProjectVault
{
namespace
{
bool animationsEnabled()
{
    return QApplication::platformName() != QStringLiteral("offscreen");
}

void applyTitleBarTheme(QWidget* widget, bool dark)
{
#ifdef Q_OS_WIN
    if (!widget || QApplication::platformName() != QStringLiteral("windows")) {
        return;
    }
    const auto hwnd = reinterpret_cast<HWND>(widget->winId());
    if (!hwnd) {
        return;
    }
    const BOOL value = dark ? TRUE : FALSE;
    constexpr DWORD DwmwaUseImmersiveDarkMode = 20;
    DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, &value, sizeof(value));
#else
    Q_UNUSED(widget);
    Q_UNUSED(dark);
#endif
}

QSharedPointer<CompositeKey> payloadKey(QString& password)
{
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(password));
    password.fill(QChar());
    password.clear();
    return key;
}

// Releases the widget's reference to a sensitive string, then overwrites that buffer in place:
// once the widget has dropped it, the local copy is the only owner, so fill() does not detach.
// Copies Qt makes internally (paint layout caches, the text document of selectable labels,
// accessibility caches) are not reachable from here and are only released, not overwritten.
void wipeText(QLabel* widget, const QString& replacement = {})
{
    if (!widget) {
        return;
    }
    auto shown = widget->text();
    widget->setText(replacement);
    shown.fill(QChar());
}

void wipeText(QLineEdit* widget)
{
    if (!widget) {
        return;
    }
    auto typed = widget->text();
    widget->setText({});
    typed.fill(QChar());
}

// The stored-value limit, counted in UTF-8 bytes. The byte copy is wiped.
bool valueFitsLimit(const QString& value)
{
    constexpr qsizetype MaxValueBytes = 16 * 1024 * 1024;
    if (value.size() > MaxValueBytes) {
        return false;
    }
    auto bytes = value.toUtf8();
    const bool fits = bytes.size() <= MaxValueBytes;
    bytes.fill(0);
    return fits;
}

// Overwrites a local secret on every return path of the enclosing scope.
class ScopedWipe
{
public:
    explicit ScopedWipe(QString& value)
        : m_value(value)
    {
    }
    ~ScopedWipe()
    {
        m_value.fill(QChar());
        m_value.clear();
    }
    Q_DISABLE_COPY_MOVE(ScopedWipe)

private:
    QString& m_value;
};

// A fixed-width card that asks for the height its wrapped labels need at that width. A plain widget
// reports the word-wrap guess from QLabel::sizeHint(), which squeezes the last rows.
class FixedWidthCard final : public QWidget
{
public:
    using QWidget::QWidget;
    QSize sizeHint() const override
    {
        auto hint = QWidget::sizeHint();
        if (layout() && layout()->hasHeightForWidth()) {
            hint.setHeight(layout()->totalHeightForWidth(maximumWidth()));
        }
        return hint;
    }
    QSize minimumSizeHint() const override
    {
        return sizeHint();
    }
    // The parent would otherwise ask for the height at its own (wider) width.
    bool hasHeightForWidth() const override
    {
        return false;
    }

protected:
    bool event(QEvent* event) override
    {
        const bool handled = QWidget::event(event);
        if (event->type() == QEvent::LayoutRequest) {
            // Text, font or style changed inside: let the parent layout ask for the new height.
            updateGeometry();
        } else if (event->type() == QEvent::Show || event->type() == QEvent::StyleChange) {
            // Fonts from the stylesheet settle only after polishing; re-measure once that is done.
            QTimer::singleShot(0, this, [this] { updateGeometry(); });
        }
        return handled;
    }
};

QLabel* label(const QString& text, const QString& role = {})
{
    auto* widget = new QLabel(text);
    widget->setTextFormat(Qt::PlainText);
    widget->setObjectName(role);
    widget->setWordWrap(true);
    return widget;
}

// `boxes` as addBrowserBoxes() made them.
QVector<Browser> tickedBrowsers(const QVector<QCheckBox*>& boxes)
{
    QVector<Browser> ticked;
    for (qsizetype i = 0; i < boxes.size(); ++i) {
        if (boxes.at(i)->isChecked()) {
            ticked.append(AllBrowsers[i]);
        }
    }
    return ticked;
}

QComboBox* combo(const QString& heading, const QStringList& entries)
{
    auto* widget = new QComboBox();
    widget->setAccessibleName(heading);
    widget->addItems(entries);
    if (auto* view = widget->view()) {
        view->setFrameShape(QFrame::NoFrame);
        if (auto* popup = view->window()) {
            popup->setWindowFlags(Qt::Popup | Qt::FramelessWindowHint | Qt::NoDropShadowWindowHint);
            popup->setAttribute(Qt::WA_TranslucentBackground, true);
        }
    }
    return widget;
}

} // namespace

QVector<CatalogRecord> ProjectVaultWidget::sampleRecords() const
{
    const auto make = [](const QString& name, const QString& project, const QString& service, const QString& environment,
                         const QString& type, const QString& variable, const QString& protection,
                         const QString& algorithm, const QString& rotated, const QString& due, const QString& notes,
                         const QString& review) {
        CatalogRecord record;
        record.name = name;
        record.projects = {project};
        record.service = service;
        record.environment = environment;
        record.type = type;
        record.variable = variable;
        record.protection = protection;
        record.algorithm = algorithm;
        record.rotated = rotated;
        record.due = due;
        record.notes = notes;
        record.review = review;
        return record;
    };
    const auto isoDaysAgo = [](int days) { return QDate::currentDate().addDays(-days).toString(Qt::ISODate); };
    QVector<CatalogRecord> records{
        make(tr("Claude API key"), m_projects[0], m_services[0], m_environments[0], TypeName::ApiKey,
             QStringLiteral("ANTHROPIC_API_KEY"), tr("Standard"), {}, isoDaysAgo(30), {},
             tr("Production API access for the website."), {}),
        make(tr("ElevenLabs API key"), m_projects[1], m_services[1], m_environments[1], TypeName::ApiKey,
             QStringLiteral("ELEVENLABS_API_KEY"), tr("Standard"), {}, {}, {}, {}, {}),
        make(tr("VPS sudo login"), m_projects[2], m_services[2], m_environments[0], TypeName::Password,
             {}, tr("Standard"), {}, {}, {}, {}, tr("Set a rotation interval")),
        make(tr("Deploy key"), m_projects[2], m_services[2], m_environments[0], TypeName::SshKey,
             QStringLiteral("DEPLOY_SSH_KEY"), tr("Independent vault"), QStringLiteral("Ed25519"),
             isoDaysAgo(94), {}, tr("Dedicated production deployment key."), {}),
        make(tr("Claude dev key"), m_projects[1], m_services[0], m_environments[1], TypeName::ApiKey,
             QStringLiteral("ANTHROPIC_API_KEY"), tr("Standard"), {}, {}, {}, {}, {}),
        make(tr("GitHub OAuth token"), {}, QStringLiteral("GitHub"), m_environments[1], TypeName::OAuthToken,
             QStringLiteral("GITHUB_TOKEN"), tr("Standard"), {}, {}, {}, tr("Token used by the coding agent."), {}),
        make(tr("Hostinger login"), {}, m_services[2], {}, TypeName::Password, {}, tr("Standard"), {}, {}, {}, {}, {}),
        make(tr("Website .env"), m_projects[0], QStringLiteral("Vercel"), m_environments[0], TypeName::EnvFile,
             {}, tr("Standard"), {}, {}, {}, {}, {}),
        make(tr("GitHub recovery codes"), m_projects[2], QStringLiteral("GitHub"), {}, TypeName::RecoveryCodes,
             {}, tr("Standard"), {}, {}, {}, {}, {}),
        make(tr("Everyday card"), {}, tr("Example Bank"), {}, TypeName::PaymentCard,
             {}, tr("Standard"), {}, {}, {}, tr("A sample card. No number is stored."), {}),
        make(tr("Savings wallet"), {}, tr("Example Wallet"), {}, TypeName::CryptoWallet,
             {}, tr("Standard"), {}, {}, {}, {}, {})};
    records[9].projects.clear();
    records[9].lastFour = QStringLiteral("1111");
    records[9].expires = QDate::currentDate().addYears(2).toString(QStringLiteral("yyyy-MM"));
    records[10].projects.clear();
    records[10].network = QStringLiteral("Bitcoin");
    // ISO dates and rotation in days, as real records: Claude API key is due in 60 days, the deploy key is 4 days overdue.
    records[0].rotationDays = 90;
    records[3].rotationDays = 90;
    // Claude dev key is also used by an app; the OAuth token belongs to that app only; the login is an account.
    records[4].apps = {QStringLiteral("OpenCode")};
    records[5].projects.clear();
    records[5].apps = {QStringLiteral("OpenCode")};
    records[6].projects.clear();
    records[6].isAccount = true;
    records[6].username = QStringLiteral("admin@example.test");
    // Staggered change dates so the Overview shows a sample "Recently changed" list.
    int age = 0;
    for (auto& record : records) {
        record.id = QUuid::createUuid();
        record.updated = QDate::currentDate().addDays(-age++).toString(Qt::ISODate);
    }
    return records;
}

ProjectVaultWidget::ProjectVaultWidget(const QString& catalogPath, const QString& storageRoot)
    : m_store(std::make_unique<CatalogStore>(catalogPath))
    , m_session(std::make_unique<VaultSession>())
    , m_trayAvailable(&QSystemTrayIcon::isSystemTrayAvailable)
    , m_exit([] { QCoreApplication::exit(0); })
    , m_registryRoot(QStringLiteral("Software"))
    , m_programFolder(QCoreApplication::applicationDirPath())
    , m_openFolder([](const QUrl& folder) { QDesktopServices::openUrl(folder); })
    , m_storageRoot(storageRoot.isEmpty() ? QFileInfo(catalogPath).absolutePath() : storageRoot)
    , m_payloadDirectory(QFileInfo(catalogPath).dir().filePath(QStringLiteral("payloads")))
{
    Q_INIT_RESOURCE(vaultwerk_theme);
    loadBundledFonts(); // once per process, before the stylesheet applies
    const QIcon appIcon(QStringLiteral(":/vaultwerk/vaultwerk-logo.png"));
    if (!appIcon.isNull()) {
        setWindowIcon(appIcon);
        qApp->setWindowIcon(appIcon);
    }
    setWindowTitle(tr("Vaultwerk"));
    setMinimumSize(980, 640);
    resize(1220, 760);
    m_expiry = new QTimer(this);
    m_expiry->setSingleShot(true);
    // The default type may fire three seconds late on a minute.
    m_expiry->setTimerType(Qt::PreciseTimer);
    connect(m_expiry, &QTimer::timeout, this, [this] { maskSecret(false); });
    m_idle = new QTimer(this);
    m_idle->setObjectName(QStringLiteral("vaultIdleTimer"));
    m_idle->setInterval(120000);
    m_idle->setSingleShot(true);
    connect(m_idle, &QTimer::timeout, this, &ProjectVaultWidget::lock);
    m_clipExpiry = new QTimer(this);
    m_clipExpiry->setSingleShot(true);
    connect(m_clipExpiry, &QTimer::timeout, this, &ProjectVaultWidget::revokeClipboard);
    m_otpTimer = new QTimer(this);
    m_otpTimer->setInterval(1000);
    connect(m_otpTimer, &QTimer::timeout, this, &ProjectVaultWidget::refreshOtpCode);
    m_backupSchedule = new QTimer(this);
    m_backupSchedule->setInterval(60000);
    connect(m_backupSchedule, &QTimer::timeout, this, &ProjectVaultWidget::runAutomaticBackup);
    connect(m_session.get(), &VaultSession::enabledChanged, this, &ProjectVaultWidget::refreshTray);
    connect(m_session.get(), &VaultSession::lockRequested, this, [this] {
        lock();
        // While the unlock code is asked for, the catalog is open behind the unlock page.
        if (m_store->isOpen()) {
            rejectDialogs();
            releaseStore();
        }
    });
    connect(m_session.get(), &VaultSession::recordsChanged, this, [this] {
        if (!m_store->isOpen()) {
            return;
        }
        m_records = m_store->records();
        refreshSidebar();
        // The other pages are up to date with the sidebar, and this keeps the page and the selected item.
        if (m_selection.page == Page::List) {
            refreshList();
        }
    });
    // Every change here runs in a dialog or in the nested event loop of a vault read or a prompt.
    m_session->windowBusy = [] {
        return QApplication::activeModalWidget() || QThread::currentThread()->loopLevel() > 1;
    };
    connect(qApp, &QApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) {
        if (state != Qt::ApplicationActive) {
            if (paymentOpen(m_selectedId)) {
                // Pasting a copied field elsewhere leaves the app: the fields are hidden, but the item stays open
                // until its time is over.
                m_inspector->hidePaymentFields();
            } else {
                maskSecret(false);
            }
            setMasterKeyVisible(false);
            // A generated value does not stay on screen while the app is in the background.
            if (m_generatorPage) {
                m_generatorPage->clear();
            }
        }
    });

    m_pages = new QStackedWidget(this);
    setCentralWidget(m_pages);
    m_toast = new Toast(this);
    m_pages->addWidget(createUnlockPage());
    m_workspace = createWorkspace();
    m_pages->addWidget(m_workspace);
    navigate(NavSelection{});
    updateUnlockPage();
    QSettings uiSettings(QStringLiteral("Vaultwerk"), QStringLiteral("UI"));
    const bool systemDark = QGuiApplication::styleHints()
                            && QGuiApplication::styleHints()->colorScheme() == Qt::ColorScheme::Dark;
    const bool initialDark = uiSettings.contains(QStringLiteral("darkMode"))
                                 ? uiSettings.value(QStringLiteral("darkMode")).toBool()
                                 : systemDark;
    applyTheme(initialDark, false);
    setUpdateService(std::make_unique<UpdateService>(defaultUpdateOptions(QCoreApplication::applicationVersion())));
    m_password->setFocus();
    qApp->installEventFilter(this);
    if (QApplication::platformName() == QStringLiteral("windows")) {
        auto* screenLock = new ScreenLockListener(this);
        connect(screenLock, &ScreenLockListener::screenLocked, m_session.get(), &VaultSession::lockAll);
    }

    // Ctrl+L locks the vault from anywhere in the workspace (lock() ignores it on the unlock page).
    auto* lockShortcut = new QShortcut(QKeySequence(QStringLiteral("Ctrl+L")), this);
    lockShortcut->setObjectName(QStringLiteral("lockShortcut"));
    connect(lockShortcut, &QShortcut::activated, this, &ProjectVaultWidget::lock);

    auto* themeShortcut = new QShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+T")), this);
    themeShortcut->setObjectName(QStringLiteral("themeShortcut"));
    connect(themeShortcut, &QShortcut::activated, this, &ProjectVaultWidget::toggleTheme);

    auto* searchShortcut = new QShortcut(QKeySequence(QStringLiteral("Ctrl+K")), this);
    searchShortcut->setObjectName(QStringLiteral("searchShortcut"));
    connect(searchShortcut, &QShortcut::activated, this, [this] {
        if (m_pages->currentWidget() != m_workspace) {
            return;
        }
        // From any page, Ctrl+K opens the list (All items) and focuses search.
        if (m_views->currentWidget() != m_listPage) {
            navigate(NavSelection{});
        }
        m_list->focusSearch();
    });
}

ProjectVaultWidget::~ProjectVaultWidget() = default;

VaultSession& ProjectVaultWidget::session()
{
    return *m_session;
}

void ProjectVaultWidget::bringForward()
{
    setWindowState(windowState() & ~Qt::WindowMinimized);
    show();
    raise();
    activateWindow();
}

void ProjectVaultWidget::allowBrowserConnection()
{
    m_browserAllowed = true;
}

void ProjectVaultWidget::setBrowserTaken(bool taken)
{
    m_browserTaken = taken;
    refreshBrowserSettings();
}

void ProjectVaultWidget::refreshTray()
{
    const bool wanted = m_session->isEnabled() && m_trayAvailable();
    if (wanted == (m_tray != nullptr)) {
        return;
    }
    // With the tray icon the application goes on without a visible window, also when a prompt closes last.
    QApplication::setQuitOnLastWindowClosed(!wanted);
    if (!wanted) {
        if (m_trayClock) {
            m_trayClock->stop();
        }
        m_trayShown.reset();
        m_tray.reset();
        return;
    }
    auto* menu = new QMenu(this);
    m_trayStatus = menu->addAction(QString());
    m_trayStatus->setEnabled(false);
    menu->addSeparator();
    m_trayOpen = menu->addAction(tr("Open Vaultwerk"), this, &ProjectVaultWidget::bringForward);
    m_trayLock = menu->addAction(tr("Lock now"), m_session.get(), &VaultSession::lockAll);
    menu->addSeparator();
    menu->addAction(tr("Quit"), this, &ProjectVaultWidget::quit);
    m_tray = std::make_unique<QSystemTrayIcon>(windowIcon());
    connect(m_tray.get(), &QObject::destroyed, menu, &QObject::deleteLater);
    connect(m_tray.get(), &QSystemTrayIcon::activated, this, [this](QSystemTrayIcon::ActivationReason reason) {
        if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick) {
            bringForward();
        }
    });
    m_tray->setContextMenu(menu);
    if (!m_trayClock) {
        // The time is told in minutes, so a few seconds are close enough.
        m_trayClock = new QTimer(this);
        m_trayClock->setInterval(5000);
        connect(m_trayClock, &QTimer::timeout, this, &ProjectVaultWidget::refreshTrayStatus);
        connect(m_session.get(), &VaultSession::stateChanged, this, &ProjectVaultWidget::refreshTrayStatus);
        connect(m_session.get(), &VaultSession::unlocked, this, &ProjectVaultWidget::refreshTrayStatus);
    }
    m_trayClock->start();
    refreshTrayStatus();
    m_tray->show();
}

void ProjectVaultWidget::refreshTrayStatus()
{
    if (!m_tray) {
        return;
    }
    const bool unlocked = m_session->store() != nullptr;
    QString status = tr("Locked");
    if (unlocked) {
        const auto minutes = (m_session->remainingMs() + 59999) / 60000;
        if (minutes >= 60) {
            status = tr("Unlocked · %1 h %2 min left").arg(minutes / 60).arg(minutes % 60);
        } else if (minutes >= 1) {
            status = tr("Unlocked · %1 min left").arg(minutes);
        } else {
            status = tr("Unlocked · less than a minute left");
        }
    }
    // The icon is drawn again only when the state changes.
    if (!m_trayShown || *m_trayShown != unlocked) {
        m_trayShown = unlocked;
        QPixmap base = windowIcon().pixmap(64, 64);
        QPainter painter(&base);
        painter.setRenderHint(QPainter::Antialiasing);
        const QRectF dot(base.width() * 0.56, base.height() * 0.56, base.width() * 0.4, base.height() * 0.4);
        painter.setPen(QPen(QColor(255, 255, 255), base.width() * 0.05));
        painter.setBrush(unlocked ? QColor(0x2f, 0xbf, 0x71) : QColor(0x8b, 0x93, 0xa1));
        painter.drawEllipse(dot);
        painter.end();
        m_tray->setIcon(QIcon(base));
        m_trayOpen->setText(unlocked ? tr("Open Vaultwerk") : tr("Unlock Vaultwerk"));
        m_trayLock->setEnabled(unlocked);
    }
    m_tray->setToolTip(tr("Vaultwerk") + QLatin1Char('\n') + status);
    m_trayStatus->setText(status);
}

void ProjectVaultWidget::quit()
{
    m_quitting = true;
    m_session->lockAll();
    close();
}

void ProjectVaultWidget::setUpdateService(std::unique_ptr<UpdateService> updates)
{
    m_updates = std::move(updates);
    connect(m_updates.get(), &UpdateService::stateChanged, this, &ProjectVaultWidget::refreshUpdates);
    connect(m_updates.get(), &UpdateService::checkFinished, this, [this] {
        if (const auto& release = m_updates->available()) {
            m_toast->showMessage(tr("Vaultwerk %1 is available.").arg(release->manifest.version));
        }
    });
    refreshUpdates();
}

void ProjectVaultWidget::startUpdates()
{
    m_updates->start();
}

std::unique_ptr<StagedInstaller> ProjectVaultWidget::takePendingInstaller()
{
    return std::move(m_pendingInstaller);
}

void ProjectVaultWidget::refreshUpdates()
{
    const auto& release = m_updates->available();
    const auto current = m_updates->currentVersion();
    QString status;
    if (!m_updates->enabled()) {
        status = tr("Updates are off: this build has no release key. New versions are on "
                    "github.com/arnoldduo2/password-vault/releases.");
    } else if (m_updates->busy()) {
        status = tr("Working...");
    } else if (!m_updates->lastError().isEmpty()) {
        status = m_updates->lastError();
    } else if (release) {
        status = tr("Vaultwerk %1 is available. You have %2.").arg(release->manifest.version, current);
    } else if (m_updates->upToDate()) {
        status = tr("You have the latest version (%1).").arg(current);
    } else {
        status = tr("You have version %1.").arg(current);
    }
    const bool available = m_updates->enabled() && release.has_value();
    m_settingsPage->setUpdates(
        m_updates->enabled(), m_updates->busy(), m_updates->automaticChecks(), available, status);
    m_unlockUpdate->setVisible(available);
    if (available) {
        m_unlockUpdate->setText(tr("Update to %1").arg(release->manifest.version));
    }
}

void ProjectVaultWidget::showUpdate()
{
    if (!m_updates->available()) {
        return;
    }
    auto* dialog = new UpdateDialog(*m_updates, this);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    connect(dialog, &UpdateDialog::readyToInstall, this, &ProjectVaultWidget::installUpdate);
    prepareDialog(*dialog, 520, 640);
    dialog->open();
}

void ProjectVaultWidget::installUpdate()
{
    // A backup that is being written or uploaded finishes first.
    if (m_runningBackup) {
        QTimer::singleShot(500, this, &ProjectVaultWidget::installUpdate);
        return;
    }
    if (auto installer = m_updates->takeInstaller()) {
        m_pendingInstaller = std::move(installer);
    }
    if (!m_pendingInstaller) {
        return;
    }
    quit();
}

void ProjectVaultWidget::applyTheme(bool dark, bool persist)
{
    m_darkMode = dark;
    QFile sheet(dark ? QStringLiteral(":/vaultwerk/vaultwerk-dark.qss")
                     : QStringLiteral(":/vaultwerk/vaultwerk-light.qss"));
    if (sheet.open(QIODevice::ReadOnly)) {
        qApp->setStyleSheet(QString::fromUtf8(sheet.readAll()));
    }
    const auto nextLabel = dark ? tr("Light mode") : tr("Dark mode");
    const auto nextAccessible = dark ? tr("Switch to light mode") : tr("Switch to dark mode");
    if (m_unlockThemeToggle) {
        m_unlockThemeToggle->setText(nextLabel);
        m_unlockThemeToggle->setAccessibleName(nextAccessible);
    }
    refreshUnlockIcons();
    if (m_sidebar) {
        m_sidebar->setDarkMode(dark);
    }
    if (m_list) {
        m_list->setDarkMode(dark);
    }
    if (m_overviewPage) {
        m_overviewPage->setDarkMode(dark);
    }
    if (m_inspector) {
        m_inspector->setDarkMode(dark);
    }
    if (m_settingsPage) {
        m_settingsPage->setDarkMode(dark);
    }
    applyTitleBarTheme(this, dark);
    if (persist) {
        QSettings uiSettings(QStringLiteral("Vaultwerk"), QStringLiteral("UI"));
        uiSettings.setValue(QStringLiteral("darkMode"), dark);
    }
}

void ProjectVaultWidget::toggleTheme()
{
    maskSecret();
    applyTheme(!m_darkMode, true);
    animateReveal(m_pages->currentWidget(), 140);
}

void ProjectVaultWidget::animateReveal(QWidget* target, int durationMs)
{
    if (!target || !target->isVisible() || !animationsEnabled()) {
        return;
    }
    auto* effect = new QGraphicsOpacityEffect(target);
    effect->setOpacity(0.0);
    target->setGraphicsEffect(effect);
    auto* anim = new QPropertyAnimation(effect, "opacity", target);
    anim->setDuration(durationMs);
    anim->setStartValue(0.0);
    anim->setEndValue(1.0);
    anim->setEasingCurve(QEasingCurve::OutCubic);
    connect(anim, &QPropertyAnimation::finished, target, [target] {
        target->setGraphicsEffect(nullptr);
    });
    anim->start(QAbstractAnimation::DeleteWhenStopped);
}

void ProjectVaultWidget::animateShake(QWidget* target)
{
    if (!target || !target->isVisible() || !animationsEnabled()) {
        return;
    }
    const auto origin = target->pos();
    auto* group = new QSequentialAnimationGroup(target);
    const QList<int> offsets{-10, 10, -7, 7, -3, 0};
    for (int dx : offsets) {
        auto* step = new QPropertyAnimation(target, "pos", group);
        step->setDuration(36);
        step->setEndValue(QPoint(origin.x() + dx, origin.y()));
        step->setEasingCurve(QEasingCurve::InOutSine);
        group->addAnimation(step);
    }
    group->start(QAbstractAnimation::DeleteWhenStopped);
}

void ProjectVaultWidget::prepareDialog(QDialog& dialog, int minWidth, int maxWidth) const
{
    if (auto* layout = dialog.layout()) {
        layout->setContentsMargins(22, 20, 22, 20);
        layout->setSpacing(12);
        if (auto* form = qobject_cast<QFormLayout*>(layout)) {
            form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
            form->setLabelAlignment(Qt::AlignLeft | Qt::AlignVCenter);
            form->setHorizontalSpacing(14);
            form->setVerticalSpacing(10);
        }
    }
    const auto* scr = screen() ? screen() : QGuiApplication::primaryScreen();
    const auto avail = scr ? scr->availableGeometry().size() : QSize(1280, 800);
    const int cappedMaxW = std::min(maxWidth, static_cast<int>(avail.width() * 0.85));
    const int cappedMaxH = static_cast<int>(avail.height() * 0.85);
    const QFontMetrics fm(dialog.font());
    int contentWidth = std::max(minWidth, fm.horizontalAdvance(dialog.windowTitle()) + 140);
    for (auto* edit : dialog.findChildren<QLineEdit*>()) {
        if (!edit->isHidden()) {
            const int hint = std::max(fm.horizontalAdvance(edit->placeholderText()),
                                      fm.horizontalAdvance(edit->text())) + 80;
            contentWidth = std::max(contentWidth, std::min(hint + 140, cappedMaxW));
        }
    }
    dialog.setMinimumWidth(std::min(contentWidth, cappedMaxW));
    dialog.setMaximumWidth(cappedMaxW);
    dialog.setMaximumHeight(cappedMaxH);
    dialog.adjustSize();
    const auto hint = dialog.sizeHint();
    dialog.resize(std::clamp(std::max(hint.width(), contentWidth), minWidth, cappedMaxW),
                  std::min(hint.height() + 12, cappedMaxH));
    applyTitleBarTheme(&dialog, m_darkMode);
}

QString ProjectVaultWidget::promptText(QWidget* parent,
                                       const QString& title,
                                       const QString& labelText,
                                       int echoMode,
                                       const QString& initial,
                                       bool* accepted,
                                       int minWidth,
                                       int maxLength) const
{
    QInputDialog dialog(parent ? parent : const_cast<ProjectVaultWidget*>(this));
    dialog.setWindowTitle(title);
    dialog.setLabelText(labelText);
    dialog.setTextEchoMode(static_cast<QLineEdit::EchoMode>(echoMode));
    dialog.setTextValue(initial);
    dialog.setInputMethodHints(echoMode == QLineEdit::Password
                                   ? (Qt::ImhHiddenText | Qt::ImhNoPredictiveText)
                                   : Qt::ImhNone);
    if (auto* edit = dialog.findChild<QLineEdit*>()) {
        if (maxLength > 0) {
            edit->setMaxLength(maxLength);
        }
        edit->setMinimumWidth(std::max(280, minWidth - 64));
    }
    const QFontMetrics fm(dialog.font());
    const int measured = std::max({minWidth,
                                   fm.horizontalAdvance(title) + 120,
                                   fm.horizontalAdvance(labelText) + 80});
    prepareDialog(dialog, measured, 620);
    const bool ok = dialog.exec() == QDialog::Accepted;
    if (accepted) {
        *accepted = ok;
    }
    const auto result = ok ? dialog.textValue() : QString();
    dialog.setTextValue({});
    return result;
}

QString ProjectVaultWidget::promptItem(QWidget* parent,
                                       const QString& title,
                                       const QString& labelText,
                                       const QStringList& items,
                                       bool* accepted,
                                       int minWidth) const
{
    QInputDialog dialog(parent ? parent : const_cast<ProjectVaultWidget*>(this));
    dialog.setWindowTitle(title);
    dialog.setLabelText(labelText);
    dialog.setComboBoxItems(items);
    dialog.setComboBoxEditable(false);
    const QFontMetrics fm(dialog.font());
    int widest = std::max(minWidth, fm.horizontalAdvance(labelText) + 80);
    for (const auto& item : items) {
        widest = std::max(widest, fm.horizontalAdvance(item) + 110);
    }
    prepareDialog(dialog, widest, 680);
    const bool ok = dialog.exec() == QDialog::Accepted;
    if (accepted) {
        *accepted = ok;
    }
    return ok ? dialog.textValue() : QString();
}

QWidget* ProjectVaultWidget::createUnlockPage()
{
    // Stitch "Master Key Unlock": top bar, centered 448 px card, footer. Styling lives in the stylesheets.
    auto* page = new QWidget();
    page->setObjectName(QStringLiteral("unlockPage"));
    page->setAttribute(Qt::WA_StyledBackground, true);
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    auto* topBar = new QWidget();
    topBar->setObjectName(QStringLiteral("unlockTopBar"));
    topBar->setAttribute(Qt::WA_StyledBackground, true);
    auto* topRow = new QHBoxLayout(topBar);
    topRow->setContentsMargins(24, 12, 24, 12);
    topRow->setSpacing(8);
    m_unlockLogo = new QLabel();
    m_unlockLogo->setObjectName(QStringLiteral("unlockLogo"));
    m_unlockLogo->setFixedSize(28, 28);
    topRow->addWidget(m_unlockLogo);
    auto* brand = new QLabel(tr("Vaultwerk"));
    brand->setObjectName(QStringLiteral("unlockBrand"));
    topRow->addWidget(brand);
    topRow->addStretch(1);
    auto* help = new QLabel(tr("Stored only on this PC"));
    help->setObjectName(QStringLiteral("unlockHelp"));
    topRow->addWidget(help);
    // Here too, so that an update can be installed even when the vault cannot be opened.
    m_unlockUpdate = new QPushButton();
    m_unlockUpdate->setObjectName(QStringLiteral("unlockUpdate"));
    m_unlockUpdate->hide();
    connect(m_unlockUpdate, &QPushButton::clicked, this, &ProjectVaultWidget::showUpdate);
    topRow->addWidget(m_unlockUpdate);
    m_unlockThemeToggle = new QPushButton(tr("Dark mode"));
    m_unlockThemeToggle->setObjectName(QStringLiteral("themeToggle"));
    m_unlockThemeToggle->setAccessibleName(tr("Toggle light or dark theme"));
    topRow->addWidget(m_unlockThemeToggle);
    layout->addWidget(topBar);

    auto* body = new QVBoxLayout();
    body->setContentsMargins(24, 16, 24, 16); // the card must fit a 980x640 window
    body->addStretch(1);
    auto* card = new FixedWidthCard();
    card->setObjectName(QStringLiteral("unlockCard"));
    card->setAttribute(Qt::WA_StyledBackground, true);
    card->setFixedWidth(448);
    m_unlockCard = card;
    auto* fields = new QVBoxLayout(card);
    fields->setContentsMargins(32, 32, 32, 32);
    fields->setSpacing(24);

    auto* intro = new QVBoxLayout();
    intro->setSpacing(8);
    m_unlockIcon = new QLabel();
    m_unlockIcon->setObjectName(QStringLiteral("unlockIconTile"));
    m_unlockIcon->setFixedSize(44, 44);
    m_unlockIcon->setAlignment(Qt::AlignCenter);
    intro->addWidget(m_unlockIcon);
    m_unlockTitle = label({}, QStringLiteral("unlockTitle"));
    intro->addWidget(m_unlockTitle);
    m_unlockSubtitle = label({}, QStringLiteral("unlockSubtitle"));
    intro->addWidget(m_unlockSubtitle);
    fields->addLayout(intro);

    auto* form = new QVBoxLayout();
    form->setSpacing(16);
    auto* keyField = new QVBoxLayout();
    keyField->setSpacing(4);
    auto* keyLabel = label(tr("Master key"), QStringLiteral("unlockFieldLabel"));
    keyField->addWidget(keyLabel);
    m_password = new QLineEdit();
    m_password->setObjectName(QStringLiteral("masterKey"));
    m_password->setEchoMode(QLineEdit::Password);
    m_password->setPlaceholderText(tr("Enter master key"));
    m_password->setAccessibleName(tr("Master key"));
    m_password->setInputMethodHints(Qt::ImhHiddenText | Qt::ImhNoPredictiveText | Qt::ImhSensitiveData);
    keyLabel->setBuddy(m_password);
    m_showKey = m_password->addAction(QIcon(), QLineEdit::TrailingPosition);
    m_showKey->setObjectName(QStringLiteral("showMasterKey"));
    m_showKey->setCheckable(true);
    keyField->addWidget(m_password);
    form->addLayout(keyField);
    m_confirm = new QLineEdit();
    m_confirm->setObjectName(QStringLiteral("masterKey"));
    m_confirm->setEchoMode(QLineEdit::Password);
    m_confirm->setPlaceholderText(tr("Confirm master key"));
    m_confirm->setAccessibleName(tr("Confirm master key"));
    m_confirm->setInputMethodHints(Qt::ImhHiddenText | Qt::ImhNoPredictiveText | Qt::ImhSensitiveData);
    form->addWidget(m_confirm);
    m_unlockStatus = label({}, QStringLiteral("unlockStatus"));
    form->addWidget(m_unlockStatus);
    m_open = new QPushButton();
    m_open->setObjectName(QStringLiteral("primary"));
    m_open->setProperty("unlock", true);
    form->addWidget(m_open);
    m_useRecovery = new QPushButton(tr("Use recovery key"));
    m_useRecovery->setObjectName(QStringLiteral("linkButton"));
    m_useRecovery->setCursor(Qt::PointingHandCursor);
    form->addWidget(m_useRecovery, 0, Qt::AlignHCenter);
    auto* links = new QHBoxLayout();
    links->setSpacing(16);
    auto* restore = new QPushButton(tr("Restore from backup"));
    restore->setObjectName(QStringLiteral("linkButton"));
    restore->setCursor(Qt::PointingHandCursor);
    auto* sample = new QPushButton(tr("Open sample vault"));
    sample->setObjectName(QStringLiteral("linkButton"));
    sample->setCursor(Qt::PointingHandCursor);
    // Automatic and cloud backups can be reached without unlocking.
    auto* backups = new QPushButton(tr("Backup options"));
    backups->setObjectName(QStringLiteral("linkButton"));
    backups->setCursor(Qt::PointingHandCursor);
    links->addWidget(restore);
    links->addWidget(backups);
    links->addStretch(1);
    links->addWidget(sample);
    form->addLayout(links);
    fields->addLayout(form);
    // A centred row (not an alignment flag) so the card gets its height-for-width: wrapped text never
    // squeezes the links at the bottom.
    auto* row = new QHBoxLayout();
    row->addStretch(1);
    row->addWidget(card);
    row->addStretch(1);
    body->addLayout(row);
    body->addStretch(1);
    layout->addLayout(body, 1);

    auto* footer = new QWidget();
    footer->setObjectName(QStringLiteral("unlockFooter"));
    footer->setAttribute(Qt::WA_StyledBackground, true);
    auto* footerRow = new QHBoxLayout(footer);
    footerRow->setContentsMargins(24, 12, 24, 12);
    auto* note = new QLabel(tr("KDBX 4 · Argon2id · Local only"));
    note->setObjectName(QStringLiteral("unlockFooterText"));
    footerRow->addWidget(note);
    footerRow->addStretch(1);
    if (const auto version = QCoreApplication::applicationVersion(); !version.isEmpty()) {
        auto* versionLabel = new QLabel(version);
        versionLabel->setObjectName(QStringLiteral("unlockFooterText"));
        footerRow->addWidget(versionLabel);
    }
    layout->addWidget(footer);

    // Tab order: master key, confirm, unlock, restore, backup options, sample, theme toggle.
    setTabOrder(m_password, m_confirm);
    setTabOrder(m_confirm, m_open);
    setTabOrder(m_open, m_useRecovery);
    setTabOrder(m_useRecovery, restore);
    setTabOrder(restore, backups);
    setTabOrder(backups, sample);
    setTabOrder(sample, m_unlockThemeToggle);

    connect(m_unlockThemeToggle, &QPushButton::clicked, this, &ProjectVaultWidget::toggleTheme);
    connect(m_showKey, &QAction::toggled, this, &ProjectVaultWidget::setMasterKeyVisible);
    connect(m_open, &QPushButton::clicked, this, &ProjectVaultWidget::openCatalog);
    connect(m_password, &QLineEdit::returnPressed, this, &ProjectVaultWidget::openCatalog);
    connect(m_useRecovery, &QPushButton::clicked, this, &ProjectVaultWidget::openWithRecoveryKey);
    connect(m_confirm, &QLineEdit::returnPressed, this, &ProjectVaultWidget::openCatalog);
    connect(sample, &QPushButton::clicked, this, [this] { enterWorkspace(true); });
    connect(restore, &QPushButton::clicked, this, &ProjectVaultWidget::restoreBackup);
    connect(backups, &QPushButton::clicked, this, &ProjectVaultWidget::backupSettings);
    setMasterKeyVisible(false);
    return page;
}

void ProjectVaultWidget::setMasterKeyVisible(bool visible)
{
    // Shown only on request; hidden again whenever the key is used, the vault locks or the app loses focus.
    // While shown, copy, cut, drag and the context menu stay off (see eventFilter), so the key never
    // reaches the clipboard.
    if (!m_password) {
        return;
    }
    const auto mode = visible ? QLineEdit::Normal : QLineEdit::Password;
    for (auto* field : {m_password, m_confirm}) {
        field->setEchoMode(mode);
        field->setDragEnabled(false);
        field->setContextMenuPolicy(visible ? Qt::NoContextMenu : Qt::DefaultContextMenu);
    }
    if (m_showKey->isChecked() != visible) {
        const QSignalBlocker blocker(m_showKey);
        m_showKey->setChecked(visible);
    }
    const auto text = visible ? tr("Hide master key") : tr("Show master key");
    m_showKey->setText(text);
    m_showKey->setToolTip(text);
    m_showKey->setIcon(renderNavIcon(visible ? NavIcon::EyeOff : NavIcon::Eye, iconColor(IconTone::Muted, m_darkMode)));
}

void ProjectVaultWidget::refreshUnlockIcons()
{
    if (!m_unlockIcon) {
        return;
    }
    const QPixmap logo(QStringLiteral(":/vaultwerk/vaultwerk-logo.png"));
    m_unlockLogo->setPixmap(logo.isNull() ? renderVaultLogo(28, m_darkMode)
                                          : logo.scaled(28, 28, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    m_unlockIcon->setPixmap(renderNavIcon(NavIcon::Lock, iconColor(IconTone::Accent, m_darkMode), 24).pixmap(24, 24));
    m_showKey->setIcon(renderNavIcon(m_showKey->isChecked() ? NavIcon::EyeOff : NavIcon::Eye,
                                     iconColor(IconTone::Muted, m_darkMode)));
}

void ProjectVaultWidget::backupSettings()
{
    maskSecret();
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Backup & Restore"));
    auto* layout = new QVBoxLayout(&dialog);
    auto* backup = new QPushButton(tr("Save encrypted backup"));
    backup->setEnabled(m_store->isOpen());
    auto* automatic = new QPushButton(tr("Automatic backups"));
    auto* restore = new QPushButton(tr("Restore from file"));
    auto* cloud = new QPushButton(tr("Cloud backups"));
    layout->addWidget(backup);
    layout->addWidget(automatic);
    layout->addWidget(restore);
    layout->addWidget(cloud);
    connect(backup, &QPushButton::clicked, &dialog, [this, &dialog] {
        dialog.accept();
        saveBackup();
    });
    connect(restore, &QPushButton::clicked, &dialog, [this, &dialog] {
        dialog.accept();
        restoreBackup();
    });
    connect(automatic, &QPushButton::clicked, &dialog, [this, &dialog] {
        dialog.accept();
        automaticBackupSettings();
    });
    connect(cloud, &QPushButton::clicked, &dialog, [this, &dialog] {
        dialog.accept();
        cloudBackupSettings();
    });
    prepareDialog(dialog, 380, 460);
    dialog.exec();
}

void ProjectVaultWidget::cloudBackupSettings()
{
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Cloud backups"));
    auto* fields = new QFormLayout(&dialog);
    auto* provider = combo(tr("Backup provider"), {tr("Google Drive"), tr("OneDrive"), tr("MyStorage")});
    fields->addRow(tr("Provider"), provider);
    auto* connectAccount = new QPushButton(tr("Connect account"));
    auto* upload = new QPushButton(tr("Upload encrypted backup"));
    auto* download = new QPushButton(tr("Restore a cloud backup"));
    connectAccount->setEnabled(m_store->isOpen());
    upload->setEnabled(m_store->isOpen());
    fields->addRow(connectAccount);
    fields->addRow(upload);
    fields->addRow(download);
    const auto selectedProvider = [provider] { return static_cast<BackupProvider>(provider->currentIndex()); };
    connect(connectAccount, &QPushButton::clicked, &dialog, [&] {
        // A provider connection decides where full-vault backups go, so it needs the open
        // catalog and a fresh catalog password, not just access to an unlocked window.
        if (!confirmCatalogPassword(&dialog, tr("Connect backup provider"))) {
            return;
        }
        const auto choice = selectedProvider();
        const auto gateway = choice == BackupProvider::MyStorage;
        bool accepted = false;
        const auto identifier = promptText(&dialog,
                                           tr("Connect backup provider"),
                                           gateway ? tr("MyStorage backup gateway HTTPS address")
                                                   : tr("Registered desktop OAuth client ID"),
                                           QLineEdit::Normal,
                                           {},
                                           &accepted,
                                           500).trimmed();
        if (!accepted || identifier.isEmpty()) {
            return;
        }
        QString secret;
        const ScopedWipe wipeSecret(secret);
        if (gateway || choice == BackupProvider::GoogleDrive) {
            secret = promptText(&dialog,
                                tr("Connect backup provider"),
                                gateway ? tr("Vaultwerk gateway access key") : tr("Desktop OAuth client secret"),
                                QLineEdit::Password,
                                {},
                                &accepted,
                                500);
        }
        if (!accepted || !m_store->isOpen()) {
            return;
        }
        CloudBackup account(choice, m_storageRoot, &dialog);
        QString error;
        const auto connected = account.connectAccount(identifier, secret, error);
        if (connected) {
            QMessageBox::information(&dialog, tr("Connection saved"), tr("Backup account connected."));
        } else {
            QMessageBox::warning(&dialog, tr("Connection failed"), error);
        }
    });
    connect(upload, &QPushButton::clicked, &dialog, [&] {
        if (!confirmCatalogPassword(&dialog, tr("Upload encrypted backup"))
            || !approveBackup(&dialog, tr("Upload encrypted backup"))) {
            return;
        }
        bool accepted = false;
        auto password = promptText(&dialog, tr("Backup recovery password"), tr("Recovery password"),
                                   QLineEdit::Password, {}, &accepted, 440);
        QString confirmation;
        if (accepted && !password.trimmed().isEmpty()) {
            confirmation = promptText(&dialog, tr("Backup recovery password"), tr("Confirm recovery password"),
                                      QLineEdit::Password, {}, &accepted, 440);
        }
        if (!accepted || password.isEmpty() || password != confirmation) {
            password.fill(QChar());
            confirmation.fill(QChar());
            return;
        }
        QTemporaryDir temporary;
        const auto path = temporary.filePath(QStringLiteral("upload.vwbak"));
        QString error;
        const auto staged = temporary.isValid() && BackupService::save(path, password, *m_store, m_payloadDirectory, error);
        password.fill(QChar());
        confirmation.fill(QChar());
        CloudBackup account(selectedProvider(), m_storageRoot, &dialog);
        if (staged && account.upload(path, error)) {
            QMessageBox::information(&dialog, tr("Backup uploaded"), tr("The provider confirmed the encrypted backup upload."));
        } else {
            QMessageBox::warning(&dialog, tr("Backup failed"), error.isEmpty() ? tr("Could not stage the backup.") : error);
        }
    });
    connect(download, &QPushButton::clicked, &dialog, [&] {
        CloudBackup account(selectedProvider(), m_storageRoot, &dialog);
        QString error;
        const auto files = account.list(error);
        if (files.isEmpty()) {
            QMessageBox::information(&dialog, tr("Cloud backups"), error.isEmpty() ? tr("No backups found.") : error);
            return;
        }
        QStringList names;
        for (qsizetype i = 0; i < files.size(); ++i) {
            const auto& file = files[i];
            const auto date = QDateTime::fromString(file.date, Qt::ISODate);
            names.append(date.isValid() ? tr("%1. %2  %3").arg(i + 1).arg(file.name, QLocale().toString(date.toLocalTime()))
                                        : tr("%1. %2").arg(i + 1).arg(file.name));
        }
        bool accepted = false;
        const auto name = promptItem(&dialog, tr("Choose backup"), tr("Dated backup"), names, &accepted, 500);
        const auto index = names.indexOf(name);
        if (!accepted || index < 0) {
            return;
        }
        QTemporaryDir temporary;
        const auto path = temporary.filePath(QStringLiteral("download.vwbak"));
        if (!temporary.isValid() || !account.download(files[index], path, error)) {
            QMessageBox::warning(&dialog, tr("Download failed"), error.isEmpty() ? tr("Could not stage the download.") : error);
            return;
        }
        dialog.accept();
        restoreBackupFrom(path);
    });
    prepareDialog(dialog, 440, 560);
    dialog.exec();
}

void ProjectVaultWidget::automaticBackupSettings()
{
    if (!m_store->isOpen()) {
        QMessageBox::information(this, tr("Automatic backups"), tr("Unlock your real vault to change automatic backups."));
        return;
    }
    QSettings settings(backupSettingsPath(), QSettings::IniFormat);
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Automatic backups"));
    auto* fields = new QFormLayout(&dialog);
    auto* enabled = new QCheckBox(tr("Save a daily backup while the catalog is unlocked"));
    enabled->setChecked(settings.value(QStringLiteral("enabled")).toBool());
    fields->addRow(enabled);
    auto* folder = new QLineEdit(settings.value(QStringLiteral("folder")).toString());
    auto* browse = new QPushButton(tr("Choose folder"));
    fields->addRow(tr("Destination folder"), folder);
    fields->addRow(browse);
    auto* provider = combo(tr("Optional upload"),
                           {tr("Folder only"), tr("Google Drive"), tr("OneDrive"), tr("MyStorage")});
    provider->setCurrentIndex(settings.value(QStringLiteral("provider"), 0).toInt());
    fields->addRow(tr("Optional upload"), provider);
    connect(browse, &QPushButton::clicked, &dialog, [&] {
        const auto selected = QFileDialog::getExistingDirectory(&dialog, tr("Choose backup folder"), folder->text());
        if (!selected.isEmpty()) {
            folder->setText(selected);
        }
    });
    fields->addRow(label(tr("A local or synced folder receives dated encrypted files. Cloud upload is handled by your sync app.")));
    auto* recovery = new QLineEdit();
    recovery->setEchoMode(QLineEdit::Password);
    auto* confirmation = new QLineEdit();
    confirmation->setEchoMode(QLineEdit::Password);
    fields->addRow(tr("Set or update recovery password"), recovery);
    fields->addRow(tr("Confirm recovery password"), confirmation);
    auto* catalogPassword = new QLineEdit();
    catalogPassword->setEchoMode(QLineEdit::Password);
    catalogPassword->setAccessibleName(tr("Catalog password"));
    fields->addRow(tr("Catalog password"), catalogPassword);
    auto* status = label(settings.value(QStringLiteral("status")).toString(), QStringLiteral("muted"));
    fields->addRow(status);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    fields->addRow(buttons);
    const auto wipeFields = qScopeGuard([recovery, confirmation, catalogPassword] {
        wipeText(recovery);
        wipeText(confirmation);
        wipeText(catalogPassword);
    });
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        auto password = catalogPassword->text();
        wipeText(catalogPassword);
        if (password.isEmpty() || !m_store->isOpen() || !m_store->usesKey(*masterKey(password))) {
            password.fill(QChar());
            status->setText(tr("Enter the current catalog password to change automatic backups."));
            return;
        }
        if (enabled->isChecked() && !approveBackup(&dialog, tr("Automatic backups"))) {
            return;
        }
        auto protectedPassword = settings.value(QStringLiteral("password")).toByteArray();
        if (enabled->isChecked()) {
            if (!QFileInfo(folder->text().trimmed()).isDir() || recovery->text() != confirmation->text()) {
                status->setText(tr("Choose an existing folder and enter matching passwords."));
                return;
            }
            if (!recovery->text().isEmpty()) {
                auto password = recovery->text().toUtf8();
                protectedPassword = protectDeviceData(password);
                password.fill(0);
            }
            if (protectedPassword.isEmpty()) {
                status->setText(tr("Enter a recovery password Windows can protect on this device."));
                return;
            }
            settings.setValue(QStringLiteral("folder"), folder->text().trimmed());
            settings.setValue(QStringLiteral("provider"), provider->currentIndex());
            settings.setValue(QStringLiteral("password"), protectedPassword);
            settings.remove(QStringLiteral("lastAttempt"));
            settings.remove(QStringLiteral("lastLocalAttempt"));
            settings.remove(QStringLiteral("lastSuccess"));
            settings.remove(QStringLiteral("pendingFile"));
            settings.remove(QStringLiteral("pendingHash"));
        } else {
            settings.remove(QStringLiteral("password"));
        }
        settings.setValue(QStringLiteral("enabled"), enabled->isChecked());
        settings.sync();
        if (settings.status() != QSettings::NoError) {
            status->setText(tr("Could not save the automatic backup settings."));
            return;
        }
        dialog.accept();
    });
    prepareDialog(dialog, 520, 680);
    if (dialog.exec() == QDialog::Accepted) {
        runAutomaticBackup();
    }
}

QString ProjectVaultWidget::backupSettingsPath() const
{
    return QFileInfo(m_payloadDirectory.absolutePath()).dir().filePath(QStringLiteral("backup-settings.ini"));
}

void ProjectVaultWidget::runAutomaticBackup()
{
    if (!m_store->isOpen() || m_runningBackup) {
        return;
    }
    const QScopedValueRollback<bool> running(m_runningBackup, true);
    QSettings settings(backupSettingsPath(), QSettings::IniFormat);
    const auto now = QDateTime::currentSecsSinceEpoch();
    const auto pending = settings.value(QStringLiteral("pendingFile")).toString();
    const auto provider = settings.value(QStringLiteral("provider")).toInt();
    const bool localDue = now - settings.value(QStringLiteral("lastSuccess")).toLongLong() >= 24 * 60 * 60;
    if (!settings.value(QStringLiteral("enabled")).toBool()) {
        return;
    }
    if (!localDue && !pending.isEmpty() && provider >= 1 && provider <= 3
        && now - settings.value(QStringLiteral("lastAttempt")).toLongLong() >= 15 * 60) {
        settings.setValue(QStringLiteral("lastAttempt"), now);
        const auto hash = settings.value(QStringLiteral("pendingHash")).toByteArray();
        CloudBackup account(static_cast<BackupProvider>(provider - 1), m_storageRoot, this);
        QString error;
        if (hash.size() == 32 && account.upload(pending, error, hash)) {
            settings.remove(QStringLiteral("pendingFile"));
            settings.remove(QStringLiteral("pendingHash"));
            settings.setValue(QStringLiteral("status"), tr("Provider confirmed upload of %1.").arg(QFileInfo(pending).fileName()));
        } else {
            settings.setValue(QStringLiteral("status"), tr("Upload pending. %1").arg(error));
        }
        settings.sync();
        return;
    }
    if (!localDue || now - settings.value(QStringLiteral("lastLocalAttempt")).toLongLong() < 15 * 60) {
        return;
    }
    settings.setValue(QStringLiteral("lastLocalAttempt"), now);
    const auto folder = settings.value(QStringLiteral("folder")).toString();
    auto bytes = unprotectDeviceData(settings.value(QStringLiteral("password")).toByteArray());
    auto recovery = QString::fromUtf8(bytes);
    bytes.fill(0);
    QString error;
    if (recovery.isEmpty()) {
        error = tr("Windows could not unlock the saved backup password.");
    } else if (!QFileInfo(folder).isDir()) {
        error = tr("The automatic backup folder is unavailable.");
    } else {
        const auto filename = QStringLiteral("Vaultwerk-%1-%2.vwbak")
                                  .arg(QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss")),
                                       QUuid::createUuid().toString(QUuid::WithoutBraces));
        const auto path = QDir(folder).filePath(filename);
        if (BackupService::save(path, recovery, *m_store, m_payloadDirectory, error)) {
            settings.setValue(QStringLiteral("lastSuccess"), now);
            settings.setValue(QStringLiteral("status"), tr("Last backup saved to %1").arg(folder));
            if (provider >= 1 && provider <= 3) {
                QFile file(path);
                QCryptographicHash hash(QCryptographicHash::Sha256);
                if (file.open(QIODevice::ReadOnly) && hash.addData(&file)) {
                    settings.setValue(QStringLiteral("pendingFile"), path);
                    settings.setValue(QStringLiteral("pendingHash"), hash.result());
                    settings.remove(QStringLiteral("lastAttempt"));
                    settings.setValue(QStringLiteral("status"), tr("Backup saved locally. Cloud upload pending."));
                }
            }
        }
    }
    recovery.fill(QChar());
    if (!error.isEmpty()) {
        settings.setValue(QStringLiteral("status"), error);
    }
    settings.sync();
}

bool ProjectVaultWidget::confirmCatalogPassword(QWidget* parent, const QString& title)
{
    auto password = askCatalogPassword(parent, title);
    const ScopedWipe wipePassword(password);
    return !password.isEmpty();
}

QString ProjectVaultWidget::askCatalogPassword(QWidget* parent, const QString& title)
{
    if (!m_store->isOpen()) {
        QMessageBox::information(parent, title, tr("Unlock your real vault first."));
        return {};
    }
    bool accepted = false;
    auto password = promptText(parent, title, tr("Catalog password"), QLineEdit::Password, {}, &accepted, 440);
    if (accepted && !password.isEmpty() && m_store->isOpen() && m_store->usesKey(*m_store->keyFor(password))) {
        return password;
    }
    password.fill(QChar());
    if (accepted) {
        QMessageBox::warning(parent, title, tr("Enter the current catalog password."));
    }
    return {};
}

void ProjectVaultWidget::configureAuthenticator()
{
    maskSecret();
    if (!m_store->isOpen()) {
        QMessageBox::information(this, tr("Authenticator"), tr("Unlock your real vault to set up Authenticator."));
        return;
    }
    const bool recovery = !m_store->authenticator().isEmpty();
    QDialog dialog(this);
    dialog.setWindowTitle(recovery ? tr("Re-enroll Authenticator") : tr("Set up Authenticator"));
    auto seed = Authenticator::newSeed();
    auto recoveryCode = Authenticator::newRecoveryCode();
    auto* form = new QFormLayout(&dialog);
    form->addRow(label(tr("Scan this QR code with Google Authenticator (or enter the setup key manually).")));
    auto otpUri = QStringLiteral("otpauth://totp/Vaultwerk?secret=%1&issuer=Vaultwerk&algorithm=SHA1&digits=6&period=30")
                            .arg(seed);
    const auto qrPixmap = renderQrCode(otpUri, 192);
    if (!qrPixmap.isNull()) {
        auto* qrCard = new QFrame();
        qrCard->setObjectName(QStringLiteral("qrCard"));
        auto* qrLayout = new QHBoxLayout(qrCard);
        qrLayout->setContentsMargins(12, 12, 12, 12);
        auto* qrLabel = new QLabel();
        qrLabel->setPixmap(qrPixmap);
        qrLabel->setAlignment(Qt::AlignCenter);
        qrLabel->setAccessibleName(tr("Authenticator setup QR code"));
        qrLayout->addWidget(qrLabel, 0, Qt::AlignCenter);
        form->addRow(qrCard);
    }
    auto* seedLabel = label(seed, QStringLiteral("mono"));
    seedLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    // Not selectable: a selection would reach the ordinary clipboard. The button below copies it protected.
    auto* recoveryLabel = label(recoveryCode, QStringLiteral("mono"));
    form->addRow(tr("Setup key"), seedLabel);
    form->addRow(tr("Recovery code"), recoveryLabel);
    auto* copyCodeBtn = new QPushButton(tr("Copy recovery code"));
    form->addRow(QString(), copyCodeBtn);

    // The recovery code stays on this device: write it down from the dialog, copy it through the protected
    // clipboard or save it to a file you keep offline. It is never sent to another application by us.
    auto* saveLocalBtn = new QPushButton(tr("Save recovery code to file..."));
    form->addRow(QString(), saveLocalBtn);

    auto* deliveryHint = label(tr("Write down the recovery code or save it to a file you keep offline, outside this vault. "
                                  "You will need it to re-enroll after restoring a backup."),
                               QStringLiteral("muted"));
    form->addRow(deliveryHint);

    connect(copyCodeBtn, &QPushButton::clicked, &dialog, [this, &recoveryCode, deliveryHint] {
        deliveryHint->setText(copyProtected(recoveryCode) ? tr("Copied - clears in 20 s.")
                                                          : tr("Could not copy the recovery code."));
    });
    connect(saveLocalBtn, &QPushButton::clicked, &dialog, [&dialog, &recoveryCode, deliveryHint] {
        const auto dest = QFileDialog::getSaveFileName(&dialog,
                                                       tr("Save Authenticator recovery code"),
                                                       QStringLiteral("Vaultwerk-Recovery-Code.txt"),
                                                       tr("Text files (*.txt)"),
                                                       nullptr,
                                                       QFileDialog::DontConfirmOverwrite);
        if (dest.isEmpty()) {
            return;
        }
        const QFileInfo target(dest);
        if (target.exists() || target.isSymLink()) {
            deliveryHint->setText(tr("Choose a new filename. Existing files and links are not overwritten."));
            return;
        }
        QSaveFile out(dest);
        out.setDirectWriteFallback(false);
        QByteArray body = "Vaultwerk Authenticator Recovery Code\r\n"
                          "Keep this file offline and separate from your vault.\r\n\r\n"
                          + recoveryCode.toUtf8() + "\r\n";
        const auto written = out.open(QIODevice::WriteOnly) && out.write(body) == body.size()
                             && !QFileInfo::exists(dest) && !QFileInfo(dest).isSymLink() && out.commit();
        body.fill(0);
        deliveryHint->setText(written ? tr("Recovery code saved to %1.").arg(dest)
                                      : tr("Could not write the recovery code file."));
    });
    auto* catalogPassword = new QLineEdit();
    catalogPassword->setEchoMode(QLineEdit::Password);
    form->addRow(tr("Catalog password"), catalogPassword);
    auto* previous = new QLineEdit(&dialog);
    previous->setEchoMode(QLineEdit::Password);
    if (recovery) {
        form->addRow(tr("Previous recovery code"), previous);
    } else {
        previous->hide();
    }
    auto* code = new QLineEdit();
    code->setMaxLength(6);
    form->addRow(tr("Current Authenticator code"), code);
    auto* status = label({}, QStringLiteral("muted"));
    form->addRow(status);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    form->addRow(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        auto password = catalogPassword->text();
        catalogPassword->setText({});
        if (password.isEmpty() || !m_store->usesKey(*masterKey(password))) {
            status->setText(tr("Enter the current catalog password."));
            return;
        }
        const auto now = QDateTime::currentSecsSinceEpoch();
        if (!Authenticator::matchesCode(seed, code->text(), now)) {
            status->setText(tr("Enter a current code from the new Authenticator entry."));
            return;
        }
        QString error;
        if (!BackupService::rememberAuthenticator(m_storageRoot, error)
            || !Authenticator::enroll(*m_store, seed, recoveryCode, previous->text(), code->text(), now, error)) {
            status->setText(error);
            return;
        }
        dialog.accept();
    });
    prepareDialog(dialog, 560, 700);
    dialog.exec();
    // Release the labels' references first so the fills below overwrite the shared buffers in
    // place. The QR pixmap and the selectable labels' internal text documents still held the
    // seed; they are released with the dialog but cannot be overwritten through Qt's API.
    wipeText(seedLabel);
    wipeText(recoveryLabel);
    otpUri.fill(QChar());
    seed.fill(QChar());
    recoveryCode.fill(QChar());
    wipeText(catalogPassword);
    wipeText(previous);
    wipeText(code);
}

bool ProjectVaultWidget::approveAuthenticator(const CatalogRecord& record, SecretAction action)
{
    const auto id = record.id;
    return approveSecondFactor(
        id.toString().toStdString(), action,
        [this, id] {
            const auto index = selectedRecord();
            return index >= 0 && m_records[index].id == id;
        },
        [this](const QString& text) { reportSaveProblem(text); });
}

bool ProjectVaultWidget::approveSecondFactor(const std::string& requestId,
                                             SecretAction action,
                                             const std::function<bool()>& stillCurrent,
                                             const std::function<void(const QString&)>& report,
                                             bool acceptRecovery)
{
    const auto state = m_store->authenticator();
    if (state.isEmpty()) {
        if (BackupService::authenticatorRequired(m_storageRoot)) {
            report(tr("Complete Authenticator enrollment in Settings."));
            return false;
        }
        return true;
    }
    if (state.value(QStringLiteral("recoveryRequired")).toBool()) {
        report(tr("Re-enroll Authenticator in Settings with your recovery code."));
        return false;
    }
    const auto request = m_access.begin(requestId, action);
    bool accepted = false;
    auto code = promptText(this,
                           tr("Authenticator approval"),
                           acceptRecovery ? tr("Current six-digit code, or the Authenticator recovery code")
                                          : tr("Current six-digit code"),
                           QLineEdit::Password,
                           {},
                           &accepted,
                           440,
                           acceptRecovery ? 0 : 6);
    if (!accepted || !stillCurrent() || !m_store->isOpen() || !m_access.consume(request, requestId, action)) {
        code.fill(QChar());
        m_access.invalidate();
        return false;
    }
    QString error;
    bool approved = false;
    if (acceptRecovery && code.size() != 6) {
        approved = Authenticator::matchesRecoveryCode(*m_store, code);
        error = tr("That Authenticator recovery code does not match.");
    } else {
        approved = Authenticator::approve(*m_store, code, QDateTime::currentSecsSinceEpoch(), error);
    }
    code.fill(QChar());
    if (!approved) {
        report(error);
    }
    return approved;
}

QVector<Finding> ProjectVaultWidget::currentFindings() const
{
    return auditRecords(m_records, QDate::currentDate(), m_reuseGroups);
}

void ProjectVaultWidget::clearReuse()
{
    const bool wasChecked = m_reuseChecked;
    m_reuseGroups.clear();
    m_reuseGroups.squeeze();
    m_reuseChecked = false;
    m_reuseGeneration = {};
    if (wasChecked && m_auditPage) {
        m_auditPage->setStatus(tr("Values changed since the last audit. Run audit again to check for reused passwords."));
    }
}

void ProjectVaultWidget::runAudit()
{
    maskSecret();
    if (m_sample) {
        m_auditPage->setStatus(tr("The sample vault has no stored passwords to compare."));
        return;
    }
    if (!m_store->isOpen()) {
        return;
    }
    // One approval for the whole run: the catalog password, then the Authenticator code when enabled, both
    // through the same one-shot AccessController request as a Standard reveal.
    const std::string requestId = "security-audit";
    const auto onAuditPage = [this] {
        return m_store->isOpen() && m_pages->currentWidget() == m_workspace && m_views->currentWidget() == m_auditPage;
    };
    const auto report = [this](const QString& text) { m_auditPage->setStatus(text); };
    const auto request = m_access.begin(requestId, SecretAction::Audit);
    bool accepted = false;
    auto password = promptText(this,
                               tr("Run security audit"),
                               tr("Catalog password (compares Standard account passwords)"),
                               QLineEdit::Password,
                               {},
                               &accepted,
                               460);
    const ScopedWipe wipePassword(password);
    if (!accepted || password.isEmpty() || !onAuditPage() || !m_access.consume(request, requestId, SecretAction::Audit)) {
        m_access.invalidate();
        return;
    }
    auto key = masterKey(password);
    if (!m_store->usesKey(*key)) {
        report(tr("Wrong catalog password. No values were read; passwords stay unchecked."));
        return;
    }
    if (!requireFactors(factorsFor(GatedAction::Reveal), SecretAction::Audit, requestId, onAuditPage, report)
        || !onAuditPage()) {
        return;
    }
    // Only Standard accounts with a stored text value. Independent-tier records are never opened.
    QVector<QUuid> standardAccounts;
    for (const auto& record : std::as_const(m_records)) {
        if (record.isAccount && record.hasPayload && record.payloadShared) {
            standardAccounts.append(record.id);
        }
    }
    const auto vault = m_store->sharedVault();
    auto groups = sharedReuseGroups(m_payloadDirectory, vault, standardAccounts, key);
    if (!groups) {
        report(tr("Could not open the shared vault, or it does not match the catalog. Passwords stay unchecked."));
        return;
    }
    // Only record ids are kept, in memory, until lock or the next value change.
    m_reuseGroups = std::move(*groups);
    m_reuseChecked = true;
    m_reuseGeneration = vault.generation;
    refreshSidebar();
    const auto compared = static_cast<int>(standardAccounts.size());
    report(compared == 1 ? tr("Audit complete. 1 Standard account compared.")
                         : tr("Audit complete. %1 Standard accounts compared.").arg(compared));
}

void ProjectVaultWidget::saveBackup()
{
    saveBackupOf({});
}

void ProjectVaultWidget::saveBackupOf(const QByteArray& snapshot)
{
    if (!m_store->isOpen()) {
        return;
    }
    const auto path = QFileDialog::getSaveFileName(
        this,
        tr("Save encrypted backup"),
        QStringLiteral("Vaultwerk-%1.vwbak").arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd-HHmmss"))),
        tr("Vaultwerk backup (*.vwbak)"));
    if (path.isEmpty() || !confirmCatalogPassword(this, tr("Save encrypted backup"))
        || !approveBackup(this, tr("Save encrypted backup"))) {
        return;
    }
    bool accepted = false;
    auto password = promptText(this, tr("Backup recovery password"), tr("Recovery password"),
                               QLineEdit::Password, {}, &accepted, 440);
    if (!accepted || password.trimmed().isEmpty()) {
        password.fill(QChar());
        return;
    }
    auto confirmation = promptText(this, tr("Backup recovery password"), tr("Confirm recovery password"),
                                   QLineEdit::Password, {}, &accepted, 440);
    QString error;
    if (accepted && password != confirmation) {
        error = tr("The recovery passwords did not match.");
    } else if (accepted && BackupService::save(path, password, *m_store, m_payloadDirectory, error, snapshot)) {
        QMessageBox::information(this, tr("Backup saved"), tr("Encrypted backup saved to %1.").arg(path));
    }
    password.fill(QChar());
    confirmation.fill(QChar());
    if (!error.isEmpty()) {
        QMessageBox::warning(this, tr("Backup failed"), error);
    }
}

void ProjectVaultWidget::offerUpgradeBackup(const QByteArray& snapshot)
{
    QMessageBox box(QMessageBox::Information, tr("Save a backup first?"),
                    tr("Version 1.2 can't open this vault after your next change. Save a backup first?"),
                    QMessageBox::NoButton, this);
    auto* save = box.addButton(tr("Save backup"), QMessageBox::AcceptRole);
    box.addButton(tr("Not now"), QMessageBox::RejectRole);
    box.setDefaultButton(save);
    box.exec();
    // The vault can lock while this is open.
    if (box.clickedButton() == save && m_store->isOpen()) {
        saveBackupOf(snapshot);
    }
}

void ProjectVaultWidget::restoreBackup()
{
    maskSecret();
    const auto source = QFileDialog::getOpenFileName(
        this, tr("Restore from file"), {}, tr("Vaultwerk backup (*.vwbak);;All files (*)"));
    if (source.isEmpty()) {
        return;
    }
    restoreBackupFrom(source);
}

void ProjectVaultWidget::restoreBackupFrom(const QString& source)
{
    // Replacing an unlocked vault needs its catalog password and the same factors as changing its protection.
    // With no catalog open (fresh install or locked vault) restore stays available, guarded by the backup's own
    // passwords.
    if (m_store->isOpen()) {
        const auto title = tr("Restore from file");
        if (!confirmCatalogPassword(this, title)
            || !requireFactors(changeFactors(), SecretAction::Edit, "restore", [this] { return m_store->isOpen(); },
                               [this, &title](const QString& text) { QMessageBox::warning(this, title, text); })) {
            return;
        }
    }
    bool accepted = false;
    auto recovery = promptText(this, tr("Unlock backup"), tr("Backup recovery password"),
                               QLineEdit::Password, {}, &accepted, 440);
    if (!accepted || recovery.trimmed().isEmpty()) {
        recovery.fill(QChar());
        return;
    }
    auto original = promptText(this, tr("Recovered catalog"), tr("Original catalog password"),
                               QLineEdit::Password, {}, &accepted, 440);
    QString newPassword;
    if (accepted && !original.isEmpty()) {
        newPassword = promptText(this, tr("Recovered catalog"), tr("New catalog password (optional)"),
                                 QLineEdit::Password, {}, &accepted, 440);
    }
    QString error;
    if (accepted && !newPassword.isEmpty()) {
        auto confirmation = promptText(this, tr("Recovered catalog"), tr("Confirm the new catalog password"),
                                       QLineEdit::Password, {}, &accepted, 440);
        if (accepted && confirmation != newPassword) {
            error = tr("The new catalog passwords did not match.");
            accepted = false;
        }
        confirmation.fill(QChar());
    }
    std::unique_ptr<PreparedRestore> prepared;
    if (accepted && !original.isEmpty()) {
        const auto secondFactor = [this](const QByteArray& blob, QString& reason) {
            QByteArray secret;
            QString problem = hello().unavailableReason();
            if (problem.isEmpty()) {
                duringHelloPrompt([&] { secret = unwrapSecret(hello(), blob, problem); });
            }
            if (secret.isEmpty()) {
                bool entered = false;
                secret = askRecoveryKey(this, problem, &entered);
                if (secret.isEmpty()) {
                    reason = entered ? tr("That is not a recovery key.") : tr("This backup needs the recovery key.");
                }
            }
            return secret;
        };
        prepared = BackupService::prepare(m_storageRoot, source, recovery, original, newPassword, error, secondFactor);
    }
    recovery.fill(QChar());
    original.fill(QChar());
    newPassword.fill(QChar());
    if (!prepared) {
        if (!error.isEmpty()) {
            QMessageBox::warning(this, tr("Restore failed"), error);
        }
        return;
    }
    auto question = tr("Activate the backup from %1? The previous vault files will be kept.")
                        .arg(QLocale().toString(prepared->created().toLocalTime(), QLocale::ShortFormat));
    if (!m_store->protectionBlob().isEmpty() && !prepared->isProtected()) {
        question += QLatin1Char(' ') + tr("This backup was made without Windows Hello, so the restored vault opens "
                                          "with the master key alone until you turn it on again.");
    }
    if (QMessageBox::question(this, tr("Activate restored vault"), question, QMessageBox::Yes | QMessageBox::Cancel,
                              QMessageBox::Cancel) != QMessageBox::Yes) {
        return;
    }
    if (!prepared->activate(m_storageRoot, error)) {
        QMessageBox::warning(this, tr("Restore failed"), error);
        return;
    }
    // Also a catalog kept for the browser: it is the replaced one. Whether the restored one has a browser connection
    // shows when it is unlocked.
    m_session->lockAll();
    m_session->setEnabled(false);
    const auto catalog = BackupService::activeCatalog(m_storageRoot, error);
    m_session->retire(std::exchange(m_store, std::make_unique<CatalogStore>(catalog)));
    m_payloadDirectory = QFileInfo(catalog).dir().filePath(QStringLiteral("payloads"));
    updateUnlockPage();
    m_unlockStatus->setText(error.isEmpty() ? tr("Backup restored. Enter the master key of the restored vault.") : error);
}

void ProjectVaultWidget::updateUnlockPage()
{
    m_createCatalog = !m_store->exists();
    m_unlockTitle->setText(m_createCatalog ? tr("Create your vault") : tr("Unlock your vault"));
    m_unlockSubtitle->setText(m_createCatalog
                                  ? tr("Choose a master key for the vault on this PC. It cannot be recovered if you forget it.")
                                  : tr("Enter your master key to decrypt the vault on this PC."));
    m_open->setText(m_createCatalog ? tr("Create encrypted vault") : tr("Unlock vault"));
    m_confirm->setVisible(m_createCatalog);
    m_useRecovery->setVisible(!m_createCatalog && !m_store->protectionBlob().isEmpty());
    m_unlockStatus->setText(m_createCatalog ? tr("Use a separate master key, not one you use anywhere else.") : QString());
    setMasterKeyVisible(false);
}

void ProjectVaultWidget::openCatalog()
{
    // Disabled while a Windows Hello prompt is up.
    if (!m_pages->currentWidget()->isEnabled()) {
        return;
    }
    if (m_createCatalog && (m_password->text().trimmed().isEmpty() || m_password->text() != m_confirm->text())) {
        m_unlockStatus->setText(tr("Enter the same non-empty master key in both fields."));
        animateShake(m_unlockCard);
        return;
    }
    QByteArray secret;
    const auto blob = m_createCatalog ? QByteArray() : m_store->protectionBlob();
    if (!blob.isEmpty()) {
        if (m_password->text().isEmpty()) {
            m_unlockStatus->setText(tr("Enter your master key, then confirm with Windows Hello."));
            animateShake(m_unlockCard);
            return;
        }
        QString error;
        duringHelloPrompt([&] { secret = unwrapSecret(hello(), blob, error); });
        if (secret.isEmpty()) {
            m_unlockStatus->setText(error);
            animateShake(m_unlockCard);
            return;
        }
    }
    unlockWith(secret);
}

void ProjectVaultWidget::openWithRecoveryKey()
{
    if (m_password->text().isEmpty()) {
        m_unlockStatus->setText(tr("Enter your master key, then the recovery key."));
        return;
    }
    bool accepted = false;
    auto secret = askRecoveryKey(this, {}, &accepted);
    if (secret.isEmpty()) {
        if (accepted) {
            m_unlockStatus->setText(tr("That is not a recovery key. It is 64 letters and digits."));
        }
        return;
    }
    unlockWith(secret);
}

void ProjectVaultWidget::unlockWith(QByteArray& secret)
{
    QString error;
    const bool kept = m_session->held() != nullptr;
    const bool opened = kept ? takeBackStore(secret, error)
                             : m_store->open(m_password->text(), m_createCatalog, error, secret);
    secret.fill(0);
    if (opened) {
        // Taken before the unlock code, which is recorded in the catalog and so already saves it in the new schema.
        // A kept catalog was saved in it when it got its Vaultwerk PIN.
        QString unread;
        const auto older = !kept && m_store->loadedSchema() < CatalogSchema ? m_store->encryptedSnapshot(unread)
                                                                          : QByteArray();
        if (!factorsFor(GatedAction::Unlock).contains(Factor::Authenticator) || verifyUnlockCode(error)) {
            m_session->setEnabled(m_browserAllowed && hasPin(m_store->browserAccess()));
            if (m_session->isEnabled()) {
                repairRegistration(bridgePath(), m_registryRoot);
            }
            m_session->windowUnlocked(m_store.get());
            enterWorkspace(false);
            if (!older.isEmpty()) {
                offerUpgradeBackup(older);
            }
            return;
        }
        releaseStore();
    }
    updateUnlockPage();
    m_unlockStatus->setText(error);
    m_password->setText({});
    m_confirm->setText({});
    m_password->setFocus();
    animateShake(m_unlockCard);
}

bool ProjectVaultWidget::takeBackStore(const QByteArray& secret, QString& error)
{
    const auto& kept = *m_session->held();
    if (!kept.usesKey(*kept.keyFor(m_password->text())) || (kept.isProtected() && !kept.matchesSecret(secret))) {
        error = kept.isProtected() ? tr("Could not unlock the catalog. Check the master password and recovery key.")
                                   : tr("Could not unlock the catalog. Check the master password.");
        return false;
    }
    m_session->retire(std::exchange(m_store, m_session->takeBack()));
    if (!m_store->isOpen()) {
        error = tr("Could not unlock the catalog. Try again.");
    }
    return m_store->isOpen();
}

void ProjectVaultWidget::releaseStore()
{
    if (!m_store->isOpen()) {
        return;
    }
    if (!m_session->keeps()) {
        m_store->close();
        m_session->windowLocked({});
        return;
    }
    m_session->windowLocked(std::exchange(m_store, std::make_unique<CatalogStore>(m_store->path())));
}

HelloProvider& ProjectVaultWidget::hello()
{
    if (!m_hello) {
        m_hello = createWindowsHelloProvider();
    }
    return *m_hello;
}

void ProjectVaultWidget::duringHelloPrompt(const std::function<void()>& work)
{
    auto* page = m_pages->currentWidget();
    page->setEnabled(false);
    work();
    page->setEnabled(true);
}

QSharedPointer<CompositeKey> ProjectVaultWidget::masterKey(QString& password) const
{
    auto key = m_store->keyFor(password);
    password.fill(QChar());
    password.clear();
    return key;
}

QByteArray ProjectVaultWidget::askRecoveryKey(QWidget* parent, const QString& problem, bool* accepted)
{
    bool entered = false;
    const auto prompt = problem.isEmpty() ? tr("Recovery key") : tr("%1\nRecovery key").arg(problem);
    auto text = promptText(parent, tr("Recovery key"), prompt, QLineEdit::Password, {}, &entered, 520);
    const ScopedWipe wipeText(text);
    if (accepted) {
        *accepted = entered;
    }
    return entered ? parseRecoveryKey(text) : QByteArray();
}

void ProjectVaultWidget::refreshSignInSettings()
{
    const bool open = !m_sample && m_store->isOpen();
    const bool enabled = open && m_store->isProtected();
    const auto unavailable = open && !enabled ? hello().unavailableReason() : QString();
    m_settingsPage->setRequirements(open, open ? m_store->signInPolicy() : QJsonObject(), enabled,
                                    open && authenticatorEnrolled());
    m_settingsPage->setHello(open, enabled, unavailable);
}

QString ProjectVaultWidget::bridgePath() const
{
    return m_programFolder.filePath(QStringLiteral("vaultwerk-bridge.exe"));
}

void ProjectVaultWidget::refreshBrowserSettings()
{
    SettingsPage::BrowserConnection connection;
    connection.vaultOpen = !m_sample && m_store->isOpen();
    connection.allowed = m_browserAllowed;
    connection.taken = m_browserTaken;
    if (connection.vaultOpen && m_browserAllowed) {
        const auto& access = m_store->browserAccess();
        connection.on = hasPin(access);
        connection.paired = pairedBrowsers(access);
        connection.neverSites = neverSites(access);
        for (const auto browser : registeredBrowsers(m_registryRoot)) {
            connection.registered.append(browserName(browser));
        }
    }
    const QDir extension(m_programFolder.filePath(QStringLiteral("extension")));
    if (extension.exists(QStringLiteral("manifest.json"))) {
        connection.extensionFolder = extension.path();
    }
    m_settingsPage->setBrowserConnection(connection);
}

bool ProjectVaultWidget::saveBrowserAccess(const QString& title, const QJsonObject& access)
{
    QString error;
    if (!m_store->saveBrowserAccess(access, error)) {
        QMessageBox::warning(this, title, error);
        return false;
    }
    m_session->notifyAccessChanged();
    return true;
}

void ProjectVaultWidget::toggleBrowser()
{
    maskSecret();
    if (m_sample || !m_browserAllowed || !m_store->isOpen()) {
        return;
    }
    if (hasPin(m_store->browserAccess())) {
        turnBrowserOff();
    } else {
        turnBrowserOn();
    }
    refreshBrowserSettings();
}

void ProjectVaultWidget::turnBrowserOn()
{
    const auto title = tr("Turn on the browser connection");
    if (!QFileInfo(bridgePath()).isFile()) {
        QMessageBox::warning(this, title,
                             tr("A part of Vaultwerk is missing: %1. Install Vaultwerk again.")
                                 .arg(QDir::toNativeSeparators(bridgePath())));
        return;
    }
    if (!confirmCatalogPassword(this, title)) {
        return;
    }
    QVector<Browser> browsers;
    auto pin = askNewPin(title, tr("Turn on"), &browsers);
    const ScopedWipe wipePin(pin);
    if (pin.isEmpty() || !m_store->isOpen()) {
        return;
    }
    const auto access = withPin(m_store->browserAccess(), pin);
    QString error = tr("The PIN could not be prepared. Try again.");
    // Nothing stays half on.
    const auto save = [&](QString& why) { return m_store->saveBrowserAccess(*access, why); };
    if (!access || !changeRegistration(browsers, bridgePath(), save, error, m_registryRoot)) {
        QMessageBox::warning(this, title, error);
        return;
    }
    m_session->setEnabled(true);
    m_session->notifyAccessChanged();
    m_toast->showMessage(tr("The browser connection is on."));
}

void ProjectVaultWidget::turnBrowserOff()
{
    const auto title = tr("Turn off the browser connection");
    const auto answer = QMessageBox::question(this, title,
                                              tr("Your browsers can then no longer use Vaultwerk. The Vaultwerk PIN and "
                                                 "the connected browsers are forgotten. Your logins stay."),
                                              QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (answer != QMessageBox::Yes || !m_store->isOpen()
        || !saveBrowserAccess(title, withoutConnection(m_store->browserAccess()))) {
        return;
    }
    for (const auto browser : AllBrowsers) {
        unregisterBrowser(browser, m_registryRoot);
    }
    m_session->setEnabled(false);
    m_toast->showMessage(tr("The browser connection is off."));
}

void ProjectVaultWidget::changeBrowserPin()
{
    maskSecret();
    const auto title = tr("Change the Vaultwerk PIN");
    if (!confirmCatalogPassword(this, title)) {
        return;
    }
    auto pin = askNewPin(title, tr("Change"));
    const ScopedWipe wipePin(pin);
    if (pin.isEmpty() || !m_store->isOpen() || !hasPin(m_store->browserAccess())) {
        return;
    }
    const auto access = withPin(m_store->browserAccess(), pin);
    if (!access) {
        QMessageBox::warning(this, title, tr("The PIN could not be prepared. Try again."));
    } else if (saveBrowserAccess(title, *access)) {
        m_toast->showMessage(tr("The Vaultwerk PIN is changed."));
    }
}

void ProjectVaultWidget::changeBrowsers()
{
    maskSecret();
    const auto title = tr("Change browsers");
    if (!confirmCatalogPassword(this, title)) {
        return;
    }
    QDialog dialog(this);
    dialog.setWindowTitle(title);
    auto* layout = new QVBoxLayout(&dialog);
    const auto boxes = addBrowserBoxes(layout);
    layout->addWidget(label(tr("The Vaultwerk PIN, the connected browsers and the sites whose passwords are never saved stay "
                               "as they are."),
                            QStringLiteral("muted")));
    auto* problem = label({}, QStringLiteral("browserProblem"));
    layout->addWidget(problem);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel);
    buttons->addButton(tr("Change"), QDialogButtonBox::AcceptRole);
    layout->addWidget(buttons);
    QVector<Browser> chosen;
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        chosen = tickedBrowsers(boxes);
        if (chosen.isEmpty()) {
            problem->setText(tr("Choose at least one browser."));
            boxes.first()->setFocus();
            return;
        }
        dialog.accept();
    });
    prepareDialog(dialog, 440);
    boxes.first()->setFocus();
    if (dialog.exec() != QDialog::Accepted || !m_store->isOpen() || !hasPin(m_store->browserAccess())) {
        return;
    }
    QString error;
    if (changeRegistration(chosen, bridgePath(), [](QString&) { return true; }, error, m_registryRoot)) {
        m_session->notifyBrowsersChanged();
        m_toast->showMessage(tr("The browsers are changed."));
    } else {
        QMessageBox::warning(this, title, error);
    }
    refreshBrowserSettings();
}

QVector<QCheckBox*> ProjectVaultWidget::addBrowserBoxes(QVBoxLayout* layout) const
{
    layout->addWidget(label(tr("Browsers that may connect to Vaultwerk")));
    const auto registered = registeredBrowsers(m_registryRoot);
    QVector<QCheckBox*> boxes;
    for (const auto browser : AllBrowsers) {
        auto* box = new QCheckBox(browserName(browser));
        box->setObjectName(QStringLiteral("browser") + browserName(browser));
        box->setChecked(registered.contains(browser));
        layout->addWidget(box);
        boxes.append(box);
    }
    return boxes;
}

QString ProjectVaultWidget::askNewPin(const QString& title, const QString& accept, QVector<Browser>* browsers)
{
    QDialog dialog(this);
    dialog.setWindowTitle(title);
    auto* layout = new QVBoxLayout(&dialog);
    layout->addWidget(label(tr("Choose a Vaultwerk PIN of at least 6 digits. For someone who knows your Windows PIN, this PIN "
                               "is the real barrier. Don't use your Windows PIN or a birthday.")));
    const auto addField = [layout](const QString& text, const QString& name) {
        auto* caption = label(text);
        auto* edit = new QLineEdit();
        edit->setObjectName(name);
        edit->setAccessibleName(text);
        edit->setEchoMode(QLineEdit::Password);
        edit->setInputMethodHints(Qt::ImhHiddenText | Qt::ImhNoPredictiveText | Qt::ImhDigitsOnly);
        edit->setMaxLength(64);
        caption->setBuddy(edit);
        layout->addWidget(caption);
        layout->addWidget(edit);
        return edit;
    };
    auto* first = addField(tr("New Vaultwerk PIN"), QStringLiteral("browserPin"));
    auto* second = addField(tr("The same PIN again"), QStringLiteral("browserPinAgain"));
    const auto boxes = browsers ? addBrowserBoxes(layout) : QVector<QCheckBox*>();
    auto* problem = label({}, QStringLiteral("browserPinProblem"));
    layout->addWidget(problem);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel);
    buttons->addButton(accept, QDialogButtonBox::AcceptRole);
    layout->addWidget(buttons);
    QString pin;
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        QWidget* wrong = first;
        auto text = pinProblem(first->text());
        if (text.isEmpty() && first->text() != second->text()) {
            text = tr("The two PINs are not the same.");
            wrong = second;
        }
        const auto chosen = tickedBrowsers(boxes);
        if (text.isEmpty() && browsers && chosen.isEmpty()) {
            text = tr("Choose at least one browser.");
            wrong = boxes.first();
        }
        problem->setText(text);
        if (!text.isEmpty()) {
            wrong->setFocus();
            return;
        }
        pin = first->text();
        if (browsers) {
            *browsers = chosen;
        }
        dialog.accept();
    });
    connect(&dialog, &QDialog::finished, &dialog, [first, second] {
        first->clear();
        second->clear();
    });
    prepareDialog(dialog, 440);
    first->setFocus();
    dialog.exec();
    return pin;
}

void ProjectVaultWidget::showLeavingGuide()
{
    maskSecret();
    if (m_sample || !m_store->isOpen()) {
        return;
    }
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Leave Google Password Manager"));
    auto* layout = new QVBoxLayout(&dialog);
    for (const auto& step :
         {tr("1. Export your passwords from Chrome, then import the file with Import passwords in Settings."),
          tr("2. Open Vaultwerk from the browser's toolbar and turn on \"Stop the browser offering to save passwords\"."),
          tr("3. Sign in to a few websites with Vaultwerk. Check that filling works before you delete anything."),
          SettingsPage::sharedAccountWarning(),
          tr("4. Only then delete the passwords in the browser and in your Google account, and after that the exported "
             "file: it holds every password in plain text. Vaultwerk does not delete anything at Google.")}) {
        layout->addWidget(label(step));
    }
    // Google leaves cards out of its export.
    layout->addWidget(label(tr("Cards are not in the exported file. To move them:")));
    auto* cards = label(QStringList{
        tr("1. Add each card in Vaultwerk, or save it when Vaultwerk offers it after a payment."),
        tr("2. Turn on \"Stop the browser saving and filling cards\" in the same toolbar window."),
        tr("3. Pay once with a card that Vaultwerk filled."),
        tr("4. Only then delete the cards in the browser and in your Google account."),
    }.join(QLatin1Char('\n')));
    cards->setObjectName(QStringLiteral("guideCards"));
    layout->addWidget(cards);
    QStringList logins;
    for (const auto& record : m_store->records()) {
        // Only an https address is offered for filling; the import leaves others in the notes.
        if (record.isAccount && !parseSite(record.consoleUrl)) {
            logins.append(record.username.isEmpty() ? record.name : tr("%1 (%2)").arg(record.name, record.username));
        }
    }
    if (logins.isEmpty()) {
        layout->addWidget(label(tr("Every login has a usable address."), QStringLiteral("muted")));
    } else {
        logins.sort(Qt::CaseInsensitive);
        const auto heading = tr("Logins without a usable address, which Vaultwerk can't fill until you add one");
        layout->addWidget(label(heading));
        auto* list = new QListWidget();
        list->setObjectName(QStringLiteral("guideLogins"));
        list->setAccessibleName(heading);
        list->setFixedHeight(130);
        list->addItems(logins);
        layout->addWidget(list);
    }
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);
    prepareDialog(dialog, 760, 800);
    // Wrapped lines ask for more height than they need at this width.
    dialog.resize(dialog.width(), layout->totalHeightForWidth(dialog.width()));
    dialog.exec();
}

bool ProjectVaultWidget::authenticatorEnrolled() const
{
    return !m_store->authenticator().isEmpty();
}

QSet<Factor> ProjectVaultWidget::factorsFor(GatedAction action) const
{
    QSet<Factor> factors;
    for (const auto factor : AllFactors) {
        if (factorRequired(m_store->signInPolicy(), action, factor, authenticatorEnrolled())) {
            factors.insert(factor);
        }
    }
    // A vault that once required the authenticator but has lost its settings still refuses until it is set up.
    if (action != GatedAction::Unlock && !authenticatorEnrolled()
        && BackupService::authenticatorRequired(m_storageRoot)) {
        factors.insert(Factor::Authenticator);
    }
    return factors;
}

bool ProjectVaultWidget::requireFactors(const QSet<Factor>& factors,
                                        SecretAction action,
                                        const std::string& requestId,
                                        const std::function<bool()>& stillCurrent,
                                        const std::function<void(const QString&)>& report)
{
    // Hello first: its system dialog deactivates the window, which drops pending approvals.
    if (factors.contains(Factor::Hello) && m_store->isProtected() && !verifyHello(stillCurrent, report)) {
        return false;
    }
    if (factors.contains(Factor::Authenticator)
        && !approveSecondFactor(requestId, action, stillCurrent, report, true)) {
        return false;
    }
    return m_store->isOpen() && stillCurrent();
}

QSet<Factor> ProjectVaultWidget::changeFactors() const
{
    auto factors = strictestFactors(m_store->signInPolicy(), authenticatorEnrolled());
    // Hello on Unlock is not stored in the policy: it is part of the key.
    if (m_store->isProtected()) {
        factors.insert(Factor::Hello);
    }
    return factors;
}

bool ProjectVaultWidget::verifyHello(const std::function<bool()>& stillCurrent,
                                     const std::function<void(const QString&)>& report)
{
    QString problem = hello().unavailableReason();
    bool verified = false;
    if (problem.isEmpty()) {
        duringHelloPrompt([&] { verified = !hello().sign(randomGen()->randomArray(32), false, problem).isEmpty(); });
    }
    if (!m_store->isOpen() || !stillCurrent()) {
        return false;
    }
    if (verified) {
        return true;
    }
    bool entered = false;
    auto secret = askRecoveryKey(this, problem, &entered);
    const bool matches = m_store->isOpen() && stillCurrent() && m_store->matchesSecret(secret);
    secret.fill(0);
    if (!matches && m_store->isOpen()) {
        report(entered ? tr("That recovery key does not belong to this vault.") : problem);
    }
    return matches;
}

bool ProjectVaultWidget::verifyUnlockCode(QString& problem)
{
    bool accepted = false;
    auto code = promptText(this,
                           tr("Authenticator approval"),
                           tr("Current six-digit code, or the Authenticator recovery code"),
                           QLineEdit::Password,
                           {},
                           &accepted,
                           440);
    const ScopedWipe wipeCode(code);
    if (!accepted || !m_store->isOpen()) {
        problem = tr("Unlocking also needs your Authenticator code.");
        return false;
    }
    if (code.size() == 6 && !m_store->authenticator().value(QStringLiteral("recoveryRequired")).toBool()) {
        return Authenticator::approve(*m_store, code, QDateTime::currentSecsSinceEpoch(), problem);
    }
    if (Authenticator::matchesRecoveryCode(*m_store, code)) {
        return true;
    }
    problem = tr("That code does not match.");
    return false;
}

bool ProjectVaultWidget::approveBackup(QWidget* parent, const QString& title)
{
    return requireFactors(backupFactors(m_store->signInPolicy()), SecretAction::Export, "backup",
                          [this] { return m_store->isOpen(); },
                          [parent, &title](const QString& text) { QMessageBox::warning(parent, title, text); });
}

void ProjectVaultWidget::saveRequirements(const QJsonObject& policy)
{
    maskSecret();
    const auto title = tr("Sign-in requirements");
    if (m_sample || !m_store->isOpen()) {
        return;
    }
    if (policy != m_store->signInPolicy()) {
        auto password = askCatalogPassword(this, title);
        const ScopedWipe wipePassword(password);
        const auto report = [this, &title](const QString& text) { QMessageBox::warning(this, title, text); };
        // Changing the rules takes the strictest set that is ticked now.
        if (!password.isEmpty()
            && requireFactors(changeFactors(), SecretAction::Edit,
                              "requirements", [this] { return m_store->isOpen(); }, report)) {
            QString error;
            if (m_store->saveSignInPolicy(policy, error)) {
                m_toast->showMessage(tr("Sign-in requirements saved."));
            } else {
                report(error);
            }
        }
    }
    if (m_store->isOpen()) {
        refreshSignInSettings();
    }
}

void ProjectVaultWidget::toggleHello()
{
    maskSecret();
    if (m_sample || !m_store->isOpen()) {
        refreshSignInSettings();
        return;
    }
    if (m_store->isProtected()) {
        disableHello();
    } else {
        enableHello();
    }
    if (m_store->isOpen()) {
        refreshSignInSettings();
    }
}

void ProjectVaultWidget::enableHello()
{
    const auto title = tr("Turn on Windows Hello");
    if (const auto reason = hello().unavailableReason(); !reason.isEmpty()) {
        QMessageBox::warning(this, title, reason);
        return;
    }
    auto password = askCatalogPassword(this, title);
    const ScopedWipe wipePassword(password);
    if (password.isEmpty()
        || !requireFactors(changeFactors(), SecretAction::Edit,
                           "hello", [this] { return m_store->isOpen(); },
                           [this, &title](const QString& text) { QMessageBox::warning(this, title, text); })) {
        return;
    }
    auto secret = newVaultSecret();
    const auto wipeSecret = qScopeGuard([&secret] { secret.fill(0); });
    QByteArray blob;
    QString error;
    bool tested = false;
    // Two prompts: one to protect the key, one to prove Windows Hello opens it again.
    duringHelloPrompt([&] {
        blob = wrapSecret(hello(), secret, error);
        if (!blob.isEmpty()) {
            auto check = unwrapSecret(hello(), blob, error);
            tested = check == secret;
            check.fill(0);
        }
    });
    if (!m_store->isOpen()) {
        return;
    }
    if (!tested) {
        QMessageBox::warning(this, title, tr("Windows Hello was not turned on. %1").arg(error));
        return;
    }
    if (!confirmRecoveryKey(secret) || !m_store->isOpen()) {
        return;
    }
    if (!m_store->setProtection(password, secret, blob, error)) {
        QMessageBox::warning(this, title, error);
        return;
    }
    m_toast->showMessage(tr("Windows Hello is on."));
}

void ProjectVaultWidget::disableHello()
{
    const auto title = tr("Turn off Windows Hello");
    auto password = askCatalogPassword(this, title);
    const ScopedWipe wipePassword(password);
    if (password.isEmpty()
        || !requireFactors(changeFactors(), SecretAction::Edit,
                           "hello", [this] { return m_store->isOpen(); },
                           [this, &title](const QString& text) { QMessageBox::warning(this, title, text); })) {
        return;
    }
    QString error;
    // Its ticks go first, so turning it on again starts from a clean grid.
    const auto policy = withoutFactor(m_store->signInPolicy(), Factor::Hello);
    if (!m_store->setProtection(password, {}, {}, error, &policy)) {
        QMessageBox::warning(this, title, error);
        return;
    }
    m_toast->showMessage(tr("Windows Hello is off. The vault opens with the master key alone."));
}

bool ProjectVaultWidget::confirmRecoveryKey(const QByteArray& secret)
{
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Turn on Windows Hello"));
    auto* layout = new QVBoxLayout(&dialog);
    layout->setSpacing(8);
    layout->addWidget(label(tr("Write down this recovery key and keep it away from this PC. You need it after a new "
                               "PC or a Windows Hello reset, and to restore a backup on another PC. Without it and "
                               "without Windows Hello the vault cannot be opened. It is shown only now.")));
    auto* shown = label(formatRecoveryKey(secret), QStringLiteral("mono"));
    shown->setObjectName(QStringLiteral("recoveryKey"));
    shown->setProperty("mono", true);
    layout->addWidget(shown);
    auto* copy = new QPushButton(tr("Copy recovery key"));
    layout->addWidget(copy, 0, Qt::AlignLeft);
    auto* copied = label({}, QStringLiteral("muted"));
    layout->addWidget(copied);
    connect(copy, &QPushButton::clicked, &dialog, [this, &secret, copied] {
        auto text = formatRecoveryKey(secret);
        copied->setText(copyProtected(text) ? tr("Copied - clears in 20 s.") : tr("Could not copy the recovery key."));
        text.fill(QChar());
    });
    layout->addWidget(label(tr("Backups and older copies made before now still open with the master key alone. "
                               "Vaultwerk 1.0.0 cannot open the vault after this. Items with their own password "
                               "keep it."),
                            QStringLiteral("muted")));
    const int group = 1 + static_cast<int>(randomGen()->randomUInt(8));
    layout->addWidget(label(tr("To check you have it, type group %1 of 8:").arg(group)));
    auto* check = new QLineEdit();
    check->setObjectName(QStringLiteral("recoveryCheck"));
    check->setProperty("group", group);
    check->setAccessibleName(tr("Recovery key group"));
    check->setMaxLength(8);
    layout->addWidget(check);
    auto* status = label({}, QStringLiteral("muted"));
    layout->addWidget(status);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel);
    buttons->addButton(tr("Turn on"), QDialogButtonBox::AcceptRole);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        const auto expected = formatRecoveryKey(secret).section(QLatin1Char(' '), group - 1, group - 1);
        if (check->text().trimmed().compare(expected, Qt::CaseInsensitive) != 0) {
            status->setText(tr("That does not match group %1.").arg(group));
            return;
        }
        dialog.accept();
    });
    prepareDialog(dialog, 640, 720);
    // Writing the key down by hand takes longer than the usual idle lock.
    const auto idle = m_idle->interval();
    m_idle->start(10 * 60 * 1000);
    const bool accepted = dialog.exec() == QDialog::Accepted;
    m_idle->setInterval(idle);
    wipeText(shown);
    wipeText(check);
    return accepted;
}

void ProjectVaultWidget::enterWorkspace(bool sample)
{
    m_password->setText({});
    m_confirm->setText({});
    setMasterKeyVisible(false);
    m_sample = sample;
    clearReuse();
    m_auditPage->setStatus({});
    m_records = sample ? sampleRecords() : m_store->records();
    m_inspector->setSampleMode(sample);
    m_settingsPage->setVaultOpen(m_store->isOpen());
    m_sidebar->setVaultLabel(sample ? tr("Sample vault") : tr("Local vault"));
    refreshSidebar();
    setWindowTitle(sample ? tr("Vaultwerk - Sample vault") : tr("Vaultwerk"));
    m_pages->setCurrentWidget(m_workspace);
    animateReveal(m_workspace, 200);
    if (!sample) {
        m_idle->start();
        m_backupSchedule->start();
        QTimer::singleShot(0, this, &ProjectVaultWidget::runAutomaticBackup);
    }
    NavSelection overview;
    overview.page = Page::Overview;
    navigate(overview);
}

void ProjectVaultWidget::refreshSidebar()
{
    // Reuse results describe one shared-vault generation: any value change (new generation) or a closed catalog
    // makes them stale.
    if (m_reuseChecked && (m_sample || !m_store->isOpen() || m_store->sharedVault().generation != m_reuseGeneration)) {
        clearReuse();
    }
    const auto counts = countRecords(m_records);
    const auto findings = currentFindings();
    m_sidebar->setCounts(counts, static_cast<int>(findings.size()));
    m_overviewPage->refresh(m_records, counts, findings);
    m_auditPage->refresh(m_records, findings, m_reuseChecked);
    // A project or app whose last record went away falls back to All items.
    const auto hasTag = [](const QMap<QString, int>& tags, const QString& tag) {
        const auto keys = tags.keys();
        return keys.contains(tag, Qt::CaseInsensitive);
    };
    if (m_selection.page == Page::List
        && ((m_selection.category == Category::Project && !hasTag(counts.projects, m_selection.tag))
            || (m_selection.category == Category::App && !hasTag(counts.apps, m_selection.tag)))) {
        m_selection = NavSelection{};
        m_sidebar->setSelection(m_selection);
    }
}

QStringList ProjectVaultWidget::environmentChoices() const
{
    // Defaults first, then custom environments actually present in the catalog.
    auto environments = m_environments;
    QStringList custom;
    for (const auto& record : m_records) {
        const auto name = record.environment.trimmed();
        if (!name.isEmpty() && !environments.contains(name, Qt::CaseInsensitive) && !custom.contains(name, Qt::CaseInsensitive)) {
            custom.append(name);
        }
    }
    custom.sort(Qt::CaseInsensitive);
    return environments + custom;
}

QWidget* ProjectVaultWidget::createWorkspace()
{
    auto* workspace = new QWidget();
    auto* layout = new QHBoxLayout(workspace);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    m_sidebar = new Sidebar();
    layout->addWidget(m_sidebar);
    m_views = new QStackedWidget();
    m_views->setObjectName(QStringLiteral("workspaceViews"));
    layout->addWidget(m_views, 1);

    m_listPage = new QWidget();
    m_listPage->setObjectName(QStringLiteral("listPage"));
    auto* panes = new QHBoxLayout(m_listPage);
    panes->setContentsMargins(0, 0, 0, 0);
    panes->setSpacing(0);
    m_list = new ItemListPane();
    m_inspector = new InspectorPane();
    panes->addWidget(m_list);
    panes->addWidget(m_inspector, 1);
    m_views->addWidget(m_listPage);
    m_overviewPage = new OverviewPage();
    m_views->addWidget(m_overviewPage);
    m_auditPage = new AuditPage();
    m_views->addWidget(m_auditPage);
    m_generatorPage = new GeneratorPage();
    m_views->addWidget(m_generatorPage);
    connect(m_generatorPage, &GeneratorPage::copyRequested, this, &ProjectVaultWidget::copyGenerated);
    m_settingsPage = new SettingsPage();
    m_views->addWidget(m_settingsPage);
    connect(m_settingsPage, &SettingsPage::saveBackupRequested, this, &ProjectVaultWidget::saveBackup);
    connect(m_settingsPage, &SettingsPage::automaticBackupsRequested, this, &ProjectVaultWidget::automaticBackupSettings);
    connect(m_settingsPage, &SettingsPage::restoreRequested, this, &ProjectVaultWidget::restoreBackup);
    connect(m_settingsPage, &SettingsPage::cloudBackupsRequested, this, &ProjectVaultWidget::cloudBackupSettings);
    connect(m_settingsPage, &SettingsPage::authenticatorRequested, this, [this] {
        configureAuthenticator();
        refreshSignInSettings();
    });
    connect(m_settingsPage, &SettingsPage::requirementsSaveRequested, this, &ProjectVaultWidget::saveRequirements);
    connect(m_settingsPage, &SettingsPage::themeToggleRequested, this, &ProjectVaultWidget::toggleTheme);
    connect(m_settingsPage, &SettingsPage::importRequested, this, &ProjectVaultWidget::importPasswords);
    connect(m_settingsPage, &SettingsPage::helloToggleRequested, this, &ProjectVaultWidget::toggleHello);
    connect(m_settingsPage, &SettingsPage::browserToggleRequested, this, &ProjectVaultWidget::toggleBrowser);
    connect(m_settingsPage, &SettingsPage::browserPinRequested, this, &ProjectVaultWidget::changeBrowserPin);
    connect(m_settingsPage, &SettingsPage::browsersChangeRequested, this, &ProjectVaultWidget::changeBrowsers);
    connect(m_settingsPage, &SettingsPage::browserLockRequested, m_session.get(), &VaultSession::lockAll);
    connect(m_settingsPage, &SettingsPage::browserRemoveRequested, this, [this](const QUuid& id) {
        saveBrowserAccess(tr("Remove a browser"), withoutBrowser(m_store->browserAccess(), id));
    });
    connect(m_settingsPage, &SettingsPage::neverSiteRemoveRequested, this, [this](const QString& host) {
        saveBrowserAccess(tr("Remove a site"), withNever(m_store->browserAccess(), host, false));
    });
    connect(m_settingsPage, &SettingsPage::extensionFolderRequested, this, [this] {
        m_openFolder(QUrl::fromLocalFile(m_programFolder.filePath(QStringLiteral("extension"))));
    });
    connect(m_settingsPage, &SettingsPage::leaveGoogleRequested, this, &ProjectVaultWidget::showLeavingGuide);
    connect(m_session.get(), &VaultSession::accessChanged, this, &ProjectVaultWidget::refreshBrowserSettings);
    connect(m_settingsPage, &SettingsPage::updateCheckRequested, this, [this] {
        m_updates->checkNow();
    });
    connect(m_settingsPage, &SettingsPage::automaticUpdatesToggled, this, [this](bool on) {
        m_updates->setAutomaticChecks(on);
    });
    connect(m_settingsPage, &SettingsPage::updateViewRequested, this, &ProjectVaultWidget::showUpdate);

    connect(m_sidebar, &Sidebar::selected, this, [this](const NavSelection& selection) { navigate(selection); });
    connect(m_overviewPage, &OverviewPage::navigate, this, [this](const NavSelection& selection) { navigate(selection); });
    connect(m_overviewPage, &OverviewPage::openRecord, this, &ProjectVaultWidget::showRecord);
    connect(m_overviewPage, &OverviewPage::newSecretRequested, this, [this] { editMetadata(true); });
    connect(m_overviewPage, &OverviewPage::importRequested, this, &ProjectVaultWidget::importPasswords);
    connect(m_auditPage, &AuditPage::runRequested, this, &ProjectVaultWidget::runAudit);
    connect(m_auditPage, &AuditPage::openRecord, this, &ProjectVaultWidget::showRecord);
    // Every finding action opens the edit dialog on its record: a new value (rotation, reuse) or the 2FA seed.
    const auto editFromAudit = [this](const QUuid& id, const QString& focusField) {
        showRecord(id);
        if (const auto index = selectedRecord(); index >= 0 && m_records[index].id == id) {
            editMetadata(false, focusField);
        }
    };
    connect(m_auditPage, &AuditPage::rotate, this,
            [editFromAudit](const QUuid& id) { editFromAudit(id, QStringLiteral("recordValue")); });
    connect(m_auditPage, &AuditPage::generateUnique, this,
            [editFromAudit](const QUuid& id) { editFromAudit(id, QStringLiteral("recordValue")); });
    connect(m_auditPage, &AuditPage::addTwoFactor, this,
            [editFromAudit](const QUuid& id) { editFromAudit(id, QStringLiteral("recordOtpSeed")); });
    connect(m_sidebar, &Sidebar::lockRequested, this, &ProjectVaultWidget::lock);
    connect(m_sidebar, &Sidebar::settingsRequested, this, [this] {
        NavSelection settings;
        settings.page = Page::Settings;
        navigate(settings);
    });
    connect(m_sidebar, &Sidebar::themeToggleRequested, this, &ProjectVaultWidget::toggleTheme);
    connect(m_list, &ItemListPane::recordSelected, this, [this](const QUuid& id) {
        m_selectedId = id;
        showSelected();
    });
    connect(m_list, &ItemListPane::queryChanged, this, &ProjectVaultWidget::refreshList);
    connect(m_list, &ItemListPane::filterChanged, this, [this](Category category) {
        m_filter = category;
        refreshList();
    });
    connect(m_list, &ItemListPane::newSecretRequested, this, [this] { editMetadata(true); });
    connect(m_inspector, &InspectorPane::tabChanged, this, [this] { maskSecret(); });
    connect(m_inspector, &InspectorPane::revealRequested, this, [this] {
        if (m_sample) {
            requestSampleAction(true);
        } else {
            revealPayload();
        }
    });
    connect(m_inspector, &InspectorPane::copyRequested, this, [this] {
        if (m_sample) {
            requestSampleAction(false);
        } else {
            copyPayload();
        }
    });
    connect(m_inspector, &InspectorPane::copyEnvRequested, this, [this] {
        if (m_sample) {
            requestSampleAction(false);
        } else {
            copyPayload(true);
        }
    });
    connect(m_inspector, &InspectorPane::paymentRevealRequested, this, [this](const QString& field) {
        if (m_sample) {
            requestSampleAction(true, field);
        } else {
            usePaymentField(field, SecretAction::Reveal);
        }
    });
    connect(m_inspector, &InspectorPane::paymentCopyRequested, this, [this](const QString& field) {
        if (m_sample) {
            requestSampleAction(false, field);
        } else {
            usePaymentField(field, SecretAction::Copy);
        }
    });
    connect(m_inspector, &InspectorPane::exportFileRequested, this, &ProjectVaultWidget::exportPayload);
    connect(m_inspector, &InspectorPane::previousRequested, this, &ProjectVaultWidget::showPreviousPasswords);
    connect(m_inspector, &InspectorPane::editRequested, this, [this] { editMetadata(false); });
    connect(m_inspector, &InspectorPane::removeRequested, this, &ProjectVaultWidget::deleteCredential);
    connect(m_inspector, &InspectorPane::chooseLinkedRequested, this, &ProjectVaultWidget::chooseLinked);
    connect(m_inspector, &InspectorPane::createLinkedRequested, this, &ProjectVaultWidget::createLinked);
    connect(m_inspector, &InspectorPane::linkToLoginRequested, this, &ProjectVaultWidget::linkToLogin);
    connect(m_inspector, &InspectorPane::openLinkedRequested, this, &ProjectVaultWidget::showRecord);
    connect(m_inspector, &InspectorPane::unlinkRequested, this, [this](const QUuid& id) {
        const auto index = selectedRecord();
        if (index >= 0) {
            // The row shows the other side of the link: an item under its login, or the login of an item.
            changeLink(m_records[index].isAccount ? id : m_records[index].id, {});
        }
    });
    connect(m_inspector, &InspectorPane::openConsoleRequested, this, [this] {
        const auto index = selectedRecord();
        if (index >= 0 && validConsoleUrl(m_records[index].consoleUrl)) {
            QDesktopServices::openUrl(QUrl(m_records[index].consoleUrl, QUrl::StrictMode));
        }
    });
    return workspace;
}

void ProjectVaultWidget::showRecord(const QUuid& id)
{
    navigate(NavSelection{});
    m_list->selectRecord(id);
}

void ProjectVaultWidget::navigate(const NavSelection& selection)
{
    maskSecret();
    // A generated value never outlives its page: leaving (or locking) wipes it.
    if (m_generatorPage) {
        m_generatorPage->clear();
    }
    m_selection = selection;
    m_sidebar->setSelection(selection);
    switch (selection.page) {
    case Page::Overview:
        // Rebuilt on entry, like the audit page, so day-based rows follow the calendar.
        if (m_sample || m_store->isOpen()) {
            m_overviewPage->refresh(m_records, countRecords(m_records), currentFindings());
        }
        m_views->setCurrentWidget(m_overviewPage);
        break;
    case Page::Audit:
        // Rebuilt on entry too, so day-based findings follow the calendar.
        m_auditPage->refresh(m_records, currentFindings(), m_reuseChecked);
        m_views->setCurrentWidget(m_auditPage);
        m_auditPage->runButton()->setFocus();
        break;
    case Page::Generator:
        m_generatorPage->regenerate();
        m_views->setCurrentWidget(m_generatorPage);
        break;
    case Page::Settings:
        refreshSignInSettings();
        refreshBrowserSettings();
        m_views->setCurrentWidget(m_settingsPage);
        break;
    case Page::List:
        m_views->setCurrentWidget(m_listPage);
        m_filter = Category::All;
        m_list->resetFilter();
        m_list->clearQuery();
        m_list->setFiltersVisible(selection.category == Category::All);
        refreshList();
        break;
    }
    animateReveal(m_views->currentWidget(), 150);
}

QString ProjectVaultWidget::titleFor(const NavSelection& selection) const
{
    switch (selection.category) {
    case Category::All:
        return tr("All items");
    case Category::Logins:
        return tr("Logins");
    case Category::ApiKeys:
        return tr("API keys");
    case Category::SshCerts:
        return tr("SSH & certs");
    case Category::EnvBundles:
        return tr("Env bundles");
    case Category::RecoveryCodes:
        return tr("Recovery codes");
    case Category::Notes:
        return tr("Secure notes");
    case Category::Payments:
        return tr("Payments");
    case Category::Project:
    case Category::App:
        return selection.tag;
    }
    return {};
}

void ProjectVaultWidget::refreshList()
{
    auto effective = m_selection;
    effective.page = Page::List;
    if (effective.category == Category::All && m_filter != Category::All) {
        effective.category = m_filter;
    }
    const bool noPayments = effective.category == Category::Payments && itemsFor(m_records, effective, {}).isEmpty();
    m_inspector->setEmptyText(noPayments ? tr("No payment items yet.\nUse New secret to add a card, bank account or wallet.")
                                         : tr("Select an item"));
    // setItems() reports the resulting selection through recordSelected, which masks and shows it.
    m_list->setItems(titleFor(m_selection), m_records, itemsFor(m_records, effective, m_list->query()));
}

int ProjectVaultWidget::selectedRecord() const
{
    if (m_selectedId.isNull()) {
        return -1;
    }
    for (qsizetype i = 0; i < m_records.size(); ++i) {
        if (m_records[i].id == m_selectedId) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

void ProjectVaultWidget::showSelected()
{
    maskSecret();
    const auto index = selectedRecord();
    if (index < 0) {
        m_inspector->showEmpty();
        return;
    }
    const auto& record = m_records[index];
    m_inspector->showRecord(record, currentFindings());
    const auto kind = linkKind(record);
    QVector<InspectorPane::LinkedRecord> links;
    for (const auto& other : std::as_const(m_records)) {
        if (record.isAccount) {
            if (const auto linked = linkKind(other); linked && other.linkedId == record.id) {
                links.append({other.id, other.name, *linked});
            }
        } else if (kind && other.isAccount && other.id == record.linkedId) {
            links.append({other.id, other.name});
        }
    }
    if (record.isAccount || kind) {
        m_inspector->setLinks(record.isAccount, links, !m_sample);
    }
    animateReveal(m_inspector, 100);
}

void ProjectVaultWidget::maskSecret(bool clearClipboard)
{
    ++m_maskCount;
    m_expiry->stop();
    m_access.invalidate();
    if (clearClipboard) {
        revokeClipboard();
    }
    m_revealed = false;
    closePayment();
    if (m_otpTimer) {
        m_otpTimer->stop();
    }
    for (auto& code : m_otpCodes) {
        code.code.fill(QChar());
    }
    m_otpCodes.clear();
    if (!m_inspector) {
        return;
    }
    // The inspector's value label holds the only reference to a revealed value (see revealPayload),
    // so mask() overwrites that buffer in place rather than just releasing it.
    m_inspector->mask();
    const auto index = selectedRecord();
    const auto* record = index >= 0 && index < m_records.size() ? &m_records[index] : nullptr;
    m_inspector->setStatus(m_sample                    ? tr("Reveal and copy each require sample approval.")
                           : !record                   ? tr("Store a value or import a credential file.")
                           : isPayment(*record) && !record->hasPayload
                               ? tr("No payment details are stored yet. Choose Edit to add them.")
                           : isPayment(*record)
                               ? (record->payloadShared
                                      ? tr("The catalog password opens every field for 60 seconds. Changes ask for it again.")
                                      : tr("This item's own password opens every field for 60 seconds. Changes ask for it again."))
                           : record->payloadShared    ? tr("Each reveal, copy, or change asks for the catalog password.")
                           : record->hasPayload        ? tr("Each reveal, copy, or change asks for this credential's own password.")
                           : record->protection == tr("Independent vault")
                               ? tr("Store a value or import a file. It gets its own password (Independent vault).")
                               : tr("Store a value or import a file. It opens with the catalog password (Standard)."));
}

void ProjectVaultWidget::refreshOtpCode()
{
    const auto now = QDateTime::currentSecsSinceEpoch();
    for (const auto& code : m_otpCodes) {
        if (now >= code.validFrom && now < code.validUntil) {
            const auto half = code.code.size() / 2;
            m_inspector->setOtpText(tr("Code  %1 %2    %n s left", nullptr, static_cast<int>(code.validUntil - now))
                         .arg(code.code.left(half), code.code.mid(half)));
            return;
        }
    }
    maskSecret(false);
}

std::optional<QString> ProjectVaultWidget::readTextValue(CatalogRecord record, const QSharedPointer<CompositeKey>& key) const
{
    if (record.payloadShared) {
        return readSharedPassword(m_payloadDirectory, m_store->sharedVault(), payloadForRecord(record).entryId, key);
    }
    return readPayloadPassword(m_payloadDirectory, payloadForRecord(record), key, record.payloadDigest);
}

bool ProjectVaultWidget::stillApproved(quint64 masks, const QUuid& id) const
{
    const auto index = selectedRecord();
    return masks == m_maskCount && index >= 0 && m_records[index].id == id && m_store->isOpen();
}

void ProjectVaultWidget::reportInterrupted(const QUuid& id)
{
    const auto index = selectedRecord();
    if (m_store->isOpen() && index >= 0 && m_records[index].id == id) {
        m_inspector->setStatus(tr("The action was interrupted. Try again."));
    }
}

void ProjectVaultWidget::reportSaveProblem(const QString& text)
{
    m_saveProblem = text;
    m_inspector->setStatus(text);
}

void ProjectVaultWidget::revokeClipboard()
{
    m_clipExpiry->stop();
    if (QApplication::platformName() == QStringLiteral("windows") && !m_clipboard.revoke(winId())) {
        m_clipExpiry->start(150);
    }
}

void ProjectVaultWidget::closeEvent(QCloseEvent* event)
{
    const bool background = m_tray && !m_quitting;
    if (background) {
        lock();
    }
    if (m_inspector) {
        maskSecret(false);
    }
    if (QApplication::platformName() == QStringLiteral("windows") && !m_clipboard.revoke(winId())) {
        event->ignore();
        QTimer::singleShot(150, this, &QWidget::close);
        return;
    }
    if (background) {
        event->ignore();
        hide();
        return;
    }
    QMainWindow::closeEvent(event);
    if (m_tray) {
        m_exit();
    }
}

bool ProjectVaultWidget::eventFilter(QObject* object, QEvent* event)
{
    if (m_idle->isActive() && (event->type() == QEvent::KeyPress || event->type() == QEvent::MouseButtonPress
                              || event->type() == QEvent::Wheel || event->type() == QEvent::TouchBegin)) {
        m_idle->start();
    }
    // Windows ends the application, such as when signing out: closing is meant, not hiding.
    if (object == qApp && event->type() == QEvent::Quit) {
        m_quitting = true;
    }
    // A shown master key never leaves the field: no copy or cut (drag and the menu are off too).
    if (event->type() == QEvent::KeyPress && (object == m_password || object == m_confirm)
        && static_cast<QLineEdit*>(object)->echoMode() == QLineEdit::Normal) {
        const auto* key = static_cast<QKeyEvent*>(event);
        if (key->matches(QKeySequence::Copy) || key->matches(QKeySequence::Cut)) {
            return true;
        }
    }
    return QMainWindow::eventFilter(object, event);
}

void ProjectVaultWidget::changeEvent(QEvent* event)
{
    QMainWindow::changeEvent(event);
    if (event->type() == QEvent::WindowStateChange && isMinimized() && m_inspector) {
        maskSecret();
        if (m_generatorPage) {
            m_generatorPage->clear();
        }
    }
}

void ProjectVaultWidget::revealPayload()
{
    const auto index = selectedRecord();
    if (m_revealed) {
        maskSecret();
        return;
    }
    if (index < 0 || !m_store->isOpen() || !m_records[index].hasPayload) {
        return;
    }
    const auto record = m_records[index];
    const auto key = approvePayload(record, SecretAction::Reveal, tr("Reveal credential"));
    const auto masks = m_maskCount;
    if (!key) {
        return;
    }
    auto value = readTextValue(m_records[selectedRecord()], key);
    if (!stillApproved(masks, record.id)) {
        if (value) {
            value->fill(QChar());
        }
        reportInterrupted(record.id);
        return;
    }
    if (!value) {
        m_inspector->setStatus(record.payloadShared
                              ? tr("Could not open the value from the shared vault, or the shared vault does not match the catalog.")
                              : tr("Could not open the value. Check its password and confirm its KDBX file is present."));
        return;
    }
    m_revealed = true;
    // For a stored website OTP seed, precompute only the codes needed for the 15-second window so
    // the seed itself is not kept for refreshing. Codes are display-only and never persisted.
    const bool otp = record.type == TypeName::OtpSeed;
    if (otp) {
        m_otpCodes = Authenticator::websiteCodes(*value, QDateTime::currentSecsSinceEpoch(), 15);
        if (!m_otpCodes.isEmpty()) {
            refreshOtpCode();
            m_otpTimer->start();
        }
    }
    // Hand the buffer to the label and drop our reference without detaching: fill() here would
    // copy the plaintext and wipe only the copy. maskSecret() wipes the label's buffer in place.
    // Residual: Qt's text layout makes transient copies while painting that are freed unwiped.
    m_inspector->setRevealed(*value);
    value.reset();
    m_inspector->setStatus(!otp                    ? tr("Value visible for 15 seconds.")
                      : m_otpCodes.isEmpty() ? tr("Seed visible for 15 seconds. It is not a usable TOTP seed, so no code is shown.")
                                             : tr("Current code and seed visible for 15 seconds."));
    m_expiry->start(15000);
    m_inspector->startCountdown(15000);
}

void ProjectVaultWidget::showPreviousPasswords()
{
    const auto index = selectedRecord();
    if (m_sample || index < 0 || !m_store->isOpen() || !m_records[index].isAccount || !m_records[index].hasPayload
        || m_records[index].payloadFile) {
        return;
    }
    const auto id = m_records[index].id;
    const auto key = approvePayload(CatalogRecord(m_records[index]), SecretAction::Reveal, tr("Show previous passwords"));
    const auto masks = m_maskCount;
    if (!key) {
        return;
    }
    // Read again: the approval may have recorded the file's digest.
    const auto record = m_records[selectedRecord()];
    auto previous = record.payloadShared
                        ? readSharedPrevious(m_payloadDirectory, m_store->sharedVault(), payloadForRecord(record).entryId, key)
                        : readPayloadPrevious(m_payloadDirectory, payloadForRecord(record), key, record.payloadDigest);
    const auto wipe = [&previous] {
        if (previous) {
            for (auto& item : *previous) {
                item.value.fill(QChar());
            }
            previous->clear();
        }
    };
    const auto wipeAtEnd = qScopeGuard(wipe);
    if (!stillApproved(masks, id)) {
        reportInterrupted(id);
        return;
    }
    if (!previous || previous->isEmpty()) {
        m_inspector->setStatus(previous ? tr("No previous passwords are stored yet.")
                                        : tr("Could not open the previous passwords."));
        return;
    }

    QDialog dialog(this);
    dialog.setWindowTitle(tr("Previous passwords"));
    auto* layout = new QVBoxLayout(&dialog);
    layout->addWidget(label(record.name));
    layout->addWidget(label(tr("Restoring one changes the password stored here, not the one at the website. The current "
                               "password is then kept in this list."),
                            QStringLiteral("muted")));
    struct Row
    {
        QLabel* value;
        QPushButton* show;
    };
    QVector<Row> rows;
    // The labels only share the texts in `previous`, which wipe() overwrites once no label holds one.
    const auto hideAll = [&rows] {
        for (const auto& row : std::as_const(rows)) {
            row.value->setText(QString(8, QChar(0x2022)));
            row.show->setText(tr("Show"));
        }
    };
    auto* expiry = new QTimer(&dialog);
    expiry->setObjectName(QStringLiteral("previousExpiry"));
    expiry->setSingleShot(true);
    connect(expiry, &QTimer::timeout, &dialog, hideAll);
    connect(qApp, &QApplication::applicationStateChanged, &dialog, [expiry, hideAll](Qt::ApplicationState state) {
        if (state != Qt::ApplicationActive) {
            expiry->stop();
            hideAll();
        }
    });
    qsizetype chosen = -1;
    auto* list = new QWidget();
    auto* listLayout = new QVBoxLayout(list);
    listLayout->setContentsMargins(0, 0, 0, 0);
    for (qsizetype i = 0; i < previous->size(); ++i) {
        const auto day = QDate::fromString(previous->at(i).until, Qt::ISODate);
        const auto date = day.isValid() ? QLocale::c().toString(day, QStringLiteral("MMM d, yyyy")) : tr("unknown date");
        auto* row = new QHBoxLayout();
        auto* texts = new QVBoxLayout();
        texts->addWidget(label(tr("Replaced %1").arg(date), QStringLiteral("muted")));
        auto* value = label({}, QStringLiteral("mono"));
        value->setAccessibleName(tr("Password replaced %1").arg(date));
        texts->addWidget(value);
        row->addLayout(texts, 1);
        auto* show = new QPushButton();
        auto* restore = new QPushButton(tr("Restore"));
        show->setAccessibleDescription(tr("Password replaced %1").arg(date));
        restore->setAccessibleDescription(tr("Password replaced %1").arg(date));
        row->addWidget(show);
        row->addWidget(restore);
        listLayout->addLayout(row);
        rows.append({value, show});
        connect(show, &QPushButton::clicked, &dialog, [&previous, &rows, hideAll, expiry, value, show, i] {
            const bool shown = show->text() == tr("Hide");
            expiry->stop();
            hideAll();
            if (!shown) {
                value->setText(previous->at(i).value);
                show->setText(tr("Hide"));
                expiry->start(15000);
            }
        });
        connect(restore, &QPushButton::clicked, &dialog, [&chosen, &dialog, i] {
            chosen = i;
            dialog.accept();
        });
    }
    hideAll();
    listLayout->addStretch(1);
    auto* scroll = new QScrollArea();
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setWidget(list);
    scroll->setMinimumHeight(std::min(list->sizeHint().height(), 320));
    layout->addWidget(scroll, 1);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    // Also when the vault locks, which rejects the dialog.
    connect(&dialog, &QDialog::finished, &dialog, hideAll);
    prepareDialog(dialog, 480, 680);
    const bool restoring = dialog.exec() == QDialog::Accepted && chosen >= 0;
    if (!restoring) {
        return;
    }
    if (!stillApproved(masks, id)) {
        reportInterrupted(id);
        return;
    }
    RecordDraft draft;
    const auto wipeSecrets = qScopeGuard([&draft] { wipeDraft(draft); });
    draft.value = std::move((*previous)[chosen].value);
    // The others are not needed while the save asks for the password.
    wipe();
    m_inspector->setStatus(storeValues(draft));
}

void ProjectVaultWidget::usePaymentField(const QString& field, SecretAction action)
{
    const bool copy = action == SecretAction::Copy;
    if (!copy && m_inspector->paymentFieldShown(field)) {
        m_inspector->hidePaymentField(field);
        return;
    }
    const auto index = selectedRecord();
    if (index < 0 || !m_store->isOpen() || !m_records[index].hasPayload || !isPayment(m_records[index])
        || (copy && !m_publishOverride && QApplication::platformName() != QStringLiteral("windows"))) {
        return;
    }
    const auto record = m_records[index];
    if (!paymentOpen(record.id)) {
        // approvePayload() masks first, which closes any payment item whose time is over.
        const auto key = approvePayload(record, action, tr("Open payment item"));
        const auto masks = m_maskCount;
        if (!key) {
            return;
        }
        auto text = readTextValue(record, key);
        const bool still = stillApproved(masks, record.id);
        auto data = std::make_unique<PaymentData>();
        const auto read = text && still ? readPayment(record.type, *text, *data) : PaymentRead::Damaged;
        const bool opened = text.has_value();
        if (text) {
            text->fill(QChar());
        }
        if (!still) {
            reportInterrupted(record.id);
            return;
        }
        if (!opened || read != PaymentRead::Ok) {
            m_inspector->setStatus(opened ? paymentReadError(read) : tr("Could not open the stored payment details."));
            return;
        }
        m_payment = std::move(data);
        m_paymentId = record.id;
        // Counted from the approval and never extended by use.
        m_paymentDeadline = QDeadlineTimer(m_paymentWindowMs, Qt::PreciseTimer);
        m_expiry->start(m_paymentWindowMs);
        m_inspector->setPaymentOpen(m_payment->values.keys());
        m_inspector->startCountdown(m_paymentWindowMs);
        m_inspector->setStatus(tr("Open for %1 seconds. Reveal or copy any field.").arg(m_paymentWindowMs / 1000));
    }
    const auto value = m_payment->values.constFind(field);
    if (value == m_payment->values.constEnd()) {
        return;
    }
    if (copy) {
        m_inspector->setStatus(copyProtected(*value) ? tr("Copied for 20 seconds.") : tr("Could not copy the field."));
    } else {
        m_inspector->showPaymentField(field, *value);
    }
}

bool ProjectVaultWidget::paymentOpen(const QUuid& id) const
{
    return m_payment && m_paymentId == id && !m_paymentDeadline.hasExpired() && m_store->isOpen();
}

void ProjectVaultWidget::closePayment()
{
    // The fields overwrite themselves when released.
    m_payment.reset();
    m_paymentId = {};
}

QSharedPointer<CompositeKey>
ProjectVaultWidget::approvePayload(const CatalogRecord& record, SecretAction action, const QString& title)
{
    maskSecret();
    const auto id = record.id.toString().toStdString();
    const auto request = m_access.begin(id, action);
    bool approved = false;
    auto password = promptText(this,
                               title,
                               record.payloadShared ? tr("Catalog password (Standard credential)")
                                                    : tr("This credential's own password"),
                               QLineEdit::Password,
                               {},
                               &approved,
                               440);
    const ScopedWipe wipePassword(password);
    const auto current = selectedRecord();
    if (!approved || password.isEmpty() || current < 0 || m_records[current].id != record.id
        || !m_store->isOpen() || !m_access.consume(request, id, action)) {
        m_access.invalidate();
        return {};
    }
    // Hash the password into the key now so the plaintext is not held during the second prompt,
    // but approve the second factor before the credential's KDBX is decrypted.
    auto key = record.payloadShared ? masterKey(password) : payloadKey(password);
    if (record.payloadShared && !m_store->usesKey(*key)) {
        m_inspector->setStatus(tr("Enter the catalog password. Standard credentials open with it."));
        return {};
    }
    if (action == SecretAction::Reveal || action == SecretAction::Copy || action == SecretAction::Export) {
        const auto row = action == SecretAction::Export ? GatedAction::Export : GatedAction::Reveal;
        const auto stillSelected = [this, recordId = record.id] {
            const auto index = selectedRecord();
            return index >= 0 && m_records[index].id == recordId;
        };
        if (!requireFactors(factorsFor(row), action, id, stillSelected,
                            [this](const QString& text) { m_inspector->setStatus(text); })) {
            return {};
        }
    } else if (!approveAuthenticator(record, action)) {
        return {};
    }
    const auto afterAuth = selectedRecord();
    if (afterAuth != current || afterAuth < 0 || afterAuth >= m_records.size()
        || m_records[afterAuth].id != record.id || !m_store->isOpen()) {
        return {};
    }
    if (record.payloadShared) {
        // The caller's read, export, or staged change opens the shared vault and checks its digest
        // against the catalog, its generation identity, and the record's entry before using it.
        return key;
    }
    QByteArray checksum;
    const auto masks = m_maskCount;
    const bool verified = verifyPayload(m_payloadDirectory, payloadForRecord(record), key, &checksum);
    if (!stillApproved(masks, record.id)) {
        reportInterrupted(record.id);
        return {};
    }
    if (!verified || (!record.payloadDigest.isEmpty() && record.payloadDigest != checksum)) {
        m_inspector->setStatus(tr("Could not unlock the credential file or verify its saved identity."));
        return {};
    }
    if (record.payloadDigest.isEmpty()) {
        auto checked = record;
        checked.payloadDigest = checksum;
        QString error;
        if (!m_store->saveRecord(checked, error)) {
            m_inspector->setStatus(error);
            return {};
        }
        m_records[selectedRecord()] = checked;
    }
    return key;
}

void ProjectVaultWidget::exportPayload()
{
    const auto index = selectedRecord();
    // A stored file, or a text value that was imported from a file.
    if (index < 0 || !m_store->isOpen() || !m_records[index].hasPayload
        || (!m_records[index].payloadFile && m_records[index].originalName.isEmpty())) {
        return;
    }
    const auto record = m_records[index];
    // The save dialog itself asks before an existing file is replaced.
    const auto path = QFileDialog::getSaveFileName(this, tr("Export credential file"), exportFileName(record));
    if (path.isEmpty()) {
        return;
    }
    if (QFileInfo(path).isSymLink()) {
        m_inspector->setStatus(tr("Choose a regular file, not a link, for the exported credential."));
        return;
    }
    const auto key = approvePayload(record, SecretAction::Export, tr("Approve file export"));
    const auto masks = m_maskCount;
    if (!key) {
        return;
    }
    std::optional<QByteArray> bytes;
    // A copy: the app can lock during the read. The approval may have just recorded the digest.
    const auto approved = m_records[selectedRecord()];
    if (record.payloadFile) {
        bytes = record.payloadShared
                    ? readSharedFile(m_payloadDirectory, m_store->sharedVault(), payloadForRecord(record).entryId, key)
                    : readPayloadFile(m_payloadDirectory, payloadForRecord(record), key, approved.payloadDigest);
    } else if (auto text = readTextValue(approved, key)) {
        bytes = text->toUtf8();
        text->fill(QChar());
    }
    if (!stillApproved(masks, record.id)) {
        if (bytes) {
            bytes->fill(0);
        }
        reportInterrupted(record.id);
        return;
    }
    if (!bytes) {
        m_inspector->setStatus(tr("Could not unlock the credential file."));
        return;
    }
    QSaveFile file(path);
    file.setDirectWriteFallback(false);
    const auto written = file.open(QIODevice::WriteOnly) && file.write(*bytes) == bytes->size()
                         && !QFileInfo(path).isSymLink() && file.commit();
    bytes->fill(0);
    m_inspector->setStatus(written ? tr("Credential file exported.") : tr("Could not write the exported credential file."));
    if (written) {
        const QFileInfo exported(path);
        m_toast->showMessage(tr("Exported %1 to %2").arg(exported.fileName(),
                                                         QDir::toNativeSeparators(exported.absolutePath())),
                             exported.absolutePath());
    }
}

void ProjectVaultWidget::importPasswords()
{
    maskSecret();
    const auto title = tr("Import passwords");
    if (m_sample || !m_store->isOpen()) {
        QMessageBox::information(this, title, tr("Unlock your real vault first."));
        return;
    }
    ImportDialog dialog(this, m_records);
    prepareDialog(dialog, 560, 680);
    if (dialog.exec() != QDialog::Accepted || !m_store->isOpen()) {
        return;
    }
    auto items = dialog.takeItems();
    const auto wipeItems = qScopeGuard([&items] { wipeImport(items); });
    bool accepted = false;
    auto password = promptText(this, title, tr("Catalog password (Standard credentials)"), QLineEdit::Password, {},
                               &accepted, 440);
    const ScopedWipe wipePassword(password);
    if (!accepted || !m_store->isOpen()) {
        return;
    }
    // masterKey() wipes the typed text, so the empty check comes first.
    const auto key = password.isEmpty() ? QSharedPointer<CompositeKey>() : masterKey(password);
    if (!key || !m_store->usesKey(*key)) {
        QMessageBox::warning(this, title, tr("Enter the current catalog password. Nothing was imported."));
        return;
    }
    if (!approveSecondFactor("import", SecretAction::Edit, [this] { return m_store->isOpen(); },
                             [this, &title](const QString& text) { QMessageBox::warning(this, title, text); })) {
        return;
    }
    int skipped = dialog.repeated();
    if (!dialog.includeDuplicates()) {
        const auto saved = importSavedDuplicates(*m_store, m_payloadDirectory, key, items);
        if (!m_store->isOpen()) {
            return;
        }
        if (!saved) {
            QMessageBox::warning(this, title, tr("Could not read the shared vault. Nothing was imported."));
            return;
        }
        for (int i = items.size() - 1; i >= 0; --i) {
            if (saved->contains(i)) {
                QVector<ImportItem> known{items.takeAt(i)};
                wipeImport(known);
            }
        }
        skipped += saved->size();
    }
    if (items.isEmpty()) {
        m_toast->showMessage(tr("Nothing new to import."));
    } else {
        QString error;
        if (!commitImport(*m_store, m_payloadDirectory, key, items, error)) {
            QMessageBox::warning(this, title, tr("%1 Nothing was imported.").arg(error));
            return;
        }
        const auto summary = summarizeImport(items);
        m_records = m_store->records();
        clearReuse();
        refreshSidebar();
        navigate(m_selection);
        m_toast->showMessage(tr("Imported. %1").arg(importSummaryText(summary)));
    }
    auto reasons = dialog.leftOut();
    if (skipped > 0) {
        reasons.prepend(tr("Already saved or repeated, skipped: %1.").arg(skipped));
    }
    offerToDeleteImportFile(dialog.sourcePath(), dialog.sourceDigest(), reasons);
}

void ProjectVaultWidget::offerToDeleteImportFile(const QString& path,
                                                 const QByteArray& digest,
                                                 const QStringList& reasons)
{
    if (!reasons.isEmpty()) {
        QMessageBox box(QMessageBox::Information, tr("Exported file kept"),
                        tr("%1 was not offered for deletion, because not everything in it was imported.\n\n"
                           "%2\n\n"
                           "It still holds your passwords in plain text: delete it yourself once you no longer need it.")
                            .arg(QFileInfo(path).fileName(), reasons.join(QLatin1Char('\n'))),
                        QMessageBox::Ok, this);
        box.setTextFormat(Qt::PlainText);
        box.exec();
        return;
    }
    const auto title = tr("Delete the exported file?");
    QMessageBox box(QMessageBox::Warning, title,
                    tr("%1 still holds your passwords in plain text. Deleting it here is permanent. Other copies, "
                       "such as cloud sync, are not affected.")
                        .arg(QFileInfo(path).fileName()),
                    QMessageBox::NoButton, this);
    box.setObjectName(QStringLiteral("deleteImportFile"));
    box.setTextFormat(Qt::PlainText);
    auto* remove = box.addButton(tr("Delete file"), QMessageBox::DestructiveRole);
    auto* keep = box.addButton(tr("Keep file"), QMessageBox::RejectRole);
    box.setDefaultButton(keep);
    box.setEscapeButton(keep);
    box.exec();
    if (box.clickedButton() != remove) {
        return;
    }
    // Only the very file that was read is deleted, not whatever sits at that path now.
    QFile file(path);
    QCryptographicHash hash(QCryptographicHash::Sha256);
    const bool same = !QFileInfo(path).isSymLink() && file.open(QIODevice::ReadOnly) && hash.addData(&file)
                      && hash.result() == digest;
    file.close();
    if (!same || !file.remove()) {
        QMessageBox::warning(this, title, tr("The file could not be deleted or has changed. Delete it yourself."));
    }
}

bool ProjectVaultWidget::publishSecret(const QString& text)
{
    return m_publishOverride ? m_publishOverride(text) : m_clipboard.publish(winId(), text);
}

bool ProjectVaultWidget::copyProtected(const QString& value)
{
#ifdef VAULTWERK_ENABLE_PROTECTED_CLIPBOARD
    if ((!m_publishOverride && QApplication::platformName() != QStringLiteral("windows")) || !publishSecret(value)) {
        return false;
    }
    m_clipExpiry->start(20000);
    return true;
#else
    Q_UNUSED(value)
    return false;
#endif
}

// A freshly generated throwaway value, not a stored secret: no approval, same protected clipboard and 20 s expiry.
void ProjectVaultWidget::copyGenerated(const QString& value)
{
#ifdef VAULTWERK_ENABLE_PROTECTED_CLIPBOARD
    if (!m_publishOverride && QApplication::platformName() != QStringLiteral("windows")) {
        return;
    }
    const auto copied = copyProtected(value);
    m_generatorPage->setStatus(copied ? tr("Copied - clears in 20 s or when you leave this page") : tr("Could not copy the generated value."));
#else
    Q_UNUSED(value)
#endif
}

void ProjectVaultWidget::copyPayload(bool asEnv)
{
#ifdef VAULTWERK_ENABLE_PROTECTED_CLIPBOARD
    const auto index = selectedRecord();
    if (index < 0 || !m_store->isOpen() || !m_records[index].hasPayload || m_records[index].payloadFile
        || (!m_publishOverride && QApplication::platformName() != QStringLiteral("windows"))) {
        return;
    }
    const auto record = m_records[index];
    const bool otpRecord = record.type == TypeName::OtpSeed;
    // An invalid variable name (or an Env file / JSON type) cannot be a `NAME=value` line; a seed copies its code.
    if (asEnv && !otpRecord && !canCopyAsEnv(record.variable, record.type)) {
        m_inspector->setStatus(tr("Copy as .env needs a variable name of letters, digits and underscores."));
        return;
    }
    const auto key = approvePayload(record, SecretAction::Copy, tr("Approve copying credential"));
    const auto masks = m_maskCount;
    if (!key) {
        return;
    }
    auto value = readTextValue(m_records[selectedRecord()], key);
    if (!stillApproved(masks, record.id)) {
        if (value) {
            value->fill(QChar());
        }
        reportInterrupted(record.id);
        return;
    }
    // For a website OTP seed, copy the current one-time code rather than the seed.
    const bool otp = record.type == TypeName::OtpSeed;
    QString code;
    if (value && otp) {
        auto codes = Authenticator::websiteCodes(*value, QDateTime::currentSecsSinceEpoch());
        if (!codes.isEmpty()) {
            code = codes.first().code;
        }
        for (auto& entry : codes) {
            entry.code.fill(QChar());
        }
        value->fill(QChar());
        value.reset();
    }
    // Copy as .env places `VARIABLE=value` (see envLine) through the same approval and clipboard path.
    const bool envLineCopy = asEnv && !otp && value;
    QString line;
    if (envLineCopy) {
        line = envLine(record.variable, *value);
    }
    const auto copied = otp ? !code.isEmpty() && publishSecret(code)
                        : envLineCopy ? publishSecret(line)
                                      : value && publishSecret(*value);
    if (value) {
        value->fill(QChar());
    }
    line.fill(QChar());
    code.fill(QChar());
    if (copied) {
        m_clipExpiry->start(20000);
        m_inspector->startCountdown(20000);
    }
    m_inspector->setStatus(copied ? (otp ? tr("Current code copied for 20 seconds.")
                                         : envLineCopy ? tr("Copied as a .env line for 20 seconds.")
                                                       : tr("Copied for 20 seconds."))
                      : otp  ? tr("Could not unlock the seed or compute a code from it.")
                             : tr("Could not unlock or copy the credential."));
#endif
}

void ProjectVaultWidget::deleteCredential()
{
    const auto index = selectedRecord();
    if (index < 0 || !m_store->isOpen()) {
        return;
    }
    maskSecret();
    const auto record = m_records[index];
    // An account's linked 2FA seeds are deleted with it, so no seed is left behind without its account. One with its
    // own password is kept: deleting it takes that password.
    QVector<CatalogRecord> seeds;
    QStringList seedNames;
    QStringList keptSeeds;
    bool hasCodes = false;
    for (const auto& other : std::as_const(m_records)) {
        const auto kind = other.linkedId == record.id ? linkKind(other) : std::nullopt;
        if (kind == LinkKind::Codes) {
            hasCodes = true;
        } else if (kind == LinkKind::Seed && other.hasPayload && !other.payloadShared) {
            keptSeeds.append(other.name);
        } else if (kind == LinkKind::Seed) {
            seeds.append(other);
            seedNames.append(other.name);
        }
    }
    auto question = tr("Permanently delete the selected credential from this vault? Existing backups are retained.");
    if (!seeds.isEmpty()) {
        question += QLatin1Char(' ')
                    + tr("Its 2FA seed \"%1\" is permanently deleted too. To keep it, cancel and unlink it first.")
                          .arg(seedNames.join(QStringLiteral(", ")));
    }
    if (!keptSeeds.isEmpty()) {
        question += QLatin1Char(' ') + tr("Its 2FA seed \"%1\" has its own password, so it is kept and unlinked.")
                                           .arg(keptSeeds.join(QStringLiteral(", ")));
    }
    // The catalog unlinks whatever is kept when the account is removed.
    if (hasCodes) {
        question += QLatin1Char(' ') + tr("Its recovery codes are kept and unlinked.");
    }
    QMessageBox confirm(QMessageBox::Warning,
                        tr("Delete credential"),
                        question,
                        QMessageBox::Yes | QMessageBox::Cancel,
                        this);
    confirm.setTextFormat(Qt::PlainText);
    confirm.setDefaultButton(QMessageBox::Cancel);
    if (confirm.exec() != QMessageBox::Yes) {
        return;
    }
    QSharedPointer<CompositeKey> sharedKey;
    if (record.hasPayload) {
        const auto key = approvePayload(record, SecretAction::Delete, tr("Approve credential deletion"));
        if (!key) {
            return;
        }
        if (record.payloadShared) {
            sharedKey = key;
        }
    } else {
        const auto id = record.id.toString().toStdString();
        const auto request = m_access.begin(id, SecretAction::Delete);
        bool accepted = false;
        auto password = promptText(this, tr("Approve credential deletion"), tr("Catalog password"),
                                   QLineEdit::Password, {}, &accepted, 440);
        const ScopedWipe wipePassword(password);
        const auto current = selectedRecord();
        if (!accepted || password.isEmpty() || current != index || m_records[current].id != record.id
            || !m_store->isOpen() || !m_access.consume(request, id, SecretAction::Delete)) {
            m_access.invalidate();
            return;
        }
        auto catalogKey = masterKey(password);
        if (!m_store->usesKey(*catalogKey) || !approveAuthenticator(record, SecretAction::Delete)) {
            return;
        }
        sharedKey = catalogKey;
    }
    const bool seedsShared = std::any_of(seeds.cbegin(), seeds.cend(), [](const CatalogRecord& seed) {
        return seed.hasPayload && seed.payloadShared;
    });
    if (seedsShared && !sharedKey) {
        // The account keeps its own vault, but its seed is a Standard entry: that needs the catalog password.
        bool accepted = false;
        auto password = promptText(this, tr("Approve credential deletion"), tr("Catalog password (Standard 2FA seed)"),
                                   QLineEdit::Password, {}, &accepted, 440);
        const ScopedWipe wipePassword(password);
        if (!accepted || password.isEmpty() || !m_store->isOpen()) {
            return;
        }
        auto catalogKey = masterKey(password);
        if (!m_store->usesKey(*catalogKey)) {
            m_inspector->setStatus(tr("Enter the catalog password. The 2FA seed is a Standard credential."));
            return;
        }
        sharedKey = catalogKey;
    }
    if (selectedRecord() != index || index >= m_records.size() || m_records[index].id != record.id || !m_store->isOpen()) {
        return;
    }
    QVector<QUuid> ids{record.id};
    QVector<QUuid> sharedEntries;
    QVector<CatalogRecord> deleted{record};
    deleted += seeds;
    for (const auto& item : deleted) {
        if (item.id != record.id) {
            ids.append(item.id);
        }
        if (item.hasPayload && item.payloadShared) {
            sharedEntries.append(payloadForRecord(item).entryId);
        }
    }
    std::optional<SharedVaultReference> staged;
    if (!sharedEntries.isEmpty()) {
        // Shared vault first: one new generation without these entries. The catalog commit publishes it.
        staged = stageSharedRemovals(m_payloadDirectory, m_store->sharedVault(), sharedEntries, sharedKey);
        if (!staged) {
            m_inspector->setStatus(tr("Could not update the shared vault. The credential was not deleted."));
            return;
        }
    }
    QString error;
    if (!m_store->removeRecords(ids, error, staged ? &*staged : nullptr)) {
        m_inspector->setStatus(error);
        return;
    }
    bool removed = true;
    for (const auto& item : deleted) {
        if (item.hasPayload && !item.payloadShared) {
            removed = QFile::remove(payloadPath(m_payloadDirectory, payloadForRecord(item))) && removed;
        }
    }
    m_records = m_store->records();
    m_selectedId = {};
    clearReuse();
    refreshSidebar();
    navigate(m_selection);
    if (!removed) {
        QMessageBox::warning(this, tr("Credential deleted"), tr("The encrypted file could not be removed from local storage."));
    }
}

QString ProjectVaultWidget::storeValues(RecordDraft& draft)
{
    const ScopedWipe wipeValue(draft.value);
    const ScopedWipe wipeSeed(draft.otpSeed);
    const ScopedWipe wipeCodes(draft.codes);
    const auto index = selectedRecord();
    if (index < 0 || !m_store->isOpen()) {
        return {};
    }
    maskSecret();
    m_saveProblem.clear();
    const auto record = m_records[index];
    const bool hasValue = !draft.value.isEmpty() || !draft.filePath.isEmpty();
    // A new value makes the last reuse check stale, whether or not the store below succeeds.
    clearReuse();
    const bool hasSeed = !draft.otpSeed.isEmpty();
    const bool hasCodes = !draft.codes.isEmpty();
    // Standard tier (and existing shared values) go to the shared vault. Independent-vault records and
    // legacy per-file values keep their own KDBX file and password.
    const bool shared = record.hasPayload ? record.payloadShared : record.protection != tr("Independent vault");
    bool valueSaved = !hasValue;
    if (hasValue && !shared) {
        valueSaved = storeIndependentValue(draft.value, draft.filePath, draft.originalName);
    }
    // The seed and the codes are Standard values: one catalog password prompt covers them and a Standard value.
    QSharedPointer<CompositeKey> key;
    if (selectedRecord() >= 0 && ((hasValue && shared) || (valueSaved && (hasSeed || hasCodes)))) {
        key = approveSharedWrite(m_records[selectedRecord()], hasValue && shared && record.hasPayload);
    }
    if (key && hasValue && shared) {
        auto current = m_records[selectedRecord()];
        if (!draft.originalName.isEmpty()) {
            current.originalName = draft.originalName;
        }
        valueSaved = writeSharedValue(current, draft.value, draft.filePath, key);
    }
    // One failure does not keep the others from being saved.
    const bool seedSaved = !hasSeed || (key && storeLinkedSecret(record, LinkKind::Seed, draft.otpSeed, key));
    const bool codesSaved = !hasCodes || (key && storeLinkedSecret(record, LinkKind::Codes, draft.codes, key));
    refreshSidebar();
    refreshList();
    m_list->selectRecord(record.id);
    showSelected();
    QStringList problems;
    if (!valueSaved) {
        problems.append(record.hasPayload ? tr("The value was not replaced; the previous value is kept.")
                                          : tr("Saved without a value. Edit the item to store one."));
    }
    if (!seedSaved) {
        problems.append(tr("Saved without the 2FA seed. Edit the account to add it."));
    }
    if (!codesSaved) {
        problems.append(tr("Saved without the recovery codes. Edit the account to add them."));
    }
    if (!problems.isEmpty() && !m_saveProblem.isEmpty()) {
        problems.prepend(m_saveProblem);
    }
    return !problems.isEmpty()   ? problems.join(QLatin1Char(' '))
           : hasSeed && hasCodes ? tr("Account, 2FA seed and recovery codes saved.")
           : hasSeed             ? tr("Account and 2FA seed saved.")
           : hasCodes            ? tr("Account and recovery codes saved.")
                                 : tr("Credential value saved.");
}

QSharedPointer<CompositeKey> ProjectVaultWidget::approveSharedWrite(CatalogRecord record, bool replacing)
{
    const auto id = record.id.toString().toStdString();
    const auto request = m_access.begin(id, SecretAction::Edit);
    QDialog dialog(this);
    dialog.setWindowTitle(replacing ? tr("Replace credential value") : tr("Store credential value"));
    auto* form = new QFormLayout(&dialog);
    form->addRow(label(record.name));
    auto* password = new QLineEdit();
    password->setEchoMode(QLineEdit::Password);
    password->setAccessibleName(tr("Catalog password"));
    form->addRow(tr("Catalog password"), password);
    form->addRow(label(tr("Standard: stored in the shared encrypted vault and opened with your catalog password."),
                       QStringLiteral("muted")));
    const auto wipeDialog = qScopeGuard([password] { wipeText(password); });
    auto* error = label({}, QStringLiteral("muted"));
    form->addRow(error);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    form->addRow(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        if (password->text().isEmpty()) {
            error->setText(tr("Enter the catalog password."));
            return;
        }
        dialog.accept();
    });
    prepareDialog(dialog, 520, 680);
    const auto accepted = dialog.exec() == QDialog::Accepted;
    auto text = password->text();
    const ScopedWipe wipeTyped(text);
    wipeText(password);
    const auto current = selectedRecord();
    if (!accepted || current < 0 || m_records[current].id != record.id || !m_store->isOpen()
        || !m_access.consume(request, id, SecretAction::Edit)) {
        m_access.invalidate();
        return {};
    }
    auto key = masterKey(text);
    if (!m_store->usesKey(*key)) {
        reportSaveProblem(tr("Enter the catalog password. Standard credentials are stored with it."));
        return {};
    }
    // Approve the second factor before the shared vault is decrypted.
    if (!approveAuthenticator(record, SecretAction::Edit)) {
        return {};
    }
    const auto afterAuth = selectedRecord();
    if (afterAuth != current || m_records[afterAuth].id != record.id || !m_store->isOpen()) {
        return {};
    }
    return key;
}

bool ProjectVaultWidget::writeSharedValue(CatalogRecord& record, QString& value, const QString& filePath,
                                          const QSharedPointer<CompositeKey>& key)
{
    const ScopedWipe wipeValue(value);
    const bool importFile = !filePath.isEmpty();
    const bool replacing = record.hasPayload;
    if (replacing && record.payloadFile != importFile) {
        reportSaveProblem(record.payloadFile ? tr("This item holds a file. Import a file to replace it.")
                                             : tr("This item holds a text value. Enter a value to replace it."));
        return false;
    }
    const auto entryId = payloadForRecord(record).entryId;
    std::optional<SharedVaultReference> staged;
    if (importFile) {
        constexpr qint64 MaxCredentialFile = 16 * 1024 * 1024;
        QFile input(filePath);
        if (!QFileInfo(filePath).isFile() || !input.open(QIODevice::ReadOnly)
            || input.size() <= 0 || input.size() > MaxCredentialFile) {
            reportSaveProblem(tr("Choose a readable credential file between 1 byte and 16 MiB."));
            return false;
        }
        auto bytes = input.read(MaxCredentialFile + 1);
        if (input.atEnd() && input.error() == QFile::NoError && bytes.size() <= MaxCredentialFile) {
            staged = stageSharedFile(m_payloadDirectory, m_store->sharedVault(), entryId, key, bytes, replacing);
        }
        bytes.fill(0);
    } else {
        if (!valueFitsLimit(value)) {
            reportSaveProblem(tr("Keep the value under 16 MiB."));
            return false;
        }
        staged = stageSharedPassword(m_payloadDirectory, m_store->sharedVault(), entryId, key, value, replacing,
                                     record.isAccount);
        value.fill(QChar());
    }
    if (!staged) {
        reportSaveProblem(tr("Could not save to the shared vault. The previous version was retained."));
        return false;
    }
    auto saved = record;
    saved.hasPayload = true;
    saved.payloadShared = true;
    saved.payloadFile = importFile;
    saved.payloadDigest.clear();
    markRotated(saved, QDate::currentDate());
    QString saveError;
    // Catalog second: it publishes the staged shared generation, or discards it on failure.
    if (!m_store->saveRecord(saved, saveError, &*staged)) {
        reportSaveProblem(tr("%1 The previous version was retained; retry the action.").arg(saveError));
        return false;
    }
    record = saved;
    m_records = m_store->records();
    return true;
}

bool ProjectVaultWidget::storeLinkedSecret(const CatalogRecord& account, LinkKind kind, QString& secret,
                                           const QSharedPointer<CompositeKey>& key)
{
    const ScopedWipe wipeSecret(secret);
    // A login has one 2FA seed, so a new key replaces it; new recovery codes are always a new record.
    const auto linked = std::find_if(m_records.cbegin(), m_records.cend(), [&](const CatalogRecord& record) {
        return kind == LinkKind::Seed && linkKind(record) == kind && record.linkedId == account.id;
    });
    CatalogRecord record;
    bool created = false;
    if (linked != m_records.cend()) {
        record = *linked;
        if (seedValueLocked(record)) {
            reportSaveProblem(tr("The linked 2FA seed uses its own password. Edit it from its own item."));
            return false;
        }
    } else {
        record.name = linkedName(kind, account);
        record.type = kind == LinkKind::Seed ? TypeName::OtpSeed : TypeName::RecoveryCodes;
        record.protection = tr("Standard");
        record.linkedId = account.id;
        record.consoleUrl = account.consoleUrl;
        if (kind == LinkKind::Codes) {
            record.username = account.username;
            record.service = account.service.isEmpty() ? account.name : account.service;
        }
        QString error;
        // Metadata first: the shared entry is keyed by the record's id.
        if (!m_store->saveRecord(record, error)) {
            reportSaveProblem(error);
            return false;
        }
        m_records = m_store->records();
        created = true;
    }
    if (writeSharedValue(record, secret, {}, key)) {
        return true;
    }
    if (created) {
        // Do not leave an empty record behind: it would look like 2FA or codes without a value.
        QString error;
        if (m_store->removeRecord(record.id, error)) {
            m_records = m_store->records();
        }
    }
    return false;
}

// What a payment item is about to become: its new metadata, and the changes to merge into its stored fields.
struct ProjectVaultWidget::PaymentWrite
{
    const CatalogRecord& record;
    const PaymentChange& change;
    // Something masked while the stored fields were read, so nothing was written.
    bool interrupted = false;
    // An earlier save was linked instead, without `record` and `change`.
    bool recovered = false;
};

QString ProjectVaultWidget::storePayment(CatalogRecord record, const PaymentChange& change)
{
    maskSecret();
    clearReuse();
    m_saveProblem.clear();
    const bool shared = record.hasPayload ? record.payloadShared : record.protection != tr("Independent vault");
    PaymentWrite payment{record, change};
    bool saved = false;
    if (!shared) {
        QString none;
        saved = storeIndependentValue(none, {}, {}, &payment);
    } else if (const auto key = approveSharedWrite(record, record.hasPayload)) {
        const auto masks = m_maskCount;
        auto next = record;
        auto stored = record.hasPayload ? readTextValue(record, key) : std::optional<QString>(QString());
        QString none;
        const ScopedWipe wipeStored(stored ? *stored : none);
        payment.interrupted = !stillApproved(masks, record.id);
        if (!stored && !payment.interrupted) {
            reportSaveProblem(tr("Could not read the stored payment details."));
        } else if (!payment.interrupted) {
            QString value;
            const ScopedWipe wipeValue(value);
            saved = mergePayment(next, *stored, change, value, m_saveProblem) && writeSharedValue(next, value, {}, key);
        }
    }
    if (payment.interrupted) {
        // The typed changes are gone, and the item page may be out of sight: never drop them without a word.
        QMessageBox box(QMessageBox::Warning, tr("Payment details not saved"),
                        tr("Vaultwerk was locked or left, or something else was opened in it, while the payment details "
                           "were being saved. What you typed was not saved. Edit the item to enter it again."),
                        QMessageBox::Ok, this);
        box.setObjectName(QStringLiteral("paymentInterrupted"));
        box.setTextFormat(Qt::PlainText);
        box.exec();
        m_saveProblem = tr("The save was interrupted.");
    }
    refreshSidebar();
    refreshList();
    m_list->selectRecord(record.id);
    showSelected();
    if (saved) {
        return payment.recovered ? tr("An earlier save was recovered. Edit again to apply your changes.")
                                 : tr("Payment details saved.");
    }
    const auto kept = record.hasPayload ? tr("Nothing was changed; the previous details are kept.")
                                        : tr("Saved without its payment details. Edit the item to add them.");
    return m_saveProblem.isEmpty() ? kept : m_saveProblem + QLatin1Char(' ') + kept;
}

bool ProjectVaultWidget::storeIndependentValue(QString& value, const QString& filePath, const QString& originalName,
                                               PaymentWrite* payment)
{
    const ScopedWipe wipeValue(value);
    const auto index = selectedRecord();
    if (index < 0 || !m_store->isOpen()) {
        return false;
    }
    auto record = payment ? payment->record : m_records[index];
    const bool importFile = !filePath.isEmpty();
    const auto previousReference = payloadForRecord(record);
    const auto reference = record.hasPayload
                               ? payloadForRecord(QUuid::createUuidV5(previousReference.vaultId, QByteArrayLiteral("replacement")))
                               : previousReference;
    const QFileInfo file(payloadPath(m_payloadDirectory, reference));
    const bool recover = file.exists();
    if (payment && recover) {
        // The new metadata describes the typed fields, which recovering does not save.
        record = m_records[index];
        payment->recovered = true;
    }
    if (record.hasPayload && !QFileInfo(payloadPath(m_payloadDirectory, previousReference)).isFile()) {
        reportSaveProblem(tr("The credential file is missing. Restore its KDBX file before replacing the value."));
        return false;
    }
    if (record.hasPayload && !recover && record.payloadFile != importFile) {
        reportSaveProblem(record.payloadFile ? tr("This item holds a file. Import a file to replace it.")
                                             : tr("This item holds a text value. Enter a value to replace it."));
        return false;
    }
    const auto id = record.id.toString().toStdString();
    const auto request = m_access.begin(id, SecretAction::Edit);
    QDialog dialog(this);
    dialog.setWindowTitle(recover ? tr("Recover stored value")
                                  : record.hasPayload ? tr("Replace credential value") : tr("Store credential value"));
    auto* form = new QFormLayout(&dialog);
    form->addRow(label(record.name));
    auto* password = new QLineEdit();
    password->setEchoMode(QLineEdit::Password);
    form->addRow(tr("Credential's own password"), password);
    auto* confirm = new QLineEdit(&dialog);
    confirm->setEchoMode(QLineEdit::Password);
    QLabel* generatedPassword = nullptr;
    if (!record.hasPayload && !recover) {
        form->addRow(tr("Confirm password"), confirm);
        form->addRow(label(tr("Independent vault: choose a password for this credential only. It must differ from the "
                              "catalog password, and you will need it for every reveal, copy, or change."),
                           QStringLiteral("muted")));
        generatedPassword = label({}, QStringLiteral("mono"));
        generatedPassword->setTextInteractionFlags(Qt::TextSelectableByMouse);
        generatedPassword->hide();
        form->addRow(generatedPassword);
        auto* generate = new QPushButton(tr("Generate credential password"));
        form->addRow(generate);
        connect(generate, &QPushButton::clicked, &dialog, [password, confirm, generatedPassword, &dialog] {
            PasswordGenerator generator;
            generator.setLength(32);
            const auto generated = generator.generatePassword();
            password->setText(generated);
            confirm->setText(generated);
            wipeText(generatedPassword, tr("Save independently: %1").arg(generated));
            generatedPassword->show();
            dialog.adjustSize();
        });
        generate->click();
    } else {
        confirm->hide();
    }
    // Runs before the dialog is destroyed, on every return path including cancel.
    const auto wipeDialog = qScopeGuard([password, confirm, generatedPassword] {
        wipeText(password);
        wipeText(confirm);
        wipeText(generatedPassword);
    });
    if (recover) {
        form->addRow(label(tr("A value saved earlier was not linked. Unlock it to finish linking it; save again "
                              "afterwards to replace it."),
                           QStringLiteral("muted")));
    } else if (importFile) {
        form->addRow(label(QFileInfo(filePath).fileName(), QStringLiteral("muted")));
    }
    auto* error = label({}, QStringLiteral("muted"));
    form->addRow(error);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    form->addRow(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        if (password->text().trimmed().isEmpty() || (!record.hasPayload && !recover && password->text() != confirm->text())) {
            error->setText(tr("Enter this credential's own password and confirm it."));
            return;
        }
        dialog.accept();
    });
    prepareDialog(dialog, 520, 680);
    const auto accepted = dialog.exec() == QDialog::Accepted;
    auto text = password->text();
    const ScopedWipe wipeTyped(text);
    wipeText(password);
    wipeText(confirm);
    wipeText(generatedPassword);
    const auto current = selectedRecord();
    if (!accepted || current < 0 || m_records[current].id != record.id || !m_store->isOpen()
        || !m_access.consume(request, id, SecretAction::Edit)) {
        m_access.invalidate();
        return false;
    }
    const bool isCatalogPassword = m_store->usesKey(*m_store->keyFor(text));
    const auto key = payloadKey(text);
    if (!record.hasPayload && !recover && isCatalogPassword) {
        reportSaveProblem(tr("Use a credential password different from the catalog password."));
        return false;
    }
    // Approve the second factor before the current credential KDBX is decrypted.
    if (!approveAuthenticator(record, SecretAction::Edit)) {
        return false;
    }
    const auto masks = m_maskCount;
    if (record.hasPayload) {
        QByteArray checksum;
        if (!verifyPayload(m_payloadDirectory, previousReference, key, &checksum)
            || (!record.payloadDigest.isEmpty() && record.payloadDigest != checksum)) {
            reportSaveProblem(tr("Could not unlock or verify the current credential file."));
            return false;
        }
    }
    if (payment) {
        // A recovered value is the one an earlier save left behind: take its last four, and change nothing in it.
        std::optional<QString> stored = QString();
        if (recover) {
            stored = readPayloadPassword(m_payloadDirectory, reference, key);
        } else if (record.hasPayload) {
            stored = readTextValue(record, key);
        }
        QString nothing;
        const ScopedWipe wipeStored(stored ? *stored : nothing);
        payment->interrupted = !stillApproved(masks, record.id);
        if (payment->interrupted) {
            return false;
        }
        if (!stored) {
            reportSaveProblem(tr("Could not read the stored payment details. Check the item's own password."));
            return false;
        }
        const PaymentChange none;
        if (!mergePayment(record, *stored, recover ? none : payment->change, value, m_saveProblem)) {
            return false;
        }
    }
    bool saved = false;
    if (recover) {
        const auto isFile = payloadIsFile(m_payloadDirectory, reference, key);
        saved = isFile.has_value();
        record.payloadFile = isFile.value_or(false);
    } else if (importFile) {
        constexpr qint64 MaxCredentialFile = 16 * 1024 * 1024;
        QFile input(filePath);
        if (!QFileInfo(filePath).isFile() || !input.open(QIODevice::ReadOnly)
            || input.size() <= 0 || input.size() > MaxCredentialFile) {
            reportSaveProblem(tr("Choose a readable credential file between 1 byte and 16 MiB."));
            return false;
        }
        auto bytes = input.read(MaxCredentialFile + 1);
        saved = input.atEnd() && input.error() == QFile::NoError && bytes.size() <= MaxCredentialFile
                && writePayloadFile(m_payloadDirectory, reference, key, bytes, false);
        bytes.fill(0);
        record.payloadFile = true;
    } else {
        if (!valueFitsLimit(value)) {
            reportSaveProblem(tr("Keep the value under 16 MiB."));
            return false;
        }
        saved = writePayloadPassword(m_payloadDirectory, reference, key, value, false, record.isAccount,
                                     record.hasPayload ? previousReference : PayloadReference());
        value.fill(QChar());
    }
    if (!saved || !verifyPayload(m_payloadDirectory, reference, key, &record.payloadDigest)) {
        reportSaveProblem(tr("Could not save or open the credential file. Check its password and try again."));
        return false;
    }
    const bool replacing = record.hasPayload;
    record.hasPayload = true;
    record.payloadId = reference.vaultId;
    if (!originalName.isEmpty()) {
        record.originalName = originalName;
    }
    markRotated(record, QDate::currentDate());
    QString saveError;
    if (!m_store->saveRecord(record, saveError)) {
        reportSaveProblem(tr("%1 Retry the action to finish linking the staged credential.").arg(saveError));
        return false;
    }
    m_records = m_store->records();
    if (replacing) {
        QFile::remove(payloadPath(m_payloadDirectory, previousReference));
    }
    return true;
}

void ProjectVaultWidget::requestSampleAction(bool reveal, const QString& field)
{
    if (!m_sample) {
        return;
    }
    if (reveal && (field.isEmpty() ? m_revealed : m_inspector->paymentFieldShown(field))) {
        maskSecret();
        return;
    }
    const auto index = selectedRecord();
    if (index < 0) {
        return;
    }
    maskSecret();
    QMessageBox prompt(QMessageBox::Question,
                       reveal ? tr("Reveal credential") : tr("Copy credential"),
                       tr("Approve this sample action for %1?").arg(m_records[index].name),
                       QMessageBox::Yes | QMessageBox::Cancel,
                       this);
    prompt.setTextFormat(Qt::PlainText);
    prompt.button(QMessageBox::Yes)->setText(tr("Approve sample action"));
    prompt.setDefaultButton(QMessageBox::Cancel);
    if (prompt.exec() != QMessageBox::Yes || selectedRecord() != index || m_pages->currentWidget() != m_workspace) {
        return;
    }
    if (reveal) {
        const auto value = tr("sample-value-%1").arg(index + 1);
        if (field.isEmpty()) {
            m_revealed = true;
            m_inspector->setRevealed(value);
        } else {
            m_inspector->showPaymentField(field, value);
        }
        m_inspector->setStatus(tr("Sample value visible for 15 seconds."));
        m_expiry->start(15000);
        m_inspector->startCountdown(15000);
    } else {
        m_inspector->setStatus(tr("Copy simulated. Clipboard untouched."));
        m_expiry->start(5000);
        m_inspector->startCountdown(5000);
    }
}

void ProjectVaultWidget::editMetadata(bool add, const QString& focusField, const QUuid& linkItem)
{
    maskSecret();
    const auto index = selectedRecord();
    if (!add && index < 0) {
        return;
    }
    const std::optional<CatalogRecord> existing = add ? std::nullopt : std::optional<CatalogRecord>(m_records[index]);
    const auto counts = countRecords(m_records);
    const auto context = linkItem.isNull() ? m_selection : NavSelection{Page::List, Category::Logins, {}};
    auto draft = editRecord(this, existing ? &*existing : nullptr, context,
                            counts.projects.keys(), counts.apps.keys(), environmentChoices(), m_sample, focusField,
                            m_records, linkItem);
    if (!draft) {
        return;
    }
    const auto wipeSecrets = qScopeGuard([&draft] { wipeDraft(*draft); });
    if (!m_sample && existing && existing->hasPayload && !draft->payment.isEmpty()) {
        // The new metadata (such as the expiry of a renewed card) waits for the fields it describes.
        if (const auto current = selectedRecord();
            m_store->isOpen() && current >= 0 && m_records[current].id == draft->record.id) {
            m_inspector->setStatus(storePayment(draft->record, draft->payment));
        }
        return;
    }
    QVector<CatalogRecord> saved{draft->record};
    if (!existing || existing->linkedId != draft->record.linkedId || existing->type != draft->record.type) {
        saved += displacedSeeds(draft->record);
    }
    QString linkProblem;
    if (m_sample) {
        for (auto& record : saved) {
            const auto current = std::find_if(m_records.begin(), m_records.end(),
                                              [&record](const CatalogRecord& other) { return other.id == record.id; });
            if (record.id.isNull()) {
                record.id = QUuid::createUuid();
                m_records.append(record);
            } else if (current != m_records.end()) {
                *current = record;
            }
        }
    } else {
        // The dialog is modal: only a lock can intervene, and it closes the catalog.
        if (!m_store->isOpen() || (!add && selectedRecord() < 0)) {
            return;
        }
        QString error;
        if (!m_store->saveRecords(saved, error)) {
            m_inspector->setStatus(error);
            return;
        }
        m_records = m_store->records();
        // A saved record can change which accounts the last audit compared.
        clearReuse();
        QVector<QUuid> items;
        for (const auto& item : {draft->seedToLink, draft->codesToLink}) {
            if (!item.isNull()) {
                items.append(item);
            }
        }
        if (!items.isEmpty() && !saveLinks(items, saved.first().id, error)) {
            linkProblem = tr("The login was saved, but the chosen items were not linked. %1").arg(error);
        }
    }
    const auto record = saved.first();
    refreshSidebar();
    navigate(m_selection);
    m_list->selectRecord(record.id);
    if (m_list->currentRecord() != record.id) {
        // The edit moved the record out of the current entry: show it under All items.
        navigate(NavSelection{});
        m_list->selectRecord(record.id);
    }
    if (m_sample) {
        return;
    }
    QString status;
    const bool hasValues = !draft->value.isEmpty() || !draft->filePath.isEmpty() || !draft->otpSeed.isEmpty()
                           || !draft->codes.isEmpty();
    if (const auto current = selectedRecord(); hasValues && current >= 0 && m_records[current].id == record.id) {
        status = storeValues(*draft);
    } else if (!draft->payment.isEmpty() && current >= 0 && m_records[current].id == record.id) {
        status = storePayment(m_records[current], draft->payment);
    }
    if (!linkProblem.isEmpty()) {
        status = status.isEmpty() ? linkProblem : linkProblem + QLatin1Char(' ') + status;
    }
    if (!status.isEmpty()) {
        m_inspector->setStatus(status);
    }
}

bool ProjectVaultWidget::offerCreate(const QString& title, const QString& text, const QString& action)
{
    QMessageBox box(QMessageBox::Information, title, text, QMessageBox::Cancel, this);
    box.setTextFormat(Qt::PlainText);
    auto* create = box.addButton(action, QMessageBox::AcceptRole);
    box.setDefaultButton(create);
    box.exec();
    return box.clickedButton() == create && m_store->isOpen();
}

void ProjectVaultWidget::chooseLinked(LinkKind kind)
{
    maskSecret();
    const auto index = selectedRecord();
    if (index < 0 || !m_store->isOpen() || !m_records[index].isAccount) {
        return;
    }
    const bool seed = kind == LinkKind::Seed;
    const auto title = seed ? tr("Choose 2FA seed") : tr("Choose recovery codes");
    const auto login = m_records[index].id;
    const auto options = unlinkedOptions(m_records, kind);
    if (options.isEmpty()) {
        if (offerCreate(title,
                        seed ? tr("No saved 2FA seed is free to link. Create a new one for this login?")
                             : tr("No saved recovery codes are free to link. Create new ones for this login?"),
                        tr("Create new"))) {
            createLinked(kind);
        }
        return;
    }
    QStringList labels;
    for (const auto& option : options) {
        labels.append(option.label);
    }
    bool accepted = false;
    const auto position = labels.indexOf(
        promptItem(this, title, seed ? tr("2FA seed to link") : tr("Recovery codes to link"), labels, &accepted));
    if (accepted && position >= 0) {
        changeLink(options[position].id, login);
    }
}

void ProjectVaultWidget::createLinked(LinkKind kind)
{
    maskSecret();
    const auto index = selectedRecord();
    if (index < 0 || !m_store->isOpen() || !m_records[index].isAccount) {
        return;
    }
    const bool seed = kind == LinkKind::Seed;
    const auto login = m_records[index];
    QDialog dialog(this);
    dialog.setWindowTitle(seed ? tr("New 2FA seed") : tr("New recovery codes"));
    auto* layout = new QVBoxLayout(&dialog);
    layout->setSpacing(10);
    layout->addWidget(label(login.username.isEmpty() ? tr("For %1").arg(login.name)
                                                     : tr("For %1 (%2)").arg(login.name, login.username)));
    auto* key = new QLineEdit();
    key->setEchoMode(QLineEdit::Password);
    key->setMaxLength(512);
    key->setAccessibleName(tr("2FA seed"));
    key->setPlaceholderText(tr("The site's authenticator setup key"));
    auto* codes = new QPlainTextEdit();
    codes->setAccessibleName(tr("New recovery codes"));
    codes->setUndoRedoEnabled(false);
    codes->setTabChangesFocus(true);
    codes->setMinimumHeight(140);
    codes->setPlaceholderText(tr("Paste or type the codes, one per line."));
    layout->addWidget(key);
    layout->addWidget(codes);
    key->setVisible(seed);
    codes->setVisible(!seed);
    layout->addWidget(label(tr("Stored in the shared encrypted vault and linked to this login."), QStringLiteral("muted")));
    auto* error = label({}, QStringLiteral("errorText"));
    error->hide();
    layout->addWidget(error);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    layout->addWidget(buttons);
    // Runs before the dialog is destroyed, on every return path including cancel and lock.
    const auto wipeDialog = qScopeGuard([key, codes] {
        wipeText(key);
        codes->clear();
    });
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        auto text = seed ? key->text() : codes->toPlainText();
        const bool blank = std::all_of(text.cbegin(), text.cend(), [](QChar c) { return c.isSpace(); });
        text.fill(QChar());
        if (blank) {
            error->setText(seed ? tr("Enter the authenticator setup key.") : tr("Enter the recovery codes."));
            error->show();
            return;
        }
        dialog.accept();
    });
    prepareDialog(dialog, 480, 680);
    (seed ? static_cast<QWidget*>(key) : codes)->setFocus();
    const bool accepted = dialog.exec() == QDialog::Accepted;
    const auto current = selectedRecord();
    if (!accepted || !m_store->isOpen() || current < 0 || m_records[current].id != login.id) {
        return;
    }
    RecordDraft draft;
    const auto wipeSecrets = qScopeGuard([&draft] { wipeDraft(draft); });
    (seed ? draft.otpSeed : draft.codes) = seed ? key->text() : codes->toPlainText();
    wipeText(key);
    codes->clear();
    m_inspector->setStatus(storeValues(draft));
}

void ProjectVaultWidget::linkToLogin()
{
    maskSecret();
    const auto index = selectedRecord();
    if (index < 0 || !m_store->isOpen() || !linkKind(m_records[index])) {
        return;
    }
    const auto item = m_records[index].id;
    const auto options = loginOptions(m_records);
    if (options.isEmpty()) {
        if (offerCreate(tr("Link to login"), tr("There are no logins yet. Create one and link this item to it?"),
                        tr("Create login"))) {
            editMetadata(true, {}, item);
        }
        return;
    }
    QStringList labels;
    for (const auto& option : options) {
        labels.append(option.label);
    }
    bool accepted = false;
    const auto position =
        labels.indexOf(promptItem(this, tr("Link to login"), tr("Login this item belongs to"), labels, &accepted));
    if (accepted && position >= 0) {
        changeLink(item, options[position].id);
    }
}

QVector<CatalogRecord> ProjectVaultWidget::displacedSeeds(const CatalogRecord& record) const
{
    QVector<CatalogRecord> displaced;
    if (linkKind(record) != LinkKind::Seed || record.linkedId.isNull()) {
        return displaced;
    }
    for (auto other : m_records) {
        if (other.id != record.id && linkKind(other) == LinkKind::Seed && other.linkedId == record.linkedId) {
            other.linkedId = {};
            displaced.append(other);
        }
    }
    return displaced;
}

bool ProjectVaultWidget::saveLinks(const QVector<QUuid>& items, const QUuid& login, QString& error)
{
    QVector<CatalogRecord> changed;
    for (auto record : std::as_const(m_records)) {
        if (items.contains(record.id) && linkKind(record)) {
            record.linkedId = login;
            changed.append(record);
            changed += displacedSeeds(record);
        }
    }
    if (!m_store->saveRecords(changed, error)) {
        return false;
    }
    m_records = m_store->records();
    return true;
}

void ProjectVaultWidget::changeLink(const QUuid& item, const QUuid& login)
{
    maskSecret();
    const auto selected = selectedRecord();
    if (selected < 0 || !m_store->isOpen()) {
        return;
    }
    const auto selectedId = m_records[selected].id;
    // Only a seed that takes another one's place needs a word: that one stays in the vault.
    QStringList displaced;
    for (auto record : std::as_const(m_records)) {
        if (record.id == item) {
            record.linkedId = login;
            for (const auto& seed : displacedSeeds(record)) {
                displaced.append(seed.name);
            }
        }
    }
    QString error;
    if (!saveLinks({item}, login, error)) {
        m_inspector->setStatus(error);
        return;
    }
    clearReuse();
    refreshSidebar();
    navigate(m_selection);
    m_list->selectRecord(selectedId);
    showSelected();
    if (!displaced.isEmpty()) {
        m_inspector->setStatus(tr("Linked. The previous 2FA seed \"%1\" was unlinked, not deleted.")
                                   .arg(displaced.join(QStringLiteral(", "))));
    }
}

void ProjectVaultWidget::lock()
{
    if (m_pages->currentWidget() != m_workspace) {
        return;
    }
    m_idle->stop();
    m_backupSchedule->stop();
    // It names an exported file, so it does not stay over the unlock page.
    m_toast->hide();
    m_pages->setCurrentIndex(0);
    maskSecret();
    rejectDialogs();
    releaseStore();
    m_records.clear();
    m_selectedId = {};
    clearReuse();
    refreshSidebar();
    refreshBrowserSettings();
    m_overviewPage->clear();
    m_auditPage->clear();
    navigate(NavSelection{});
    m_sample = false;
    m_password->setText({});
    m_confirm->setText({});
    setWindowTitle(tr("Vaultwerk"));
    updateUnlockPage();
    animateReveal(m_pages->currentWidget(), 180);
    m_password->setFocus();
}

void ProjectVaultWidget::rejectDialogs()
{
    for (auto* dialog : findChildren<QDialog*>()) {
        // The update dialog shows no vault data, and a download should survive the idle lock.
        if (dialog->isVisible() && dialog->objectName() != QStringLiteral("updateDialog")) {
            dialog->reject();
        }
    }
}
} // namespace ProjectVault
