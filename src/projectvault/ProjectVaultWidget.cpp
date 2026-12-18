/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ProjectVaultWidget.h"
#include "Authenticator.h"
#include "BackupService.h"
#include "CloudBackup.h"
#include "DeviceProtection.h"
#include "Navigation.h"
#include "PayloadStore.h"
#include "VaultIcons.h"
#include "gui/osutils/ScreenLockListener.h"
#include "core/PasswordGenerator.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QAbstractItemView>
#include <QApplication>
#include <QComboBox>
#include <QCheckBox>
#include <QCloseEvent>
#include <QCryptographicHash>
#include <QDate>
#include <QDateEdit>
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
#include <QHeaderView>
#include <QKeySequence>
#include <QLabel>
#include <QInputDialog>
#include <QLineEdit>
#include <QLocale>
#include <QMenu>
#include <QMessageBox>
#include <QMenuBar>
#include <QParallelAnimationGroup>
#include <QPlainTextEdit>
#include <QProgressBar>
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
#include <QSplitter>
#include <QStackedWidget>
#include <QStyle>
#include <QStyleHints>
#include <QTableWidget>
#include <QTabWidget>
#include <QTimer>
#include <QUrl>
#include <QVariantAnimation>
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

QLabel* label(const QString& text, const QString& role = {})
{
    auto* widget = new QLabel(text);
    widget->setTextFormat(Qt::PlainText);
    widget->setObjectName(role);
    widget->setWordWrap(true);
    return widget;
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

QTableWidget* table(const QString& name, const QStringList& headings)
{
    auto* widget = new QTableWidget(0, headings.size());
    widget->setAccessibleName(name);
    widget->setHorizontalHeaderLabels(headings);
    widget->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    widget->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    widget->verticalHeader()->hide();
    widget->verticalHeader()->setDefaultSectionSize(42);
    widget->setSelectionBehavior(QAbstractItemView::SelectRows);
    widget->setSelectionMode(QAbstractItemView::SingleSelection);
    widget->setEditTriggers(QAbstractItemView::NoEditTriggers);
    widget->setAlternatingRowColors(true);
    widget->setShowGrid(false);
    return widget;
}

void appendRow(QTableWidget* widget, int record, const QStringList& fields)
{
    const auto row = widget->rowCount();
    widget->insertRow(row);
    for (qsizetype column = 0; column < fields.size(); ++column) {
        auto* cell = new QTableWidgetItem(fields[column]);
        cell->setToolTip(QStringLiteral("<qt>%1</qt>").arg(fields[column].toHtmlEscaped()));
        cell->setData(Qt::UserRole, record);
        widget->setItem(row, column, cell);
    }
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
    return {
        make(tr("Claude API key"), m_projects[0], m_services[0], m_environments[0], m_types[0],
             QStringLiteral("ANTHROPIC_API_KEY"), tr("Standard"), {}, tr("Nov 18, 2026"), tr("Feb 16, 2027"),
             tr("Production API access for the website."), {}),
        make(tr("ElevenLabs API key"), m_projects[1], m_services[1], m_environments[1], m_types[0],
             QStringLiteral("ELEVENLABS_API_KEY"), tr("Standard"), {}, {}, {}, {}, {}),
        make(tr("VPS sudo login"), m_projects[2], m_services[2], m_environments[0], m_types[1],
             {}, tr("Standard"), {}, {}, {}, {}, tr("Set a rotation date")),
        make(tr("Deploy key"), m_projects[2], m_services[2], m_environments[0], m_types[3],
             QStringLiteral("DEPLOY_SSH_KEY"), tr("Independent vault"), QStringLiteral("Ed25519"),
             tr("Sep 15, 2026"), tr("Dec 14, 2026"), tr("Dedicated production deployment key."), tr("Rotation due Dec 14")),
        make(tr("Claude dev key"), m_projects[1], m_services[0], m_environments[1], m_types[0],
             QStringLiteral("ANTHROPIC_API_KEY"), tr("Standard"), {}, {}, {}, {}, {})};
}

ProjectVaultWidget::ProjectVaultWidget(const QString& catalogPath, const QString& storageRoot)
    : m_store(std::make_unique<CatalogStore>(catalogPath))
    , m_storageRoot(storageRoot.isEmpty() ? QFileInfo(catalogPath).absolutePath() : storageRoot)
    , m_payloadDirectory(QFileInfo(catalogPath).dir().filePath(QStringLiteral("payloads")))
{
    Q_INIT_RESOURCE(vaultwerk_theme);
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
    connect(qApp, &QApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) {
        if (state != Qt::ApplicationActive) {
            maskSecret(false);
        }
    });

    m_pages = new QStackedWidget(this);
    setCentralWidget(m_pages);
    m_pages->addWidget(createUnlockPage());
    m_workspace = createWorkspace();
    m_pages->addWidget(m_workspace);
    auto* settings = menuBar()->addMenu(tr("Settings"));
    settings->addAction(tr("Backup && Restore"), this, &ProjectVaultWidget::backupSettings);
    settings->addAction(tr("Authenticator"), this, &ProjectVaultWidget::configureAuthenticator);
    settings->addSeparator();
    auto* themeAction = settings->addAction(tr("Toggle light / dark theme"), this, &ProjectVaultWidget::toggleTheme);
    themeAction->setShortcut(QKeySequence(QStringLiteral("Ctrl+Shift+T")));
    navigateView(View::Vault);
    updateUnlockPage();
    QSettings uiSettings(QStringLiteral("Vaultwerk"), QStringLiteral("UI"));
    const bool systemDark = QGuiApplication::styleHints()
                            && QGuiApplication::styleHints()->colorScheme() == Qt::ColorScheme::Dark;
    const bool initialDark = uiSettings.contains(QStringLiteral("darkMode"))
                                 ? uiSettings.value(QStringLiteral("darkMode")).toBool()
                                 : systemDark;
    applyTheme(initialDark, false);
    m_password->setFocus();
    qApp->installEventFilter(this);
    if (QApplication::platformName() == QStringLiteral("windows")) {
        auto* screenLock = new ScreenLockListener(this);
        connect(screenLock, &ScreenLockListener::screenLocked, this, &ProjectVaultWidget::lock);
    }

    auto* searchShortcut = new QShortcut(QKeySequence(QStringLiteral("Ctrl+K")), this);
    connect(searchShortcut, &QShortcut::activated, this, [this] {
        if (m_pages->currentWidget() == m_workspace && m_view != View::Audit) {
            m_search->setFocus();
            m_search->selectAll();
        }
    });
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
    if (m_railThemeToggle) {
        m_railThemeToggle->setText(m_sidebarCollapsed ? QString() : nextLabel);
        m_railThemeToggle->setAccessibleName(nextAccessible);
        m_railThemeToggle->setToolTip(nextAccessible);
    }
    refreshSidebarIcons();
    applyTitleBarTheme(this, dark);
    if (persist) {
        QSettings uiSettings(QStringLiteral("Vaultwerk"), QStringLiteral("UI"));
        uiSettings.setValue(QStringLiteral("darkMode"), dark);
    }
}

void ProjectVaultWidget::toggleTheme()
{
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

void ProjectVaultWidget::startCountdown(int durationMs)
{
    if (!m_countdownBar) {
        return;
    }
    if (m_countdownAnim) {
        m_countdownAnim->stop();
        m_countdownAnim->deleteLater();
        m_countdownAnim = nullptr;
    }
    m_countdownBar->setRange(0, 1000);
    m_countdownBar->setValue(1000);
    m_countdownBar->setVisible(true);
    if (!animationsEnabled()) {
        return;
    }
    m_countdownAnim = new QVariantAnimation(this);
    m_countdownAnim->setDuration(durationMs);
    m_countdownAnim->setStartValue(1000);
    m_countdownAnim->setEndValue(0);
    connect(m_countdownAnim, &QVariantAnimation::valueChanged, this, [this](const QVariant& val) {
        if (m_countdownBar) {
            m_countdownBar->setValue(val.toInt());
        }
    });
    connect(m_countdownAnim, &QVariantAnimation::finished, this, [this] {
        if (m_countdownBar) {
            m_countdownBar->setVisible(false);
        }
    });
    m_countdownAnim->start();
}

void ProjectVaultWidget::stopCountdown()
{
    if (m_countdownAnim) {
        m_countdownAnim->stop();
        m_countdownAnim->deleteLater();
        m_countdownAnim = nullptr;
    }
    if (m_countdownBar) {
        m_countdownBar->setVisible(false);
    }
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
    auto* page = new QWidget();
    page->setObjectName(QStringLiteral("unlockPage"));
    auto* layout = new QVBoxLayout(page);
    auto* card = new QWidget();
    card->setObjectName(QStringLiteral("unlockCard"));
    card->setAttribute(Qt::WA_StyledBackground, true);
    card->setFixedWidth(420);
    m_unlockCard = card;
    auto* fields = new QVBoxLayout(card);
    fields->setContentsMargins(30, 28, 30, 28);
    fields->setSpacing(14);
    auto* headerRow = new QHBoxLayout();
    headerRow->setContentsMargins(0, 0, 0, 0);
    headerRow->setSpacing(10);
    auto* logoLabel = new QLabel();
    const QPixmap logoPix(QStringLiteral(":/vaultwerk/vaultwerk-logo.png"));
    logoLabel->setPixmap(logoPix.isNull() ? renderVaultLogo(32, m_darkMode)
                                          : logoPix.scaled(32, 32, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    logoLabel->setFixedSize(32, 32);
    headerRow->addWidget(logoLabel);
    headerRow->addWidget(label(tr("VAULTWERK"), QStringLiteral("brand")));
    headerRow->addStretch(1);
    m_unlockThemeToggle = new QPushButton(tr("Dark mode"));
    m_unlockThemeToggle->setObjectName(QStringLiteral("themeToggle"));
    m_unlockThemeToggle->setAccessibleName(tr("Toggle light or dark theme"));
    headerRow->addWidget(m_unlockThemeToggle);
    fields->addLayout(headerRow);
    m_unlockTitle = label({}, QStringLiteral("heading"));
    fields->addWidget(m_unlockTitle);
    m_password = new QLineEdit();
    m_password->setEchoMode(QLineEdit::Password);
    m_password->setPlaceholderText(tr("Catalog master password"));
    m_password->setAccessibleName(tr("Catalog master password"));
    fields->addWidget(m_password);
    m_confirm = new QLineEdit();
    m_confirm->setEchoMode(QLineEdit::Password);
    m_confirm->setPlaceholderText(tr("Confirm master password"));
    m_confirm->setAccessibleName(tr("Confirm master password"));
    fields->addWidget(m_confirm);
    m_unlockStatus = label({}, QStringLiteral("muted"));
    fields->addWidget(m_unlockStatus);
    m_open = new QPushButton();
    m_open->setObjectName(QStringLiteral("primary"));
    fields->addWidget(m_open);
    auto* secondaryRow = new QHBoxLayout();
    secondaryRow->setSpacing(10);
    auto* sample = new QPushButton(tr("Open sample vault"));
    auto* restore = new QPushButton(tr("Restore from file"));
    secondaryRow->addWidget(sample, 1);
    secondaryRow->addWidget(restore, 1);
    fields->addLayout(secondaryRow);
    layout->addWidget(card, 0, Qt::AlignCenter);
    connect(m_unlockThemeToggle, &QPushButton::clicked, this, &ProjectVaultWidget::toggleTheme);
    connect(m_open, &QPushButton::clicked, this, &ProjectVaultWidget::openCatalog);
    connect(m_password, &QLineEdit::returnPressed, this, &ProjectVaultWidget::openCatalog);
    connect(m_confirm, &QLineEdit::returnPressed, this, &ProjectVaultWidget::openCatalog);
    connect(sample, &QPushButton::clicked, this, [this] { enterWorkspace(true); });
    connect(restore, &QPushButton::clicked, this, &ProjectVaultWidget::restoreBackup);
    return page;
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
        if (!confirmCatalogPassword(&dialog, tr("Upload encrypted backup"))) {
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
        if (password.isEmpty() || !m_store->isOpen() || !m_store->usesKey(*payloadKey(password))) {
            password.fill(QChar());
            status->setText(tr("Enter the current catalog password to change automatic backups."));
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
    if (!m_store->isOpen()) {
        QMessageBox::information(parent, title, tr("Unlock your real vault first."));
        return false;
    }
    bool accepted = false;
    auto password = promptText(parent, title, tr("Catalog password"), QLineEdit::Password, {}, &accepted, 440);
    const ScopedWipe wipePassword(password);
    if (!accepted) {
        return false;
    }
    if (password.isEmpty() || !m_store->isOpen() || !m_store->usesKey(*payloadKey(password))) {
        QMessageBox::warning(parent, title, tr("Enter the current catalog password."));
        return false;
    }
    return true;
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
    auto* recoveryLabel = label(recoveryCode, QStringLiteral("mono"));
    recoveryLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    form->addRow(tr("Setup key"), seedLabel);
    form->addRow(tr("Recovery code"), recoveryLabel);

    // The recovery code stays on this device: write it down from the dialog or save it to a file
    // you keep offline. It is never handed to another application (such as an email client).
    auto* saveLocalBtn = new QPushButton(tr("Save recovery code to file..."));
    form->addRow(QString(), saveLocalBtn);

    auto* deliveryHint = label(tr("Write down the recovery code or save it to a file you keep offline, outside this vault. "
                                  "You will need it to re-enroll after restoring a backup."),
                               QStringLiteral("muted"));
    form->addRow(deliveryHint);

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
        if (password.isEmpty() || !m_store->usesKey(*payloadKey(password))) {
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
    const auto state = m_store->authenticator();
    if (state.isEmpty()) {
        if (BackupService::authenticatorRequired(m_storageRoot)) {
            m_status->setText(tr("Complete Authenticator enrollment in Settings."));
            return false;
        }
        return true;
    }
    if (state.value(QStringLiteral("recoveryRequired")).toBool()) {
        m_status->setText(tr("Re-enroll Authenticator in Settings with your recovery code."));
        return false;
    }
    const auto id = record.id.toString().toStdString();
    const auto request = m_access.begin(id, action);
    bool accepted = false;
    auto code = promptText(this,
                           tr("Authenticator approval"),
                           tr("Current six-digit code"),
                           QLineEdit::Password,
                           {},
                           &accepted,
                           380,
                           6);
    const auto index = selectedRecord();
    if (!accepted || index < 0 || m_records[index].id != record.id || !m_store->isOpen()
        || !m_access.consume(request, id, action)) {
        code.fill(QChar());
        m_access.invalidate();
        return false;
    }
    QString error;
    const auto approved = Authenticator::approve(*m_store, code, QDateTime::currentSecsSinceEpoch(), error);
    code.fill(QChar());
    if (!approved) {
        m_status->setText(error);
    }
    return approved;
}

void ProjectVaultWidget::saveBackup()
{
    if (!m_store->isOpen()) {
        return;
    }
    const auto path = QFileDialog::getSaveFileName(
        this,
        tr("Save encrypted backup"),
        QStringLiteral("Vaultwerk-%1.vwbak").arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd-HHmmss"))),
        tr("Vaultwerk backup (*.vwbak)"));
    if (path.isEmpty() || !confirmCatalogPassword(this, tr("Save encrypted backup"))) {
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
    } else if (accepted && BackupService::save(path, password, *m_store, m_payloadDirectory, error)) {
        QMessageBox::information(this, tr("Backup saved"), tr("Encrypted backup saved to %1.").arg(path));
    }
    password.fill(QChar());
    confirmation.fill(QChar());
    if (!error.isEmpty()) {
        QMessageBox::warning(this, tr("Backup failed"), error);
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
    // Replacing an unlocked vault needs its catalog password. With no catalog open (fresh install
    // or locked vault) restore stays available, guarded by the backup's own passwords.
    if (m_store->isOpen() && !confirmCatalogPassword(this, tr("Restore from file"))) {
        return;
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
        prepared = BackupService::prepare(m_storageRoot, source, recovery, original, newPassword, error);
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
    const auto question = tr("Activate the backup from %1? The previous vault files will be kept.")
                              .arg(QLocale().toString(prepared->created().toLocalTime(), QLocale::ShortFormat));
    if (QMessageBox::question(this, tr("Activate restored vault"), question, QMessageBox::Yes | QMessageBox::Cancel,
                              QMessageBox::Cancel) != QMessageBox::Yes) {
        return;
    }
    if (!prepared->activate(m_storageRoot, error)) {
        QMessageBox::warning(this, tr("Restore failed"), error);
        return;
    }
    lock();
    const auto catalog = BackupService::activeCatalog(m_storageRoot, error);
    m_store = std::make_unique<CatalogStore>(catalog);
    m_payloadDirectory = QFileInfo(catalog).dir().filePath(QStringLiteral("payloads"));
    updateUnlockPage();
    m_unlockStatus->setText(error.isEmpty() ? tr("Backup restored. Enter the restored catalog password.") : error);
}

void ProjectVaultWidget::updateUnlockPage()
{
    m_createCatalog = !m_store->exists();
    m_unlockTitle->setText(m_createCatalog ? tr("Create your catalog") : tr("Unlock your catalog"));
    m_open->setText(m_createCatalog ? tr("Create encrypted catalog") : tr("Unlock catalog"));
    m_confirm->setVisible(m_createCatalog);
    m_unlockStatus->setText(m_createCatalog ? tr("Choose a separate master password for your catalog.") : QString());
}

void ProjectVaultWidget::openCatalog()
{
    if (m_createCatalog && (m_password->text().trimmed().isEmpty() || m_password->text() != m_confirm->text())) {
        m_unlockStatus->setText(tr("Enter the same non-empty master password in both fields."));
        animateShake(m_unlockCard);
        return;
    }
    QString error;
    if (m_store->open(m_password->text(), m_createCatalog, error)) {
        enterWorkspace(false);
        return;
    }
    updateUnlockPage();
    m_unlockStatus->setText(error);
    m_password->setText({});
    m_confirm->setText({});
    m_password->setFocus();
    animateShake(m_unlockCard);
}

void ProjectVaultWidget::enterWorkspace(bool sample)
{
    m_password->setText({});
    m_confirm->setText({});
    m_sample = sample;
    m_records = sample ? sampleRecords() : m_store->records();
    refreshChoices();
    m_workspaceStatus->setText(sample ? tr("Sample vault") : tr("Encrypted catalog"));
    setWindowTitle(sample ? tr("Vaultwerk - Sample vault") : tr("Vaultwerk"));
    m_pages->setCurrentWidget(m_workspace);
    animateReveal(m_workspace, 200);
    if (!sample) {
        m_idle->start();
        m_backupSchedule->start();
        QTimer::singleShot(0, this, &ProjectVaultWidget::runAutomaticBackup);
    }
    navigateView(View::Vault);
    m_search->setFocus();
}

void ProjectVaultWidget::refreshChoices()
{
    const auto counts = countRecords(m_records);
    QStringList services;
    for (const auto& record : m_records) {
        services.append(record.service);
    }
    QStringList projects = counts.projects.keys();
    QStringList apps = counts.apps.keys();
    services.removeDuplicates();
    projects.sort(Qt::CaseInsensitive);
    apps.sort(Qt::CaseInsensitive);
    services.sort(Qt::CaseInsensitive);

    if (m_projectsLayout) {
        for (auto* btn : m_projectButtons) {
            m_projectsLayout->removeWidget(btn);
            btn->deleteLater();
        }
        m_projectButtons.clear();
        const QColor iconColor(m_darkMode ? QStringLiteral("#80D5CB") : QStringLiteral("#005C55"));
        // Apps are listed after the projects in the same sidebar list until the sidebar is rebuilt.
        const auto addEntry = [this, &iconColor](const QString& name, int count, bool isApp) {
            auto* btn = new QPushButton(tr("%1  (%2)").arg(name).arg(count));
            btn->setObjectName(QStringLiteral("navSubItem"));
            btn->setCheckable(true);
            btn->setProperty(isApp ? "appName" : "projectName", name);
            btn->setToolTip(isApp ? tr("App: %1 (%2)").arg(name).arg(count) : tr("%1 (%2)").arg(name).arg(count));
            btn->setIcon(renderNavIcon(NavIcon::ProjectItem, iconColor, 14));
            btn->setIconSize(QSize(14, 14));
            connect(btn, &QPushButton::clicked, this, [this, name, isApp] {
                navigateView(isApp ? View::App : View::Project, name);
            });
            m_projectsLayout->addWidget(btn);
            m_projectButtons.append(btn);
        };
        for (const auto& proj : projects) {
            addEntry(proj, counts.projects.value(proj), false);
        }
        for (const auto& app : apps) {
            addEntry(app, counts.apps.value(app), true);
        }
        const int entries = static_cast<int>(projects.size() + apps.size());
        if (m_projectsHeader) {
            const auto headerLabel = tr("Projects  (%1)").arg(entries);
            m_projectsHeader->setToolTip(headerLabel);
            m_projectsHeader->setText(m_sidebarCollapsed ? QString() : headerLabel);
            m_projectsHeader->setVisible(entries > 0);
        }
        if (m_projectsContainer) {
            m_projectsContainer->setVisible(!m_sidebarCollapsed && m_projectsExpanded && entries > 0);
        }
    }

    const QSignalBlocker serviceBlocker(m_service);
    m_service->clear();
    m_service->addItem(tr("All services"));
    m_service->addItems(services);

    const QSignalBlocker environmentBlocker(m_environment);
    const auto currentEnvironment = m_environment->currentIndex() > 0 ? m_environment->currentText() : QString();
    m_environment->clear();
    m_environment->addItem(tr("All environments"));
    m_environment->addItems(environmentChoices());
    m_environment->setCurrentIndex(
        currentEnvironment.isEmpty() ? 0 : std::max(0, m_environment->findText(currentEnvironment)));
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

    auto* rail = new QWidget();
    rail->setObjectName(QStringLiteral("rail"));
    rail->setAttribute(Qt::WA_StyledBackground, true);
    rail->setMinimumWidth(240);
    rail->setMaximumWidth(240);
    m_rail = rail;
    auto* navigation = new QVBoxLayout(rail);
    navigation->setContentsMargins(12, 18, 12, 14);
    navigation->setSpacing(6);

    auto* brandRow = new QHBoxLayout();
    brandRow->setContentsMargins(2, 0, 2, 4);
    brandRow->setSpacing(8);
    m_railLogo = new QLabel();
    const QPixmap logoPix(QStringLiteral(":/vaultwerk/vaultwerk-logo.png"));
    m_railLogo->setPixmap(logoPix.isNull() ? renderVaultLogo(26, m_darkMode)
                                           : logoPix.scaled(26, 26, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    m_railLogo->setFixedSize(26, 26);
    m_railBrand = label(tr("VAULTWERK"), QStringLiteral("brand"));
    m_railBrand->setWordWrap(false);
    m_sidebarToggle = new QPushButton();
    m_sidebarToggle->setObjectName(QStringLiteral("sidebarToggle"));
    m_sidebarToggle->setFixedSize(28, 28);
    m_sidebarToggle->setToolTip(tr("Collapse sidebar"));
    m_sidebarToggle->setAccessibleName(tr("Collapse sidebar"));
    brandRow->addWidget(m_railLogo);
    brandRow->addWidget(m_railBrand, 1);
    brandRow->addWidget(m_sidebarToggle);
    navigation->addLayout(brandRow);

    m_workspaceStatus = label({}, QStringLiteral("muted"));
    m_workspaceStatus->setContentsMargins(4, 0, 4, 6);
    navigation->addWidget(m_workspaceStatus);

    auto makeNavBtn = [](const QString& text, const QString& role = QStringLiteral("navItem")) {
        auto* btn = new QPushButton(text);
        btn->setObjectName(role);
        btn->setCheckable(true);
        btn->setToolTip(text);
        btn->setAccessibleName(text);
        btn->setIconSize(QSize(18, 18));
        return btn;
    };
    m_navVault = makeNavBtn(tr("Vault"));
    m_navServices = makeNavBtn(tr("Services"));
    m_navAudit = makeNavBtn(tr("Security audit"));
    navigation->addWidget(m_navVault);
    navigation->addWidget(m_navServices);
    navigation->addWidget(m_navAudit);

    m_projectsHeader = new QPushButton(tr("Projects  (0)"));
    m_projectsHeader->setObjectName(QStringLiteral("navSection"));
    m_projectsHeader->setToolTip(tr("Projects"));
    m_projectsHeader->setAccessibleName(tr("Toggle projects list"));
    m_projectsHeader->setIconSize(QSize(16, 16));
    navigation->addWidget(m_projectsHeader);

    auto* projectsScroll = new QScrollArea();
    projectsScroll->setWidgetResizable(true);
    projectsScroll->setFrameShape(QFrame::NoFrame);
    projectsScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_projectsContainer = new QWidget();
    m_projectsContainer->setStyleSheet(QStringLiteral("background: transparent;"));
    m_projectsLayout = new QVBoxLayout(m_projectsContainer);
    m_projectsLayout->setContentsMargins(16, 2, 0, 4);
    m_projectsLayout->setSpacing(3);
    m_projectsLayout->setAlignment(Qt::AlignTop);
    projectsScroll->setWidget(m_projectsContainer);
    navigation->addWidget(projectsScroll, 1);

    m_railThemeToggle = new QPushButton(tr("Dark mode"));
    m_railThemeToggle->setObjectName(QStringLiteral("navFooter"));
    m_railThemeToggle->setIconSize(QSize(18, 18));
    m_railThemeToggle->setToolTip(tr("Toggle light or dark theme"));
    m_railThemeToggle->setAccessibleName(tr("Toggle light or dark theme"));
    navigation->addWidget(m_railThemeToggle);

    m_settingsButton = new QPushButton(tr("Settings"));
    m_settingsButton->setObjectName(QStringLiteral("navFooter"));
    m_settingsButton->setIconSize(QSize(18, 18));
    m_settingsButton->setToolTip(tr("Settings"));
    m_settingsButton->setAccessibleName(tr("Settings"));
    navigation->addWidget(m_settingsButton);

    m_lockButton = new QPushButton(tr("Lock vault"));
    m_lockButton->setObjectName(QStringLiteral("navFooter"));
    m_lockButton->setIconSize(QSize(18, 18));
    m_lockButton->setToolTip(tr("Lock vault"));
    m_lockButton->setAccessibleName(tr("Lock vault"));
    navigation->addWidget(m_lockButton);

    connect(m_sidebarToggle, &QPushButton::clicked, this, [this] {
        setSidebarCollapsed(!m_sidebarCollapsed, true);
    });
    connect(m_navVault, &QPushButton::clicked, this, [this] { navigateView(View::Vault); });
    connect(m_navServices, &QPushButton::clicked, this, [this] { navigateView(View::Services); });
    connect(m_navAudit, &QPushButton::clicked, this, [this] { navigateView(View::Audit); });
    connect(m_projectsHeader, &QPushButton::clicked, this, [this] {
        if (m_sidebarCollapsed) {
            setSidebarCollapsed(false, true);
            setProjectsExpanded(true);
        } else {
            setProjectsExpanded(!m_projectsExpanded);
        }
    });
    connect(m_railThemeToggle, &QPushButton::clicked, this, &ProjectVaultWidget::toggleTheme);
    connect(m_settingsButton, &QPushButton::clicked, this, &ProjectVaultWidget::openSettingsMenu);
    connect(m_lockButton, &QPushButton::clicked, this, &ProjectVaultWidget::lock);
    layout->addWidget(rail);

    auto* body = new QVBoxLayout();
    body->setContentsMargins(24, 20, 24, 18);
    body->setSpacing(14);
    auto* top = new QHBoxLayout();
    m_title = label(tr("All credentials"), QStringLiteral("heading"));
    top->addWidget(m_title, 1);
    auto* views = combo(tr("Catalog layout"), {tr("Inspector"), tr("Wide catalog")});
    top->addWidget(views);
    m_add = new QPushButton(tr("Add credential"));
    m_add->setObjectName(QStringLiteral("primary"));
    top->addWidget(m_add);
    body->addLayout(top);

    m_filters = new QWidget();
    auto* filters = new QHBoxLayout(m_filters);
    filters->setContentsMargins(0, 0, 0, 0);
    filters->setSpacing(8);
    m_search = new QLineEdit();
    m_search->setAccessibleName(tr("Search catalog metadata"));
    m_search->setPlaceholderText(tr("Search names or variables    Ctrl+K"));
    m_search->setClearButtonEnabled(true);
    filters->addWidget(m_search, 1);
    m_service = combo(tr("Service"), QStringList{tr("All services")} + m_services);
    m_environment = combo(tr("Environment"), QStringList{tr("All environments")} + m_environments);
    m_type = combo(tr("Credential type"), QStringList{tr("All types")} + m_types);
    for (auto* filter : {m_service, m_environment, m_type}) {
        filters->addWidget(filter);
        connect(filter, &QComboBox::currentIndexChanged, this, &ProjectVaultWidget::refreshCatalog);
    }
    body->addWidget(m_filters);
    m_views = new QStackedWidget();
    body->addWidget(m_views, 1);
    layout->addLayout(body, 1);

    m_splitter = new QSplitter(Qt::Horizontal);
    m_splitter->setChildrenCollapsible(false);
    auto* results = new QWidget();
    auto* resultsLayout = new QVBoxLayout(results);
    resultsLayout->setContentsMargins(0, 0, 0, 0);
    resultsLayout->setSpacing(8);
    auto* tableCard = new QFrame();
    tableCard->setObjectName(QStringLiteral("tableCard"));
    auto* tableCardLayout = new QVBoxLayout(tableCard);
    tableCardLayout->setContentsMargins(1, 1, 1, 1);
    m_catalog = table(tr("Credentials"), {tr("Credential"), tr("Project"), tr("Environment"), tr("Service")});
    tableCardLayout->addWidget(m_catalog);
    resultsLayout->addWidget(tableCard, 1);
    m_count = label({}, QStringLiteral("muted"));
    resultsLayout->addWidget(m_count);
    m_splitter->addWidget(results);
    m_splitter->addWidget(createInspector());
    m_splitter->setStretchFactor(0, 2);
    m_splitter->setStretchFactor(1, 1);
    m_splitter->setSizes({620, 360});
    m_views->addWidget(m_splitter);
    m_auditPage = createAudit();
    m_views->addWidget(m_auditPage);

    connect(views, &QComboBox::currentIndexChanged, this, [this](int index) { setWideCatalog(index == 1); });
    connect(m_search, &QLineEdit::textChanged, this, &ProjectVaultWidget::refreshCatalog);
    connect(m_catalog, &QTableWidget::currentCellChanged, this, [this] { showSelected(); });
    connect(m_add, &QPushButton::clicked, this, [this] { editMetadata(true); });
    return workspace;
}

void ProjectVaultWidget::setSidebarCollapsed(bool collapsed, bool animate)
{
    m_sidebarCollapsed = collapsed;
    const int targetW = collapsed ? 68 : 240;
    if (m_rail) {
        if (animate && animationsEnabled()) {
            auto* group = new QParallelAnimationGroup(m_rail);
            auto* minAnim = new QPropertyAnimation(m_rail, "minimumWidth", group);
            minAnim->setDuration(180);
            minAnim->setEndValue(targetW);
            minAnim->setEasingCurve(QEasingCurve::OutCubic);
            auto* maxAnim = new QPropertyAnimation(m_rail, "maximumWidth", group);
            maxAnim->setDuration(180);
            maxAnim->setEndValue(targetW);
            maxAnim->setEasingCurve(QEasingCurve::OutCubic);
            group->addAnimation(minAnim);
            group->addAnimation(maxAnim);
            group->start(QAbstractAnimation::DeleteWhenStopped);
        } else {
            m_rail->setMinimumWidth(targetW);
            m_rail->setMaximumWidth(targetW);
        }
    }
    if (m_railBrand) {
        m_railBrand->setVisible(!collapsed);
    }
    if (m_workspaceStatus) {
        m_workspaceStatus->setVisible(!collapsed);
    }
    if (m_projectsContainer) {
        m_projectsContainer->setVisible(!collapsed && m_projectsExpanded && !m_projectButtons.isEmpty());
    }
    if (m_navVault) {
        m_navVault->setText(collapsed ? QString() : tr("Vault"));
    }
    if (m_navServices) {
        m_navServices->setText(collapsed ? QString() : tr("Services"));
    }
    if (m_navAudit) {
        m_navAudit->setText(collapsed ? QString() : tr("Security audit"));
    }
    if (m_projectsHeader) {
        m_projectsHeader->setText(collapsed ? QString() : tr("Projects  (%1)").arg(m_projectButtons.size()));
    }
    if (m_railThemeToggle) {
        m_railThemeToggle->setText(collapsed ? QString() : (m_darkMode ? tr("Light mode") : tr("Dark mode")));
    }
    if (m_settingsButton) {
        m_settingsButton->setText(collapsed ? QString() : tr("Settings"));
    }
    if (m_lockButton) {
        m_lockButton->setText(collapsed ? QString() : tr("Lock vault"));
    }
    if (m_sidebarToggle) {
        const auto tip = collapsed ? tr("Expand sidebar") : tr("Collapse sidebar");
        m_sidebarToggle->setToolTip(tip);
        m_sidebarToggle->setAccessibleName(tip);
    }
    refreshSidebarIcons();
}

void ProjectVaultWidget::setProjectsExpanded(bool expanded)
{
    m_projectsExpanded = expanded;
    if (m_projectsContainer) {
        m_projectsContainer->setVisible(!m_sidebarCollapsed && m_projectsExpanded && !m_projectButtons.isEmpty());
        if (m_projectsContainer->isVisible()) {
            animateReveal(m_projectsContainer, 120);
        }
    }
    refreshSidebarIcons();
}

void ProjectVaultWidget::refreshSidebarIcons()
{
    const QColor muted(m_darkMode ? QStringLiteral("#BDC9C6") : QStringLiteral("#3E4947"));
    const QColor accent(m_darkMode ? QStringLiteral("#80D5CB") : QStringLiteral("#005C55"));
    if (m_navVault) {
        m_navVault->setIcon(renderNavIcon(NavIcon::Vault, m_view == View::Vault ? accent : muted));
    }
    if (m_navServices) {
        m_navServices->setIcon(renderNavIcon(NavIcon::Services, m_view == View::Services ? accent : muted));
    }
    if (m_navAudit) {
        m_navAudit->setIcon(renderNavIcon(NavIcon::Audit, m_view == View::Audit ? accent : muted));
    }
    if (m_projectsHeader) {
        const auto kind = m_sidebarCollapsed ? NavIcon::Projects
                                             : (m_projectsExpanded ? NavIcon::ChevronDown : NavIcon::ChevronRight);
        m_projectsHeader->setIcon(renderNavIcon(kind, muted, 16));
    }
    for (auto* btn : m_projectButtons) {
        const bool active = (m_view == View::Project && btn->property("projectName").toString() == m_project)
                            || (m_view == View::App && btn->property("appName").toString() == m_app);
        btn->setIcon(renderNavIcon(NavIcon::ProjectItem, active ? accent : muted, 14));
    }
    if (m_railThemeToggle) {
        m_railThemeToggle->setIcon(renderNavIcon(m_darkMode ? NavIcon::ThemeSun : NavIcon::ThemeMoon, muted));
    }
    if (m_settingsButton) {
        m_settingsButton->setIcon(renderNavIcon(NavIcon::Settings, muted));
    }
    if (m_lockButton) {
        m_lockButton->setIcon(renderNavIcon(NavIcon::Lock, muted));
    }
    if (m_sidebarToggle) {
        m_sidebarToggle->setIcon(renderNavIcon(m_sidebarCollapsed ? NavIcon::ExpandRight : NavIcon::CollapseLeft, muted, 16));
    }
}

void ProjectVaultWidget::openSettingsMenu()
{
    QMenu menu(this);
    menu.addAction(tr("Backup && Restore"), this, &ProjectVaultWidget::backupSettings);
    menu.addAction(tr("Authenticator (QR & recovery)"), this, &ProjectVaultWidget::configureAuthenticator);
    menu.addSeparator();
    menu.addAction(m_darkMode ? tr("Switch to light mode") : tr("Switch to dark mode"),
                   this,
                   &ProjectVaultWidget::toggleTheme);
    if (m_settingsButton) {
        menu.exec(m_settingsButton->mapToGlobal(QPoint(m_settingsButton->width() + 4, 0)));
    } else {
        menu.exec(QCursor::pos());
    }
}

QWidget* ProjectVaultWidget::createInspector()
{
    auto* inspector = new QWidget();
    inspector->setObjectName(QStringLiteral("inspector"));
    inspector->setAttribute(Qt::WA_StyledBackground, true);
    inspector->setMinimumWidth(340);
    m_inspector = inspector;
    auto* layout = new QVBoxLayout(inspector);
    layout->setContentsMargins(18, 16, 18, 16);
    layout->setSpacing(10);
    m_recordTitle = label({}, QStringLiteral("recordTitle"));
    m_recordSubtitle = label({}, QStringLiteral("muted"));
    layout->addWidget(m_recordTitle);
    layout->addWidget(m_recordSubtitle);
    auto* badgeRow = new QHBoxLayout();
    badgeRow->setContentsMargins(0, 0, 0, 2);
    badgeRow->setSpacing(6);
    m_envBadge = label({}, QStringLiteral("badge"));
    m_envBadge->setWordWrap(false);
    m_envBadge->hide();
    m_protectionBadge = label({}, QStringLiteral("badgeAccent"));
    m_protectionBadge->setWordWrap(false);
    m_protectionBadge->hide();
    badgeRow->addWidget(m_envBadge);
    badgeRow->addWidget(m_protectionBadge);
    badgeRow->addStretch(1);
    layout->addLayout(badgeRow);
    m_tabs = new QTabWidget();
    auto* credentials = new QWidget();
    auto* fields = new QVBoxLayout(credentials);
    fields->setContentsMargins(12, 12, 12, 12);
    fields->setSpacing(10);
    m_metadata = label({});
    fields->addWidget(m_metadata);
    m_secret = label({}, QStringLiteral("secret"));
    m_secret->setAccessibleName(tr("Credential value"));
    auto* scroll = new QScrollArea();
    scroll->setWidgetResizable(true);
    scroll->setWidget(m_secret);
    scroll->setFixedHeight(74);
    m_secretPanel = scroll;
    m_otpCode = label({}, QStringLiteral("mono"));
    m_otpCode->setAccessibleName(tr("Current one-time code"));
    m_otpCode->hide();
    fields->addWidget(m_otpCode);
    fields->addWidget(scroll);
    m_countdownBar = new QProgressBar();
    m_countdownBar->setObjectName(QStringLiteral("countdownBar"));
    m_countdownBar->setTextVisible(false);
    m_countdownBar->setRange(0, 1000);
    m_countdownBar->setValue(0);
    m_countdownBar->hide();
    fields->addWidget(m_countdownBar);
    auto* actions = new QHBoxLayout();
    actions->setSpacing(8);
    m_reveal = new QPushButton(tr("Reveal"));
    m_reveal->setObjectName(QStringLiteral("primary"));
    m_copy = new QPushButton(tr("Copy"));
    m_storePayload = new QPushButton(tr("Store value"));
    m_import = new QPushButton(tr("Import file"));
    m_export = new QPushButton(tr("Export file"));
    actions->addWidget(m_reveal);
    actions->addWidget(m_copy);
    actions->addWidget(m_storePayload);
    actions->addWidget(m_import);
    actions->addWidget(m_export);
    actions->addStretch(1);
    fields->addLayout(actions);
    m_status = label({}, QStringLiteral("muted"));
    fields->addWidget(m_status);
    m_edit = new QPushButton(tr("Edit metadata"));
    m_delete = new QPushButton(tr("Delete credential"));
    m_delete->setObjectName(QStringLiteral("destructive"));
    m_console = new QPushButton(tr("Open provider console"));
    auto* metadataActions = new QHBoxLayout();
    metadataActions->setSpacing(8);
    metadataActions->addWidget(m_edit);
    metadataActions->addWidget(m_console);
    metadataActions->addStretch();
    fields->addLayout(metadataActions);
    fields->addWidget(m_delete, 0, Qt::AlignLeft);
    fields->addStretch();
    m_tabs->addTab(credentials, tr("Credentials"));
    m_rotation = label({});
    m_rotation->setMargin(10);
    m_rotation->setAlignment(Qt::AlignTop);
    m_tabs->addTab(m_rotation, tr("Rotation"));
    m_notes = label({});
    m_notes->setMargin(10);
    m_notes->setAlignment(Qt::AlignTop);
    m_tabs->addTab(m_notes, tr("Notes"));
    layout->addWidget(m_tabs, 1);
    connect(m_tabs, &QTabWidget::currentChanged, this, [this] { maskSecret(); });
    connect(m_reveal, &QPushButton::clicked, this, [this] {
        if (m_sample) {
            requestSampleAction(true);
        } else {
            revealPayload();
        }
    });
    connect(m_copy, &QPushButton::clicked, this, [this] {
        if (m_sample) {
            requestSampleAction(false);
        } else {
            copyPayload();
        }
    });
    connect(m_storePayload, &QPushButton::clicked, this, [this] { storePayload(false); });
    connect(m_import, &QPushButton::clicked, this, [this] { storePayload(true); });
    connect(m_export, &QPushButton::clicked, this, &ProjectVaultWidget::exportPayload);
    connect(m_edit, &QPushButton::clicked, this, [this] { editMetadata(false); });
    connect(m_delete, &QPushButton::clicked, this, &ProjectVaultWidget::deleteCredential);
    connect(m_console, &QPushButton::clicked, this, [this] {
        const auto index = selectedRecord();
        if (index >= 0 && validConsoleUrl(m_records[index].consoleUrl)) {
            QDesktopServices::openUrl(QUrl(m_records[index].consoleUrl, QUrl::StrictMode));
        }
    });
    return inspector;
}

QWidget* ProjectVaultWidget::createAudit()
{
    auto* page = new QWidget();
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->addWidget(label(tr("Review missing or overdue rotation dates"), QStringLiteral("muted")));
    m_audit = table(tr("Rotation findings"), {tr("Credential"), tr("Project"), tr("Finding")});
    layout->addWidget(m_audit, 1);
    auto* review = new QPushButton(tr("Review selected credential"));
    review->setEnabled(false);
    layout->addWidget(review, 0, Qt::AlignLeft);
    connect(m_audit, &QTableWidget::currentCellChanged, review, [review](int row) { review->setEnabled(row >= 0); });
    connect(m_audit, &QTableWidget::cellDoubleClicked, this, &ProjectVaultWidget::openAuditRecord);
    connect(review, &QPushButton::clicked, this, &ProjectVaultWidget::openAuditRecord);
    return page;
}

void ProjectVaultWidget::refreshAudit()
{
    m_audit->setRowCount(0);
    for (qsizetype i = 0; i < m_records.size(); ++i) {
        const auto& record = m_records[i];
        auto finding = record.review;
        if (!m_sample) {
            const auto due = QDate::fromString(record.due, Qt::ISODate);
            if (record.due.isEmpty()) {
                finding = tr("Set a rotation date");
            } else if (due.isValid() && due <= QDate::currentDate()) {
                finding = tr("Rotation due %1").arg(record.due);
            }
        }
        if (!finding.isEmpty()) {
            appendRow(m_audit, static_cast<int>(i), {record.name, record.projects.join(QStringLiteral(", ")), finding});
        }
    }
}

void ProjectVaultWidget::setWideCatalog(bool wide)
{
    m_splitter->setOrientation(wide ? Qt::Vertical : Qt::Horizontal);
    m_splitter->setSizes(wide ? QList<int>{275, 290} : QList<int>{560, 330});
}

void ProjectVaultWidget::navigateView(View view, const QString& project)
{
    maskSecret();
    m_view = view;
    m_project = view == View::Project ? project : QString();
    m_app = view == View::App ? project : QString();
    if (m_navVault) {
        m_navVault->setChecked(view == View::Vault);
    }
    if (m_navServices) {
        m_navServices->setChecked(view == View::Services);
    }
    if (m_navAudit) {
        m_navAudit->setChecked(view == View::Audit);
    }
    for (auto* btn : m_projectButtons) {
        btn->setChecked((view == View::Project && btn->property("projectName").toString() == m_project)
                        || (view == View::App && btn->property("appName").toString() == m_app));
    }
    refreshSidebarIcons();

    const bool audit = m_view == View::Audit;
    m_add->setVisible(!audit);
    m_filters->setVisible(!audit);
    m_views->setCurrentWidget(audit ? m_auditPage : m_splitter);
    animateReveal(m_views->currentWidget(), 150);
    if (audit) {
        m_title->setText(tr("Security audit"));
        refreshAudit();
        m_audit->setFocus();
        return;
    }
    m_title->setText(m_view == View::Services ? tr("Connected services")
                                             : m_view == View::Project ? m_project
                                             : m_view == View::App ? m_app : tr("All credentials"));
    const QSignalBlocker searchBlocker(m_search);
    const QSignalBlocker serviceBlocker(m_service);
    const QSignalBlocker environmentBlocker(m_environment);
    const QSignalBlocker typeBlocker(m_type);
    m_search->clear();
    m_service->setCurrentIndex(0);
    m_environment->setCurrentIndex(0);
    m_type->setCurrentIndex(0);
    refreshCatalog();
}

int ProjectVaultWidget::selectedRecord() const
{
    const auto* item = m_catalog->item(m_catalog->currentRow(), 0);
    return item ? item->data(Qt::UserRole).toInt() : -1;
}

void ProjectVaultWidget::refreshCatalog()
{
    const auto selected = selectedRecord();
    NavSelection selection;
    if (m_view == View::Project) {
        selection.category = Category::Project;
        selection.tag = m_project;
    } else if (m_view == View::App) {
        selection.category = Category::App;
        selection.tag = m_app;
    }
    auto matches = itemsFor(m_records, selection, m_search->text());
    // The service, environment and type combo filters stay until the sidebar and list are rebuilt.
    const auto service = m_service->currentIndex() ? m_service->currentText() : QString();
    const auto environment = m_environment->currentIndex() ? m_environment->currentText() : QString();
    const auto type = m_type->currentIndex() ? m_type->currentText() : QString();
    matches.erase(std::remove_if(matches.begin(),
                                 matches.end(),
                                 [&](int index) {
                                     const auto& record = m_records[index];
                                     return (!service.isEmpty() && record.service != service)
                                            || (!environment.isEmpty()
                                                && record.environment.compare(environment, Qt::CaseInsensitive) != 0)
                                            || (!type.isEmpty() && record.type != type);
                                 }),
                  matches.end());
    const bool services = m_view == View::Services;
    if (services) {
        std::stable_sort(matches.begin(), matches.end(), [this](int left, int right) {
            return m_records[left].service.localeAwareCompare(m_records[right].service) < 0;
        });
    }

    const QSignalBlocker blocker(m_catalog);
    m_catalog->setHorizontalHeaderLabels(services ? QStringList{tr("Service"), tr("Project"), tr("Environment"), tr("Credential")}
                                                  : QStringList{tr("Credential"), tr("Project"), tr("Environment"), tr("Service")});
    m_catalog->setRowCount(0);
    int rowToSelect = 0;
    for (const auto index : matches) {
        const auto& record = m_records[index];
        if (index == selected) {
            rowToSelect = m_catalog->rowCount();
        }
        appendRow(m_catalog,
                  index,
                  {services ? record.service : record.name, record.projects.join(QStringLiteral(", ")), record.environment,
                   services ? record.name : record.service});
    }
    if (!matches.isEmpty()) {
        m_catalog->setCurrentCell(rowToSelect, 0);
    }
    m_count->setText(matches.isEmpty() ? tr("No credentials match your search.")
                                        : tr("%n credential(s)", nullptr, matches.size()));
    showSelected();
}

void ProjectVaultWidget::showSelected()
{
    maskSecret();
    m_tabs->setCurrentIndex(0);
    const auto index = selectedRecord();
    m_tabs->setVisible(index >= 0);
    if (index < 0) {
        m_recordTitle->setText(tr("No credential selected"));
        m_recordSubtitle->clear();
        m_envBadge->hide();
        m_protectionBadge->hide();
        m_metadata->clear();
        m_rotation->clear();
        m_notes->clear();
        return;
    }
    const auto& record = m_records[index];
    m_recordTitle->setText(record.name);
    m_recordSubtitle->setText(tr("%1 / %2").arg(record.service, record.type));
    m_envBadge->setText(record.environment);
    m_envBadge->setObjectName(isProductionEnvironment(record.environment) ? QStringLiteral("badgeWarn")
                                                                           : QStringLiteral("badge"));
    m_envBadge->show();
    const bool independentTier = record.protection == tr("Independent vault");
    const auto protText = m_sample                ? record.protection
                          : record.payloadShared ? tr("Catalog password")
                          : record.hasPayload    ? tr("Own password")
                                                 : tr("Metadata only");
    m_protectionBadge->setText(protText);
    m_protectionBadge->setObjectName(record.hasPayload || m_sample ? QStringLiteral("badgeAccent")
                                                                   : QStringLiteral("badge"));
    m_protectionBadge->show();
    m_envBadge->style()->unpolish(m_envBadge);
    m_envBadge->style()->polish(m_envBadge);
    m_protectionBadge->style()->unpolish(m_protectionBadge);
    m_protectionBadge->style()->polish(m_protectionBadge);
    const auto protection = m_sample                ? record.protection
                            : record.payloadShared ? tr("Standard: shared vault, opens with the catalog password")
                            : record.hasPayload && independentTier
                                ? tr("Independent vault: own file and password")
                            : record.hasPayload ? tr("Separate file with its own password")
                            : independentTier   ? tr("Metadata only (Independent vault tier)")
                                                : tr("Metadata only (Standard tier)");
    QStringList facts{tr("Project   %1").arg(record.projects.join(QStringLiteral(", "))),
                      tr("Environment   %1").arg(record.environment),
                      tr("Protection   %1").arg(protection)};
    if (!record.username.isEmpty()) {
        facts.append(tr("Username   %1").arg(record.username));
    }
    if (!record.algorithm.isEmpty()) {
        facts.append(tr("Algorithm   %1").arg(record.algorithm));
    }
    if (!record.variable.isEmpty()) {
        facts.append(tr("Variable   %1").arg(record.variable));
    }
    if (!record.account.isEmpty()) {
        facts.append(tr("Account   %1").arg(record.account));
    }
    m_secretPanel->setVisible(m_sample || (record.hasPayload && !record.payloadFile));
    m_copy->setVisible(m_sample);
#ifdef VAULTWERK_ENABLE_PROTECTED_CLIPBOARD
    m_copy->setVisible(m_sample || (record.hasPayload && !record.payloadFile
                                    && QApplication::platformName() == QStringLiteral("windows")));
#endif
    m_reveal->setVisible(m_sample || (record.hasPayload && !record.payloadFile));
    m_storePayload->setVisible(!m_sample && !record.payloadFile);
    m_storePayload->setText(record.hasPayload ? tr("Replace value") : tr("Store value"));
    m_import->setVisible(!m_sample && (!record.hasPayload || record.payloadFile));
    m_import->setText(record.payloadFile ? tr("Replace file") : tr("Import file"));
    m_export->setVisible(!m_sample && record.payloadFile);
    m_delete->setVisible(!m_sample);
    m_console->setVisible(validConsoleUrl(record.consoleUrl));
    m_metadata->setText(facts.join(QLatin1Char('\n')));
    m_rotation->setText(tr("Last rotated   %1\nNext due   %2")
                            .arg(record.rotated.isEmpty() ? tr("No date recorded") : record.rotated,
                                 record.due.isEmpty() ? tr("No date set") : record.due));
    m_notes->setText(record.notes.isEmpty() ? tr("No notes for this credential.") : record.notes);
    animateReveal(m_inspector, 100);
}

void ProjectVaultWidget::maskSecret(bool clearClipboard)
{
    m_expiry->stop();
    stopCountdown();
    m_access.invalidate();
    if (clearClipboard) {
        revokeClipboard();
    }
    m_revealed = false;
    // The label holds the only reference to a revealed value (see revealPayload), so this
    // overwrites that buffer in place rather than just releasing it.
    wipeText(m_secret, QString(8, QChar(0x2022)));
    if (m_otpTimer) {
        m_otpTimer->stop();
    }
    for (auto& code : m_otpCodes) {
        code.code.fill(QChar());
    }
    m_otpCodes.clear();
    if (m_otpCode) {
        wipeText(m_otpCode);
        m_otpCode->hide();
    }
    m_reveal->setText(tr("Reveal"));
    const auto index = selectedRecord();
    const auto* record = index >= 0 && index < m_records.size() ? &m_records[index] : nullptr;
    m_status->setText(m_sample                    ? tr("Reveal and copy each require sample approval.")
                      : !record                   ? tr("Store a value or import a credential file.")
                      : record->payloadShared     ? tr("Each reveal, copy, or change asks for the catalog password.")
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
            wipeText(m_otpCode,
                     tr("Code  %1 %2    %n s left", nullptr, static_cast<int>(code.validUntil - now))
                         .arg(code.code.left(half), code.code.mid(half)));
            return;
        }
    }
    maskSecret(false);
}

std::optional<QString> ProjectVaultWidget::readTextValue(const CatalogRecord& record,
                                                         const QSharedPointer<CompositeKey>& key) const
{
    if (record.payloadShared) {
        return readSharedPassword(m_payloadDirectory, m_store->sharedVault(), payloadForRecord(record).entryId, key);
    }
    return readPayloadPassword(m_payloadDirectory, payloadForRecord(record), key, record.payloadDigest);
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
    if (m_secret) {
        maskSecret(false);
    }
    if (QApplication::platformName() == QStringLiteral("windows") && !m_clipboard.revoke(winId())) {
        event->ignore();
        QTimer::singleShot(150, this, &QWidget::close);
        return;
    }
    QMainWindow::closeEvent(event);
}

bool ProjectVaultWidget::eventFilter(QObject* object, QEvent* event)
{
    if (m_idle->isActive() && (event->type() == QEvent::KeyPress || event->type() == QEvent::MouseButtonPress
                              || event->type() == QEvent::Wheel || event->type() == QEvent::TouchBegin)) {
        m_idle->start();
    }
    return QMainWindow::eventFilter(object, event);
}

void ProjectVaultWidget::changeEvent(QEvent* event)
{
    QMainWindow::changeEvent(event);
    if (event->type() == QEvent::WindowStateChange && isMinimized() && m_secret) {
        maskSecret();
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
    if (!key) {
        return;
    }
    auto value = readTextValue(m_records[index], key);
    if (!value) {
        m_status->setText(record.payloadShared
                              ? tr("Could not open the value from the shared vault, or the shared vault does not match the catalog.")
                              : tr("Could not open the value. Check its password and confirm its KDBX file is present."));
        return;
    }
    m_revealed = true;
    // For a stored website OTP seed, precompute only the codes needed for the 15-second window so
    // the seed itself is not kept for refreshing. Codes are display-only and never persisted.
    const bool otp = record.type == m_types[5];
    if (otp) {
        m_otpCodes = Authenticator::websiteCodes(*value, QDateTime::currentSecsSinceEpoch(), 15);
        if (!m_otpCodes.isEmpty()) {
            m_otpCode->show();
            refreshOtpCode();
            m_otpTimer->start();
        }
    }
    // Hand the buffer to the label and drop our reference without detaching: fill() here would
    // copy the plaintext and wipe only the copy. maskSecret() wipes the label's buffer in place.
    // Residual: Qt's text layout makes transient copies while painting that are freed unwiped.
    m_secret->setText(*value);
    value.reset();
    m_reveal->setText(tr("Hide"));
    m_status->setText(!otp                    ? tr("Value visible for 15 seconds.")
                      : m_otpCodes.isEmpty() ? tr("Seed visible for 15 seconds. It is not a usable TOTP seed, so no code is shown.")
                                             : tr("Current code and seed visible for 15 seconds."));
    m_expiry->start(15000);
    startCountdown(15000);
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
    auto key = payloadKey(password);
    if (record.payloadShared && !m_store->usesKey(*key)) {
        m_status->setText(tr("Enter the catalog password. Standard credentials open with it."));
        return {};
    }
    if (!approveAuthenticator(record, action)) {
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
    if (!verifyPayload(m_payloadDirectory, payloadForRecord(record), key, &checksum)
        || (!record.payloadDigest.isEmpty() && record.payloadDigest != checksum)) {
        m_status->setText(tr("Could not unlock the credential file or verify its saved identity."));
        return {};
    }
    if (record.payloadDigest.isEmpty()) {
        auto verified = record;
        verified.payloadDigest = checksum;
        QString error;
        if (!m_store->saveRecord(verified, error)) {
            m_status->setText(error);
            return {};
        }
        m_records[current] = verified;
    }
    return key;
}

void ProjectVaultWidget::exportPayload()
{
    const auto index = selectedRecord();
    if (index < 0 || !m_store->isOpen() || !m_records[index].payloadFile) {
        return;
    }
    const auto record = m_records[index];
    const auto path = QFileDialog::getSaveFileName(this, tr("Export credential file"), QStringLiteral("credential.bin"));
    if (path.isEmpty()) {
        return;
    }
    const QFileInfo target(path);
    if (target.exists() || target.isSymLink()) {
        m_status->setText(tr("Choose a new filename for the exported credential."));
        return;
    }
    const auto key = approvePayload(record, SecretAction::Export, tr("Approve file export"));
    if (!key) {
        return;
    }
    auto bytes = record.payloadShared
                     ? readSharedFile(m_payloadDirectory, m_store->sharedVault(), payloadForRecord(record).entryId, key)
                     : readPayloadFile(m_payloadDirectory, payloadForRecord(record), key, m_records[index].payloadDigest);
    if (!bytes) {
        m_status->setText(tr("Could not unlock the credential file."));
        return;
    }
    QSaveFile file(path);
    file.setDirectWriteFallback(false);
    const auto written = file.open(QIODevice::WriteOnly) && file.write(*bytes) == bytes->size()
                         && !QFileInfo::exists(path) && !QFileInfo(path).isSymLink() && file.commit();
    bytes->fill(0);
    m_status->setText(written ? tr("Credential file exported.") : tr("Could not write the exported credential file."));
}

void ProjectVaultWidget::copyPayload()
{
#ifdef VAULTWERK_ENABLE_PROTECTED_CLIPBOARD
    const auto index = selectedRecord();
    if (index < 0 || !m_store->isOpen() || !m_records[index].hasPayload || m_records[index].payloadFile
        || QApplication::platformName() != QStringLiteral("windows")) {
        return;
    }
    const auto record = m_records[index];
    const auto key = approvePayload(record, SecretAction::Copy, tr("Approve copying credential"));
    if (!key) {
        return;
    }
    auto value = readTextValue(m_records[index], key);
    // For a website OTP seed, copy the current one-time code rather than the seed.
    const bool otp = record.type == m_types[5];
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
    const auto copied = otp ? !code.isEmpty() && m_clipboard.publish(winId(), code)
                            : value && m_clipboard.publish(winId(), *value);
    if (value) {
        value->fill(QChar());
    }
    code.fill(QChar());
    if (copied) {
        m_clipExpiry->start(20000);
        startCountdown(20000);
    }
    m_status->setText(copied ? (otp ? tr("Current code copied for 20 seconds.") : tr("Copied for 20 seconds."))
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
    if (QMessageBox::warning(this,
                             tr("Delete credential"),
                             tr("Permanently delete the selected credential from this vault? Existing backups are retained."),
                             QMessageBox::Yes | QMessageBox::Cancel,
                             QMessageBox::Cancel) != QMessageBox::Yes) {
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
        if (!m_store->usesKey(*payloadKey(password)) || !approveAuthenticator(record, SecretAction::Delete)) {
            return;
        }
    }
    if (selectedRecord() != index || index >= m_records.size() || m_records[index].id != record.id || !m_store->isOpen()) {
        return;
    }
    std::optional<SharedVaultReference> staged;
    if (record.payloadShared) {
        // Shared vault first: a new generation without this entry. The catalog commit publishes it.
        staged = stageSharedRemoval(m_payloadDirectory, m_store->sharedVault(), payloadForRecord(record).entryId, sharedKey);
        if (!staged) {
            m_status->setText(tr("Could not update the shared vault. The credential was not deleted."));
            return;
        }
    }
    QString error;
    if (!m_store->removeRecord(record.id, error, staged ? &*staged : nullptr)) {
        m_status->setText(error);
        return;
    }
    const bool removed = !record.hasPayload || record.payloadShared
                         || QFile::remove(payloadPath(m_payloadDirectory, payloadForRecord(record)));
    m_records = m_store->records();
    refreshChoices();
    navigateView(View::Vault);
    if (!removed) {
        QMessageBox::warning(this, tr("Credential deleted"), tr("The encrypted file could not be removed from local storage."));
    }
}

void ProjectVaultWidget::storePayload(bool importFile)
{
    const auto index = selectedRecord();
    if (index < 0 || !m_store->isOpen()) {
        return;
    }
    maskSecret();
    auto record = m_records[index];
    // Standard tier (and existing shared values) go to the shared vault. Independent-vault records and
    // legacy per-file values keep their own KDBX file and password.
    if (record.hasPayload ? record.payloadShared : record.protection != tr("Independent vault")) {
        storeSharedPayload(importFile);
        return;
    }
    const auto previousReference = payloadForRecord(record);
    const auto reference = record.hasPayload
                               ? payloadForRecord(QUuid::createUuidV5(previousReference.vaultId, QByteArrayLiteral("replacement")))
                               : previousReference;
    const QFileInfo file(payloadPath(m_payloadDirectory, reference));
    const bool recover = file.exists();
    QString sourcePath;
    if (importFile && !recover) {
        sourcePath = QFileDialog::getOpenFileName(this, tr("Import credential file"));
        if (sourcePath.isEmpty()) {
            return;
        }
    }
    if (record.hasPayload && !QFileInfo(payloadPath(m_payloadDirectory, previousReference)).isFile()) {
        m_status->setText(tr("The credential file is missing. Restore its KDBX file before replacing the value."));
        return;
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
        if (record.protection == tr("Independent vault")) {
            generate->click();
        }
    } else {
        confirm->hide();
    }
    auto* value = new QPlainTextEdit(&dialog);
    value->setUndoRedoEnabled(false);
    value->setMinimumHeight(120);
    // Runs before the dialog is destroyed, on every return path including cancel. The text
    // document's own buffers are released by clear(); Qt offers no way to overwrite them.
    const auto wipeDialog = qScopeGuard([password, confirm, generatedPassword, value] {
        wipeText(password);
        wipeText(confirm);
        wipeText(generatedPassword);
        value->clear();
    });
    if (!recover && !importFile) {
        form->addRow(record.hasPayload ? tr("New value") : tr("Value"), value);
        if (record.type == m_types[1]) {
            auto* generate = new QPushButton(tr("Generate password"));
            form->addRow(generate);
            connect(generate, &QPushButton::clicked, &dialog, [value] {
                PasswordGenerator generator;
                generator.setLength(24);
                value->setPlainText(generator.generatePassword());
            });
        }
    } else {
        value->hide();
        form->addRow(label(recover ? tr("Unlock the credential file to finish linking it to the catalog.")
                                   : QFileInfo(sourcePath).fileName(),
                           QStringLiteral("muted")));
    }
    auto* error = label({}, QStringLiteral("muted"));
    form->addRow(error);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    form->addRow(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        if (password->text().trimmed().isEmpty() || (!recover && !importFile && value->document()->isEmpty())
            || (!record.hasPayload && !recover && password->text() != confirm->text())) {
            error->setText(tr("Enter the required value and this credential's own password."));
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
        return;
    }
    const auto key = payloadKey(text);
    if (!record.hasPayload && !recover && m_store->usesKey(*key)) {
        m_status->setText(tr("Use a credential password different from the catalog password."));
        return;
    }
    // Approve the second factor before the current credential KDBX is decrypted.
    if (!approveAuthenticator(record, SecretAction::Edit)) {
        return;
    }
    if (record.hasPayload) {
        QByteArray checksum;
        if (!verifyPayload(m_payloadDirectory, previousReference, key, &checksum)
            || (!record.payloadDigest.isEmpty() && record.payloadDigest != checksum)) {
            m_status->setText(tr("Could not unlock or verify the current credential file."));
            return;
        }
    }
    bool saved = false;
    if (recover) {
        const auto isFile = payloadIsFile(m_payloadDirectory, reference, key);
        saved = isFile.has_value();
        record.payloadFile = isFile.value_or(false);
    } else if (importFile) {
        constexpr qint64 MaxCredentialFile = 16 * 1024 * 1024;
        QFile input(sourcePath);
        if (!QFileInfo(sourcePath).isFile() || !input.open(QIODevice::ReadOnly)
            || input.size() <= 0 || input.size() > MaxCredentialFile) {
            m_status->setText(tr("Choose a readable credential file between 1 byte and 16 MiB."));
            return;
        }
        auto bytes = input.read(MaxCredentialFile + 1);
        saved = input.atEnd() && input.error() == QFile::NoError && bytes.size() <= MaxCredentialFile
                && writePayloadFile(m_payloadDirectory, reference, key, bytes, false);
        bytes.fill(0);
        record.payloadFile = true;
    } else {
        auto replacement = value->toPlainText();
        value->clear();
        saved = writePayloadPassword(m_payloadDirectory, reference, key, replacement, false);
        replacement.fill(QChar());
    }
    if (!saved || !verifyPayload(m_payloadDirectory, reference, key, &record.payloadDigest)) {
        m_status->setText(tr("Could not save or open the credential file. Check its password and try again."));
        return;
    }
    const bool replacing = record.hasPayload;
    record.hasPayload = true;
    record.payloadId = reference.vaultId;
    QString saveError;
    if (!m_store->saveRecord(record, saveError)) {
        m_status->setText(tr("%1 Retry the action to finish linking the staged credential.").arg(saveError));
        return;
    }
    m_records[current] = record;
    if (replacing) {
        QFile::remove(payloadPath(m_payloadDirectory, previousReference));
    }
    showSelected();
    m_status->setText(tr("Credential value saved."));
}

void ProjectVaultWidget::storeSharedPayload(bool importFile)
{
    const auto index = selectedRecord();
    if (index < 0 || !m_store->isOpen()) {
        return;
    }
    auto record = m_records[index];
    const bool replacing = record.hasPayload;
    if (replacing && record.payloadFile != importFile) {
        return;
    }
    QString sourcePath;
    if (importFile) {
        sourcePath = QFileDialog::getOpenFileName(this, tr("Import credential file"));
        if (sourcePath.isEmpty()) {
            return;
        }
    }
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
    auto* value = new QPlainTextEdit(&dialog);
    value->setUndoRedoEnabled(false);
    value->setMinimumHeight(120);
    const auto wipeDialog = qScopeGuard([password, value] {
        wipeText(password);
        value->clear();
    });
    if (!importFile) {
        form->addRow(replacing ? tr("New value") : tr("Value"), value);
        if (record.type == m_types[1]) {
            auto* generate = new QPushButton(tr("Generate password"));
            form->addRow(generate);
            connect(generate, &QPushButton::clicked, &dialog, [value] {
                PasswordGenerator generator;
                generator.setLength(24);
                value->setPlainText(generator.generatePassword());
            });
        }
    } else {
        value->hide();
        form->addRow(label(QFileInfo(sourcePath).fileName(), QStringLiteral("muted")));
    }
    auto* error = label({}, QStringLiteral("muted"));
    form->addRow(error);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    form->addRow(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        if (password->text().isEmpty() || (!importFile && value->document()->isEmpty())) {
            error->setText(tr("Enter the value and the catalog password."));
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
        return;
    }
    const auto key = payloadKey(text);
    if (!m_store->usesKey(*key)) {
        m_status->setText(tr("Enter the catalog password. Standard credentials are stored with it."));
        return;
    }
    // Approve the second factor before the shared vault is decrypted.
    if (!approveAuthenticator(record, SecretAction::Edit)) {
        return;
    }
    const auto afterAuth = selectedRecord();
    if (afterAuth != current || m_records[afterAuth].id != record.id || !m_store->isOpen()) {
        return;
    }
    const auto entryId = payloadForRecord(record).entryId;
    std::optional<SharedVaultReference> staged;
    if (importFile) {
        constexpr qint64 MaxCredentialFile = 16 * 1024 * 1024;
        QFile input(sourcePath);
        if (!QFileInfo(sourcePath).isFile() || !input.open(QIODevice::ReadOnly)
            || input.size() <= 0 || input.size() > MaxCredentialFile) {
            m_status->setText(tr("Choose a readable credential file between 1 byte and 16 MiB."));
            return;
        }
        auto bytes = input.read(MaxCredentialFile + 1);
        if (input.atEnd() && input.error() == QFile::NoError && bytes.size() <= MaxCredentialFile) {
            staged = stageSharedFile(m_payloadDirectory, m_store->sharedVault(), entryId, key, bytes, replacing);
        }
        bytes.fill(0);
    } else {
        auto replacement = value->toPlainText();
        value->clear();
        staged = stageSharedPassword(m_payloadDirectory, m_store->sharedVault(), entryId, key, replacement, replacing);
        replacement.fill(QChar());
    }
    if (!staged) {
        m_status->setText(tr("Could not save to the shared vault. The previous version was retained."));
        return;
    }
    record.hasPayload = true;
    record.payloadShared = true;
    record.payloadFile = importFile;
    record.payloadDigest.clear();
    QString saveError;
    // Catalog second: it publishes the staged shared generation, or discards it on failure.
    if (!m_store->saveRecord(record, saveError, &*staged)) {
        m_status->setText(tr("%1 The previous version was retained; retry the action.").arg(saveError));
        return;
    }
    m_records[current] = record;
    showSelected();
    m_status->setText(tr("Credential value saved to the shared vault."));
}

void ProjectVaultWidget::requestSampleAction(bool reveal)
{
    if (!m_sample) {
        return;
    }
    if (reveal && m_revealed) {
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
        m_revealed = true;
        m_secret->setText(tr("sample-value-%1").arg(index + 1));
        m_reveal->setText(tr("Hide"));
        m_status->setText(tr("Sample value visible for 15 seconds."));
        m_expiry->start(15000);
        startCountdown(15000);
    } else {
        m_status->setText(tr("Copy simulated. Clipboard untouched."));
        m_expiry->start(5000);
        startCountdown(5000);
    }
}

void ProjectVaultWidget::editMetadata(bool add)
{
    maskSecret();
    const auto index = selectedRecord();
    if (!add && index < 0) {
        return;
    }
    CatalogRecord record = add ? CatalogRecord{} : m_records[index];
    QDialog dialog(this);
    dialog.setWindowTitle(add ? tr("Add credential metadata") : tr("Edit credential metadata"));
    auto* fields = new QFormLayout(&dialog);
    auto* name = new QLineEdit(record.name);
    auto* project = new QLineEdit(add ? m_project : record.projects.join(QStringLiteral(", ")));
    auto* service = new QLineEdit(record.service);
    name->setObjectName(QStringLiteral("recordName"));
    project->setObjectName(QStringLiteral("recordProject"));
    service->setObjectName(QStringLiteral("recordService"));
    auto* environment = combo(tr("Environment"), environmentChoices());
    environment->setObjectName(QStringLiteral("recordEnvironment"));
    environment->setEditable(true);
    environment->setInsertPolicy(QComboBox::NoInsert);
    environment->lineEdit()->setMaxLength(40);
    environment->lineEdit()->setPlaceholderText(tr("Production, Staging, or a custom name"));
    auto* type = combo(tr("Type"), m_types);
    if (!add) {
        environment->setCurrentText(record.environment);
        type->setCurrentText(record.type);
    }
    // The tier decides which password opens the stored value. It follows the default rule for a new
    // record until the user picks one, and it is locked once a value is stored.
    auto* tier = combo(tr("Protection tier"), {tr("Standard (catalog password)"), tr("Independent vault (own password)")});
    tier->setObjectName(QStringLiteral("recordTier"));
    const auto defaultTier = [environment, type] {
        const auto typeIndex = type->currentIndex();
        return isProductionEnvironment(environment->currentText()) && (typeIndex == 3 || typeIndex == 4 || typeIndex == 6) ? 1
                                                                                                                         : 0;
    };
    const bool independentTier = record.protection == tr("Independent vault");
    tier->setCurrentIndex(add ? defaultTier() : record.hasPayload ? (record.payloadShared ? 0 : 1) : (independentTier ? 1 : 0));
    tier->setEnabled(!record.hasPayload);
    if (record.hasPayload) {
        tier->setToolTip(tr("The tier of a stored value cannot change. Delete and re-add the credential to move it."));
    }
    bool tierChosen = !add;
    connect(tier, &QComboBox::activated, &dialog, [&tierChosen] { tierChosen = true; });
    const auto followDefault = [&tierChosen, tier, defaultTier] {
        if (!tierChosen && tier->isEnabled()) {
            tier->setCurrentIndex(defaultTier());
        }
    };
    connect(environment, &QComboBox::currentTextChanged, &dialog, followDefault);
    connect(type, &QComboBox::currentIndexChanged, &dialog, followDefault);
    auto* variable = new QLineEdit(record.variable);
    auto* username = new QLineEdit(record.username);
    username->setObjectName(QStringLiteral("recordUsername"));
    auto* account = new QLineEdit(record.account);
    auto* console = new QLineEdit(record.consoleUrl);
    auto* notes = new QPlainTextEdit(record.notes);
    notes->setObjectName(QStringLiteral("recordNotes"));
    notes->setPlaceholderText(tr("Metadata only. Do not put secrets here."));
    notes->setTabChangesFocus(true);
    notes->setFixedHeight(84);
    for (auto* input : {name, project, service, account}) {
        input->setMaxLength(100);
    }
    username->setMaxLength(200);
    variable->setMaxLength(80);
    console->setMaxLength(2048);
    variable->setPlaceholderText(QStringLiteral("EXAMPLE_API_KEY"));
    username->setPlaceholderText(tr("Login name or email"));
    console->setPlaceholderText(QStringLiteral("https://console.example.com/"));
    // Optional ISO dates: a checkbox leaves the date unset; the picker never stores free text.
    const auto dateField = [](const QString& stored, const QString& objectName, QCheckBox*& set, QDateEdit*& picker) {
        auto* row = new QWidget();
        auto* rowLayout = new QHBoxLayout(row);
        rowLayout->setContentsMargins(0, 0, 0, 0);
        rowLayout->setSpacing(8);
        set = new QCheckBox(tr("Set"));
        set->setObjectName(objectName + QStringLiteral("Set"));
        picker = new QDateEdit();
        picker->setObjectName(objectName);
        picker->setCalendarPopup(true);
        picker->setDisplayFormat(QStringLiteral("yyyy-MM-dd"));
        const auto date = QDate::fromString(stored, Qt::ISODate);
        const bool valid = date.isValid() && date.toString(Qt::ISODate) == stored;
        set->setChecked(valid);
        picker->setDate(valid ? date : QDate::currentDate());
        picker->setEnabled(valid);
        QObject::connect(set, &QCheckBox::toggled, picker, &QWidget::setEnabled);
        rowLayout->addWidget(set);
        rowLayout->addWidget(picker, 1);
        return row;
    };
    QCheckBox* rotatedSet = nullptr;
    QDateEdit* rotated = nullptr;
    QCheckBox* dueSet = nullptr;
    QDateEdit* due = nullptr;
    auto* rotatedRow = dateField(record.rotated, QStringLiteral("recordRotated"), rotatedSet, rotated);
    auto* dueRow = dateField(record.due, QStringLiteral("recordDue"), dueSet, due);
    fields->addRow(tr("&Name"), name);
    fields->addRow(tr("&Project"), project);
    fields->addRow(tr("&Service"), service);
    fields->addRow(tr("&Environment"), environment);
    fields->addRow(tr("&Type"), type);
    fields->addRow(tr("Protection &tier"), tier);
    fields->addRow(label(tr("Standard values open with the catalog password. Independent vault values get their own "
                            "file and password."),
                         QStringLiteral("muted")));
    fields->addRow(tr("&Variable name"), variable);
    fields->addRow(tr("&Username / login"), username);
    fields->addRow(tr("&Account label"), account);
    fields->addRow(tr("Provider &console"), console);
    if (!m_sample) {
        fields->addRow(tr("&Last rotated"), rotatedRow);
        fields->addRow(tr("&Rotation due"), dueRow);
    } else {
        rotatedRow->setParent(&dialog);
        rotatedRow->hide();
        dueRow->setParent(&dialog);
        dueRow->hide();
    }
    fields->addRow(tr("N&otes (not for secrets)"), notes);
    fields->addRow(label(m_sample ? tr("Sample changes are discarded when you lock the vault.")
                                  : tr("Enter labels and metadata only. Credential values are stored separately."),
                         QStringLiteral("muted")));
    auto* errorLabel = label({}, QStringLiteral("muted"));
    fields->addRow(errorLabel);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    fields->addRow(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        record.name = name->text().trimmed();
        record.projects = project->text().split(QLatin1Char(','), Qt::SkipEmptyParts);
        record.service = service->text().trimmed();
        record.environment = environment->currentText().trimmed();
        record.type = type->currentText();
        record.variable = variable->text().trimmed();
        record.username = username->text().trimmed();
        record.account = account->text().trimmed();
        record.consoleUrl = console->text().trimmed();
        record.notes = notes->toPlainText().trimmed();
        if (!record.hasPayload) {
            record.protection = tier->currentIndex() == 1 ? tr("Independent vault") : tr("Standard");
        }
        if (record.name.isEmpty() || record.projects.join(QString()).trimmed().isEmpty() || record.service.isEmpty()) {
            errorLabel->setText(tr("Name, project, and service are required."));
            return;
        }
        if (record.environment.isEmpty() || record.environment.size() > 40) {
            errorLabel->setText(tr("Enter an environment name of up to 40 characters."));
            return;
        }
        if (record.notes.size() > 4000) {
            errorLabel->setText(tr("Keep notes under 4000 characters."));
            return;
        }
        if (!record.consoleUrl.isEmpty() && !validConsoleUrl(record.consoleUrl)) {
            errorLabel->setText(tr("Enter an HTTPS console URL without sign-in information, a query, or a fragment."));
            return;
        }
        if (!m_sample) {
            record.rotated = rotatedSet->isChecked() ? rotated->date().toString(Qt::ISODate) : QString();
            record.due = dueSet->isChecked() ? due->date().toString(Qt::ISODate) : QString();
            QString error;
            if (!m_store->saveRecord(record, error)) {
                errorLabel->setText(error);
                return;
            }
        }
        dialog.accept();
    });
    prepareDialog(dialog, 540, 680);
    if (dialog.exec() != QDialog::Accepted) {
        return;
    }
    if (!m_sample) {
        m_records = m_store->records();
    } else if (add) {
        m_records.append(record);
    } else {
        m_records[index] = record;
    }
    refreshChoices();
    navigateView(View::Vault);
    m_catalog->setCurrentCell(add ? m_catalog->rowCount() - 1 : index, 0);
    m_catalog->setFocus();
}

void ProjectVaultWidget::openAuditRecord()
{
    const auto* finding = m_audit->item(m_audit->currentRow(), 0);
    if (!finding) {
        return;
    }
    const int index = finding->data(Qt::UserRole).toInt();
    navigateView(View::Vault);
    m_catalog->setCurrentCell(index, 0);
    m_tabs->setCurrentIndex(1);
    m_tabs->setFocus();
}

void ProjectVaultWidget::lock()
{
    if (m_pages->currentWidget() != m_workspace) {
        return;
    }
    m_idle->stop();
    m_backupSchedule->stop();
    m_pages->setCurrentIndex(0);
    maskSecret();
    for (auto* dialog : findChildren<QDialog*>()) {
        if (dialog->isVisible()) {
            dialog->reject();
        }
    }
    m_store->close();
    m_records.clear();
    refreshChoices();
    refreshAudit();
    navigateView(View::Vault);
    m_sample = false;
    m_password->setText({});
    m_confirm->setText({});
    setWindowTitle(tr("Vaultwerk"));
    updateUnlockPage();
    animateReveal(m_pages->currentWidget(), 180);
    m_password->setFocus();
}
} // namespace ProjectVault
