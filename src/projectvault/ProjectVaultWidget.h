/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_PROJECTVAULTWIDGET_H
#define PROJECTVAULT_PROJECTVAULTWIDGET_H

#include "AccessController.h"
#include "Authenticator.h"
#include "CatalogStore.h"
#include "ProtectedClipboard.h"

#include <QDir>
#include <QMainWindow>
#include <QStringList>
#include <QVector>

#include <memory>
#include <optional>

class QButtonGroup;
class QComboBox;
class QCloseEvent;
class QDialog;
class QLabel;
class QLineEdit;
class QProgressBar;
class QPushButton;
class QSplitter;
class QStackedWidget;
class QTableWidget;
class QTabWidget;
class QTimer;
class QVariantAnimation;
class QVBoxLayout;

namespace ProjectVault
{
class ProjectVaultWidget final : public QMainWindow
{
public:
    explicit ProjectVaultWidget(const QString& catalogPath, const QString& storageRoot = {});

private:
    void closeEvent(QCloseEvent* event) override;
    void changeEvent(QEvent* event) override;
    bool eventFilter(QObject* object, QEvent* event) override;
    enum class View
    {
        Vault,
        Services,
        Audit,
        Project,
        App
    };

    QVector<CatalogRecord> sampleRecords() const;
    QWidget* createUnlockPage();
    QWidget* createWorkspace();
    QWidget* createInspector();
    QWidget* createAudit();
    void updateUnlockPage();
    void openCatalog();
    void enterWorkspace(bool sample);
    void refreshChoices();
    void refreshAudit();
    void navigateView(View view, const QString& project = {});
    void setSidebarCollapsed(bool collapsed, bool animate = true);
    void setProjectsExpanded(bool expanded);
    void refreshSidebarIcons();
    void openSettingsMenu();
    void refreshCatalog();
    void showSelected();
    void maskSecret(bool clearClipboard = true);
    void revokeClipboard();
    void requestSampleAction(bool reveal);
    void revealPayload();
    void copyPayload();
    void storePayload(bool importFile);
    void storeSharedPayload(bool importFile);
    std::optional<QString> readTextValue(const CatalogRecord& record, const QSharedPointer<CompositeKey>& key) const;
    void refreshOtpCode();
    QStringList environmentChoices() const;
    void exportPayload();
    void deleteCredential();
    void backupSettings();
    void cloudBackupSettings();
    void saveBackup();
    void automaticBackupSettings();
    void runAutomaticBackup();
    QString backupSettingsPath() const;
    void restoreBackup();
    void restoreBackupFrom(const QString& source);
    bool confirmCatalogPassword(QWidget* parent, const QString& title);
    void configureAuthenticator();
    bool approveAuthenticator(const CatalogRecord& record, SecretAction action);
    QSharedPointer<CompositeKey> approvePayload(const CatalogRecord& record, SecretAction action, const QString& title);
    void editMetadata(bool add);
    void openAuditRecord();
    void lock();
    void setWideCatalog(bool wide);
    int selectedRecord() const;
    void applyTheme(bool dark, bool persist = true);
    void toggleTheme();
    void animateReveal(QWidget* target, int durationMs = 180);
    void animateShake(QWidget* target);
    void startCountdown(int durationMs);
    void stopCountdown();
    void prepareDialog(QDialog& dialog, int minWidth, int maxWidth = 720) const;
    QString promptText(QWidget* parent,
                       const QString& title,
                       const QString& labelText,
                       int echoMode,
                       const QString& initial,
                       bool* accepted,
                       int minWidth = 440,
                       int maxLength = 0) const;
    QString promptItem(QWidget* parent,
                       const QString& title,
                       const QString& labelText,
                       const QStringList& items,
                       bool* accepted,
                       int minWidth = 460) const;

    const QStringList m_projects{QStringLiteral("Website"), QStringLiteral("Mobile app"), QStringLiteral("Internal tools")};
    const QStringList m_services{QStringLiteral("Anthropic"), QStringLiteral("ElevenLabs"), QStringLiteral("Hostinger")};
    const QStringList m_environments{
        QStringLiteral("Production"), QStringLiteral("Development"), QStringLiteral("Staging")};
    const QStringList m_types{QStringLiteral("API key"),
                              QStringLiteral("Password"),
                              QStringLiteral("OAuth token"),
                              QStringLiteral("SSH private key"),
                              QStringLiteral("Encryption key"),
                              QStringLiteral("OTP seed"),
                              QStringLiteral("Recovery codes"),
                              QStringLiteral("Secure note")};
    std::unique_ptr<CatalogStore> m_store;
    QDir m_storageRoot;
    QDir m_payloadDirectory;
    AccessController m_access;
    ProtectedClipboard m_clipboard;
    QVector<CatalogRecord> m_records;
    QVector<OtpCode> m_otpCodes;
    View m_view = View::Vault;
    QString m_project;
    QString m_app;
    bool m_revealed = false;
    bool m_sample = false;
    bool m_createCatalog = false;
    bool m_runningBackup = false;
    bool m_darkMode = false;
    bool m_sidebarCollapsed = false;
    bool m_projectsExpanded = true;
    QStackedWidget* m_pages = nullptr;
    QStackedWidget* m_views = nullptr;
    QWidget* m_unlockCard = nullptr;
    QWidget* m_workspace = nullptr;
    QWidget* m_rail = nullptr;
    QLabel* m_railBrand = nullptr;
    QLabel* m_railLogo = nullptr;
    QPushButton* m_sidebarToggle = nullptr;
    QPushButton* m_navVault = nullptr;
    QPushButton* m_navServices = nullptr;
    QPushButton* m_navAudit = nullptr;
    QPushButton* m_projectsHeader = nullptr;
    QWidget* m_projectsContainer = nullptr;
    QVBoxLayout* m_projectsLayout = nullptr;
    QVector<QPushButton*> m_projectButtons;
    QPushButton* m_settingsButton = nullptr;
    QPushButton* m_lockButton = nullptr;
    QWidget* m_inspector = nullptr;
    QWidget* m_auditPage = nullptr;
    QWidget* m_filters = nullptr;
    QLabel* m_title = nullptr;
    QLabel* m_unlockTitle = nullptr;
    QLabel* m_unlockStatus = nullptr;
    QLabel* m_workspaceStatus = nullptr;
    QLineEdit* m_password = nullptr;
    QLineEdit* m_confirm = nullptr;
    QLineEdit* m_search = nullptr;
    QComboBox* m_service = nullptr;
    QComboBox* m_environment = nullptr;
    QComboBox* m_type = nullptr;
    QSplitter* m_splitter = nullptr;
    QTableWidget* m_catalog = nullptr;
    QTableWidget* m_audit = nullptr;
    QLabel* m_count = nullptr;
    QPushButton* m_add = nullptr;
    QPushButton* m_edit = nullptr;
    QPushButton* m_open = nullptr;
    QPushButton* m_console = nullptr;
    QPushButton* m_unlockThemeToggle = nullptr;
    QPushButton* m_railThemeToggle = nullptr;
    QTabWidget* m_tabs = nullptr;
    QLabel* m_recordTitle = nullptr;
    QLabel* m_recordSubtitle = nullptr;
    QLabel* m_envBadge = nullptr;
    QLabel* m_protectionBadge = nullptr;
    QLabel* m_metadata = nullptr;
    QLabel* m_secret = nullptr;
    QLabel* m_otpCode = nullptr;
    QWidget* m_secretPanel = nullptr;
    QProgressBar* m_countdownBar = nullptr;
    QVariantAnimation* m_countdownAnim = nullptr;
    QLabel* m_status = nullptr;
    QLabel* m_rotation = nullptr;
    QLabel* m_notes = nullptr;
    QPushButton* m_reveal = nullptr;
    QPushButton* m_copy = nullptr;
    QPushButton* m_storePayload = nullptr;
    QPushButton* m_import = nullptr;
    QPushButton* m_export = nullptr;
    QPushButton* m_delete = nullptr;
    QTimer* m_expiry = nullptr;
    QTimer* m_idle = nullptr;
    QTimer* m_clipExpiry = nullptr;
    QTimer* m_otpTimer = nullptr;
    QTimer* m_backupSchedule = nullptr;
};
} // namespace ProjectVault

#endif
