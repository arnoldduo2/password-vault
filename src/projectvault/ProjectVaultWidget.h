/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_PROJECTVAULTWIDGET_H
#define PROJECTVAULT_PROJECTVAULTWIDGET_H

#include "AccessController.h"
#include "AuditEngine.h"
#include "Authenticator.h"
#include "BrowserRegistration.h"
#include "CatalogStore.h"
#include "HelloProtection.h"
#include "Navigation.h"
#include "SignInPolicy.h"
#include "ProtectedClipboard.h"

#include <QDeadlineTimer>
#include <QDir>
#include <QMainWindow>
#include <QSet>
#include <QStringList>
#include <QUuid>
#include <QVector>

#include <functional>
#include <memory>
#include <optional>

class QAction;
class QCheckBox;
class QComboBox;
class QCloseEvent;
class QDialog;
class QLabel;
class QLineEdit;
class QPushButton;
class QStackedWidget;
class QSystemTrayIcon;
class QTimer;
class QVBoxLayout;

namespace ProjectVault
{
class AuditPage;
class GeneratorPage;
class InspectorPane;
class ItemListPane;
class OverviewPage;
class SettingsPage;
class StagedInstaller;
class UpdateService;
class Toast;
class Sidebar;
class VaultSession;
struct PaymentChange;
struct PaymentData;
struct RecordDraft;

// Controller: owns the catalog, every secret action (reveal, copy, store, approve, mask) and the pages.
// The Sidebar, ItemListPane and InspectorPane views only show metadata and emit requests.
class ProjectVaultWidget final : public QMainWindow
{
public:
    explicit ProjectVaultWidget(const QString& catalogPath, const QString& storageRoot = {});
    ~ProjectVaultWidget() override;

    // Called once by main(), never by the constructor: it may ask GitHub for the newest version.
    void startUpdates();
    // A downloaded, verified installer the user asked for. main() starts it after the window is gone.
    std::unique_ptr<StagedInstaller> takePendingInstaller();
    // What the browser connection may use, also while this window is locked.
    VaultSession& session();
    // Shows the window in front, also from the tray.
    void bringForward();
    // Called by main() for the vault in the usual place only. A copy with another data directory never has the browser
    // connection, even if its vault has a Vaultwerk PIN, and leaves the registered browsers alone.
    void allowBrowserConnection();
    // Whether another Vaultwerk has the connection, for the Settings page.
    void setBrowserTaken(bool taken);

private:
    friend class ProjectVaultWidgetTestAccess; // tests replace m_publishOverride; production never sets it
    void closeEvent(QCloseEvent* event) override;
    void changeEvent(QEvent* event) override;
    bool eventFilter(QObject* object, QEvent* event) override;

    void setUpdateService(std::unique_ptr<UpdateService> updates);
    void refreshUpdates();
    void showUpdate();
    // Locks everything and closes the application so that the setup can replace it.
    void installUpdate();

    QVector<CatalogRecord> sampleRecords() const;
    QWidget* createUnlockPage();
    void setMasterKeyVisible(bool visible);
    void refreshUnlockIcons();
    QWidget* createWorkspace();
    void updateUnlockPage();
    void openCatalog();
    void openWithRecoveryKey();
    // Opens or creates the catalog with the typed master key; `secret` is wiped.
    void unlockWith(QByteArray& secret);
    // The same for a catalog that the session kept open for the browser: a wrong key leaves it there.
    bool takeBackStore(const QByteArray& secret, QString& error);
    // Ends the use of m_store: the session keeps it for the browser or it is closed, and m_store is a closed one.
    void releaseStore();
    // The tray icon is there only while the browser connection is on; closing the window then only hides it.
    void refreshTray();
    // Shows on the tray icon whether the vault is unlocked, and for how much longer.
    void refreshTrayStatus();
    void quit();
    HelloProvider& hello();
    // Runs `work`, which may show a Windows Hello prompt, with the current page disabled.
    void duringHelloPrompt(const std::function<void()>& work);
    void refreshBrowserSettings();
    void toggleBrowser();
    void turnBrowserOn();
    void turnBrowserOff();
    void changeBrowserPin();
    // Registers other browsers, and keeps the PIN and everything else.
    void changeBrowsers();
    // One for each of AllBrowsers, ticked when it is registered.
    QVector<QCheckBox*> addBrowserBoxes(QVBoxLayout* layout) const;
    // Asks for a new Vaultwerk PIN, typed twice, and with `browsers` also for at least one browser. Empty when cancelled.
    QString askNewPin(const QString& title, const QString& accept, QVector<Browser>* browsers = nullptr);
    // Saves a change of the browser data and tells both sides, or says why it failed.
    bool saveBrowserAccess(const QString& title, const QJsonObject& access);
    QString bridgePath() const;
    // The guide for leaving Google Password Manager.
    void showLeavingGuide();
    void refreshSignInSettings();
    void saveRequirements(const QJsonObject& policy);
    void toggleHello();
    void enableHello();
    void disableHello();
    // Shows the recovery key once; true only after the user typed part of it back.
    bool confirmRecoveryKey(const QByteArray& secret);
    // Asks for a recovery key; empty when cancelled. `problem` says why it is being asked for, if anything.
    QByteArray askRecoveryKey(QWidget* parent, const QString& problem, bool* accepted = nullptr);
    // The verified catalog password, or empty after telling the user why.
    QString askCatalogPassword(QWidget* parent, const QString& title);
    // The key the typed master password stands for (with the second factor when on). Wipes `password`.
    QSharedPointer<CompositeKey> masterKey(QString& password) const;
    void enterWorkspace(bool sample);
    void refreshSidebar();
    // Shows the record under All items (or clears the page selection) and opens it in the inspector.
    void showRecord(const QUuid& id);
    // Findings for the current records, including reuse groups from the last approved "Run audit".
    QVector<Finding> currentFindings() const;
    // Forgets the last reuse check (lock, value or catalog change): passwords are "unchecked" again.
    void clearReuse();
    // "Run audit": catalog password and Authenticator once, then compares Standard account passwords in memory.
    void runAudit();
    void navigate(const NavSelection& selection);
    QString titleFor(const NavSelection& selection) const;
    void refreshList();
    void showSelected();
    void maskSecret(bool clearClipboard = true);
    void revokeClipboard();
    // `field` is the field's id for a payment item, else empty.
    void requestSampleAction(bool reveal, const QString& field = {});
    // Reveals (or hides) or copies one field of the selected payment item. The full approval for `action` opens the
    // item for m_paymentWindowMs, in which its other fields need no further approval. Revealing and copying
    // follow the same Settings row, so either approval covers both.
    void usePaymentField(const QString& field, SecretAction action);
    // Whether `id` is open, and its time not over: checked at every use, so a late timer gives nothing away.
    bool paymentOpen(const QUuid& id) const;
    // Overwrites the decrypted payment fields. maskSecret() does this too, for every reason it runs.
    void closePayment();
    void revealPayload();
    // Lists the earlier passwords of the selected login after the approval for Reveal. Restoring one saves it like a
    // typed value, with the same prompt.
    void showPreviousPasswords();
    void copyPayload(bool asEnv = false);
    void copyGenerated(const QString& value);
    bool publishSecret(const QString& text);
    // Stores the draft's values for the selected record: its value (text or a file) and, for an account, a 2FA seed
    // and recovery codes as linked records. Asks for the catalog password at most once, wipes the draft's secrets
    // and returns what to tell the user, including anything that was not saved.
    QString storeValues(RecordDraft& draft);
    // Independent vault: the record's own KDBX file and password. Returns true when the value was saved.
    // For a payment item, `payment` replaces `value`: see storePayment.
    struct PaymentWrite;
    bool storeIndependentValue(QString& value, const QString& filePath, const QString& originalName,
                               PaymentWrite* payment = nullptr);
    // Merges what the form changed into the stored fields of `record` (the selected record with its new metadata)
    // and saves both in one catalog commit, under the same approval as any other value. If the stored value can't
    // be read, nothing is changed. Returns what to tell the user.
    // The records here and below are copies on purpose: saving and locking replace m_records, and every prompt and
    // every read of a vault runs a nested event loop in which the app can lock.
    QString storePayment(CatalogRecord record, const PaymentChange& change);
    // Standard tier: asks for the catalog password (and the Authenticator code) before a shared-vault write.
    QSharedPointer<CompositeKey> approveSharedWrite(CatalogRecord record, bool replacing);
    bool writeSharedValue(CatalogRecord& record, QString& value, const QString& filePath, const QSharedPointer<CompositeKey>& key);
    // Replaces the account's 2FA seed, or creates a linked Standard record for the seed or recovery codes.
    bool storeLinkedSecret(const CatalogRecord& account, LinkKind kind, QString& secret,
                           const QSharedPointer<CompositeKey>& key);
    std::optional<QString> readTextValue(CatalogRecord record, const QSharedPointer<CompositeKey>& key) const;
    // Whether an approval for `id` still counts after a read: false once anything masked (see m_maskCount) since it
    // was given, when `masks` was the count.
    bool stillApproved(quint64 masks, const QUuid& id) const;
    // Says that a read was dropped because it no longer counted, if `id` is still the item shown.
    void reportInterrupted(const QUuid& id);
    // Shows why a save failed, and keeps it for the message that storeValues() or storePayment() ends with.
    void reportSaveProblem(const QString& text);
    void refreshOtpCode();
    QStringList environmentChoices() const;
    void exportPayload();
    void importPasswords();
    // After an import the exported file still holds every password in plain text.
    // Deletion is offered only when everything in the file was imported.
    // Only when `reasons` is empty: each line names something in the file that was not imported.
    void offerToDeleteImportFile(const QString& path, const QByteArray& digest, const QStringList& reasons);
    void deleteCredential();
    void backupSettings();
    void cloudBackupSettings();
    void saveBackup();
    // `snapshot`, when not empty, is saved in place of the catalog as it is now (see BackupService::save).
    void saveBackupOf(const QByteArray& snapshot);
    // Right after unlocking a vault of an older version: the next save makes it unreadable for that version.
    void offerUpgradeBackup(const QByteArray& snapshot);
    void automaticBackupSettings();
    void runAutomaticBackup();
    QString backupSettingsPath() const;
    void restoreBackup();
    void restoreBackupFrom(const QString& source);
    bool confirmCatalogPassword(QWidget* parent, const QString& title);
    void configureAuthenticator();
    bool approveAuthenticator(const CatalogRecord& record, SecretAction action);
    // The Authenticator step for any one-shot request: stillCurrent() must hold after the prompt; report() shows errors.
    // `acceptRecovery` lets the Authenticator recovery code stand in for the six-digit code.
    bool approveSecondFactor(const std::string& requestId,
                             SecretAction action,
                             const std::function<bool()>& stillCurrent,
                             const std::function<void(const QString&)>& report,
                             bool acceptRecovery = false);
    // The one gate for the sign-in requirements: asks for every factor in turn and stops at the first refusal.
    bool requireFactors(const QSet<Factor>& factors,
                        SecretAction action,
                        const std::string& requestId,
                        const std::function<bool()>& stillCurrent,
                        const std::function<void(const QString&)>& report);
    // What the grid asks for on this row in the unlocked vault.
    QSet<Factor> factorsFor(GatedAction action) const;
    bool authenticatorEnrolled() const;
    // What changing the protection itself asks for: every ticked factor, and Windows Hello while it is on.
    QSet<Factor> changeFactors() const;
    // Publishes to the protected clipboard with the usual expiry.
    bool copyProtected(const QString& value);
    bool verifyHello(const std::function<bool()>& stillCurrent, const std::function<void(const QString&)>& report);
    // The authenticator step of unlocking; `problem` says why it failed.
    bool verifyUnlockCode(QString& problem);
    // The Export factors before a backup is saved, uploaded or scheduled.
    bool approveBackup(QWidget* parent, const QString& title);
    QSharedPointer<CompositeKey> approvePayload(const CatalogRecord& record, SecretAction action, const QString& title);
    // `linkItem`, an unlinked seed or recovery codes record, opens the form for a new login that takes it.
    void editMetadata(bool add, const QString& focusField = {}, const QUuid& linkItem = {});
    // For the selected login: link an existing seed or recovery codes, or create new ones.
    void chooseLinked(LinkKind kind);
    void createLinked(LinkKind kind);
    // For the selected seed or recovery codes: pick the login it belongs to.
    void linkToLogin();
    // The other 2FA seeds of the login that seed `record` is linked to, with their link removed.
    QVector<CatalogRecord> displacedSeeds(const CatalogRecord& record) const;
    // Links the items to a login (or unlinks them, with a null one) in one catalog commit. Metadata only, so it
    // asks for no password.
    bool saveLinks(const QVector<QUuid>& items, const QUuid& login, QString& error);
    void changeLink(const QUuid& item, const QUuid& login);
    // Says there is nothing to choose from; true when the user wants to create one instead.
    bool offerCreate(const QString& title, const QString& text, const QString& action);
    // Locks this window. The session's lockAll() also ends the browser's use of the vault.
    void lock();
    void rejectDialogs();
    int selectedRecord() const;
    void applyTheme(bool dark, bool persist = true);
    void toggleTheme();
    void animateReveal(QWidget* target, int durationMs = 180);
    void animateShake(QWidget* target);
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

    // Open only while this window is unlocked. Locking can replace it, so never keep a reference to it over a prompt.
    std::unique_ptr<CatalogStore> m_store;
    std::unique_ptr<VaultSession> m_session;
    std::unique_ptr<QSystemTrayIcon> m_tray;
    QAction* m_trayStatus = nullptr;
    QAction* m_trayOpen = nullptr;
    QAction* m_trayLock = nullptr;
    QTimer* m_trayClock = nullptr;
    std::optional<bool> m_trayShown;
    // Tests have no tray, and no application to end.
    std::function<bool()> m_trayAvailable;
    std::function<void()> m_exit;
    // Where the browsers are registered, and where the helper and the extension are. Tests replace both.
    QString m_registryRoot;
    QDir m_programFolder;
    std::function<void(const QUrl&)> m_openFolder;
    bool m_browserAllowed = false;
    bool m_browserTaken = false;
    bool m_quitting = false;
    // Made on first use; tests put a fake here so Windows is never asked.
    std::unique_ptr<HelloProvider> m_hello;
    QDir m_storageRoot;
    QDir m_payloadDirectory;
    AccessController m_access;
    ProtectedClipboard m_clipboard;
    std::function<bool(const QString&)> m_publishOverride;
    QVector<CatalogRecord> m_records;
    QVector<OtpCode> m_otpCodes;
    NavSelection m_selection;
    // Filter pill on All items; Category::All when no pill narrows the list.
    Category m_filter = Category::All;
    QUuid m_selectedId;
    // Last "Run audit" result: groups of record ids only (no value, no hash), for one shared-vault generation.
    QVector<QVector<QUuid>> m_reuseGroups;
    QUuid m_reuseGeneration;
    bool m_reuseChecked = false;
    // The open payment item: the only place its decrypted fields are held.
    std::unique_ptr<PaymentData> m_payment;
    QUuid m_paymentId;
    QDeadlineTimer m_paymentDeadline;
    // Tests shorten it; production never sets it.
    int m_paymentWindowMs = 60000;
    // Counts maskSecret(): reading a vault runs a nested event loop, in which leaving the app, another page or an
    // edit can mask before there is anything to hide.
    quint64 m_maskCount = 0;
    QString m_saveProblem;
    bool m_revealed = false;
    bool m_sample = false;
    bool m_createCatalog = false;
    bool m_runningBackup = false;
    bool m_darkMode = false;
    std::unique_ptr<UpdateService> m_updates;
    std::unique_ptr<StagedInstaller> m_pendingInstaller;
    QPushButton* m_unlockUpdate = nullptr;
    QStackedWidget* m_pages = nullptr;
    QStackedWidget* m_views = nullptr;
    QWidget* m_unlockCard = nullptr;
    QWidget* m_workspace = nullptr;
    QWidget* m_listPage = nullptr;
    OverviewPage* m_overviewPage = nullptr;
    AuditPage* m_auditPage = nullptr;
    GeneratorPage* m_generatorPage = nullptr;
    SettingsPage* m_settingsPage = nullptr;
    Toast* m_toast = nullptr;
    Sidebar* m_sidebar = nullptr;
    ItemListPane* m_list = nullptr;
    InspectorPane* m_inspector = nullptr;
    QLabel* m_unlockLogo = nullptr;
    QLabel* m_unlockIcon = nullptr;
    QLabel* m_unlockTitle = nullptr;
    QLabel* m_unlockSubtitle = nullptr;
    QAction* m_showKey = nullptr;
    QLabel* m_unlockStatus = nullptr;
    QLineEdit* m_password = nullptr;
    QLineEdit* m_confirm = nullptr;
    QPushButton* m_open = nullptr;
    QPushButton* m_useRecovery = nullptr;
    QPushButton* m_unlockThemeToggle = nullptr;
    QTimer* m_expiry = nullptr;
    QTimer* m_idle = nullptr;
    QTimer* m_clipExpiry = nullptr;
    QTimer* m_otpTimer = nullptr;
    QTimer* m_backupSchedule = nullptr;
};
} // namespace ProjectVault

#endif
