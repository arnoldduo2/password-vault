/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_INSPECTORPANE_H
#define PROJECTVAULT_INSPECTORPANE_H

#include "AuditEngine.h"
#include "CatalogStore.h"
#include "PaymentData.h"
#include "VaultIcons.h"

#include <QVector>
#include <QWidget>

class QFrame;
class QGridLayout;
class QLabel;
class QProgressBar;
class QPushButton;
class QScrollArea;
class QStackedWidget;
class QTabWidget;
class QVBoxLayout;
class QVariantAnimation;

namespace ProjectVault
{
// Pane 3: the selected record's metadata and actions, or "Select an item". It never reads a secret.
// The only secret it ever holds is the one value passed to setRevealed(), which mask() overwrites.
//
// Layout (Stitch "Main Vault" and "Key & Credential Inspector"): a header (type tile, name, protection pill,
// environment pill, age of the last rotation, Edit / Copy as .env / Copy), then the tabs Credentials,
// Rotation history and Notes. Credentials holds a fields card, SSH/certificate spec cards, metadata cards
// and the secondary actions (export, delete). Values are stored through the Edit dialog.
class InspectorPane final : public QWidget
{
    Q_OBJECT

public:
    explicit InspectorPane(QWidget* parent = nullptr);

    // Sample mode shows the sample actions (Reveal and Copy need sample approval, no storage actions).
    void setSampleMode(bool sample);
    void setDarkMode(bool dark);
    void showRecord(const CatalogRecord& record, const QVector<Finding>& findings);
    struct LinkedRecord
    {
        QUuid id;
        QString name;
        // What the record is to the account shown; unused when the record is the login itself.
        LinkKind kind = LinkKind::Codes;
    };
    // The "2FA and recovery codes" card, filled after showRecord(): an account lists its 2FA seed and its codes, or
    // offers to choose or create them; a seed or recovery codes show their login, or offer to link one.
    // `editable` is false in sample mode.
    void setLinks(bool account, const QVector<LinkedRecord>& links, bool editable);
    void showEmpty();
    // What the pane says while no item is selected.
    void setEmptyText(const QString& text);
    // Shows a revealed value until mask(). The label then holds the only reference to it.
    void setRevealed(const QString& value);
    // The payment item is open, until mask(): of its fields, only those in `stored` have a value.
    void setPaymentOpen(const QStringList& stored);
    // Shows one field of the payment item, in groups where that helps reading, until it is hidden or mask() runs.
    void showPaymentField(const QString& field, const QString& value);
    void hidePaymentField(const QString& field);
    void hidePaymentFields();
    bool paymentFieldShown(const QString& field) const;
    // Shows the current one-time code line (overwrites the previous text).
    void setOtpText(const QString& text);
    // Overwrites the revealed value and the one-time code, and resets the Reveal button.
    void mask();
    void setStatus(const QString& text);
    void startCountdown(int durationMs);
    void stopCountdown();
    void showRotationTab();

signals:
    void revealRequested();
    void copyRequested();
    void copyEnvRequested();
    // For the login shown: list its earlier passwords.
    void previousRequested();
    // `field` is the id of one field of the payment item shown.
    void paymentRevealRequested(const QString& field);
    void paymentCopyRequested(const QString& field);
    void editRequested();
    void removeRequested();
    void exportFileRequested();
    void openConsoleRequested();
    // For the account shown: link an existing seed or recovery codes, or create new ones.
    void chooseLinkedRequested(LinkKind kind);
    void createLinkedRequested(LinkKind kind);
    // For the unlinked seed or recovery codes shown: pick its login.
    void linkToLoginRequested();
    void openLinkedRequested(const QUuid& id);
    // `id` is the linked record shown in the row that was clicked.
    void unlinkRequested(const QUuid& id);
    void tabChanged();

private:
    // One encrypted field of a payment type.
    struct PaymentRow
    {
        QString type;
        PaymentField field;
        QFrame* row = nullptr;
        QLabel* value = nullptr;
        QPushButton* reveal = nullptr;
        QPushButton* copy = nullptr;
        bool shown = false;
    };
    void addPaymentRows(QVBoxLayout* card);
    PaymentRow* paymentRow(const QString& field);
    void hidePaymentRow(PaymentRow& row);
    void showPaymentSummary(const CatalogRecord& record, const QVector<Finding>& findings);
    QFrame* addRow(QVBoxLayout* card, const QString& caption, QLabel** captionOut = nullptr);
    void updateRowDividers();
    void refreshIcons();
    void setBlockMode(bool block, const QString& caption);
    void fillChips(const QStringList& chips);
    void fillHistory(const CatalogRecord& record, const QVector<Finding>& findings);

    bool m_sample = false;
    bool m_dark = false;
    bool m_shown = false;
    bool m_block = false;
    NavIcon m_icon = NavIcon::Vault;
    QString m_maskText;
    QStackedWidget* m_stack = nullptr;
    QLabel* m_empty = nullptr;
    QWidget* m_content = nullptr;
    QTabWidget* m_tabs = nullptr;
    // Header.
    QLabel* m_tile = nullptr;
    QLabel* m_recordTitle = nullptr;
    QLabel* m_envBadge = nullptr;
    QLabel* m_protectionBadge = nullptr;
    QLabel* m_rotatedAge = nullptr;
    QPushButton* m_edit = nullptr;
    QPushButton* m_copyEnv = nullptr;
    QPushButton* m_copy = nullptr;
    // Fields card rows.
    QFrame* m_fieldsCard = nullptr;
    QVector<QFrame*> m_rows;
    QFrame* m_userRow = nullptr;
    QLabel* m_userCaption = nullptr;
    QLabel* m_userValue = nullptr;
    QFrame* m_secretRow = nullptr;
    QLabel* m_secretCaption = nullptr;
    QLabel* m_sensitive = nullptr;
    QLabel* m_secret = nullptr;
    QScrollArea* m_secretPanel = nullptr;
    QPushButton* m_revealText = nullptr;
    QPushButton* m_revealIcon = nullptr;
    QPushButton* m_copyIcon = nullptr;
    QProgressBar* m_countdownBar = nullptr;
    QVariantAnimation* m_countdownAnim = nullptr;
    QFrame* m_variableRow = nullptr;
    QLabel* m_variableValue = nullptr;
    QFrame* m_accountRow = nullptr;
    QLabel* m_accountValue = nullptr;
    QFrame* m_linkRow = nullptr;
    QPushButton* m_link = nullptr;
    QFrame* m_otpRow = nullptr;
    QLabel* m_otpCode = nullptr;
    // Payment items: what the catalog knows about them, then one row per encrypted field.
    QFrame* m_paymentTypeRow = nullptr;
    QLabel* m_paymentType = nullptr;
    QFrame* m_providerRow = nullptr;
    QLabel* m_providerCaption = nullptr;
    QLabel* m_provider = nullptr;
    QFrame* m_lastFourRow = nullptr;
    QLabel* m_lastFour = nullptr;
    QFrame* m_expiresRow = nullptr;
    QLabel* m_expires = nullptr;
    // "Card expired" or "Card expires soon", under the month.
    QLabel* m_expiresFinding = nullptr;
    QFrame* m_networkRow = nullptr;
    QLabel* m_network = nullptr;
    QVector<PaymentRow> m_paymentRows;
    // The payment type shown, or empty.
    QString m_payment;
    // Spec cards (SSH keys and certificates).
    QWidget* m_specGrid = nullptr;
    QLabel* m_specAlgorithm = nullptr;
    QLabel* m_specProtection = nullptr;
    QLabel* m_specFile = nullptr;
    // Linked records.
    QFrame* m_linksCard = nullptr;
    QWidget* m_linksHost = nullptr;
    QVBoxLayout* m_linksLayout = nullptr;
    // Metadata cards.
    QFrame* m_tagsCard = nullptr;
    QFrame* m_policyCard = nullptr;
    QGridLayout* m_chipGrid = nullptr;
    QWidget* m_chipHost = nullptr;
    QLabel* m_policy = nullptr;
    // Secondary actions.
    QLabel* m_status = nullptr;
    QPushButton* m_export = nullptr;
    QPushButton* m_previous = nullptr;
    QPushButton* m_delete = nullptr;
    // Rotation history and notes tabs.
    QLabel* m_historyPolicy = nullptr;
    QVBoxLayout* m_historyLayout = nullptr;
    QWidget* m_historyHost = nullptr;
    QLabel* m_notes = nullptr;
};
} // namespace ProjectVault

#endif
