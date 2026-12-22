/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

// Payment items in the application window, offscreen: the form, storing, editing and the item page.
// Only standard fake numbers are used.

#include "FakeHello.h"
#include "projectvault/BackupService.h"
#include "projectvault/ImportDialog.h"
#include "projectvault/ItemTypes.h"
#include "projectvault/PayloadStore.h"
#include "projectvault/PaymentData.h"
#include "projectvault/ProjectVaultWidget.h"
#include "core/Totp.h"
#include "crypto/Crypto.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QApplication>
#include <QComboBox>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QFrame>
#include <QInputDialog>
#include <QJsonDocument>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QTimer>

#include <algorithm>
#include <functional>

namespace ProjectVault
{
// Friend of ProjectVaultWidget.
class ProjectVaultWidgetTestAccess
{
public:
    static FakeHello* useFakeHello(ProjectVaultWidget& widget)
    {
        auto fake = std::make_unique<FakeHello>();
        auto* raw = fake.get();
        widget.m_hello = std::move(fake);
        return raw;
    }
    static void setPublisher(ProjectVaultWidget& widget, std::function<bool(const QString&)> publisher)
    {
        widget.m_publishOverride = std::move(publisher);
    }
    static void setPaymentWindow(ProjectVaultWidget& widget, int milliseconds)
    {
        widget.m_paymentWindowMs = milliseconds;
    }
    // Whether decrypted fields are in memory.
    static bool paymentHeld(const ProjectVaultWidget& widget)
    {
        return widget.m_payment != nullptr;
    }
    // As if the time were over while the timer has not fired yet.
    static void delayTimer(ProjectVaultWidget& widget)
    {
        widget.m_paymentDeadline = QDeadlineTimer(0);
    }
    static CatalogStore& store(ProjectVaultWidget& widget)
    {
        return *widget.m_store;
    }
    static const QDir& payloads(const ProjectVaultWidget& widget)
    {
        return widget.m_payloadDirectory;
    }
    static CatalogRecord record(const ProjectVaultWidget& widget, const QString& name)
    {
        for (const auto& record : widget.m_records) {
            if (record.name == name) {
                return record;
            }
        }
        qFatal("Record missing: %s", qPrintable(name));
        return {};
    }
    // The stored text of a Standard record, or of one with its own password.
    static QString stored(ProjectVaultWidget& widget, const CatalogRecord& record, const QString& password)
    {
        if (record.payloadShared) {
            return readSharedPassword(widget.m_payloadDirectory, widget.m_store->sharedVault(),
                                      payloadForRecord(record).entryId, widget.m_store->keyFor(password))
                .value_or(QString());
        }
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(password));
        return readPayloadPassword(widget.m_payloadDirectory, payloadForRecord(record), key, record.payloadDigest)
            .value_or(QString());
    }
    // Puts any text in a Standard record, as a damaged or newer vault could hold.
    static void overwrite(ProjectVaultWidget& widget, CatalogRecord record, QString text, const QString& password)
    {
        if (!widget.writeSharedValue(record, text, {}, widget.m_store->keyFor(password))) {
            qFatal("Test overwrite failed");
        }
    }
};
} // namespace ProjectVault

namespace
{
using Access = ProjectVault::ProjectVaultWidgetTestAccess;
using ProjectVault::CatalogRecord;
using ProjectVault::ProjectVaultWidget;
namespace TypeName = ProjectVault::TypeName;
using Fields = QMap<QString, QString>;

const auto Password = QStringLiteral("dummy-payment-catalog-password");
const auto OwnPassword = QStringLiteral("dummy-payment-own-password");
const auto CardNumber = QStringLiteral("4111 1111 1111 1111");

void require(bool condition, const char* context)
{
    if (!condition) {
        qFatal("Payment window regression: %s", context);
    }
}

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

void select(ProjectVaultWidget& window, const QString& name)
{
    button(window, QStringLiteral("All items"))->click();
    auto* list = credentials(window);
    for (int row = 0; row < list->count(); ++row) {
        if (list->item(row)->data(Qt::AccessibleTextRole).toString() == name) {
            list->setCurrentRow(row);
            QApplication::processEvents();
            return;
        }
    }
    qFatal("Not listed under All items: %s", qPrintable(name));
}

template <typename T> T* field(QWidget* dialog, const char* name)
{
    auto* widget = dialog->findChild<T*>(QString::fromLatin1(name));
    require(widget, name);
    return widget;
}

// The visible payment input or Clear button of a field.
template <typename T> T* paymentWidget(QWidget* dialog, const char* name, const QString& id)
{
    for (auto* candidate : dialog->findChildren<T*>(QString::fromLatin1(name))) {
        if (candidate->isVisible() && candidate->property("field").toString() == id) {
            return candidate;
        }
    }
    qFatal("Payment field missing: %s", qPrintable(id));
    return nullptr;
}

QString formError(QWidget* dialog)
{
    for (auto* candidate : dialog->findChildren<QLabel*>()) {
        if (candidate->accessibleName() == QStringLiteral("Form error")) {
            return candidate->isVisible() ? candidate->text() : QString();
        }
    }
    return {};
}

bool showsText(QWidget& parent, const QString& text)
{
    for (auto* candidate : parent.findChildren<QLabel*>()) {
        if (candidate->isVisible() && candidate->text().contains(text)) {
            return true;
        }
    }
    return false;
}

void press(QWidget* dialog, QDialogButtonBox::StandardButton which = QDialogButtonBox::Save)
{
    dialog->findChild<QDialogButtonBox*>()->button(which)->click();
}

// Polls from inside nested event loops and runs action on the first match.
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

QWidget* activeRecordDialog()
{
    auto* widget = QApplication::activeModalWidget();
    return widget && widget->isVisible() && widget->objectName() == QStringLiteral("recordDialog") ? widget : nullptr;
}

QWidget* activeStorePrompt()
{
    auto* widget = QApplication::activeModalWidget();
    return widget && widget->isVisible()
                   && (widget->windowTitle() == QStringLiteral("Store credential value")
                       || widget->windowTitle() == QStringLiteral("Replace credential value"))
               ? widget
               : nullptr;
}

// Answers the password prompt that follows a save; an empty password cancels it.
void answerStore(const QString& password)
{
    whenShown(activeStorePrompt, [password](QWidget* dialog) {
        if (password.isEmpty()) {
            press(dialog, QDialogButtonBox::Cancel);
            return;
        }
        for (auto* input : dialog->findChildren<QLineEdit*>()) {
            if (input->isVisible()) {
                input->setText(password);
            }
        }
        press(dialog);
    });
}

void createVault(ProjectVaultWidget& window)
{
    window.resize(1280, 800);
    window.show();
    QApplication::processEvents();
    for (auto* input : window.findChildren<QLineEdit*>()) {
        if (input->isVisible()
            && (input->accessibleName() == QStringLiteral("Master key")
                || input->accessibleName() == QStringLiteral("Confirm master key"))) {
            input->setText(Password);
        }
    }
    button(window, QStringLiteral("Create encrypted vault"))->click();
    QApplication::processEvents();
}

struct Item
{
    QString name;
    QString type;
    Fields fields;
    QString service;
    QString expires;
    QString network;
    bool ownPassword = false;
};

void addItem(ProjectVaultWidget& window, const Item& item)
{
    answerStore(item.ownPassword ? OwnPassword : Password);
    whenShown(activeRecordDialog, [&item](QWidget* dialog) {
        button(*dialog, QStringLiteral("Payment"))->click();
        field<QComboBox>(dialog, "recordPaymentType")->setCurrentText(item.type);
        field<QLineEdit>(dialog, "recordName")->setText(item.name);
        field<QLineEdit>(dialog, "recordService")->setText(item.service);
        field<QLineEdit>(dialog, "recordExpires")->setText(item.expires);
        field<QLineEdit>(dialog, "recordNetwork")->setText(item.network);
        if (field<QComboBox>(dialog, "recordTier")->currentIndex() != 0) {
            qFatal("A payment item does not start as Standard");
        }
        field<QComboBox>(dialog, "recordTier")->setCurrentIndex(item.ownPassword ? 1 : 0);
        for (auto it = item.fields.cbegin(); it != item.fields.cend(); ++it) {
            paymentWidget<QLineEdit>(dialog, "paymentInput", it.key())->setText(it.value());
        }
        press(dialog);
        if (dialog->isVisible()) {
            qFatal("%s was not accepted: %s", qPrintable(item.name), qPrintable(formError(dialog)));
        }
    });
    button(window, QStringLiteral("New secret"))->click();
    QApplication::processEvents();
}

// Opens Edit on the item, runs `change` on the form and answers the prompt that follows a change of its fields.
void editItem(ProjectVaultWidget& window, const QString& name, const std::function<void(QWidget*)>& change,
              const QString& password)
{
    select(window, name);
    answerStore(password);
    whenShown(activeRecordDialog, [change](QWidget* dialog) {
        change(dialog);
        press(dialog);
    });
    button(window, QStringLiteral("Edit"))->click();
    QApplication::processEvents();
}

Fields storedFields(ProjectVaultWidget& window, const QString& name, const QString& password = Password)
{
    const auto record = Access::record(window, name);
    ProjectVault::PaymentData data;
    require(ProjectVault::readPayment(record.type, Access::stored(window, record, password), data)
                == ProjectVault::PaymentRead::Ok,
            "the stored value is payment JSON");
    return data.values;
}

const Item& card()
{
    static const Item item{QStringLiteral("Test card"),
                           TypeName::PaymentCard,
                           {{QStringLiteral("cardholder"), QStringLiteral("Test Person")},
                            {QStringLiteral("number"), CardNumber},
                            {QStringLiteral("cvv"), QStringLiteral("123")},
                            {QStringLiteral("pin"), QStringLiteral("9876")}},
                           QStringLiteral("Example Bank"),
                           QStringLiteral("09/27"),
                           {}};
    return item;
}

QVector<Item> allItems()
{
    return {card(),
            {QStringLiteral("Test account"),
             TypeName::BankAccount,
             {{QStringLiteral("holder"), QStringLiteral("Test Person")},
              {QStringLiteral("accountNumber"), QStringLiteral("00012345678")},
              {QStringLiteral("iban"), QStringLiteral("GB82 WEST 1234 5698 7654 32")},
              {QStringLiteral("bic"), QStringLiteral("TESTGB2L")},
              {QStringLiteral("branch"), QStringLiteral("12-34-56")},
              {QStringLiteral("pin"), QStringLiteral("2468")}},
             QStringLiteral("Example Bank"),
             {},
             {}},
            {QStringLiteral("Test pay app"),
             TypeName::OnlineWallet,
             {{QStringLiteral("contact"), QStringLiteral("wallet@example.test")},
              {QStringLiteral("accountNumber"), QStringLiteral("0123456789")},
              {QStringLiteral("pin"), QStringLiteral("1357")},
              {QStringLiteral("password"), QStringLiteral("dummy wallet password")}},
             QStringLiteral("Example Pay"),
             {},
             {}},
            {QStringLiteral("Test crypto"),
             TypeName::CryptoWallet,
             {{QStringLiteral("address"), QStringLiteral("dummy-public-address")},
              {QStringLiteral("phrase"), QStringLiteral("abandon ").repeated(12)},
              {QStringLiteral("privateKey"), QStringLiteral("0123456789abcdef").repeated(4)},
              {QStringLiteral("passphrase"), QStringLiteral("dummy extra passphrase")},
              {QStringLiteral("pin"), QStringLiteral("8642")}},
             QStringLiteral("Example Wallet"),
             {},
             QStringLiteral("Bitcoin")}};
}

QPushButton* navEntry(QWidget& window, ProjectVault::Category category)
{
    for (auto* entry : window.findChildren<QPushButton*>(QStringLiteral("navItem"))) {
        if (entry->property("category").isValid() && entry->property("category").toInt() == static_cast<int>(category)) {
            return entry;
        }
    }
    qFatal("Sidebar entry missing");
    return nullptr;
}

// The Payments category: sidebar, empty text, a new item, search and the Overview tile.
void testPaymentCategory()
{
    using ProjectVault::Category;
    QTemporaryDir directory;
    ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    createVault(window);
    window.resize(980, 640);
    QApplication::processEvents();
    auto* entry = navEntry(window, Category::Payments);
    const auto emptyText = QStringLiteral("No payment items yet");
    navEntry(window, Category::Notes)->click();
    require(!showsText(window, emptyText), "the empty text belongs to Payments");

    // Reached from its neighbour with Tab, scrolled into view, and opened with the keyboard.
    window.activateWindow();
    navEntry(window, Category::Notes)->setFocus();
    const auto type = [](QWidget* target, int key, const QString& text) {
        for (const auto kind : {QEvent::KeyPress, QEvent::KeyRelease}) {
            QKeyEvent event(kind, key, Qt::NoModifier, text);
            QApplication::sendEvent(target, &event);
        }
    };
    type(navEntry(window, Category::Notes), Qt::Key_Tab, QStringLiteral("\t"));
    require(entry->hasFocus(), "Tab goes from Secure notes to Payments");
    QApplication::processEvents();
    auto* view = window.findChild<QScrollArea*>(QStringLiteral("sidebarScroll"))->viewport();
    require(view->rect().contains(QRect(entry->mapTo(view, QPoint()), entry->size())), "the focused entry is in view");
    type(entry, Qt::Key_Space, QStringLiteral(" "));
    QApplication::processEvents();
    require(entry->isChecked() && showsText(window, emptyText), "an empty category explains itself");
    button(window, QStringLiteral("Collapse sidebar"))->click();
    require(entry->isVisible() && entry->text().isEmpty() && !entry->icon().isNull()
                && entry->toolTip() == QStringLiteral("Payments"),
            "the collapsed sidebar keeps its icon and name");
    button(window, QStringLiteral("Expand sidebar"))->click();

    bool started = false;
    whenShown(activeRecordDialog, [&started](QWidget* dialog) {
        started = button(*dialog, QStringLiteral("Payment"))->isChecked();
        static_cast<QDialog*>(dialog)->reject();
    });
    button(window, QStringLiteral("New secret"))->click();
    require(started, "a new item from Payments is a payment");

    addItem(window, card());
    addItem(window, allItems().last());
    require(entry->isChecked() && credentials(window)->count() == 2 && !showsText(window, emptyText)
                && entry->findChild<QLabel*>(QStringLiteral("navCount"))->text() == QStringLiteral("2"),
            "new items stay listed under Payments");
    auto* search = window.findChild<QLineEdit*>(QStringLiteral("listSearch"));
    const auto found = [&](const QString& text) {
        search->setText(text);
        QApplication::processEvents();
        return credentials(window)->count();
    };
    require(found(QStringLiteral("1111")) == 1 && found(QStringLiteral("example bank")) == 1
                && found(QStringLiteral("bitcoin")) == 1 && found(QStringLiteral("Test card")) == 1,
            "found by name, bank, last four and network");
    for (const auto& hidden : {QStringLiteral("4111"), QStringLiteral("9876"), QStringLiteral("Test Person"),
                               QStringLiteral("abandon"), QStringLiteral("dummy-public-address")}) {
        require(found(hidden) == 0, "encrypted fields are never searched");
    }
    require(!showsText(window, emptyText), "a search without a match is not an empty category");
    search->clear();

    button(window, QStringLiteral("Overview"))->click();
    QApplication::processEvents();
    for (auto* tile : window.findChildren<QPushButton*>(QStringLiteral("categoryTile"))) {
        auto* name = tile->findChild<QLabel*>(QStringLiteral("tileName"));
        require(!name->text().contains(QChar(0x2026)), "tile names fit a small window");
        if (tile->property("category").toInt() == static_cast<int>(Category::Payments)) {
            require(tile->findChild<QLabel*>(QStringLiteral("tileCount"))->text() == QStringLiteral("2"), "Overview count");
            tile->click();
            QApplication::processEvents();
            require(entry->isChecked() && credentials(window)->count() == 2, "the tile opens the category");
            return;
        }
    }
    qFatal("Payments tile missing");
}

// The audit warns about card expiry, opens the card, and never compares payment items as passwords.
void testCardExpiryAudit()
{
    QTemporaryDir directory;
    ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    createVault(window);
    window.resize(980, 640);
    auto expired = card();
    expired.name = QStringLiteral("Expired card");
    expired.expires = QStringLiteral("01/20");
    auto soon = card();
    soon.name = QStringLiteral("Current card");
    soon.expires = QDate::currentDate().toString(QStringLiteral("MM/yyyy"));
    auto open = card();
    open.name = QStringLiteral("Card without expiry");
    open.expires.clear();
    for (const auto& item : {soon, expired, open}) {
        addItem(window, item);
    }
    const auto showAudit = [&window] {
        for (auto* entry : window.findChildren<QPushButton*>(QStringLiteral("navItem"))) {
            if (entry->accessibleName() == QStringLiteral("Security audit")) {
                entry->click();
            }
        }
        QApplication::processEvents();
        QVector<QFrame*> rows;
        for (auto* row : window.findChildren<QFrame*>(QStringLiteral("auditRow"))) {
            if (row->isVisible()) {
                rows.append(row);
            }
        }
        std::sort(rows.begin(), rows.end(), [](QFrame* a, QFrame* b) { return a->y() < b->y(); });
        return rows;
    };
    const auto rows = showAudit();
    require(rows.size() == 2 && showsText(window, QStringLiteral("Card expired"))
                && showsText(window, QStringLiteral("Card expires soon")),
            "one finding for each card with a near or past expiry");
    require(rows[0]->property("kind").toString() == QStringLiteral("cardExpired")
                && rows[1]->property("kind").toString() == QStringLiteral("cardSoon"),
            "the expired card comes first");
    for (auto* tab : window.findChildren<QPushButton*>(QStringLiteral("auditTab"))) {
        require(tab->mapTo(&window, QPoint(tab->width(), 0)).x() <= window.width() && tab->width() >= tab->sizeHint().width(),
                "the tabs fit a small window");
        if (tab->accessibleName() == QStringLiteral("Cards")) {
            require(tab->property("count").toInt() == 2, "count of the Cards tab");
        }
    }

    whenShown([]() -> QWidget* { return qobject_cast<QInputDialog*>(QApplication::activeModalWidget()); },
              [](QWidget* prompt) {
                  static_cast<QInputDialog*>(prompt)->setTextValue(Password);
                  static_cast<QInputDialog*>(prompt)->accept();
              });
    button(window, QStringLiteral("Run audit"))->click();
    QApplication::processEvents();
    require(showsText(window, QStringLiteral("0 Standard accounts compared")) && showAudit().size() == 2,
            "three cards with one number are not reused passwords");

    showAudit()[0]->findChild<QPushButton*>(QStringLiteral("auditAction"))->click();
    QApplication::processEvents();
    const auto* current = credentials(window)->currentItem();
    require(current && current->data(Qt::AccessibleTextRole).toString() == expired.name, "the finding opens the card");
    showAudit()[1]->findChild<QPushButton*>(QStringLiteral("auditRowName"))->click();
    QApplication::processEvents();
    current = credentials(window)->currentItem();
    require(current && current->data(Qt::AccessibleTextRole).toString() == soon.name, "so does its name");
}

// Imports a Bitwarden export and gives the preview, the message that follows, and "offer" when that message offers to
// delete the file. The file is always kept.
QStringList importJson(ProjectVaultWidget& window, const QString& path, const QByteArray& items)
{
    QFile file(path);
    require(file.open(QIODevice::WriteOnly) && file.write("{\"items\": [" + items + "]}") > 0, "write the export");
    file.close();
    QStringList texts;
    whenShown([]() -> QWidget* { return dynamic_cast<ProjectVault::ImportDialog*>(QApplication::activeModalWidget()); },
              [&](QWidget* shown) {
                  auto* dialog = static_cast<ProjectVault::ImportDialog*>(shown);
                  dialog->loadFile(path);
                  texts.append(dialog->findChild<QLabel*>(QStringLiteral("importPreview"))->text());
                  whenShown([]() -> QWidget* { return qobject_cast<QInputDialog*>(QApplication::activeModalWidget()); },
                            [&](QWidget* prompt) {
                                whenShown([]() -> QWidget* {
                                    return qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
                                }, [&](QWidget* message) {
                                    auto* box = static_cast<QMessageBox*>(message);
                                    texts.append(box->text());
                                    texts.append(findButton(*box, QStringLiteral("Delete file")) ? QStringLiteral("offer")
                                                                                                 : QString());
                                    if (auto* keep = findButton(*box, QStringLiteral("Keep file"))) {
                                        keep->click();
                                    } else {
                                        box->accept();
                                    }
                                });
                                static_cast<QInputDialog*>(prompt)->setTextValue(Password);
                                static_cast<QInputDialog*>(prompt)->accept();
                            });
                  button(*dialog, QStringLiteral("Import"))->click();
              });
    button(window, QStringLiteral("Settings"))->click();
    button(window, QStringLiteral("Import passwords"))->click();
    QApplication::processEvents();
    require(texts.size() == 3 && QFile::exists(path), "the import ran and kept the file");
    for (const auto& text : std::as_const(texts)) {
        for (const auto* value : {"4111", "123", "Test Person", "ada", "passkey\""}) {
            require(!text.contains(QLatin1String(value)), "no value in the messages");
        }
    }
    return texts;
}

// Bitwarden cards become payment cards. The file is offered for deletion only when everything in it was imported.
void testCardImport()
{
    QTemporaryDir directory;
    ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    createVault(window);
    const auto path = directory.filePath(QStringLiteral("made-up-export.json"));
    const QByteArray cardJson = R"({"type": 3, "name": "Imported card", "card": {"cardholderName": "Test Person",
        "brand": "Visa", "number": "4111111111111111", "expMonth": "9", "expYear": "2031", "code": "123"}})";
    const QByteArray passkey = R"({"type": 1, "name": "Forge", "login": {"username": "ada", "password": "made-up",
        "fido2Credentials": [{"keyValue": "made-up-passkey"}]}})";

    auto texts = importJson(window, path, cardJson);
    require(texts[0] == QStringLiteral("Logins: 0. Payment cards: 1. Secure notes: 0. 2FA seeds: 0.")
                && texts[2] == QStringLiteral("offer"),
            "a file that was imported in full may be deleted");
    const auto record = Access::record(window, QStringLiteral("Imported card"));
    require(record.type == TypeName::PaymentCard && record.lastFour == QStringLiteral("1111")
                && record.expires == QStringLiteral("2031-09") && record.service.isEmpty()
                && record.notes == QStringLiteral("Brand: Visa"),
            "the imported card's details");
    require(storedFields(window, record.name)
                == Fields({{QStringLiteral("cardholder"), QStringLiteral("Test Person")},
                           {QStringLiteral("number"), QStringLiteral("4111111111111111")},
                           {QStringLiteral("cvv"), QStringLiteral("123")}}),
            "the imported card's fields");

    texts = importJson(window, path, passkey);
    require(texts[0].contains(QStringLiteral("Logins: 1.")) && texts[0].contains(QStringLiteral("Passkeys, left out: 1"))
                && texts[1].contains(QStringLiteral("Passkeys, left out: 1")) && texts[2].isEmpty()
                && Access::record(window, QStringLiteral("Forge")).isAccount,
            "a skipped passkey keeps the file, and the login is imported");
    texts = importJson(window, path, cardJson);
    require(texts[0].contains(QStringLiteral("May already be saved: 1"))
                && texts[1].contains(QStringLiteral("Already saved or repeated, skipped: 1")) && texts[2].isEmpty(),
            "a skipped duplicate keeps the file");
    texts = importJson(window, path, passkey + R"(, {"type": 4, "name": "Me", "identity": {}})");
    require(texts[1].contains(QStringLiteral("Not supported yet")) && texts[2].isEmpty(), "so does an identity");
}

// The form on its own: what it shows, refuses and warns about.
void testPaymentForm()
{
    QTemporaryDir directory;
    ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    createVault(window);
    bool checked = false;
    whenShown(activeRecordDialog, [&checked](QWidget* dialog) {
        const auto rowsHidden = [dialog] {
            for (auto* input : dialog->findChildren<QLineEdit*>(QStringLiteral("paymentInput"))) {
                if (input->isVisible()) {
                    return false;
                }
            }
            return !field<QLineEdit>(dialog, "recordExpires")->isVisible()
                   && !field<QComboBox>(dialog, "recordPaymentType")->isVisible();
        };
        for (const auto& kind : {QStringLiteral("Account"), QStringLiteral("Developer secret")}) {
            button(*dialog, kind)->click();
            require(rowsHidden(), "payment rows stay out of the other kinds");
        }
        require(field<QComboBox>(dialog, "recordType")->findText(TypeName::PaymentCard) < 0,
                "a developer secret is not a payment");
        button(*dialog, QStringLiteral("Payment"))->click();
        auto* type = field<QComboBox>(dialog, "recordPaymentType");
        require(type->count() == 4, "four payment types");
        for (const char* hidden : {"recordType", "recordEnvironment", "recordProjectInput"}) {
            require(!field<QComboBox>(dialog, hidden)->isVisible(), hidden);
        }
        for (const char* hidden : {"recordVariable", "recordUrl", "recordUsername"}) {
            require(!field<QLineEdit>(dialog, hidden)->isVisible(), hidden);
        }
        for (const char* hidden : {"recordImport", "recordGenerate", "recordPaste"}) {
            require(!field<QPushButton>(dialog, hidden)->isVisible(), hidden);
        }
        const auto wallet = QStringLiteral("Anyone who opens the vault");
        for (int i = 0; i < type->count(); ++i) {
            type->setCurrentIndex(i);
            QApplication::processEvents();
            int shown = 0;
            for (auto* input : dialog->findChildren<QLineEdit*>(QStringLiteral("paymentInput"))) {
                shown += input->isVisible();
            }
            require(shown == ProjectVault::paymentFields(type->currentText()).size(), "each type shows its own fields");
            for (const auto& entry : ProjectVault::paymentFields(type->currentText())) {
                auto* input = paymentWidget<QLineEdit>(dialog, "paymentInput", entry.id);
                require((input->echoMode() == QLineEdit::Password) == entry.maskTyping && !input->accessibleName().isEmpty(),
                        "secret fields are masked while typing");
            }
            require(showsText(*dialog, wallet) == (type->currentText() == TypeName::CryptoWallet), "crypto note");
            field<QLineEdit>(dialog, "recordName")->setText(QStringLiteral("Test item"));
            press(dialog);
            require(dialog->isVisible() && !formError(dialog).isEmpty(), "a main field is required");
        }

        type->setCurrentText(TypeName::PaymentCard);
        auto* number = paymentWidget<QLineEdit>(dialog, "paymentInput", QStringLiteral("number"));
        auto* expires = field<QLineEdit>(dialog, "recordExpires");
        number->setText(QStringLiteral("4111 1111 1111 1112"));
        expires->setText(QStringLiteral("13/27"));
        press(dialog);
        require(dialog->isVisible() && formError(dialog).contains(QStringLiteral("expiry")), "a wrong month is refused");
        expires->setText(QStringLiteral("12/27"));
        press(dialog);
        require(dialog->isVisible() && formError(dialog).contains(QStringLiteral("Press Save again"))
                    && !formError(dialog).contains(QStringLiteral("1112")),
                "a mistyped number is noticed");
        // The same warning a second time lets it through.
        checked = true;
        answerStore(Password);
        press(dialog);
        require(!dialog->isVisible(), "a warning does not block");
    });
    button(window, QStringLiteral("New secret"))->click();
    QApplication::processEvents();
    require(checked && Access::record(window, QStringLiteral("Test item")).lastFour == QStringLiteral("1112"),
            "an item with a warning is saved");
}

// Every type, saved without a tag: what is public, what is encrypted, and what an edit keeps.
void testPaymentStorage()
{
    QTemporaryDir directory;
    ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    createVault(window);
    for (const auto& item : allItems()) {
        addItem(window, item);
        select(window, item.name);
        const auto record = Access::record(window, item.name);
        require(record.hasPayload && record.payloadShared && !record.isAccount && record.type == item.type
                    && record.service == item.service && record.network == item.network && record.projects.isEmpty(),
                "the item is saved as Standard, without a tag");
        auto stored = storedFields(window, item.name);
        for (const auto& entry : ProjectVault::paymentFields(item.type)) {
            require(stored.value(entry.id) == ProjectVault::cleanPaymentValue(entry.format, item.fields.value(entry.id)),
                    "every field is stored");
        }
    }
    require(Access::record(window, QStringLiteral("Test card")).lastFour == QStringLiteral("1111")
                && Access::record(window, QStringLiteral("Test card")).expires == QStringLiteral("2027-09")
                && Access::record(window, QStringLiteral("Test account")).lastFour == QStringLiteral("5678")
                && Access::record(window, QStringLiteral("Test pay app")).lastFour.isEmpty()
                && Access::record(window, QStringLiteral("Test crypto")).lastFour.isEmpty(),
            "only the last four and the expiry are public");

    // Editing never shows what is stored. Blank keeps, Clear removes, and a typed value replaces.
    const auto name = card().name;
    editItem(window, name,
             [](QWidget* dialog) {
                 require(!field<QComboBox>(dialog, "recordPaymentType")->isEnabled(), "the type is fixed");
                 for (auto* input : dialog->findChildren<QLineEdit*>()) {
                     require(!input->text().contains(QStringLiteral("4111")) && !input->text().contains(QStringLiteral("9876"))
                                 && input->text() != QStringLiteral("123") && !input->text().contains(QStringLiteral("Test Person"))
                                 && !input->toolTip().contains(QStringLiteral("4111")),
                             "the form does not show stored fields");
                 }
                 paymentWidget<QLineEdit>(dialog, "paymentInput", QStringLiteral("pin"))->setText(QStringLiteral("5555"));
                 paymentWidget<QPushButton>(dialog, "paymentClear", QStringLiteral("cvv"))->click();
             },
             Password);
    auto expected = Fields{{QStringLiteral("cardholder"), QStringLiteral("Test Person")},
                           {QStringLiteral("number"), QStringLiteral("4111111111111111")},
                           {QStringLiteral("pin"), QStringLiteral("5555")}};
    require(storedFields(window, name) == expected, "blank keeps, clear removes, typed replaces");

    // The only main field can't be cleared.
    editItem(window, name,
             [](QWidget* dialog) {
                 auto* clear = paymentWidget<QPushButton>(dialog, "paymentClear", QStringLiteral("number"));
                 clear->click();
                 press(dialog);
                 require(dialog->isVisible() && !formError(dialog).isEmpty(), "the card number is required");
                 clear->click();
                 paymentWidget<QLineEdit>(dialog, "paymentInput", QStringLiteral("cvv"))->setText(QStringLiteral("321"));
             },
             Password);
    expected.insert(QStringLiteral("cvv"), QStringLiteral("321"));
    require(storedFields(window, name) == expected, "a cleared field can be filled again");

    // A renewed card: number, last four and expiry change together or not at all.
    const auto renew = [](QWidget* dialog) {
        paymentWidget<QLineEdit>(dialog, "paymentInput", QStringLiteral("number"))->setText(QStringLiteral("5555 5555 5555 4444"));
        field<QLineEdit>(dialog, "recordExpires")->setText(QStringLiteral("01/2031"));
        field<QLineEdit>(dialog, "recordService")->setText(QStringLiteral("Other Bank"));
    };
    for (const auto& refused : {QString(), QStringLiteral("dummy wrong password")}) {
        editItem(window, name, renew, refused);
        const auto record = Access::record(window, name);
        require(record.lastFour == QStringLiteral("1111") && record.expires == QStringLiteral("2027-09")
                    && record.service == QStringLiteral("Example Bank") && storedFields(window, name) == expected
                    && showsText(window, QStringLiteral("Nothing was changed")),
                "a refused edit changes neither the fields nor the summary");
    }
    editItem(window, name, renew, Password);
    expected.insert(QStringLiteral("number"), QStringLiteral("5555555555554444"));
    require(Access::record(window, name).lastFour == QStringLiteral("4444")
                && Access::record(window, name).expires == QStringLiteral("2031-01")
                && Access::record(window, name).service == QStringLiteral("Other Bank") && storedFields(window, name) == expected,
            "the summary follows the number");

    // A damaged or newer value is reported and left alone.
    for (const auto& text : {QStringLiteral("{\"version\":2,\"fields\":{\"number\":\"4111111111111111\"}}"),
                             QStringLiteral("dummy damaged value")}) {
        Access::overwrite(window, Access::record(window, name), text, Password);
        editItem(window, name, renew, Password);
        require(Access::stored(window, Access::record(window, name), Password) == text
                    && showsText(window, QStringLiteral("Nothing was changed"))
                    && !showsText(window, QStringLiteral("dummy damaged value")),
                "an unreadable value is not overwritten");
    }
}

// An item with its own password is created and edited with that password.
void testOwnPassword()
{
    QTemporaryDir directory;
    ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    createVault(window);
    auto item = allItems().last();
    item.ownPassword = true;
    addItem(window, item);
    auto record = Access::record(window, item.name);
    require(record.hasPayload && !record.payloadShared, "the item has its own vault");
    require(storedFields(window, item.name, OwnPassword).value(QStringLiteral("phrase"))
                == QStringLiteral("abandon ").repeated(12).trimmed(),
            "the phrase is stored");
    const auto edit = [](QWidget* dialog) {
        require(!field<QComboBox>(dialog, "recordTier")->isEnabled(), "the tier is fixed");
        paymentWidget<QPushButton>(dialog, "paymentClear", QStringLiteral("privateKey"))->click();
        field<QLineEdit>(dialog, "recordNetwork")->setText(QStringLiteral("Ethereum"));
    };
    editItem(window, item.name, edit, Password);
    require(Access::record(window, item.name).network == QStringLiteral("Bitcoin")
                && storedFields(window, item.name, OwnPassword).contains(QStringLiteral("privateKey")),
            "the catalog password does not change it");
    editItem(window, item.name, edit, OwnPassword);
    const auto fields = storedFields(window, item.name, OwnPassword);
    require(Access::record(window, item.name).network == QStringLiteral("Ethereum")
                && !fields.contains(QStringLiteral("privateKey")) && fields.size() == 4,
            "its own password changes it");
}

// The label of a field on the item page.
QLabel* fieldLabel(QWidget& window, const QString& id)
{
    for (auto* candidate : window.findChildren<QLabel*>(QStringLiteral("fieldValueMono"))) {
        if (candidate->isVisible() && candidate->property("field").toString() == id) {
            return candidate;
        }
    }
    qFatal("Field row missing: %s", qPrintable(id));
    return nullptr;
}

// What the item page shows for a field, without the invisible break points.
QString fieldText(QWidget& window, const QString& id)
{
    return fieldLabel(window, id)->text().remove(QChar(0x200B));
}

QString fieldName(const QString& type, const QString& id)
{
    for (const auto& entry : ProjectVault::paymentFields(type)) {
        if (entry.id == id) {
            return QString::fromLatin1(entry.label);
        }
    }
    return {};
}

// Clicks Reveal, Hide or Copy of a field; a password answers the prompt it raises, and without one none may appear.
bool clickField(ProjectVaultWidget& window, const QString& action, const QString& password = {})
{
    bool prompted = false;
    QTimer watch;
    QObject::connect(&watch, &QTimer::timeout, [&prompted, &password, &watch] {
        auto* prompt = qobject_cast<QInputDialog*>(QApplication::activeModalWidget());
        if (prompt && prompt->isVisible()) {
            prompted = true;
            watch.stop();
            if (password.isEmpty()) {
                prompt->reject();
            } else {
                prompt->setTextValue(password);
                prompt->accept();
            }
        }
    });
    watch.start(5);
    // Copy is hidden on the offscreen platform, where only the test's publisher can copy.
    for (auto* candidate : window.findChildren<QPushButton*>(QStringLiteral("iconButton"))) {
        if (candidate->accessibleName() == action && candidate->parentWidget()->isVisible()) {
            candidate->click();
            QApplication::processEvents();
            return prompted;
        }
    }
    qFatal("Field action missing: %s", qPrintable(action));
    return false;
}

const auto Masked = QString(8, QChar(0x2022));

// The item page: what is public, and every field of every type revealed and copied.
void testItemPage()
{
    QTemporaryDir directory;
    ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    QStringList published;
    Access::setPublisher(window, [&published](const QString& text) {
        published.append(text);
        return true;
    });
    createVault(window);
    for (const auto& item : allItems()) {
        addItem(window, item);
        select(window, item.name);
        require(showsText(window, item.service) && showsText(window, item.type), "the page names the type and the bank");
        require(!findButton(window, QStringLiteral("Copy")) && !findButton(window, QStringLiteral("Copy as .env"))
                    && !findButton(window, QStringLiteral("Export file")) && !findButton(window, QStringLiteral("Reveal")),
                "a payment item has no single value");
        for (const auto& entry : ProjectVault::paymentFields(item.type)) {
            require(fieldText(window, entry.id) == Masked, "a field starts hidden");
        }
        for (const auto& entry : ProjectVault::paymentFields(item.type)) {
            const auto name = fieldName(item.type, entry.id);
            const auto stored = ProjectVault::cleanPaymentValue(entry.format, item.fields.value(entry.id));
            // Selecting the item again ends any earlier approval.
            select(window, card().name);
            select(window, item.name);
            require(clickField(window, QStringLiteral("Reveal %1").arg(name), Password), "revealing asks for the password");
            require(fieldText(window, entry.id) == ProjectVault::groupPaymentValue(entry.format, stored), "the field is shown");
            clickField(window, QStringLiteral("Hide %1").arg(name));
            require(fieldText(window, entry.id) == Masked, "the field is hidden again");
            select(window, card().name);
            select(window, item.name);
            published.clear();
            require(clickField(window, QStringLiteral("Copy %1").arg(name), Password) && published == QStringList{stored},
                    "copy gives the plain value");
            require(fieldText(window, entry.id) == Masked, "copying does not show the field");
        }
    }
    select(window, card().name);
    require(showsText(window, QStringLiteral("1111")) && showsText(window, QStringLiteral("09/2027")),
            "the last four and the expiry need no password");
    require(clickField(window, QStringLiteral("Reveal Card number"), QStringLiteral("dummy wrong password"))
                && fieldText(window, QStringLiteral("number")) == Masked,
            "a wrong password reveals nothing");
    published.clear();
    clickField(window, QStringLiteral("Copy Card number"));
    require(published.isEmpty(), "a cancelled prompt copies nothing");

    // A value from a newer version, or a damaged one, is explained without being shown.
    for (const auto& text : {QStringLiteral("{\"version\":2,\"fields\":{\"number\":\"4111111111111111\"}}"),
                             QStringLiteral("dummy damaged value")}) {
        Access::overwrite(window, Access::record(window, card().name), text, Password);
        select(window, QStringLiteral("Test account"));
        select(window, card().name);
        clickField(window, QStringLiteral("Reveal Card number"), Password);
        require(fieldText(window, QStringLiteral("number")) == Masked && !showsText(window, QStringLiteral("4111"))
                    && !showsText(window, QStringLiteral("dummy damaged value"))
                    && showsText(window, text.startsWith(QLatin1Char('{'))
                                             ? ProjectVault::paymentReadError(ProjectVault::PaymentRead::Newer)
                                             : ProjectVault::paymentReadError(ProjectVault::PaymentRead::Damaged)),
                "an unreadable value is explained");
    }
}

const auto RevealNumber = QStringLiteral("Reveal Card number");
const auto RevealCvv = QStringLiteral("Reveal Security code (CVV)");
const auto CopyNumber = QStringLiteral("Copy Card number");
const auto CopyPin = QStringLiteral("Copy PIN");

void wait(int milliseconds)
{
    QEventLoop loop;
    QTimer::singleShot(milliseconds, &loop, &QEventLoop::quit);
    loop.exec();
}

// One approval opens a payment item for a fixed time, and everything that ends it wipes the fields.
void testApprovalWindow()
{
    QTemporaryDir directory;
    ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    QStringList published;
    Access::setPublisher(window, [&published](const QString& text) {
        published.append(text);
        return true;
    });
    createVault(window);
    auto item = card();
    item.fields.remove(QStringLiteral("cardholder"));
    addItem(window, item);
    addItem(window, allItems().at(1));
    const auto number = QStringLiteral("number");
    const auto open = [&] {
        if (!findButton(window, QStringLiteral("Lock vault"))) {
            for (auto* input : window.findChildren<QLineEdit*>()) {
                if (input->isVisible() && input->accessibleName() == QStringLiteral("Master key")) {
                    input->setText(Password);
                }
            }
            button(window, QStringLiteral("Unlock vault"))->click();
            QApplication::processEvents();
        }
        select(window, item.name);
        require(!Access::paymentHeld(window) && clickField(window, RevealNumber, Password) && Access::paymentHeld(window)
                    && fieldText(window, number) == CardNumber,
                "the approval opens the item");
    };

    open();
    require(!clickField(window, RevealCvv) && fieldText(window, QStringLiteral("cvv")) == QStringLiteral("123")
                && fieldText(window, number) == CardNumber && fieldText(window, QStringLiteral("pin")) == Masked,
            "other fields need no further approval, and only the chosen ones are shown");
    require(!clickField(window, CopyPin) && !clickField(window, CopyNumber)
                && published == QStringList({QStringLiteral("9876"), QStringLiteral("4111111111111111")}),
            "fields are copied as plain digits");
    require(fieldText(window, QStringLiteral("cardholder")) == QStringLiteral("Not set"), "an empty field says so");
    clickField(window, QStringLiteral("Hide Card number"));
    require(fieldText(window, number) == Masked && Access::paymentHeld(window) && !clickField(window, RevealNumber),
            "hiding one field keeps the item open");

    // Leaving the app, to paste a field, hides the fields but keeps the item open.
    emit qApp->applicationStateChanged(Qt::ApplicationInactive);
    require(fieldText(window, number) == Masked && fieldText(window, QStringLiteral("cvv")) == Masked
                && Access::paymentHeld(window) && !clickField(window, CopyNumber),
            "leaving the app hides the fields");

    // A late timer gives nothing away.
    published.clear();
    Access::delayTimer(window);
    require(clickField(window, CopyNumber) && published.isEmpty() && !Access::paymentHeld(window),
            "an item whose time is over asks again");

    // The time runs from the approval, however often a field is used.
    Access::setPaymentWindow(window, 1500);
    open();
    QElapsedTimer elapsed;
    elapsed.start();
    while (Access::paymentHeld(window) && elapsed.elapsed() < 10000) {
        clickField(window, CopyPin);
        wait(100);
    }
    require(elapsed.elapsed() < 6000 && fieldText(window, number) == Masked, "using the item does not extend its time");
    Access::setPaymentWindow(window, 60000);

    // Everything that ends it early. Each step checks itself where it raises a dialog.
    const auto closedInDialog = [&window](QWidget* dialog) {
        require(!Access::paymentHeld(window), "an edit or a deletion closes the item before it asks");
        static_cast<QDialog*>(dialog)->reject();
    };
    const auto modalDialog = [] { return qobject_cast<QDialog*>(QApplication::activeModalWidget()); };
    const QVector<QPair<const char*, std::function<void()>>> endings{
        {"another item", [&] { select(window, QStringLiteral("Test account")); }},
        {"another page", [&] { button(window, QStringLiteral("Settings"))->click(); }},
        {"the Notes tab", [&] { window.findChild<QTabWidget*>(QStringLiteral("inspectorTabs"))->setCurrentIndex(2); }},
        {"minimising", [&] { window.showMinimized(); QApplication::processEvents(); window.showNormal(); }},
        {"locking", [&] { button(window, QStringLiteral("Lock vault"))->click(); }},
        {"editing", [&] { whenShown(activeRecordDialog, closedInDialog); button(window, QStringLiteral("Edit"))->click(); }},
        {"deleting", [&] { whenShown(modalDialog, closedInDialog);
                           button(window, QStringLiteral("Delete credential"))->click(); }},
        {"closing the window", [&] { window.close(); window.show(); }}};
    for (const auto& [name, end] : endings) {
        open();
        end();
        QApplication::processEvents();
        require(!Access::paymentHeld(window), name);
    }
    select(window, item.name);
    require(fieldText(window, number) == Masked && Access::record(window, item.name).lastFour == QStringLiteral("1111"),
            "a cancelled deletion keeps the item");
}

// The Settings factors for revealing and copying open the item; the password alone does not.
void testApprovalFactors()
{
    QTemporaryDir directory;
    ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    QStringList published;
    Access::setPublisher(window, [&published](const QString& text) {
        published.append(text);
        return true;
    });
    auto* hello = Access::useFakeHello(window);
    createVault(window);
    addItem(window, card());
    auto wallet = allItems().last();
    wallet.ownPassword = true;
    addItem(window, wallet);

    // An item with its own password opens with that one only.
    require(clickField(window, QStringLiteral("Reveal Recovery phrase"), Password) && !Access::paymentHeld(window),
            "the catalog password does not open it");
    require(clickField(window, QStringLiteral("Reveal Recovery phrase"), OwnPassword)
                && fieldText(window, QStringLiteral("phrase")) == QStringLiteral("abandon ").repeated(12).trimmed()
                && !clickField(window, QStringLiteral("Reveal Private key")),
            "its own password opens every field");

    auto& store = Access::store(window);
    QString error;
    const QByteArray secret(32, 's');
    hello->hasKey = true;
    require(store.setProtection(Password, secret, QByteArrayLiteral("dummy-blob"), error), "turn the second factor on");
    const auto seed = ProjectVault::Authenticator::newSeed();
    const auto code = [&seed](qint64 at) {
        bool valid = false;
        return Totp::generateTotp(Totp::createSettings(seed), &valid, static_cast<quint64>(at));
    };
    const auto then = QDateTime::currentSecsSinceEpoch() - 60;
    require(ProjectVault::Authenticator::enroll(store, seed, ProjectVault::Authenticator::newRecoveryCode(), {}, code(then),
                                                then, error),
            "enroll the authenticator");
    using namespace ProjectVault;
    require(store.saveSignInPolicy(withFactor(withFactor({}, GatedAction::Reveal, Factor::Hello, true), GatedAction::Reveal,
                                              Factor::Authenticator, true),
                                   error),
            "require both factors");

    select(window, card().name);
    const auto prompts = hello->prompts;
    // The password is right, but the code is refused.
    const auto codePrompt = [] {
        auto* widget = QApplication::activeModalWidget();
        return widget && widget->isVisible() && widget->windowTitle() == QStringLiteral("Authenticator approval")
                   ? qobject_cast<QInputDialog*>(widget)
                   : nullptr;
    };
    whenShown(codePrompt, [](QWidget* dialog) { static_cast<QDialog*>(dialog)->reject(); });
    clickField(window, CopyNumber, Password);
    require(hello->prompts == prompts + 1 && !Access::paymentHeld(window) && published.isEmpty(),
            "copying needs the authenticator");
    whenShown(codePrompt, [&code](QWidget* dialog) {
        auto* prompt = static_cast<QInputDialog*>(dialog);
        prompt->setTextValue(code(QDateTime::currentSecsSinceEpoch()));
        prompt->accept();
    });
    clickField(window, CopyNumber, Password);
    require(hello->prompts == prompts + 2 && Access::paymentHeld(window) && published.size() == 1, "all factors open the item");
    require(!clickField(window, RevealCvv) && hello->prompts == prompts + 2, "the approval covers the other fields");
    // Another item needs its own approval, with every factor again.
    select(window, wallet.name);
    whenShown(codePrompt, [](QWidget* dialog) { static_cast<QDialog*>(dialog)->reject(); });
    require(clickField(window, QStringLiteral("Reveal Recovery phrase"), OwnPassword) && !Access::paymentHeld(window)
                && hello->prompts == prompts + 3,
            "an approval opens one item");
}

// Password change, Windows Hello on and off, backup and restore keep every payment item.
void testVaultChanges()
{
    QTemporaryDir directory;
    ProjectVaultWidget window(directory.filePath(QStringLiteral("catalog.kdbx")));
    createVault(window);
    auto items = allItems();
    items.last().ownPassword = true;
    for (const auto& item : items) {
        addItem(window, item);
    }
    auto& store = Access::store(window);
    const auto intact = [&](const char* context, const QString& password) {
        for (const auto& item : items) {
            const auto fields = storedFields(window, item.name, item.ownPassword ? OwnPassword : password);
            for (const auto& entry : ProjectVault::paymentFields(item.type)) {
                require(fields.value(entry.id) == ProjectVault::cleanPaymentValue(entry.format, item.fields.value(entry.id)),
                        context);
            }
        }
    };
    QString error;
    const auto changed = QStringLiteral("dummy-changed-catalog-password");
    require(store.changePassword(changed, error), "change the catalog password");
    intact("fields after a password change", changed);
    const QByteArray secret(32, 's');
    require(store.setProtection(changed, secret, QByteArrayLiteral("dummy-blob"), error), "turn the second factor on");
    intact("fields with the second factor", changed);
    require(store.setProtection(changed, {}, {}, error), "turn the second factor off");
    intact("fields without the second factor", changed);

    const auto backup = directory.filePath(QStringLiteral("payments.vwbak"));
    const auto backupPassword = QStringLiteral("dummy-backup-password");
    require(ProjectVault::BackupService::save(backup, backupPassword, store, Access::payloads(window), error), "save a backup");
    const QDir root(directory.filePath(QStringLiteral("restored")));
    require(QDir().mkpath(root.path()), "restore folder");
    auto restore = ProjectVault::BackupService::prepare(root, backup, backupPassword, changed, {}, error);
    require(restore && restore->activate(root, error), "restore the backup");
    const auto path = ProjectVault::BackupService::activeCatalog(root, error);
    ProjectVault::CatalogStore restored(path);
    require(restored.open(changed, false, error) && restored.records().size() == items.size(), "open the restored vault");
    for (const auto& record : restored.records()) {
        const auto original = Access::record(window, record.name);
        require(record.type == original.type && record.lastFour == original.lastFour && record.expires == original.expires
                    && record.network == original.network && record.service == original.service,
                "the summary is restored");
        if (record.payloadShared) {
            const auto value = ProjectVault::readSharedPassword(restored.payloadDirectory(), restored.sharedVault(),
                                                                ProjectVault::payloadForRecord(record).entryId,
                                                                restored.keyFor(changed));
            require(value && *value == Access::stored(window, original, changed), "the fields are restored");
        }
    }
}
} // namespace

int main(int argc, char** argv)
{
    QApplication application(argc, argv);
    require(Crypto::init(), "cryptography");
    // A prompt nobody answers would wait forever.
    QTimer::singleShot(600000, [] { qFatal("Payment window test timed out"); });
    testPaymentCategory();
    testCardExpiryAudit();
    testCardImport();
    testPaymentForm();
    testPaymentStorage();
    testOwnPassword();
    testItemPage();
    testApprovalWindow();
    testApprovalFactors();
    testVaultChanges();
    return 0;
}
