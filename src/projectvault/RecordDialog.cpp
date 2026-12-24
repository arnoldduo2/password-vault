/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "RecordDialog.h"
#include "EnvLine.h"
#include "ItemTypes.h"
#include "core/PasswordGenerator.h"

#include <QAbstractItemView>
#include <QButtonGroup>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QCoreApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGridLayout>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QRegularExpressionValidator>
#include <QScreen>
#include <QScrollArea>
#include <QScopeGuard>
#include <QSpinBox>
#include <QStringDecoder>
#include <QStyle>
#include <QTimer>
#include <QVBoxLayout>
#include <QWheelEvent>

#include <algorithm>

namespace ProjectVault
{
namespace
{
constexpr qint64 MaxValueBytes = 16 * 1024 * 1024;
constexpr int MaxHistory = 20;
const auto IndependentVault = QStringLiteral("Independent vault");

QStringList typeNames(bool payment)
{
    QStringList names;
    for (const auto& type : itemTypes()) {
        if (type.payment == payment) {
            names.append(type.name);
        }
    }
    return names;
}

// The type a new developer secret starts with when created from a sidebar category.
QString typeForCategory(Category category)
{
    switch (category) {
    case Category::SshCerts:
        return TypeName::SshKey;
    case Category::EnvBundles:
        return TypeName::EnvFile;
    case Category::RecoveryCodes:
        return TypeName::RecoveryCodes;
    case Category::Notes:
        return TypeName::SecureNote;
    default:
        return TypeName::ApiKey;
    }
}

// Files read into the value editor as text (one value). Anything else is stored as a file.
bool textFile(const QFileInfo& info)
{
    static const QStringList extensions{QStringLiteral("json"), QStringLiteral("env"),  QStringLiteral("pem"),
                                        QStringLiteral("key"),  QStringLiteral("crt"),  QStringLiteral("cer"),
                                        QStringLiteral("pub"),  QStringLiteral("txt"),  QStringLiteral("yaml"),
                                        QStringLiteral("yml"),  QStringLiteral("toml"), QStringLiteral("ini"),
                                        QStringLiteral("conf"), QStringLiteral("cfg"),  QStringLiteral("properties")};
    const auto name = info.fileName().toLower();
    return extensions.contains(info.suffix().toLower()) || name.startsWith(QStringLiteral(".env"));
}

qsizetype utf8Size(const QString& text)
{
    auto bytes = text.toUtf8();
    const auto size = bytes.size();
    bytes.fill(0);
    return size;
}

void wipeLine(QLineEdit* edit)
{
    auto typed = edit->text();
    edit->setText({});
    typed.fill(QChar());
}

bool blank(const QString& text)
{
    return std::all_of(text.cbegin(), text.cend(), [](QChar c) { return c.isSpace(); });
}

QLabel* label(const QString& text, const QString& role)
{
    auto* widget = new QLabel(text);
    widget->setTextFormat(Qt::PlainText);
    widget->setObjectName(role);
    widget->setWordWrap(true);
    return widget;
}

// Scrolling the form must not change what a record is linked to.
class LinkCombo final : public QComboBox
{
public:
    LinkCombo()
    {
        // A long record name must not widen the dialog.
        setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        setMinimumContentsLength(20);
        setFocusPolicy(Qt::StrongFocus);
    }

protected:
    void wheelEvent(QWheelEvent* event) override
    {
        event->ignore();
    }
};

QVector<LinkOption> optionsFor(QVector<CatalogRecord> records)
{
    std::stable_sort(records.begin(), records.end(), [](const CatalogRecord& a, const CatalogRecord& b) {
        return a.name.compare(b.name, Qt::CaseInsensitive) < 0;
    });
    QVector<LinkOption> options;
    QStringList labels;
    for (const auto& record : std::as_const(records)) {
        const auto name = record.username.isEmpty() ? record.name
                                                    : QStringLiteral("%1 (%2)").arg(record.name, record.username);
        auto text = name;
        for (int copy = 2; labels.contains(text); ++copy) {
            text = QStringLiteral("%1 #%2").arg(name, QString::number(copy));
        }
        labels.append(text);
        options.append({text, record.id});
    }
    return options;
}

class RecordDialog final : public QDialog
{
    Q_DECLARE_TR_FUNCTIONS(RecordDialog)

public:
    RecordDialog(QWidget* parent,
                 const CatalogRecord* existing,
                 const NavSelection& context,
                 const QStringList& knownProjects,
                 const QStringList& knownApps,
                 const QStringList& environments,
                 bool sample,
                 const QVector<CatalogRecord>& records,
                 const QUuid& linkItem);
    ~RecordDialog() override;
    // Moves the secret material out of the editors into a draft and clears them.
    RecordDraft takeDraft();
    void clearSecrets();
    // Picks "Enter a new setup key", so that the key field is there to take the focus.
    void chooseNewSeed();

private:
    // How an account gets its 2FA seed or recovery codes: item 0 changes nothing, item 1 creates one from the
    // text in `input`, and every further item is an existing record (its id is the item data).
    struct LinkField
    {
        QComboBox* choice = nullptr;
        QWidget* input = nullptr;
        QLabel* hint = nullptr;
        // The names of what is linked already.
        QString linked;
    };
    static constexpr int CreateNew = 1;
    QWidget* linkBox(LinkField& link, LinkKind kind, QWidget* input, const QUuid& linkItem);
    void updateLink(LinkField& link, LinkKind kind);
    QComboBox* loginPicker(QLabel*& hint);
    void loginPicked();
    void updateLoginHint();
    QWidget* tagPicker(const QString& kind, const QStringList& known, QComboBox*& input, QGridLayout*& chips);
    void addTag(bool project, const QString& tag);
    void removeTag(bool project, const QString& tag);
    void fillChips(bool project);
    // One encrypted field of one payment type. A stored field is never read here: blank keeps it, `clear` removes it.
    struct PaymentRow
    {
        QString type;
        PaymentField field;
        QWidget* box = nullptr;
        QLineEdit* input = nullptr;
        QPushButton* clear = nullptr;
    };
    void addPaymentRows();
    void applyPayment();
    bool checkPayment();
    PaymentChange takePayment() const;
    void applyKind();
    bool account() const;
    bool payment() const;
    void importFile();
    void clearFile();
    void validateLater();
    static bool fits(const QPlainTextEdit* edit);
    void showJsonStatus();
    void save();
    void fail(const QString& message);

    int defaultTier() const;
    void followDefaultTier();

    std::optional<CatalogRecord> m_existing;
    bool m_sample = false;
    // The tier follows defaultTier() for a new record until the user picks one.
    bool m_tierChosen = false;
    QStringList m_projects;
    QStringList m_apps;
    QString m_filePath;
    QString m_importedName;
    // The catalog's records, for the link choices (metadata only).
    QVector<CatalogRecord> m_records;
    LinkField m_seedLink;
    LinkField m_codesLink;
    QWidget* m_seedBox = nullptr;
    QWidget* m_codesBox = nullptr;
    QPlainTextEdit* m_codes = nullptr;
    QWidget* m_loginBox = nullptr;
    QComboBox* m_login = nullptr;
    QLabel* m_loginHint = nullptr;
    int m_startLogin = 0;
    QFormLayout* m_form = nullptr;
    QPushButton* m_accountKind = nullptr;
    QPushButton* m_secretKind = nullptr;
    QPushButton* m_paymentKind = nullptr;
    QComboBox* m_paymentType = nullptr;
    QLineEdit* m_expires = nullptr;
    QLineEdit* m_network = nullptr;
    QVector<PaymentRow> m_paymentRows;
    QLabel* m_walletNote = nullptr;
    // The warnings the user has seen; a second Save with the same ones goes ahead.
    QStringList m_seenWarnings;
    QLineEdit* m_name = nullptr;
    QLineEdit* m_username = nullptr;
    QLabel* m_urlLabel = nullptr;
    QLineEdit* m_url = nullptr;
    QComboBox* m_type = nullptr;
    QLineEdit* m_variable = nullptr;
    QLineEdit* m_service = nullptr;
    QComboBox* m_environment = nullptr;
    QWidget* m_projectPicker = nullptr;
    QComboBox* m_projectInput = nullptr;
    QGridLayout* m_projectChips = nullptr;
    QWidget* m_appPicker = nullptr;
    QComboBox* m_appInput = nullptr;
    QGridLayout* m_appChips = nullptr;
    QSpinBox* m_rotation = nullptr;
    QComboBox* m_tier = nullptr;
    QLabel* m_tierNote = nullptr;
    QLabel* m_valueLabel = nullptr;
    QWidget* m_valueBox = nullptr;
    QPlainTextEdit* m_value = nullptr;
    QPushButton* m_paste = nullptr;
    QPushButton* m_import = nullptr;
    QPushButton* m_generate = nullptr;
    QLabel* m_jsonStatus = nullptr;
    QLabel* m_file = nullptr;
    QPushButton* m_clearFile = nullptr;
    QCheckBox* m_markRotated = nullptr;
    QLineEdit* m_otpSeed = nullptr;
    QPlainTextEdit* m_notes = nullptr;
    QLabel* m_error = nullptr;
    QTimer* m_jsonTimer = nullptr;
};

RecordDialog::RecordDialog(QWidget* parent,
                           const CatalogRecord* existing,
                           const NavSelection& context,
                           const QStringList& knownProjects,
                           const QStringList& knownApps,
                           const QStringList& environments,
                           bool sample,
                           const QVector<CatalogRecord>& records,
                           const QUuid& linkItem)
    : QDialog(parent)
    , m_sample(sample)
    , m_records(records)
{
    if (existing) {
        m_existing = *existing;
    }
    const bool stored = existing && existing->hasPayload;
    setObjectName(QStringLiteral("recordDialog"));
    setWindowTitle(existing ? tr("Edit item") : tr("New item"));
    setModal(true);

    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(24, 22, 24, 20);
    outer->setSpacing(14);
    outer->addWidget(label(windowTitle(), QStringLiteral("dialogTitle")));

    // Account, developer secret or payment: a three-segment control.
    auto* kinds = new QWidget();
    kinds->setObjectName(QStringLiteral("segmentedControl"));
    auto* kindLayout = new QHBoxLayout(kinds);
    kindLayout->setContentsMargins(3, 3, 3, 3);
    kindLayout->setSpacing(2);
    m_accountKind = new QPushButton(tr("Account"));
    m_secretKind = new QPushButton(tr("Developer secret"));
    m_paymentKind = new QPushButton(tr("Payment"));
    auto* kindGroup = new QButtonGroup(this);
    for (auto* segment : {m_accountKind, m_secretKind, m_paymentKind}) {
        segment->setObjectName(QStringLiteral("segment"));
        segment->setCheckable(true);
        segment->setAccessibleName(segment->text());
        kindGroup->addButton(segment);
        kindLayout->addWidget(segment, 1);
    }
    kindGroup->setExclusive(true);
    outer->addWidget(kinds);

    auto* scroll = new QScrollArea();
    scroll->setObjectName(QStringLiteral("recordScroll"));
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    auto* host = new QWidget();
    host->setObjectName(QStringLiteral("recordForm"));
    m_form = new QFormLayout(host);
    m_form->setContentsMargins(0, 0, 4, 0);
    m_form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    m_form->setLabelAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    m_form->setHorizontalSpacing(16);
    m_form->setVerticalSpacing(12);
    scroll->setWidget(host);
    outer->addWidget(scroll, 1);

    m_name = new QLineEdit(existing ? existing->name : QString());
    m_name->setObjectName(QStringLiteral("recordName"));
    m_name->setMaxLength(100);
    m_name->setPlaceholderText(tr("Stripe live key, GitHub login..."));
    m_form->addRow(tr("&Name"), m_name);

    m_username = new QLineEdit(existing ? existing->username : QString());
    m_username->setObjectName(QStringLiteral("recordUsername"));
    m_username->setMaxLength(200);
    m_username->setPlaceholderText(tr("Login name or email"));
    m_form->addRow(tr("&Email or username"), m_username);

    m_type = new QComboBox();
    m_type->setObjectName(QStringLiteral("recordType"));
    m_type->setAccessibleName(tr("Type"));
    m_type->addItems(typeNames(false));
    const bool secret = existing && !existing->isAccount && !isPayment(*existing);
    if (secret && m_type->findText(existing->type) < 0) {
        m_type->addItem(existing->type);
    }
    m_type->setCurrentText(secret ? existing->type : typeForCategory(context.category));
    m_form->addRow(tr("&Type"), m_type);

    m_paymentType = new QComboBox();
    m_paymentType->setObjectName(QStringLiteral("recordPaymentType"));
    m_paymentType->setAccessibleName(tr("Type"));
    m_paymentType->addItems(typeNames(true));
    if (existing && isPayment(*existing)) {
        m_paymentType->setCurrentText(itemType(existing->type).name);
        // The stored fields belong to this type.
        m_paymentType->setEnabled(false);
    }
    m_form->addRow(tr("&Type"), m_paymentType);

    m_loginBox = new QWidget();
    m_loginBox->setObjectName(QStringLiteral("chipHost"));
    auto* loginLayout = new QVBoxLayout(m_loginBox);
    loginLayout->setContentsMargins(0, 0, 0, 0);
    loginLayout->setSpacing(6);
    m_login = loginPicker(m_loginHint);
    loginLayout->addWidget(m_login);
    loginLayout->addWidget(m_loginHint);
    auto* loginLabel = new QLabel(tr("&Belongs to login"));
    loginLabel->setBuddy(m_login);
    m_form->addRow(loginLabel, m_loginBox);

    m_variable = new QLineEdit(existing ? existing->variable : QString());
    m_variable->setObjectName(QStringLiteral("recordVariable"));
    m_variable->setMaxLength(80);
    m_variable->setPlaceholderText(QStringLiteral("EXAMPLE_API_KEY"));
    m_variable->setValidator(
        new QRegularExpressionValidator(QRegularExpression(QStringLiteral("[A-Za-z_][A-Za-z0-9_]*")), m_variable));
    m_form->addRow(tr("&Variable name"), m_variable);

    m_service = new QLineEdit(existing ? existing->service : QString());
    m_service->setObjectName(QStringLiteral("recordService"));
    m_service->setMaxLength(100);
    m_form->addRow(tr("&Service"), m_service);

    m_expires = new QLineEdit(existing ? displayExpiry(existing->expires) : QString());
    m_expires->setObjectName(QStringLiteral("recordExpires"));
    m_expires->setMaxLength(9);
    m_expires->setPlaceholderText(tr("Optional: MM/YY"));
    m_form->addRow(tr("E&xpires"), m_expires);
    m_network = new QLineEdit(existing ? existing->network : QString());
    m_network->setObjectName(QStringLiteral("recordNetwork"));
    m_network->setMaxLength(100);
    m_network->setPlaceholderText(tr("Optional, such as Bitcoin or Ethereum"));
    m_form->addRow(tr("Net&work"), m_network);
    addPaymentRows();

    m_environment = new QComboBox();
    m_environment->setObjectName(QStringLiteral("recordEnvironment"));
    m_environment->setAccessibleName(tr("Environment"));
    m_environment->setEditable(true);
    m_environment->setInsertPolicy(QComboBox::NoInsert);
    m_environment->addItem(QString());
    m_environment->addItems(environments.isEmpty() ? QStringList{QStringLiteral("Production"),
                                                                 QStringLiteral("Development"),
                                                                 QStringLiteral("Staging")}
                                                   : environments);
    m_environment->lineEdit()->setMaxLength(40);
    m_environment->lineEdit()->setPlaceholderText(tr("Optional: Production, Staging, or a custom name"));
    m_environment->setCurrentText(existing ? existing->environment : QString());
    m_form->addRow(tr("&Environment"), m_environment);

    if (existing) {
        m_projects = existing->projects;
        m_apps = existing->apps;
    } else if (context.category == Category::Project && !context.tag.isEmpty()) {
        m_projects = {context.tag};
    } else if (context.category == Category::App && !context.tag.isEmpty()) {
        m_apps = {context.tag};
    }
    m_projectPicker = tagPicker(QStringLiteral("project"), knownProjects, m_projectInput, m_projectChips);
    m_form->addRow(tr("&Projects"), m_projectPicker);
    m_appPicker = tagPicker(QStringLiteral("app"), knownApps, m_appInput, m_appChips);
    m_form->addRow(tr("&Apps and tools"), m_appPicker);

    m_urlLabel = new QLabel();
    m_url = new QLineEdit(existing ? existing->consoleUrl : QString());
    m_url->setObjectName(QStringLiteral("recordUrl"));
    m_url->setMaxLength(2048);
    m_url->setPlaceholderText(QStringLiteral("https://example.com/"));
    m_urlLabel->setBuddy(m_url);
    m_form->addRow(m_urlLabel, m_url);

    m_rotation = new QSpinBox();
    m_rotation->setObjectName(QStringLiteral("recordRotation"));
    m_rotation->setAccessibleName(tr("Rotate every"));
    m_rotation->setRange(0, 3650);
    m_rotation->setSuffix(QStringLiteral(" days"));
    m_rotation->setSpecialValueText(tr("No rotation"));
    m_rotation->setValue(existing ? std::clamp(existing->rotationDays, 0, 3650) : 0);
    m_form->addRow(tr("&Rotate every"), m_rotation);

    // The tier decides which password opens the stored value. It is locked once a value is stored.
    m_tier = new QComboBox();
    m_tier->setObjectName(QStringLiteral("recordTier"));
    m_tier->setAccessibleName(tr("Protection tier"));
    m_tier->addItems({tr("Standard (catalog password)"), tr("Independent vault (own password)")});
    m_tier->setCurrentIndex(!existing ? 0
                            : stored  ? (existing->payloadShared ? 0 : 1)
                                      : (existing->protection == IndependentVault ? 1 : 0));
    m_tier->setEnabled(!stored);
    m_tierChosen = existing != nullptr;
    if (stored) {
        m_tier->setToolTip(tr("The tier of a stored value cannot change. Delete and re-add the item to move it."));
    }
    m_form->addRow(tr("Protection &tier"), m_tier);
    m_tierNote = label(tr("Standard values open with the catalog password. An independent vault gets its own file and "
                          "password, asked for when you save."),
                       QStringLiteral("muted"));
    m_form->addRow(QString(), m_tierNote);
    m_walletNote = label(tr("Anyone who opens the vault can reach this wallet's recovery phrase and private key, and take "
                            "the funds for good. An own password for this item, or Windows Hello under Settings, adds "
                            "protection."),
                         QStringLiteral("muted"));
    m_form->addRow(QString(), m_walletNote);

    // Value: typed, pasted or imported. One value per record.
    m_valueBox = new QWidget();
    auto* valueLayout = new QVBoxLayout(m_valueBox);
    valueLayout->setContentsMargins(0, 0, 0, 0);
    valueLayout->setSpacing(8);
    m_value = new QPlainTextEdit();
    m_value->setObjectName(QStringLiteral("recordValue"));
    m_value->setAccessibleName(tr("Secret value"));
    m_value->setUndoRedoEnabled(false);
    // Note: QPlainTextEdit stores lines as blocks, so typed or pasted CRLF line endings come back as LF.
    // Imported files whose bytes must stay exact (CR or NUL present) are kept as files instead.
    m_value->setTabChangesFocus(true);
    m_value->setMinimumHeight(110);
    m_value->setPlaceholderText(stored ? tr("Leave empty to keep the current value.") : tr("Paste or type the value."));
    if (stored && existing->payloadFile) {
        m_value->setEnabled(false);
        m_value->setPlaceholderText(tr("This item holds a file. Import a file to replace it."));
    }
    valueLayout->addWidget(m_value);
    auto* tools = new QHBoxLayout();
    tools->setSpacing(8);
    m_paste = new QPushButton(tr("Paste"));
    m_paste->setObjectName(QStringLiteral("recordPaste"));
    m_paste->setEnabled(m_value->isEnabled());
    m_import = new QPushButton(tr("Import file"));
    m_import->setObjectName(QStringLiteral("recordImport"));
    m_generate = new QPushButton(tr("Generate password"));
    m_generate->setObjectName(QStringLiteral("recordGenerate"));
    m_jsonStatus = label({}, QStringLiteral("recordJsonStatus"));
    m_jsonStatus->setWordWrap(false);
    m_jsonStatus->hide();
    tools->addWidget(m_paste);
    tools->addWidget(m_import);
    tools->addWidget(m_generate);
    tools->addStretch(1);
    tools->addWidget(m_jsonStatus);
    valueLayout->addLayout(tools);
    auto* fileRow = new QHBoxLayout();
    fileRow->setSpacing(8);
    m_file = label({}, QStringLiteral("recordFile"));
    m_clearFile = new QPushButton(tr("Remove file"));
    m_clearFile->setObjectName(QStringLiteral("linkButton"));
    fileRow->addWidget(m_file, 1);
    fileRow->addWidget(m_clearFile);
    m_file->hide();
    m_clearFile->hide();
    valueLayout->addLayout(fileRow);
    m_valueLabel = new QLabel();
    m_valueLabel->setBuddy(m_value);
    m_form->addRow(m_valueLabel, m_valueBox);

    m_markRotated = new QCheckBox(tr("Mark as rotated today"));
    m_markRotated->setObjectName(QStringLiteral("recordMarkRotated"));
    m_markRotated->setToolTip(tr("Saving a new value records a rotation on its own."));
    m_form->addRow(QString(), m_markRotated);

    m_otpSeed = new QLineEdit();
    m_otpSeed->setObjectName(QStringLiteral("recordOtpSeed"));
    m_otpSeed->setEchoMode(QLineEdit::Password);
    m_otpSeed->setMaxLength(512);
    m_otpSeed->setAccessibleName(tr("2FA seed"));
    m_otpSeed->setPlaceholderText(tr("The site's authenticator setup key"));
    m_seedBox = linkBox(m_seedLink, LinkKind::Seed, m_otpSeed, linkItem);
    auto* seedLabel = new QLabel(tr("&2FA"));
    seedLabel->setBuddy(m_seedLink.choice);
    m_form->addRow(seedLabel, m_seedBox);

    m_codes = new QPlainTextEdit();
    m_codes->setObjectName(QStringLiteral("recordCodes"));
    m_codes->setAccessibleName(tr("New recovery codes"));
    m_codes->setUndoRedoEnabled(false);
    m_codes->setTabChangesFocus(true);
    m_codes->setFixedHeight(110);
    m_codes->setPlaceholderText(tr("Paste or type the codes, one per line."));
    m_codesBox = linkBox(m_codesLink, LinkKind::Codes, m_codes, linkItem);
    auto* codesLabel = new QLabel(tr("Recover&y codes"));
    codesLabel->setBuddy(m_codesLink.choice);
    m_form->addRow(codesLabel, m_codesBox);

    m_notes = new QPlainTextEdit(existing ? existing->notes : QString());
    m_notes->setObjectName(QStringLiteral("recordNotes"));
    m_notes->setPlaceholderText(tr("Metadata only. Do not put secrets here."));
    m_notes->setTabChangesFocus(true);
    m_notes->setFixedHeight(84);
    m_form->addRow(tr("N&otes"), m_notes);
    if (sample) {
        m_form->addRow(QString(), label(tr("Sample changes are discarded when you lock the vault."), QStringLiteral("muted")));
    }

    m_error = label({}, QStringLiteral("errorText"));
    m_error->setAccessibleName(tr("Form error"));
    m_error->hide();
    outer->addWidget(m_error);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    buttons->button(QDialogButtonBox::Save)->setObjectName(QStringLiteral("primary"));
    outer->addWidget(buttons);

    m_jsonTimer = new QTimer(this);
    m_jsonTimer->setSingleShot(true);
    m_jsonTimer->setInterval(300);
    connect(m_jsonTimer, &QTimer::timeout, this, [this] { showJsonStatus(); });
    connect(m_value, &QPlainTextEdit::textChanged, this, [this] { validateLater(); });
    connect(m_type, &QComboBox::currentTextChanged, this, [this] {
        applyKind();
        validateLater();
    });
    connect(kindGroup, &QButtonGroup::buttonClicked, this, [this] {
        followDefaultTier();
        applyKind();
    });
    connect(m_paymentType, &QComboBox::currentTextChanged, this, [this] { applyKind(); });
    connect(m_tier, &QComboBox::activated, this, [this] { m_tierChosen = true; });
    connect(m_environment, &QComboBox::currentTextChanged, this, [this] { followDefaultTier(); });
    connect(m_type, &QComboBox::currentTextChanged, this, [this] {
        followDefaultTier();
        applyKind();
    });
    connect(m_paste, &QPushButton::clicked, this, [this] {
        auto text = QGuiApplication::clipboard()->text();
        if (!text.isEmpty()) {
            clearFile();
            m_value->insertPlainText(text);
        }
        text.fill(QChar());
    });
    connect(m_import, &QPushButton::clicked, this, [this] { importFile(); });
    connect(m_clearFile, &QPushButton::clicked, this, [this] { clearFile(); });
    connect(m_generate, &QPushButton::clicked, this, [this] {
        PasswordGenerator generator;
        generator.setLength(24);
        auto generated = generator.generatePassword();
        clearFile();
        m_value->setPlainText(generated);
        generated.fill(QChar());
    });
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, this, [this] { save(); });

    const bool startAsAccount = existing ? existing->isAccount : context.category == Category::Logins;
    const bool startAsPayment = existing ? isPayment(*existing) : context.category == Category::Payments;
    (startAsAccount ? m_accountKind : startAsPayment ? m_paymentKind : m_secretKind)->setChecked(true);
    // The kind of an existing record is fixed; only a new item chooses it.
    m_accountKind->setEnabled(!existing);
    m_secretKind->setEnabled(!existing);
    m_paymentKind->setEnabled(!existing);
    applyKind();
    followDefaultTier();

    const auto* screen = parent ? parent->screen() : QGuiApplication::primaryScreen();
    const auto available = screen ? screen->availableGeometry().size() : QSize(1280, 800);
    setMinimumWidth(std::min(580, int(available.width() * 0.9)));
    resize(std::min(640, int(available.width() * 0.9)), std::min(760, int(available.height() * 0.85)));
    m_name->setFocus();
}

RecordDialog::~RecordDialog()
{
    clearSecrets();
}

QWidget* RecordDialog::linkBox(LinkField& link, LinkKind kind, QWidget* input, const QUuid& linkItem)
{
    const bool seed = kind == LinkKind::Seed;
    QStringList linked;
    if (m_existing) {
        for (const auto& record : std::as_const(m_records)) {
            if (linkKind(record) == kind && record.linkedId == m_existing->id) {
                linked.append(record.name);
            }
        }
    }
    link.linked = linked.join(QStringLiteral(", "));
    link.input = input;
    link.choice = new LinkCombo();
    link.choice->setObjectName(seed ? QStringLiteral("recordSeedChoice") : QStringLiteral("recordCodesChoice"));
    link.choice->setAccessibleName(seed ? tr("2FA") : tr("Recovery codes"));
    link.choice->addItem(linked.isEmpty() ? tr("None") : tr("Keep %1").arg(link.linked));
    link.choice->addItem(seed ? tr("Enter a new setup key") : tr("Create new"));
    for (const auto& option : unlinkedOptions(m_records, kind)) {
        link.choice->addItem(tr("Use existing: %1").arg(option.label), option.id);
    }
    if (const auto start = linkItem.isNull() ? -1 : link.choice->findData(linkItem); start > CreateNew) {
        link.choice->setCurrentIndex(start);
    }
    link.hint = label({}, QStringLiteral("muted"));
    auto* box = new QWidget();
    box->setObjectName(QStringLiteral("chipHost"));
    // The hidden input must not leave its space behind.
    box->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Maximum);
    auto* layout = new QVBoxLayout(box);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(6);
    layout->addWidget(link.choice);
    layout->addWidget(input);
    layout->addWidget(link.hint);
    connect(link.choice, &QComboBox::currentIndexChanged, this, [this, &link, kind] {
        updateLink(link, kind);
        if (link.choice->currentIndex() == CreateNew) {
            // Focus stays on the list, so that the arrow keys still reach the existing items.
            QTimer::singleShot(0, this, [this, box = link.input->parentWidget()] {
                // The scroll range must include the box that was just shown.
                QCoreApplication::sendPostedEvents(nullptr, QEvent::LayoutRequest);
                if (auto* scroll = findChild<QScrollArea*>(QStringLiteral("recordScroll"))) {
                    // The whole box: for an editor Qt would only bring its cursor into view.
                    scroll->ensureWidgetVisible(box);
                }
            });
        }
    });
    updateLink(link, kind);
    return box;
}

void RecordDialog::updateLink(LinkField& link, LinkKind kind)
{
    const bool seed = kind == LinkKind::Seed;
    const auto choice = link.choice->currentIndex();
    link.input->setVisible(choice == CreateNew);
    QString hint;
    if (!link.linked.isEmpty() && choice != 0) {
        hint = !seed                 ? tr("\"%1\" stays linked too.").arg(link.linked)
               : choice == CreateNew ? tr("The new key replaces the one stored in \"%1\".").arg(link.linked)
                                     : tr("\"%1\" will be unlinked, not deleted.").arg(link.linked);
    } else if (choice == 0 && link.linked.isEmpty() && link.choice->count() == CreateNew + 1) {
        hint = seed ? tr("No saved 2FA seed is free to choose. Pick \"Enter a new setup key\" to add one.")
                    : tr("No saved recovery codes are free to choose. Pick \"Create new\" to add them.");
    }
    link.hint->setText(hint);
    link.hint->setVisible(!hint.isEmpty());
}

void RecordDialog::chooseNewSeed()
{
    m_seedLink.choice->setCurrentIndex(CreateNew);
}

QComboBox* RecordDialog::loginPicker(QLabel*& hint)
{
    auto* picker = new LinkCombo();
    picker->setObjectName(QStringLiteral("recordLogin"));
    picker->setAccessibleName(tr("Belongs to login"));
    picker->addItem(tr("No login"), QUuid());
    for (const auto& option : loginOptions(m_records)) {
        picker->addItem(option.label, option.id);
    }
    if (m_existing && !m_existing->linkedId.isNull()) {
        picker->setCurrentIndex(std::max(0, picker->findData(m_existing->linkedId)));
    }
    m_startLogin = picker->currentIndex();
    hint = label({}, QStringLiteral("muted"));
    hint->hide();
    connect(picker, &QComboBox::currentIndexChanged, this, [this] { loginPicked(); });
    return picker;
}

// New codes or a new seed take their name, username and service from the login, unless something was typed.
void RecordDialog::loginPicked()
{
    updateLoginHint();
    const auto kind = linkKind(m_type->currentText());
    const auto login = std::find_if(m_records.cbegin(), m_records.cend(), [this](const CatalogRecord& record) {
        return record.isAccount && record.id == m_login->currentData().toUuid();
    });
    if (m_existing || !kind || login == m_records.cend()) {
        return;
    }
    const auto fill = [](QLineEdit* edit, const QString& text) {
        if (edit->text().isEmpty() || edit->text() == edit->property("filledFromLogin").toString()) {
            edit->setText(text);
            edit->setProperty("filledFromLogin", edit->text());
        }
    };
    fill(m_name, linkedName(*kind, *login));
    fill(m_service, login->service.isEmpty() ? login->name : login->service);
    if (*kind == LinkKind::Codes) {
        fill(m_username, login->username);
    }
}

// A login has one 2FA seed: say so before another one takes its place.
void RecordDialog::updateLoginHint()
{
    const auto login = m_login->currentData().toUuid();
    QString text;
    if (m_login->count() == 1) {
        text = tr("There are no logins yet. You can link this later.");
    } else if (!login.isNull() && linkKind(m_type->currentText()) == LinkKind::Seed) {
        for (const auto& record : std::as_const(m_records)) {
            if (linkKind(record) == LinkKind::Seed && record.linkedId == login
                && (!m_existing || record.id != m_existing->id)) {
                text = tr("\"%1\" will be unlinked from this login, not deleted.").arg(record.name);
            }
        }
    }
    m_loginHint->setText(text);
    m_loginHint->setVisible(!text.isEmpty());
}

QWidget* RecordDialog::tagPicker(const QString& kind, const QStringList& known, QComboBox*& input, QGridLayout*& chips)
{
    const bool project = kind == QStringLiteral("project");
    auto* picker = new QWidget();
    auto* layout = new QVBoxLayout(picker);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(8);
    auto* row = new QHBoxLayout();
    row->setSpacing(8);
    input = new QComboBox();
    input->setObjectName(project ? QStringLiteral("recordProjectInput") : QStringLiteral("recordAppInput"));
    input->setAccessibleName(project ? tr("Project tag") : tr("App tag"));
    input->setEditable(true);
    input->setInsertPolicy(QComboBox::NoInsert);
    input->addItems(known);
    input->setCurrentIndex(-1);
    input->lineEdit()->setMaxLength(100);
    input->lineEdit()->setPlaceholderText(project ? tr("Choose or type a project") : tr("Choose or type an app"));
    auto* add = new QPushButton(project ? tr("Add project") : tr("Add app"));
    add->setObjectName(project ? QStringLiteral("recordProjectAdd") : QStringLiteral("recordAppAdd"));
    row->addWidget(input, 1);
    row->addWidget(add);
    layout->addLayout(row);
    auto* chipHost = new QWidget();
    chipHost->setObjectName(QStringLiteral("chipHost"));
    chips = new QGridLayout(chipHost);
    chips->setContentsMargins(0, 0, 0, 0);
    chips->setHorizontalSpacing(6);
    chips->setVerticalSpacing(6);
    layout->addWidget(chipHost);
    auto* combo = input;
    const auto commit = [this, project, combo] {
        addTag(project, combo->currentText());
        combo->setCurrentIndex(-1);
        combo->clearEditText();
    };
    connect(add, &QPushButton::clicked, this, commit);
    connect(input->lineEdit(), &QLineEdit::returnPressed, this, commit);
    connect(input, &QComboBox::activated, this, commit);
    fillChips(project);
    return picker;
}

void RecordDialog::addTag(bool project, const QString& tag)
{
    const auto name = tag.trimmed();
    auto& tags = project ? m_projects : m_apps;
    if (name.isEmpty() || tags.contains(name, Qt::CaseInsensitive)) {
        return;
    }
    tags.append(name);
    fillChips(project);
}

void RecordDialog::removeTag(bool project, const QString& tag)
{
    (project ? m_projects : m_apps).removeAll(tag);
    fillChips(project);
}

void RecordDialog::fillChips(bool project)
{
    auto* grid = project ? m_projectChips : m_appChips;
    if (!grid) {
        return;
    }
    while (auto* item = grid->takeAt(0)) {
        delete item->widget();
        delete item;
    }
    const auto& tags = project ? m_projects : m_apps;
    constexpr int Columns = 3;
    for (int i = 0; i < tags.size(); ++i) {
        const auto tag = tags[i];
        // A chip: the tag name and a remove mark; clicking it removes the tag.
        auto* chip = new QPushButton(tag + QStringLiteral("  ×"));
        chip->setObjectName(QStringLiteral("tagChip"));
        chip->setProperty("tagKind", project ? QStringLiteral("project") : QStringLiteral("app"));
        chip->setProperty("tag", tag);
        chip->setAccessibleName(tr("Remove %1").arg(tag));
        chip->setToolTip(tr("Remove %1").arg(tag));
        connect(chip, &QPushButton::clicked, this, [this, project, tag] { removeTag(project, tag); });
        grid->addWidget(chip, i / Columns, i % Columns, Qt::AlignLeft);
    }
    grid->parentWidget()->setVisible(!tags.isEmpty());
}

// Independent vault for production SSH keys, encryption keys and recovery codes (plan: high-impact credentials);
// Standard otherwise.
int RecordDialog::defaultTier() const
{
    if (payment()) {
        return 0;
    }
    return isProductionEnvironment(m_environment->currentText()) && itemType(m_type->currentText()).highImpact ? 1 : 0;
}

void RecordDialog::followDefaultTier()
{
    if (!m_tierChosen && m_tier->isEnabled()) {
        m_tier->setCurrentIndex(defaultTier());
    }
}

bool RecordDialog::account() const
{
    return m_accountKind->isChecked();
}

bool RecordDialog::payment() const
{
    return m_paymentKind->isChecked();
}

void RecordDialog::addPaymentRows()
{
    // A new item can become any of the types; a stored one has its own.
    if (m_sample || (m_existing && !isPayment(*m_existing))) {
        return;
    }
    const bool stored = m_existing && m_existing->hasPayload;
    for (const auto& type : itemTypes()) {
        if (!type.payment || (m_existing && itemType(m_existing->type).name != type.name)) {
            continue;
        }
        for (const auto& field : paymentFields(type.name)) {
            const auto name = QObject::tr(field.label);
            PaymentRow row{type.name, field};
            row.input = new QLineEdit();
            row.input->setObjectName(QStringLiteral("paymentInput"));
            row.input->setProperty("field", field.id);
            row.input->setAccessibleName(name);
            connect(row.input, &QLineEdit::textEdited, this, [this] { m_seenWarnings.clear(); });
            if (field.maskTyping) {
                row.input->setEchoMode(QLineEdit::Password);
            }
            if (field.format == PaymentFormat::Words) {
                row.input->setPlaceholderText(tr("The words in order, with spaces between them"));
            }
            row.box = row.input;
            if (stored) {
                row.input->setPlaceholderText(tr("Leave blank to keep"));
                row.clear = new QPushButton(tr("Clear"));
                row.clear->setObjectName(QStringLiteral("paymentClear"));
                row.clear->setProperty("field", field.id);
                row.clear->setCheckable(true);
                row.clear->setAccessibleName(tr("Clear %1").arg(name));
                row.clear->setToolTip(tr("Remove the stored value when you save."));
                row.box = new QWidget();
                row.box->setObjectName(QStringLiteral("chipHost"));
                auto* layout = new QHBoxLayout(row.box);
                layout->setContentsMargins(0, 0, 0, 0);
                layout->setSpacing(8);
                layout->addWidget(row.input, 1);
                layout->addWidget(row.clear);
                connect(row.clear, &QPushButton::toggled, this, [this, input = row.input, clear = row.clear](bool on) {
                    wipeLine(input);
                    input->setEnabled(!on);
                    input->setPlaceholderText(on ? tr("Removed when you save") : tr("Leave blank to keep"));
                    clear->setText(on ? tr("Keep") : tr("Clear"));
                });
            }
            auto* caption = new QLabel(name);
            caption->setBuddy(row.input);
            m_form->addRow(caption, row.box);
            m_paymentRows.append(row);
        }
    }
}

// Shows the rows of the chosen payment type, or none.
void RecordDialog::applyPayment()
{
    const bool shown = payment();
    const auto type = m_paymentType->currentText();
    const bool wallet = type == TypeName::OnlineWallet;
    const bool crypto = type == TypeName::CryptoWallet;
    m_form->setRowVisible(m_paymentType, shown);
    m_form->setRowVisible(m_expires, shown && type == TypeName::PaymentCard);
    m_form->setRowVisible(m_network, shown && crypto);
    m_form->setRowVisible(m_walletNote, shown && crypto && !m_sample);
    for (const auto& row : std::as_const(m_paymentRows)) {
        m_form->setRowVisible(row.box, shown && row.type == type);
    }
    if (auto* caption = qobject_cast<QLabel*>(m_form->labelForField(m_service))) {
        caption->setText(!shown   ? tr("&Service")
                         : crypto ? tr("Wallet app")
                         : wallet ? tr("Provider")
                                  : tr("Bank"));
    }
    m_service->setPlaceholderText(!shown   ? tr("Optional, such as Stripe or GitHub")
                                  : crypto ? tr("Optional, such as Electrum or MetaMask")
                                  : wallet ? tr("Optional, such as PayPal or M-Pesa")
                                           : tr("Optional: the bank's name"));
    m_name->setPlaceholderText(!shown   ? tr("Stripe live key, GitHub login...")
                               : crypto ? tr("Savings wallet...")
                               : wallet ? tr("My PayPal...")
                                        : tr("Everyday card, joint account..."));
}

PaymentChange RecordDialog::takePayment() const
{
    PaymentChange change;
    for (const auto& row : m_paymentRows) {
        if (row.type != m_paymentType->currentText()) {
            continue;
        }
        if (row.clear && row.clear->isChecked()) {
            change.cleared.append(row.field.id);
        } else if (auto text = row.input->text(); !blank(text)) {
            change.values.insert(row.field.id, std::move(text));
        }
    }
    return change;
}

bool RecordDialog::checkPayment()
{
    const auto type = m_paymentType->currentText();
    if (type == TypeName::PaymentCard && !m_expires->text().trimmed().isEmpty() && parseExpiry(m_expires->text()).isEmpty()) {
        fail(tr("Enter the expiry as month and year, such as 09/27."));
        m_expires->setFocus();
        return false;
    }
    if (m_sample) {
        return true;
    }
    auto change = takePayment();
    if (m_existing && !m_existing->hasPayload && change.isEmpty()) {
        // Saved earlier without its details: its name, bank and the like can change without adding them now.
        return true;
    }
    const auto warnings = paymentWarnings(type, change.values);
    // A stored field that is not cleared counts as filled in: the form does not know which ones are.
    auto filled = change.values;
    if (m_existing && m_existing->hasPayload) {
        for (const auto& field : paymentFields(type)) {
            if (!filled.contains(field.id) && !change.cleared.contains(field.id)) {
                filled.insert(field.id, QStringLiteral("stored"));
            }
        }
    }
    const auto problem = paymentProblem(type, filled);
    filled.clear();
    if (!problem.isEmpty()) {
        fail(problem);
        const auto main = std::find_if(m_paymentRows.cbegin(), m_paymentRows.cend(), [&type](const PaymentRow& row) {
            return row.type == type && row.field.main;
        });
        if (main != m_paymentRows.cend()) {
            (main->input->isEnabled() ? static_cast<QWidget*>(main->input) : main->clear)->setFocus();
        }
        return false;
    }
    if (!warnings.isEmpty() && warnings != m_seenWarnings) {
        m_seenWarnings = warnings;
        fail(tr("%1 Press Save again to keep it as it is.").arg(warnings.join(QLatin1Char(' '))));
        return false;
    }
    return true;
}

void RecordDialog::applyKind()
{
    const bool isAccount = account();
    const bool isPaymentItem = payment();
    if ((isAccount || isPaymentItem) && !m_filePath.isEmpty()) {
        // Accounts and payment items hold typed text, never a file.
        clearFile();
        return;
    }
    const bool secret = !isAccount && !isPaymentItem;
    applyPayment();
    // Recovery codes keep the username of the login they belong to.
    m_form->setRowVisible(m_username, isAccount || (secret && m_type->currentText() == TypeName::RecoveryCodes));
    // Sample mode stores no values, so there is nothing to create here.
    m_form->setRowVisible(m_seedBox, isAccount && !m_sample);
    m_form->setRowVisible(m_codesBox, isAccount && !m_sample);
    m_form->setRowVisible(m_loginBox, secret && linkKind(m_type->currentText()).has_value());
    updateLoginHint();
    for (QWidget* field : {static_cast<QWidget*>(m_type),
                           static_cast<QWidget*>(m_variable),
                           static_cast<QWidget*>(m_environment),
                           m_projectPicker,
                           m_appPicker,
                           static_cast<QWidget*>(m_rotation)}) {
        m_form->setRowVisible(field, secret);
    }
    for (QWidget* field : {static_cast<QWidget*>(m_service),
                           static_cast<QWidget*>(m_tier),
                           static_cast<QWidget*>(m_tierNote)}) {
        m_form->setRowVisible(field, !isAccount);
    }
    m_form->setRowVisible(m_url, !isPaymentItem);
    // Value rows are absent in sample mode; the "mark rotated" choice only applies to a stored value.
    m_form->setRowVisible(m_valueBox, !isPaymentItem && !m_sample);
    m_form->setRowVisible(m_markRotated, !isPaymentItem && !m_sample && m_existing && m_existing->hasPayload);
    m_urlLabel->setText(isAccount ? tr("&Website") : tr("&Console URL"));
    m_valueLabel->setText(isAccount ? tr("Pass&word") : tr("&Value"));
    m_generate->setVisible(m_value->isEnabled() && (isAccount || m_type->currentText() == TypeName::Password));
    m_import->setVisible(!isAccount);
    // A password needs little room, and the 2FA and recovery codes choices below it should be in view.
    m_value->setMaximumHeight(isAccount ? 110 : QWIDGETSIZE_MAX);
}

void RecordDialog::clearFile()
{
    if (!m_filePath.isEmpty()) {
        m_importedName.clear();
    }
    m_filePath.clear();
    m_file->clear();
    m_file->hide();
    m_clearFile->hide();
    const bool fileRecord = m_existing && m_existing->hasPayload && m_existing->payloadFile;
    m_value->setEnabled(!fileRecord);
    m_paste->setEnabled(!fileRecord);
    applyKind();
}

void RecordDialog::importFile()
{
    const auto path = QFileDialog::getOpenFileName(this, tr("Import file"));
    if (path.isEmpty()) {
        return;
    }
    const bool fileRecord = m_existing && m_existing->hasPayload && m_existing->payloadFile;
    const bool textRecord = m_existing && m_existing->hasPayload && !m_existing->payloadFile;
    auto imported = readImportFile(path, fileRecord, textRecord);
    const QFileInfo info(path);
    switch (imported.kind) {
    case ImportedFile::Kind::Refused:
        fail(imported.message);
        return;
    case ImportedFile::Kind::Text:
        clearFile();
        m_value->setPlainText(imported.text);
        m_importedName = info.fileName();
        imported.text.fill(QChar());
        if (!m_existing && !account()) {
            const auto suffix = info.suffix().toLower();
            if (suffix == QStringLiteral("json")) {
                m_type->setCurrentText(TypeName::ConfigJson);
            } else if (suffix == QStringLiteral("env") || info.fileName().startsWith(QStringLiteral(".env"))) {
                m_type->setCurrentText(TypeName::EnvFile);
            }
        }
        m_error->hide();
        return;
    case ImportedFile::Kind::File:
        break;
    }
    // Stored as a file: the controller reads it when saving.
    m_value->clear();
    m_value->setEnabled(false);
    m_paste->setEnabled(false);
    m_generate->hide();
    m_filePath = path;
    m_importedName = info.fileName();
    m_file->setText(tr("%1 will be stored as a file.").arg(info.fileName()));
    m_file->show();
    m_clearFile->show();
    m_error->hide();
}

// The limit is in UTF-8 bytes, as stored. Short values skip the (copying) byte count.
bool RecordDialog::fits(const QPlainTextEdit* edit)
{
    const auto characters = edit->document()->characterCount() - 1;
    if (characters <= MaxValueBytes / 3) {
        return true;
    }
    if (characters > MaxValueBytes) {
        return false;
    }
    auto text = edit->toPlainText();
    const bool small = utf8Size(text) <= MaxValueBytes;
    text.fill(QChar());
    return small;
}

void RecordDialog::validateLater()
{
    m_jsonTimer->start();
}

// Live JSON check for Config (JSON), or for any value that looks like JSON (informational only).
void RecordDialog::showJsonStatus()
{
    if (account() || m_value->document()->isEmpty()) {
        m_jsonStatus->hide();
        return;
    }
    auto text = m_value->toPlainText();
    const auto start = std::find_if_not(text.cbegin(), text.cend(), [](QChar c) { return c.isSpace(); });
    const bool looksJson = start != text.cend() && (*start == QLatin1Char('{') || *start == QLatin1Char('['));
    if (m_type->currentText() != TypeName::ConfigJson && !looksJson) {
        text.fill(QChar());
        m_jsonStatus->hide();
        return;
    }
    int line = 0;
    const bool valid = validateJson(text, line);
    text.fill(QChar());
    m_jsonStatus->setText(valid ? tr("Valid JSON") : tr("JSON error on line %1").arg(line));
    m_jsonStatus->setProperty("valid", valid);
    m_jsonStatus->style()->unpolish(m_jsonStatus);
    m_jsonStatus->style()->polish(m_jsonStatus);
    m_jsonStatus->show();
}

void RecordDialog::fail(const QString& message)
{
    m_error->setText(message);
    m_error->show();
}

void RecordDialog::save()
{
    m_error->hide();
    const bool isAccount = account();
    if (m_name->text().trimmed().isEmpty()) {
        fail(tr("Enter a name."));
        m_name->setFocus();
        return;
    }
    const auto url = m_url->text().trimmed();
    // A payment item has no address: what was typed before the kind changed is hidden and not saved.
    if (!payment() && !url.isEmpty() && !validConsoleUrl(url)) {
        fail(tr("Enter an HTTPS address without sign-in information, a query, or a fragment."));
        m_url->setFocus();
        return;
    }
    if (m_notes->toPlainText().size() > 4000) {
        fail(tr("Keep notes under 4000 characters."));
        return;
    }
    if (payment()) {
        if (checkPayment()) {
            accept();
        }
        return;
    }
    if (!fits(m_value)) {
        fail(tr("Keep the value under 16 MiB."));
        return;
    }
    if (isAccount && !m_sample) {
        if (m_seedLink.choice->currentIndex() == CreateNew) {
            const auto locked =
                std::find_if(m_records.cbegin(), m_records.cend(), [this](const CatalogRecord& record) {
                    return m_existing && linkKind(record) == LinkKind::Seed && record.linkedId == m_existing->id
                           && seedValueLocked(record);
                });
            if (locked != m_records.cend()) {
                fail(tr("\"%1\" has its own password, so its key cannot be replaced here. Edit that item, or unlink it first.")
                         .arg(locked->name));
                m_seedLink.choice->setFocus();
                return;
            }
            if (blank(m_otpSeed->text())) {
                fail(tr("Enter the authenticator setup key, or make another choice under 2FA."));
                m_otpSeed->setFocus();
                return;
            }
        }
        if (m_codesLink.choice->currentIndex() == CreateNew) {
            auto text = m_codes->toPlainText();
            const bool empty = blank(text);
            text.fill(QChar());
            if (empty || !fits(m_codes)) {
                fail(empty ? tr("Enter the recovery codes, or make another choice under Recovery codes.")
                           : tr("Keep the recovery codes under 16 MiB."));
                m_codes->setFocus();
                return;
            }
        }
    }
    if (!isAccount) {
        // A typed but not yet added tag counts.
        addTag(true, m_projectInput->currentText());
        addTag(false, m_appInput->currentText());
        m_projectInput->clearEditText();
        m_appInput->clearEditText();
        if (m_projects.isEmpty() && m_apps.isEmpty() && !linkKind(m_type->currentText())) {
            fail(tr("Add at least one project or app tag."));
            m_projectInput->setFocus();
            return;
        }
        const auto variable = m_variable->text().trimmed();
        if (!variable.isEmpty() && !validEnvName(variable)) {
            fail(tr("Use a variable name of letters, digits and underscores that does not start with a digit."));
            m_variable->setFocus();
            return;
        }
        if (m_environment->currentText().trimmed().size() > 40) {
            fail(tr("Keep the environment name to 40 characters or fewer."));
            return;
        }
        if (m_type->currentText() == TypeName::ConfigJson && !m_value->document()->isEmpty()) {
            auto text = m_value->toPlainText();
            int line = 0;
            const bool valid = validateJson(text, line);
            text.fill(QChar());
            if (!valid) {
                fail(tr("The JSON has an error on line %1. Fix it before saving.").arg(line));
                m_value->setFocus();
                return;
            }
        }
    }
    accept();
}

RecordDraft RecordDialog::takeDraft()
{
    RecordDraft draft;
    auto& record = draft.record;
    if (m_existing) {
        record = *m_existing;
    }
    const bool isAccount = account();
    record.name = m_name->text().trimmed();
    record.isAccount = isAccount;
    record.notes = m_notes->toPlainText().trimmed();
    if (payment()) {
        record.type = m_paymentType->currentText();
        record.service = m_service->text().trimmed();
        record.expires = record.type == TypeName::PaymentCard ? parseExpiry(m_expires->text()) : QString();
        record.network = record.type == TypeName::CryptoWallet ? m_network->text().trimmed() : QString();
        if (!record.hasPayload) {
            record.protection = m_tier->currentIndex() == 1 ? IndependentVault : QStringLiteral("Standard");
        }
        draft.payment = takePayment();
        clearSecrets();
        return draft;
    }
    record.consoleUrl = m_url->text().trimmed();
    if (isAccount) {
        record.username = m_username->text().trimmed();
        if (!m_existing || !m_existing->isAccount) {
            record.type = TypeName::Password;
        }
        if (!record.hasPayload && (!m_existing || !m_existing->isAccount)) {
            record.protection = QStringLiteral("Standard");
        }
    } else {
        record.type = m_type->currentText();
        record.variable = m_variable->text().trimmed();
        record.service = m_service->text().trimmed();
        record.environment = m_environment->currentText().trimmed();
        record.projects = m_projects;
        record.apps = m_apps;
        record.rotationDays = m_rotation->value();
        // Only recovery codes show the username; other secrets keep whatever they already had.
        if (record.type == TypeName::RecoveryCodes) {
            record.username = m_username->text().trimmed();
        } else if (m_existing && m_existing->type == TypeName::RecoveryCodes) {
            record.username.clear();
        }
        // Seeds and recovery codes belong to the chosen login; any other type loses the link when it changes.
        const bool typeChanged = !m_existing || record.type != m_existing->type;
        if (linkKind(record.type)) {
            if (typeChanged || m_login->currentIndex() != m_startLogin) {
                record.linkedId = m_login->currentData().toUuid();
            }
        } else if (typeChanged) {
            record.linkedId = {};
        }
        if (!record.hasPayload) {
            record.protection = m_tier->currentIndex() == 1 ? IndependentVault : QStringLiteral("Standard");
        }
    }
    // The dialog is closed here, so ask the layout rather than the (hidden) widget.
    if (m_form->isRowVisible(m_markRotated) && m_markRotated->isChecked()) {
        markRotated(record, QDate::currentDate());
    }
    if (!m_sample) {
        if (!m_filePath.isEmpty()) {
            draft.filePath = m_filePath;
        } else if (m_value->isEnabled()) {
            // The document hands over its text; the editor is cleared right after.
            draft.value = m_value->toPlainText();
        }
        if (!draft.filePath.isEmpty() || !draft.value.isEmpty()) {
            draft.originalName = m_importedName;
        }
        if (isAccount) {
            if (m_seedLink.choice->currentIndex() == CreateNew) {
                draft.otpSeed = m_otpSeed->text();
            } else {
                draft.seedToLink = m_seedLink.choice->currentData().toUuid();
            }
            if (m_codesLink.choice->currentIndex() == CreateNew) {
                draft.codes = m_codes->toPlainText();
            } else {
                draft.codesToLink = m_codesLink.choice->currentData().toUuid();
            }
        }
    }
    clearSecrets();
    return draft;
}

// The text document's own buffers are released by clear(); Qt offers no way to overwrite them.
void RecordDialog::clearSecrets()
{
    m_jsonTimer->stop();
    m_value->clear();
    m_codes->clear();
    wipeLine(m_otpSeed);
    for (const auto& row : std::as_const(m_paymentRows)) {
        wipeLine(row.input);
    }
}
} // namespace

QVector<LinkOption> loginOptions(const QVector<CatalogRecord>& records)
{
    QVector<CatalogRecord> logins;
    std::copy_if(records.cbegin(), records.cend(), std::back_inserter(logins),
                 [](const CatalogRecord& record) { return record.isAccount; });
    return optionsFor(std::move(logins));
}

QVector<LinkOption> unlinkedOptions(const QVector<CatalogRecord>& records, LinkKind kind)
{
    QVector<CatalogRecord> free;
    for (const auto& record : records) {
        // A link to a login that is gone counts as none.
        const bool linked = !record.linkedId.isNull()
                            && std::any_of(records.cbegin(), records.cend(), [&record](const CatalogRecord& login) {
                                   return login.isAccount && login.id == record.linkedId;
                               });
        if (linkKind(record) == kind && !linked) {
            free.append(record);
        }
    }
    return optionsFor(std::move(free));
}

QString linkedName(LinkKind kind, const CatalogRecord& login)
{
    return (kind == LinkKind::Seed ? QCoreApplication::translate("RecordDialog", "%1 2FA seed")
                                   : QCoreApplication::translate("RecordDialog", "%1 recovery codes"))
        .arg(login.name)
        .left(100);
}

bool seedValueLocked(const CatalogRecord& seed)
{
    return seed.hasPayload ? !seed.payloadShared || seed.payloadFile : seed.protection == IndependentVault;
}

ImportedFile readImportFile(const QString& path, bool recordHoldsFile, bool recordHoldsText)
{
    ImportedFile result;
    const QFileInfo info(path);
    QFile input(path);
    if (!info.isFile() || info.size() <= 0 || info.size() > MaxValueBytes || !input.open(QIODevice::ReadOnly)) {
        result.kind = ImportedFile::Kind::Refused;
        result.message =
            QCoreApplication::translate("RecordDialog", "Choose a readable file between 1 byte and 16 MiB.");
        return result;
    }
    if (textFile(info) && !recordHoldsFile) {
        auto bytes = input.read(MaxValueBytes + 1);
        // The text editor changes CR, NUL, no-break spaces and Unicode line or paragraph separators, and the decoder
        // drops a byte order mark: keep such files byte-exact as files.
        const bool exactBytes = bytes.contains('\r') || bytes.contains('\0') || bytes.contains("\xEF\xBB\xBF")
                                || bytes.contains("\xC2\xA0") || bytes.contains("\xE2\x80\xA8")
                                || bytes.contains("\xE2\x80\xA9");
        QStringDecoder decoder(QStringDecoder::Utf8);
        QString text = exactBytes ? QString() : QString(decoder.decode(bytes));
        const bool readable = !exactBytes && !decoder.hasError() && bytes.size() <= MaxValueBytes && input.atEnd();
        bytes.fill(0);
        if (readable) {
            result.kind = ImportedFile::Kind::Text;
            result.text = text;
            text.fill(QChar());
            return result;
        }
        text.fill(QChar());
    }
    if (recordHoldsText) {
        result.kind = ImportedFile::Kind::Refused;
        result.message = QCoreApplication::translate(
            "RecordDialog", "This item holds a text value. Paste it or import a UTF-8 text file to replace it.");
        return result;
    }
    result.kind = ImportedFile::Kind::File;
    return result;
}

void wipeDraft(RecordDraft& draft)
{
    draft.value.fill(QChar());
    draft.value.clear();
    draft.otpSeed.fill(QChar());
    draft.otpSeed.clear();
    draft.codes.fill(QChar());
    draft.codes.clear();
    draft.payment.wipe();
    draft.filePath.clear();
}

bool validateJson(const QString& text, int& line)
{
    auto bytes = text.toUtf8();
    QJsonParseError error;
    // The parsed document is dropped at once; its copies of the values are released, not overwritten.
    QJsonDocument::fromJson(bytes, &error);
    const bool valid = error.error == QJsonParseError::NoError;
    if (!valid) {
        const auto offset = std::clamp<qsizetype>(error.offset, 0, bytes.size());
        line = 1 + static_cast<int>(std::count(bytes.cbegin(), bytes.cbegin() + offset, '\n'));
    }
    bytes.fill(0);
    return valid;
}

void markRotated(CatalogRecord& record, const QDate& today)
{
    const auto date = today.toString(Qt::ISODate);
    record.rotated = date;
    // The legacy due date is shown only until the value is next replaced.
    record.due.clear();
    record.history.removeAll(date);
    record.history.prepend(date);
    while (record.history.size() > MaxHistory) {
        record.history.removeLast();
    }
}

std::optional<RecordDraft> editRecord(QWidget* parent,
                                      const CatalogRecord* existing,
                                      const NavSelection& context,
                                      const QStringList& knownProjects,
                                      const QStringList& knownApps,
                                      const QStringList& environments,
                                      bool sample,
                                      const QString& focusField,
                                      const QVector<CatalogRecord>& records,
                                      const QUuid& linkItem)
{
    RecordDialog dialog(parent, existing, context, knownProjects, knownApps, environments, sample, records, linkItem);
    if (!focusField.isEmpty()) {
        if (focusField == QStringLiteral("recordOtpSeed")) {
            dialog.chooseNewSeed();
        }
        if (auto* target = dialog.findChild<QWidget*>(focusField); target && target->isEnabled()) {
            target->setFocus();
        }
    }
    if (dialog.exec() != QDialog::Accepted) {
        dialog.clearSecrets();
        return std::nullopt;
    }
    return dialog.takeDraft();
}
} // namespace ProjectVault
