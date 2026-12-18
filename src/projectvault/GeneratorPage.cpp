/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "GeneratorPage.h"

#include "core/PasswordGenerator.h"

#include <QButtonGroup>
#include <QCheckBox>
#include <QComboBox>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QStackedWidget>
#include <QStyle>
#include <QVBoxLayout>

#include <cmath>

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

QCheckBox* option(const QString& text, const QString& name, bool checked)
{
    auto* box = new QCheckBox(text);
    box->setObjectName(name);
    box->setChecked(checked);
    return box;
}

QWidget* optionRow(const QString& text, QWidget* control)
{
    auto* row = new QWidget();
    row->setObjectName(QStringLiteral("generatorOptionRow"));
    auto* layout = new QHBoxLayout(row);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(12);
    layout->addWidget(plainLabel(text, QStringLiteral("generatorLabel")), 1);
    layout->addWidget(control);
    return row;
}

// Sizes of the enabled character groups, matching PasswordGenerator's groups (symbols are six groups).
QVector<int> groupSizes(bool lower, bool upper, bool numbers, bool symbols, bool lookAlike)
{
    QVector<int> sizes;
    if (lower) {
        sizes.append(lookAlike ? 25 : 26);
    }
    if (upper) {
        sizes.append(lookAlike ? 22 : 26);
    }
    if (numbers) {
        sizes.append(lookAlike ? 6 : 10);
    }
    if (symbols) {
        sizes.append({6, 4, 2, lookAlike ? 4 : 5, 7, 8});
    }
    return sizes;
}

void repolish(QWidget* widget)
{
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
}

QString strengthLevel(double bits)
{
    return bits >= 100 ? QStringLiteral("strong") : bits >= 64 ? QStringLiteral("good") : QStringLiteral("fair");
}
} // namespace

GeneratorPage::GeneratorPage(QWidget* parent)
    : QWidget(parent)
{
    setObjectName(QStringLiteral("generatorPage"));
    setAttribute(Qt::WA_StyledBackground, true);
    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(32, 32, 32, 32);
    outer->setSpacing(16);

    auto* titles = new QVBoxLayout();
    titles->setSpacing(4);
    titles->addWidget(plainLabel(tr("Key generator"), QStringLiteral("heading")));
    titles->addWidget(plainLabel(tr("Generate a password or passphrase. Nothing here is saved or logged."),
                                 QStringLiteral("muted")));
    outer->addLayout(titles);

    // Mode switch.
    auto* modeRow = new QHBoxLayout();
    modeRow->setSpacing(8);
    m_modes = new QButtonGroup(this);
    m_modes->setExclusive(true);
    const auto addMode = [&](const QString& text, Mode mode) {
        auto* tab = new QPushButton(text);
        tab->setObjectName(QStringLiteral("generatorMode"));
        tab->setAccessibleName(text);
        tab->setCheckable(true);
        tab->setChecked(mode == Mode::Password);
        tab->setCursor(Qt::PointingHandCursor);
        m_modes->addButton(tab, int(mode));
        modeRow->addWidget(tab);
    };
    addMode(tr("Password"), Mode::Password);
    addMode(tr("Passphrase"), Mode::Passphrase);
    modeRow->addStretch(1);
    outer->addLayout(modeRow);

    // Output card.
    auto* outputCard = new QFrame();
    outputCard->setObjectName(QStringLiteral("generatorCard"));
    auto* outputLayout = new QVBoxLayout(outputCard);
    outputLayout->setContentsMargins(16, 16, 16, 16);
    outputLayout->setSpacing(8);
    m_output = new QLabel();
    m_output->setObjectName(QStringLiteral("generatorOutput"));
    m_output->setAccessibleName(tr("Generated value"));
    m_output->setTextFormat(Qt::PlainText);
    m_output->setWordWrap(true);
    // No selection, Ctrl+C or context menu: the value leaves only through the protected Copy button.
    m_output->setTextInteractionFlags(Qt::NoTextInteraction);
    m_output->setMinimumHeight(48);
    outputLayout->addWidget(m_output);
    m_strength = plainLabel({}, QStringLiteral("generatorStrength"));
    outputLayout->addWidget(m_strength);
    auto* actions = new QHBoxLayout();
    actions->setSpacing(8);
    auto* regenerate = new QPushButton(tr("Regenerate"));
    regenerate->setObjectName(QStringLiteral("generatorRegenerate"));
    regenerate->setAccessibleName(tr("Regenerate"));
    m_copy = new QPushButton(tr("Copy"));
    m_copy->setObjectName(QStringLiteral("primary"));
    m_copy->setAccessibleName(tr("Copy"));
    actions->addWidget(regenerate);
    actions->addWidget(m_copy);
    actions->addStretch(1);
    outputLayout->addLayout(actions);
    m_status = plainLabel({}, QStringLiteral("generatorStatus"));
    outputLayout->addWidget(m_status);
    outer->addWidget(outputCard);

    // Options card: one page per mode.
    auto* optionsCard = new QFrame();
    optionsCard->setObjectName(QStringLiteral("generatorCard"));
    auto* optionsLayout = new QVBoxLayout(optionsCard);
    optionsLayout->setContentsMargins(16, 16, 16, 16);
    m_options = new QStackedWidget();

    auto* passwordOptions = new QWidget();
    auto* passwordLayout = new QVBoxLayout(passwordOptions);
    passwordLayout->setContentsMargins(0, 0, 0, 0);
    passwordLayout->setSpacing(12);
    m_length = new QSpinBox();
    m_length->setObjectName(QStringLiteral("generatorLength"));
    m_length->setAccessibleName(tr("Length"));
    m_length->setRange(8, 128);
    // The minimum follows the enabled classes (see updateMinimum).
    m_length->setValue(32);
    passwordLayout->addWidget(optionRow(tr("Length"), m_length));
    m_lower = option(tr("Lowercase"), QStringLiteral("generatorLower"), true);
    m_upper = option(tr("Uppercase"), QStringLiteral("generatorUpper"), true);
    m_numbers = option(tr("Numbers"), QStringLiteral("generatorNumbers"), true);
    m_symbols = option(tr("Symbols"), QStringLiteral("generatorSymbols"), true);
    m_lookAlike = option(tr("Avoid look-alike characters"), QStringLiteral("generatorLookAlike"), false);
    for (auto* box : {m_lower, m_upper, m_numbers, m_symbols, m_lookAlike}) {
        passwordLayout->addWidget(box);
    }
    passwordLayout->addStretch(1);
    m_options->addWidget(passwordOptions);

    auto* phraseOptions = new QWidget();
    auto* phraseLayout = new QVBoxLayout(phraseOptions);
    phraseLayout->setContentsMargins(0, 0, 0, 0);
    phraseLayout->setSpacing(12);
    m_words = new QSpinBox();
    m_words->setObjectName(QStringLiteral("generatorWords"));
    m_words->setAccessibleName(tr("Number of words"));
    m_words->setRange(3, 20);
    m_words->setValue(6);
    phraseLayout->addWidget(optionRow(tr("Words"), m_words));
    m_separator = new QComboBox();
    m_separator->setObjectName(QStringLiteral("generatorSeparator"));
    m_separator->setAccessibleName(tr("Separator"));
    m_separator->addItem(tr("Hyphen"), QStringLiteral("-"));
    m_separator->addItem(tr("Space"), QStringLiteral(" "));
    m_separator->addItem(tr("Period"), QStringLiteral("."));
    m_separator->addItem(tr("Underscore"), QStringLiteral("_"));
    phraseLayout->addWidget(optionRow(tr("Separator"), m_separator));
    m_capitalise = option(tr("Capitalise words"), QStringLiteral("generatorCapitalise"), false);
    phraseLayout->addWidget(m_capitalise);
    phraseLayout->addStretch(1);
    m_options->addWidget(phraseOptions);

    optionsLayout->addWidget(m_options);
    outer->addWidget(optionsCard);
    outer->addStretch(1);

    connect(m_modes, &QButtonGroup::idClicked, this, [this](int id) { setMode(Mode(id)); });
    connect(regenerate, &QPushButton::clicked, this, &GeneratorPage::regenerate);
    connect(m_copy, &QPushButton::clicked, this, [this] {
        if (!m_value.isEmpty()) {
            emit copyRequested(m_value);
        }
    });
    connect(m_length, &QSpinBox::valueChanged, this, &GeneratorPage::regenerate);
    connect(m_words, &QSpinBox::valueChanged, this, &GeneratorPage::regenerate);
    connect(m_separator, &QComboBox::currentIndexChanged, this, &GeneratorPage::regenerate);
    connect(m_capitalise, &QCheckBox::toggled, this, &GeneratorPage::regenerate);
    connect(m_lookAlike, &QCheckBox::toggled, this, [this] {
        updateMinimum();
        this->regenerate();
    });
    for (auto* box : {m_lower, m_upper, m_numbers, m_symbols}) {
        connect(box, &QCheckBox::toggled, this, [this, box] { ensureOneClass(box); });
    }
    updateMinimum();
    // Nothing is generated until the page is opened.
    clear();
}

GeneratorPage::~GeneratorPage()
{
    clear();
}

void GeneratorPage::setMode(Mode mode)
{
    m_mode = mode;
    m_options->setCurrentIndex(mode == Mode::Password ? 0 : 1);
    regenerate();
}

// At least one character class stays on: switching off the last one switches it straight back on.
void GeneratorPage::ensureOneClass(QCheckBox* changed)
{
    if (!m_lower->isChecked() && !m_upper->isChecked() && !m_numbers->isChecked() && !m_symbols->isChecked()) {
        const QSignalBlocker blocker(changed);
        changed->setChecked(true);
        return;
    }
    updateMinimum();
    regenerate();
}

// The shortest password that still holds a character from every enabled group; the current length is raised to it.
void GeneratorPage::updateMinimum()
{
    auto generator = configuredGenerator(128);
    m_length->setMinimum(qMax(8, generator.getMinLength()));
}

PasswordGenerator GeneratorPage::configuredGenerator(int length) const
{
    PasswordGenerator generator;
    generator.setLength(length);
    PasswordGenerator::CharClasses classes;
    if (m_lower->isChecked()) {
        classes |= PasswordGenerator::LowerLetters;
    }
    if (m_upper->isChecked()) {
        classes |= PasswordGenerator::UpperLetters;
    }
    if (m_numbers->isChecked()) {
        classes |= PasswordGenerator::Numbers;
    }
    if (m_symbols->isChecked()) {
        classes |= PasswordGenerator::SpecialCharacters;
    }
    generator.setCharClasses(classes);
    PasswordGenerator::GeneratorFlags flags = PasswordGenerator::CharFromEveryGroup;
    if (m_lookAlike->isChecked()) {
        flags |= PasswordGenerator::ExcludeLookAlike;
    }
    generator.setFlags(flags);
    return generator;
}

void GeneratorPage::regenerate()
{
    setStatus({});
    if (m_mode == Mode::Password) {
        const auto generator = configuredGenerator(m_length->value());
        if (!generator.isValid()) {
            showValue({}, 0);
            setStatus(tr("These options cannot produce a value."));
            return;
        }
        // Conservative lower bound: every enabled group contributes one character from its own set, the rest are
        // free picks from the whole pool.
        const auto sizes = groupSizes(m_lower->isChecked(), m_upper->isChecked(), m_numbers->isChecked(),
                                      m_symbols->isChecked(), m_lookAlike->isChecked());
        int pool = 0;
        double bits = 0;
        for (const int size : sizes) {
            pool += size;
            bits += std::log2(double(size));
        }
        bits += (m_length->value() - sizes.size()) * std::log2(double(pool));
        showValue(generator.generatePassword(), bits);
        return;
    }
    m_phrase.setWordCount(m_words->value());
    m_phrase.setWordSeparator(m_separator->currentData().toString());
    m_phrase.setWordCase(m_capitalise->isChecked() ? PassphraseGenerator::TITLECASE : PassphraseGenerator::LOWERCASE);
    auto generated = m_phrase.generatePassphrase();
    if (generated.isEmpty()) {
        setStatus(tr("The word list could not be loaded."));
    }
    showValue(std::move(generated), m_phrase.estimateEntropy(m_words->value()));
}

void GeneratorPage::showValue(QString generated, double bits)
{
    // Release the old value and overwrite its buffer before the new one is shown.
    clear();
    m_value = std::move(generated);
    m_output->setText(m_value);
    m_copy->setEnabled(!m_value.isEmpty());
    if (m_value.isEmpty()) {
        m_strength->clear();
        return;
    }
    m_strength->setText(tr("Strength: ~%1 bits").arg(qRound(bits)));
    m_strength->setProperty("level", strengthLevel(bits));
    repolish(m_strength);
}

void GeneratorPage::clear()
{
    if (m_output) {
        // The label holds a second reference: drop it first so the fill below overwrites the only buffer left.
        auto shown = m_output->text();
        m_output->clear();
        shown.fill(QChar());
    }
    m_value.fill(QChar());
    m_value.clear();
    if (m_strength) {
        m_strength->clear();
    }
    if (m_copy) {
        m_copy->setEnabled(false);
    }
}

void GeneratorPage::setStatus(const QString& text)
{
    if (m_status) {
        m_status->setText(text);
    }
}

const QString& GeneratorPage::value() const
{
    return m_value;
}
} // namespace ProjectVault
