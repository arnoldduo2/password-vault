/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_GENERATORPAGE_H
#define PROJECTVAULT_GENERATORPAGE_H

#include "core/PassphraseGenerator.h"
#include "core/PasswordGenerator.h"

#include <QString>
#include <QWidget>

class QButtonGroup;
class QCheckBox;
class QComboBox;
class QLabel;
class QPushButton;
class QSpinBox;
class QStackedWidget;

namespace ProjectVault
{
// Key generator: a password or a passphrase, regenerated whenever an option changes. The value is a throwaway
// generated string, not a stored secret, so it is shown plainly; it is wiped when the page is cleared (leaving the
// page, lock) and never logged. Copy hands the value to the owner, which publishes it through the protected clipboard.
class GeneratorPage final : public QWidget
{
    Q_OBJECT

public:
    explicit GeneratorPage(QWidget* parent = nullptr);
    ~GeneratorPage() override;

    // Generates a fresh value from the current options.
    void regenerate();
    // Wipes the displayed value and its copy (leaving the page, lock).
    void clear();
    void setStatus(const QString& text);
    const QString& value() const;

signals:
    // Emitted with the displayed value; the receiver must not keep it.
    void copyRequested(const QString& value);

private:
    enum class Mode
    {
        Password,
        Passphrase
    };

    void setMode(Mode mode);
    void ensureOneClass(QCheckBox* changed);
    void updateMinimum();
    PasswordGenerator configuredGenerator(int length) const;
    void showValue(QString generated, double bits);

    PassphraseGenerator m_phrase;
    QString m_value;
    Mode m_mode = Mode::Password;
    QButtonGroup* m_modes = nullptr;
    QStackedWidget* m_options = nullptr;
    QSpinBox* m_length = nullptr;
    QCheckBox* m_lower = nullptr;
    QCheckBox* m_upper = nullptr;
    QCheckBox* m_numbers = nullptr;
    QCheckBox* m_symbols = nullptr;
    QCheckBox* m_lookAlike = nullptr;
    QSpinBox* m_words = nullptr;
    QComboBox* m_separator = nullptr;
    QCheckBox* m_capitalise = nullptr;
    QLabel* m_output = nullptr;
    QLabel* m_strength = nullptr;
    QLabel* m_status = nullptr;
    QPushButton* m_copy = nullptr;
};
} // namespace ProjectVault

#endif
