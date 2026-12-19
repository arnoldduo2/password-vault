/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_TOAST_H
#define PROJECTVAULT_TOAST_H

#include <QFrame>
#include <QString>

class QLabel;
class QPushButton;
class QTimer;

namespace ProjectVault
{
// A short confirmation at the bottom of its parent window, with an optional "Open folder" action. It hides
// itself after a few seconds. It only ever shows file names and counts, never a value, so masking a
// revealed secret leaves it alone.
class Toast final : public QFrame
{
public:
    explicit Toast(QWidget* parent);

    void showMessage(const QString& text, const QString& folder = {});

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    void place();

    QLabel* m_text = nullptr;
    QPushButton* m_open = nullptr;
    QTimer* m_expiry = nullptr;
    QString m_folder;
};
} // namespace ProjectVault

#endif
