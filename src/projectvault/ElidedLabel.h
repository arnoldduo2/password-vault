/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_ELIDEDLABEL_H
#define PROJECTVAULT_ELIDEDLABEL_H

#include <QEvent>
#include <QFontMetrics>
#include <QLabel>

#include <algorithm>

namespace ProjectVault
{
// A one-line label that elides its text to the width it is actually given, re-eliding on resize and on
// font or style changes. It never asks for more width than it gets; the accessible name keeps the full text.
class ElidedLabel final : public QLabel
{
public:
    explicit ElidedLabel(const QString& role)
    {
        setObjectName(role);
        setTextFormat(Qt::PlainText);
        setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        setMinimumWidth(0);
    }

    void setFullText(const QString& text)
    {
        m_full = text;
        setAccessibleName(text);
        elide();
    }

protected:
    void resizeEvent(QResizeEvent* event) override
    {
        QLabel::resizeEvent(event);
        elide();
    }

    void changeEvent(QEvent* event) override
    {
        QLabel::changeEvent(event);
        if (event->type() == QEvent::FontChange || event->type() == QEvent::StyleChange) {
            elide();
        }
    }

private:
    void elide()
    {
        const int room = std::max(0, contentsRect().width());
        const auto shown = QFontMetrics(font()).elidedText(m_full, Qt::ElideRight, room);
        if (shown != text()) {
            setText(shown);
        }
        setToolTip(shown == m_full ? QString() : m_full);
    }

    QString m_full;
};
} // namespace ProjectVault

#endif
