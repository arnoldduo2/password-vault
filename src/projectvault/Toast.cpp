/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "Toast.h"

#include <QDesktopServices>
#include <QEvent>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QTimer>
#include <QUrl>

#include <algorithm>

namespace ProjectVault
{
namespace
{
constexpr int Margin = 24;
constexpr int MaxWidth = 560;
constexpr int DurationMs = 10000;
} // namespace

Toast::Toast(QWidget* parent)
    : QFrame(parent)
{
    setObjectName(QStringLiteral("toast"));
    auto* layout = new QHBoxLayout(this);
    layout->setContentsMargins(16, 10, 10, 10);
    layout->setSpacing(12);
    m_text = new QLabel();
    m_text->setObjectName(QStringLiteral("toastText"));
    m_text->setTextFormat(Qt::PlainText);
    m_text->setWordWrap(true);
    layout->addWidget(m_text, 1);
    m_open = new QPushButton(tr("Open folder"));
    layout->addWidget(m_open);
    auto* dismiss = new QPushButton(tr("Dismiss"));
    layout->addWidget(dismiss);
    m_expiry = new QTimer(this);
    m_expiry->setSingleShot(true);
    m_expiry->setInterval(DurationMs);
    connect(m_expiry, &QTimer::timeout, this, &QWidget::hide);
    connect(dismiss, &QPushButton::clicked, this, &QWidget::hide);
    connect(m_open, &QPushButton::clicked, this, [this] { QDesktopServices::openUrl(QUrl::fromLocalFile(m_folder)); });
    parent->installEventFilter(this);
    hide();
}

void Toast::showMessage(const QString& text, const QString& folder)
{
    m_folder = folder;
    m_open->setVisible(!folder.isEmpty());
    m_text->setText(text);
    m_text->setAccessibleName(text);
    show();
    place();
    raise();
    m_expiry->start();
}

bool Toast::eventFilter(QObject* watched, QEvent* event)
{
    if (watched == parentWidget() && event->type() == QEvent::Resize && isVisible()) {
        place();
    }
    return QFrame::eventFilter(watched, event);
}

// Bottom centre of the parent, as wide as the text needs, tall enough for it when it wraps.
void Toast::place()
{
    ensurePolished();
    const int room = parentWidget()->width() - 2 * Margin;
    const auto margins = layout()->contentsMargins();
    const int chrome = margins.left() + margins.right() + 2 * layout()->spacing()
                       + (m_open->isVisible() ? m_open->sizeHint().width() : 0) + 90;
    const int wanted = m_text->fontMetrics().horizontalAdvance(m_text->text()) + chrome + 8;
    const int width = std::min({wanted, room, MaxWidth});
    const int height = layout()->totalHeightForWidth(width);
    setGeometry((parentWidget()->width() - width) / 2,
                parentWidget()->height() - height - Margin,
                width,
                height > 0 ? height : sizeHint().height());
}
} // namespace ProjectVault
