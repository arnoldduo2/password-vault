/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "VaultIcons.h"

#include <QImage>
#include <QPainter>
#include <QPainterPath>
#include <QPen>

#include <qrencode.h>

#include <algorithm>
#include <cmath>

namespace ProjectVault
{
QPixmap renderVaultLogo(int size, bool dark)
{
    const int scale = 2;
    const int px = size * scale;
    QPixmap pixmap(px, px);
    pixmap.setDevicePixelRatio(scale);
    pixmap.fill(Qt::transparent);

    QPainter p(&pixmap);
    p.setRenderHint(QPainter::Antialiasing, true);

    const qreal s = static_cast<qreal>(size);
    const QRectF bg(1.0, 1.0, s - 2.0, s - 2.0);
    const qreal radius = s * 0.24;

    QLinearGradient grad(0.0, 0.0, s, s);
    if (dark) {
        grad.setColorAt(0.0, QColor(QStringLiteral("#0F766E")));
        grad.setColorAt(1.0, QColor(QStringLiteral("#004741")));
    } else {
        grad.setColorAt(0.0, QColor(QStringLiteral("#005C55")));
        grad.setColorAt(1.0, QColor(QStringLiteral("#0F766E")));
    }
    p.setBrush(grad);
    p.setPen(QPen(dark ? QColor(QStringLiteral("#80D5CB")) : QColor(QStringLiteral("#004741")), 1.0));
    p.drawRoundedRect(bg, radius, radius);

    // Geometric Vaultwerk shield + precision V keyhole
    QPainterPath shield;
    shield.moveTo(s * 0.50, s * 0.18);
    shield.lineTo(s * 0.77, s * 0.28);
    shield.lineTo(s * 0.77, s * 0.53);
    shield.quadTo(s * 0.77, s * 0.73, s * 0.50, s * 0.84);
    shield.quadTo(s * 0.23, s * 0.73, s * 0.23, s * 0.53);
    shield.lineTo(s * 0.23, s * 0.28);
    shield.closeSubpath();

    p.setBrush(Qt::NoBrush);
    QPen shieldPen(QColor(QStringLiteral("#A3FAEF")), std::max(1.5, s * 0.065), Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
    p.setPen(shieldPen);
    p.drawPath(shield);

    // Inner precision V-lock mark
    QPainterPath vmark;
    vmark.moveTo(s * 0.37, s * 0.42);
    vmark.lineTo(s * 0.50, s * 0.64);
    vmark.lineTo(s * 0.63, s * 0.42);
    QPen vPen(QColor(QStringLiteral("#FFFFFF")), std::max(1.6, s * 0.075), Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
    p.setPen(vPen);
    p.drawPath(vmark);

    p.end();
    return pixmap;
}

QIcon renderNavIcon(NavIcon kind, const QColor& color, int size)
{
    const int scale = 2;
    const int px = size * scale;
    QPixmap pixmap(px, px);
    pixmap.setDevicePixelRatio(scale);
    pixmap.fill(Qt::transparent);

    QPainter p(&pixmap);
    p.setRenderHint(QPainter::Antialiasing, true);
    QPen pen(color, 1.6, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
    p.setPen(pen);
    p.setBrush(Qt::NoBrush);

    const qreal s = static_cast<qreal>(size);
    const qreal m = s * 0.14;
    const qreal w = s - 2.0 * m;

    switch (kind) {
    case NavIcon::Vault: {
        QPainterPath shield;
        shield.moveTo(s * 0.5, m);
        shield.lineTo(s - m, m + w * 0.22);
        shield.lineTo(s - m, m + w * 0.56);
        shield.quadTo(s - m, s - m * 1.3, s * 0.5, s - m);
        shield.quadTo(m, s - m * 1.3, m, m + w * 0.56);
        shield.lineTo(m, m + w * 0.22);
        shield.closeSubpath();
        p.drawPath(shield);
        p.drawEllipse(QPointF(s * 0.5, s * 0.46), s * 0.08, s * 0.08);
        p.drawLine(QPointF(s * 0.5, s * 0.54), QPointF(s * 0.5, s * 0.66));
        break;
    }
    case NavIcon::Services: {
        p.drawRoundedRect(QRectF(m, m, w * 0.42, w * 0.42), 2.0, 2.0);
        p.drawRoundedRect(QRectF(s - m - w * 0.42, m, w * 0.42, w * 0.42), 2.0, 2.0);
        p.drawRoundedRect(QRectF(m, s - m - w * 0.42, w * 0.42, w * 0.42), 2.0, 2.0);
        p.drawRoundedRect(QRectF(s - m - w * 0.42, s - m - w * 0.42, w * 0.42, w * 0.42), 2.0, 2.0);
        break;
    }
    case NavIcon::Audit: {
        p.drawEllipse(QRectF(m, m, w, w));
        QPainterPath check;
        check.moveTo(s * 0.33, s * 0.52);
        check.lineTo(s * 0.46, s * 0.64);
        check.lineTo(s * 0.69, s * 0.39);
        p.drawPath(check);
        break;
    }
    case NavIcon::Projects: {
        QPainterPath folder;
        folder.moveTo(m, m + w * 0.16);
        folder.lineTo(m + w * 0.36, m + w * 0.16);
        folder.lineTo(m + w * 0.48, m + w * 0.28);
        folder.lineTo(s - m, m + w * 0.28);
        folder.lineTo(s - m, s - m - w * 0.08);
        folder.lineTo(m, s - m - w * 0.08);
        folder.closeSubpath();
        p.drawPath(folder);
        break;
    }
    case NavIcon::ProjectItem: {
        p.setBrush(color);
        p.setPen(Qt::NoPen);
        p.drawEllipse(QPointF(s * 0.5, s * 0.5), s * 0.14, s * 0.14);
        break;
    }
    case NavIcon::Settings: {
        p.drawEllipse(QPointF(s * 0.5, s * 0.5), w * 0.18, w * 0.18);
        p.drawEllipse(QPointF(s * 0.5, s * 0.5), w * 0.36, w * 0.36);
        for (int i = 0; i < 8; ++i) {
            const qreal a = i * 3.14159265 / 4.0;
            p.drawLine(QPointF(s * 0.5 + std::cos(a) * w * 0.36, s * 0.5 + std::sin(a) * w * 0.36),
                       QPointF(s * 0.5 + std::cos(a) * w * 0.50, s * 0.5 + std::sin(a) * w * 0.50));
        }
        break;
    }
    case NavIcon::ThemeSun: {
        p.drawEllipse(QPointF(s * 0.5, s * 0.5), w * 0.22, w * 0.22);
        for (int i = 0; i < 8; ++i) {
            const qreal a = i * 3.14159265 / 4.0;
            p.drawLine(QPointF(s * 0.5 + std::cos(a) * w * 0.34, s * 0.5 + std::sin(a) * w * 0.34),
                       QPointF(s * 0.5 + std::cos(a) * w * 0.48, s * 0.5 + std::sin(a) * w * 0.48));
        }
        break;
    }
    case NavIcon::ThemeMoon: {
        QPainterPath moon;
        moon.addEllipse(QPointF(s * 0.50, s * 0.50), w * 0.38, w * 0.38);
        QPainterPath cut;
        cut.addEllipse(QPointF(s * 0.65, s * 0.38), w * 0.30, w * 0.30);
        p.drawPath(moon.subtracted(cut));
        break;
    }
    case NavIcon::Lock: {
        p.drawRoundedRect(QRectF(m + w * 0.12, s * 0.46, w * 0.76, w * 0.48), 2.5, 2.5);
        QPainterPath shackle;
        shackle.moveTo(s * 0.34, s * 0.46);
        shackle.lineTo(s * 0.34, s * 0.34);
        shackle.arcTo(QRectF(s * 0.34, s * 0.18, s * 0.32, s * 0.32), 180, -180);
        shackle.lineTo(s * 0.66, s * 0.46);
        p.drawPath(shackle);
        break;
    }
    case NavIcon::CollapseLeft: {
        p.drawLine(QPointF(s * 0.62, s * 0.25), QPointF(s * 0.38, s * 0.50));
        p.drawLine(QPointF(s * 0.38, s * 0.50), QPointF(s * 0.62, s * 0.75));
        break;
    }
    case NavIcon::ExpandRight: {
        p.drawLine(QPointF(s * 0.38, s * 0.25), QPointF(s * 0.62, s * 0.50));
        p.drawLine(QPointF(s * 0.62, s * 0.50), QPointF(s * 0.38, s * 0.75));
        break;
    }
    case NavIcon::ChevronDown: {
        p.drawLine(QPointF(s * 0.28, s * 0.38), QPointF(s * 0.50, s * 0.62));
        p.drawLine(QPointF(s * 0.50, s * 0.62), QPointF(s * 0.72, s * 0.38));
        break;
    }
    case NavIcon::ChevronRight: {
        p.drawLine(QPointF(s * 0.38, s * 0.28), QPointF(s * 0.62, s * 0.50));
        p.drawLine(QPointF(s * 0.62, s * 0.50), QPointF(s * 0.38, s * 0.72));
        break;
    }
    }

    p.end();
    return QIcon(pixmap);
}

QPixmap renderQrCode(const QString& payload, int pixelSize)
{
    if (payload.isEmpty()) {
        return {};
    }
    const auto utf8 = payload.toUtf8();
    QRcode* code = QRcode_encodeString(utf8.constData(), 0, QR_ECLEVEL_M, QR_MODE_8, 1);
    if (!code || code->width <= 0) {
        if (code) {
            QRcode_free(code);
        }
        return {};
    }
    const int margin = 4;
    const int modules = code->width + margin * 2;
    const int scale = std::max(2, pixelSize / modules);
    const int imageSize = modules * scale;
    QImage image(imageSize, imageSize, QImage::Format_RGB32);
    image.fill(Qt::white);

    QPainter painter(&image);
    painter.setPen(Qt::NoPen);
    painter.setBrush(QColor(QStringLiteral("#101414")));
    for (int y = 0; y < code->width; ++y) {
        for (int x = 0; x < code->width; ++x) {
            if (code->data[y * code->width + x] & 1) {
                painter.drawRect((x + margin) * scale, (y + margin) * scale, scale, scale);
            }
        }
    }
    painter.end();
    QRcode_free(code);
    return QPixmap::fromImage(image);
}
} // namespace ProjectVault
