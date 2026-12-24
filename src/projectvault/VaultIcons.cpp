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
QColor iconColor(IconTone tone, bool dark)
{
    switch (tone) {
    case IconTone::Accent:
        return QColor(dark ? QStringLiteral("#80D5CB") : QStringLiteral("#005C55"));
    case IconTone::OnAccent:
        return QColor(dark ? QStringLiteral("#003733") : QStringLiteral("#FFFFFF"));
    case IconTone::Muted:
        break;
    }
    return QColor(dark ? QStringLiteral("#BDC9C6") : QStringLiteral("#3E4947"));
}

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
    case NavIcon::Overview: {
        // Dashboard: four tiles, the top-left one tall.
        p.drawRoundedRect(QRectF(m, m, w * 0.42, w * 0.58), 1.8, 1.8);
        p.drawRoundedRect(QRectF(s - m - w * 0.42, m, w * 0.42, w * 0.34), 1.8, 1.8);
        p.drawRoundedRect(QRectF(m, s - m - w * 0.30, w * 0.42, w * 0.30), 1.8, 1.8);
        p.drawRoundedRect(QRectF(s - m - w * 0.42, s - m - w * 0.54, w * 0.42, w * 0.54), 1.8, 1.8);
        break;
    }
    case NavIcon::AllItems: {
        // Stacked layers.
        QPainterPath top;
        top.moveTo(s * 0.5, m);
        top.lineTo(s - m, s * 0.34);
        top.lineTo(s * 0.5, s * 0.52);
        top.lineTo(m, s * 0.34);
        top.closeSubpath();
        p.drawPath(top);
        QPainterPath middle;
        middle.moveTo(m, s * 0.52);
        middle.lineTo(s * 0.5, s * 0.70);
        middle.lineTo(s - m, s * 0.52);
        p.drawPath(middle);
        QPainterPath bottom;
        bottom.moveTo(m, s * 0.69);
        bottom.lineTo(s * 0.5, s - m);
        bottom.lineTo(s - m, s * 0.69);
        p.drawPath(bottom);
        break;
    }
    case NavIcon::Login:
    case NavIcon::Avatar: {
        // Person: head and shoulders (Avatar adds the surrounding circle).
        if (kind == NavIcon::Avatar) {
            p.drawEllipse(QRectF(m * 0.6, m * 0.6, s - m * 1.2, s - m * 1.2));
        }
        const qreal head = kind == NavIcon::Avatar ? w * 0.15 : w * 0.20;
        p.drawEllipse(QPointF(s * 0.5, s * 0.38), head, head);
        QPainterPath body;
        body.moveTo(s * (kind == NavIcon::Avatar ? 0.27 : 0.20), s * (kind == NavIcon::Avatar ? 0.76 : 0.84));
        body.quadTo(s * 0.5, s * 0.44, s * (kind == NavIcon::Avatar ? 0.73 : 0.80), s * (kind == NavIcon::Avatar ? 0.76 : 0.84));
        p.drawPath(body);
        break;
    }
    case NavIcon::ApiKey: {
        // Key: ring bow and a bit with two teeth.
        p.drawEllipse(QPointF(s * 0.33, s * 0.40), w * 0.19, w * 0.19);
        p.drawLine(QPointF(s * 0.45, s * 0.52), QPointF(s - m, s - m * 1.6));
        p.drawLine(QPointF(s * 0.66, s * 0.72), QPointF(s * 0.76, s * 0.62));
        p.drawLine(QPointF(s * 0.74, s * 0.80), QPointF(s * 0.84, s * 0.70));
        break;
    }
    case NavIcon::SshCert: {
        // Terminal window with a prompt.
        p.drawRoundedRect(QRectF(m, m + w * 0.08, w, w * 0.84), 2.2, 2.2);
        QPainterPath prompt;
        prompt.moveTo(s * 0.30, s * 0.40);
        prompt.lineTo(s * 0.42, s * 0.51);
        prompt.lineTo(s * 0.30, s * 0.62);
        p.drawPath(prompt);
        p.drawLine(QPointF(s * 0.50, s * 0.64), QPointF(s * 0.68, s * 0.64));
        break;
    }
    case NavIcon::EnvBundle: {
        // Curly braces.
        QPainterPath left;
        left.moveTo(s * 0.40, m);
        left.quadTo(s * 0.28, m, s * 0.28, s * 0.28);
        left.lineTo(s * 0.28, s * 0.40);
        left.quadTo(s * 0.28, s * 0.50, m, s * 0.50);
        left.quadTo(s * 0.28, s * 0.50, s * 0.28, s * 0.60);
        left.lineTo(s * 0.28, s * 0.72);
        left.quadTo(s * 0.28, s - m, s * 0.40, s - m);
        p.drawPath(left);
        QPainterPath right;
        right.moveTo(s * 0.60, m);
        right.quadTo(s * 0.72, m, s * 0.72, s * 0.28);
        right.lineTo(s * 0.72, s * 0.40);
        right.quadTo(s * 0.72, s * 0.50, s - m, s * 0.50);
        right.quadTo(s * 0.72, s * 0.50, s * 0.72, s * 0.60);
        right.lineTo(s * 0.72, s * 0.72);
        right.quadTo(s * 0.72, s - m, s * 0.60, s - m);
        p.drawPath(right);
        break;
    }
    case NavIcon::RecoveryCodes: {
        // Numbered list.
        for (int row = 0; row < 3; ++row) {
            const qreal y = s * (0.30 + row * 0.20);
            p.drawPoint(QPointF(s * 0.24, y));
            p.drawLine(QPointF(s * 0.38, y), QPointF(s - m, y));
        }
        break;
    }
    case NavIcon::SecureNote: {
        // Page with folded corner and lines.
        QPainterPath page;
        page.moveTo(m + w * 0.10, m);
        page.lineTo(s * 0.62, m);
        page.lineTo(s - m - w * 0.10, s * 0.38);
        page.lineTo(s - m - w * 0.10, s - m);
        page.lineTo(m + w * 0.10, s - m);
        page.closeSubpath();
        p.drawPath(page);
        p.drawLine(QPointF(s * 0.34, s * 0.56), QPointF(s * 0.64, s * 0.56));
        p.drawLine(QPointF(s * 0.34, s * 0.70), QPointF(s * 0.58, s * 0.70));
        break;
    }
    case NavIcon::App: {
        // App window: rounded square with a title bar.
        p.drawRoundedRect(QRectF(m, m, w, w), 2.6, 2.6);
        p.drawLine(QPointF(m, s * 0.36), QPointF(s - m, s * 0.36));
        p.drawPoint(QPointF(s * 0.28, s * 0.25));
        p.drawPoint(QPointF(s * 0.40, s * 0.25));
        break;
    }
    case NavIcon::KeyGenerator: {
        // Magic wand with sparkles.
        p.drawLine(QPointF(m, s - m), QPointF(s * 0.62, s * 0.38));
        p.drawLine(QPointF(s * 0.70, m), QPointF(s * 0.70, s * 0.30));
        p.drawLine(QPointF(s * 0.55, s * 0.16), QPointF(s * 0.85, s * 0.16));
        p.drawLine(QPointF(s - m, s * 0.48), QPointF(s - m, s * 0.62));
        p.drawLine(QPointF(s * 0.78, s * 0.55), QPointF(s * 0.94, s * 0.55));
        break;
    }
    case NavIcon::Search: {
        p.drawEllipse(QPointF(s * 0.44, s * 0.44), w * 0.28, w * 0.28);
        p.drawLine(QPointF(s * 0.64, s * 0.64), QPointF(s - m, s - m));
        break;
    }
    case NavIcon::Plus: {
        p.drawLine(QPointF(s * 0.5, m + w * 0.12), QPointF(s * 0.5, s - m - w * 0.12));
        p.drawLine(QPointF(m + w * 0.12, s * 0.5), QPointF(s - m - w * 0.12, s * 0.5));
        break;
    }
    case NavIcon::Edit: {
        // Pencil.
        p.drawLine(QPointF(s * 0.22, s * 0.78), QPointF(s * 0.30, s * 0.58));
        p.drawLine(QPointF(s * 0.22, s * 0.78), QPointF(s * 0.42, s * 0.70));
        p.drawLine(QPointF(s * 0.30, s * 0.58), QPointF(s * 0.62, s * 0.26));
        p.drawLine(QPointF(s * 0.42, s * 0.70), QPointF(s * 0.74, s * 0.38));
        p.drawLine(QPointF(s * 0.62, s * 0.26), QPointF(s * 0.74, s * 0.38));
        break;
    }
    case NavIcon::Copy: {
        // Two overlapping sheets.
        p.drawRoundedRect(QRectF(s * 0.36, s * 0.36, w * 0.52, w * 0.52), 2.0, 2.0);
        QPainterPath back;
        back.moveTo(s * 0.30, s * 0.64);
        back.lineTo(s * 0.20, s * 0.64);
        back.lineTo(s * 0.20, s * 0.20);
        back.lineTo(s * 0.64, s * 0.20);
        back.lineTo(s * 0.64, s * 0.30);
        p.drawPath(back);
        break;
    }
    case NavIcon::Eye:
    case NavIcon::EyeOff: {
        QPainterPath lid;
        lid.moveTo(s * 0.10, s * 0.5);
        lid.quadTo(s * 0.5, s * 0.14, s * 0.90, s * 0.5);
        lid.quadTo(s * 0.5, s * 0.86, s * 0.10, s * 0.5);
        p.drawPath(lid);
        p.drawEllipse(QPointF(s * 0.5, s * 0.5), s * 0.11, s * 0.11);
        if (kind == NavIcon::EyeOff) {
            p.drawLine(QPointF(s * 0.20, s * 0.82), QPointF(s * 0.80, s * 0.18));
        }
        break;
    }
    case NavIcon::Terminal: {
        // Prompt chevron and cursor line inside a frame.
        p.drawRoundedRect(QRectF(m, m + w * 0.08, w, w * 0.84), 2.5, 2.5);
        p.drawLine(QPointF(s * 0.32, s * 0.40), QPointF(s * 0.44, s * 0.50));
        p.drawLine(QPointF(s * 0.44, s * 0.50), QPointF(s * 0.32, s * 0.60));
        p.drawLine(QPointF(s * 0.54, s * 0.62), QPointF(s * 0.68, s * 0.62));
        break;
    }
    case NavIcon::Payment: {
        // Bank card: stripe across the top, a short line for the number.
        p.drawRoundedRect(QRectF(m, m + w * 0.12, w, w * 0.76), 2.5, 2.5);
        p.drawLine(QPointF(m, s * 0.42), QPointF(s - m, s * 0.42));
        p.drawLine(QPointF(s * 0.30, s * 0.62), QPointF(s * 0.46, s * 0.62));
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
